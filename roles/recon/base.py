import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from config.config import CACHE_DIR, TOOL_WORKERS, logger
from config.scope import filter_in_scope
from core.normalize import host_of, normalize_values
from roles.base import BaseRole
from tools.base import BaseTool, ToolResult


class BaseReconRole(BaseRole):
    name: str = "Base Recon Role"
    cache_subdir: str = ""
    memory_key: str = ""

    # Store integration (filled in by subclasses)
    store_collection: str = ""
    # Declared inputs for resumable fingerprints (paths relative to targets/<scope>)
    input_paths: list[str] = []
    # True: discard values that are not recognisable hosts/URLs.
    scope_filter_strict: bool = True
    # False: the stage only reads cache/store and can run during an outage.
    requires_network: bool = True
    #: Collections whose output lines are plain URLs.  Their saved files are
    #: rewritten as pure URLs, which also heals legacy ``[href]``/``[rendered]``
    #: markers left by older tool versions.
    url_collections = frozenset({"urls", "endpoints", "js_files", "screenshots"})

    @property
    def url_values(self) -> bool:
        return self.store_collection in self.url_collections

    def __init__(self):
        super().__init__()
        self.scope: str | None = None
        self.profile: dict = {}
        self.tool_results: list[ToolResult] = []
        self.new_values: set[str] = set()
        self.store_metadata: dict[str, dict] = {}
        self.extra_upserts: list[tuple[str, str, dict]] = []
        self.last_output: Path | None = None
        self.items: int = 0
        self.filtered_out: int = 0
        self.status: str = ""
        self.status_reason: str = ""

    # ── run context ───────────────────────────────────────────────────────
    def start_timing(self) -> float:
        self.tool_results = []
        self.new_values = set()
        self.store_metadata = {}
        self.extra_upserts = []
        self.last_output = None
        self.items = 0
        self.filtered_out = 0
        self.status = ""
        self.status_reason = ""
        return super().start_timing()

    def create_directory(self, scope: str, subdir: str | None = None) -> Path:
        self.scope = scope
        return super().create_directory(scope, subdir)

    def limit(self, key: str, default):
        return self.profile.get(key, default)

    @property
    def workers(self) -> int:
        try:
            return max(1, int(self.profile.get("workers", TOOL_WORKERS)))
        except (TypeError, ValueError):
            return TOOL_WORKERS

    # ── tool execution ───────────────────────────────────────────────────
    def run_tools(self, tools: list[BaseTool], *args, output_files: dict | None = None, **kwargs) -> list[ToolResult]:
        """
        Run a list of tools safely, recording every result and logging progress.

        When more than one tool is supplied they are executed concurrently
        (bounded by the active profile) and results are returned in input order.
        """
        if not tools:
            return []

        def _invoke(tool: BaseTool) -> ToolResult:
            call_kwargs = dict(kwargs)
            if output_files and tool.name in output_files:
                call_kwargs["output_file"] = output_files[tool.name]
            try:
                return tool.run(*args, **call_kwargs)
            except Exception as exc:  # keep the pipeline alive
                return ToolResult(
                    tool=tool.name,
                    success=False,
                    command="exception",
                    runtime=0,
                    stderr=str(exc),
                )

        workers = min(len(tools), self.workers)
        if len(tools) > 1 and workers > 1:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                results = list(pool.map(_invoke, tools))
        else:
            results = [_invoke(tool) for tool in tools]

        for tool, result in zip(tools, results):
            count = len(result.data) if result.data else 0
            logger.info(f"    ├── {tool.name}")
            if result.success:
                logger.info(f"    │   └── {count} items found")
            else:
                logger.warning(f"    │   └── Failed: {result.stderr or 'unknown error'}")
            self.tool_results.append(result)

        return results

    # ── input helpers ────────────────────────────────────────────────────
    def has_input(self, path: Path) -> bool:
        """True only when an input file exists and actually contains data."""
        try:
            return path.exists() and path.is_file() and path.stat().st_size > 0
        except Exception:
            return False

    def first_input(self, *paths: Path) -> Path | None:
        for path in paths:
            if self.has_input(path):
                return path
        return None

    # ── normalisation / scope ────────────────────────────────────────────
    def normalise(self, values, strict: bool | None = None) -> list[str]:
        if self.url_values:
            # Strip prefixes/suffix markers before scope filtering so legacy
            # files and noisy tools cannot leak non-URL text into results.
            from core.urlfmt import clean_urls

            values = clean_urls(values)
        normalised = normalize_values(values)
        if not self.scope:
            return normalised
        if strict is None:
            strict = self.scope_filter_strict
        kept = filter_in_scope(normalised, self.scope, drop_unknown=strict)
        removed = len(normalised) - len(kept)
        if removed:
            self.filtered_out += removed
            logger.debug(f"[-] Scope filter removed {removed} value(s) from {self.name}")
        return kept

    def merge_results(self, results: list[ToolResult]) -> list[str]:
        """Merge, deduplicate, normalise and scope-filter tool results."""
        values: list[str] = []
        for res in results:
            if res.success and res.data:
                values.extend(str(item) for item in res.data if str(item).strip())
        return self.normalise(values)

    # ── persistence ──────────────────────────────────────────────────────
    def _read_existing_lines(self, path: Path) -> list[str]:
        """Read a previous result file, returning [] when it is missing/unreadable."""
        if not path.exists():
            return []
        try:
            return [
                line.strip()
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            ]
        except Exception as e:
            logger.warning(f"[-] Could not read existing results from {path}: {e}")
            return []

    def _atomic_write(self, path: Path, lines: list[str]) -> None:
        """Write lines to `path` atomically (temp file + rename)."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        try:
            payload = "\n".join(lines)
            if payload:
                payload += "\n"
            from core.textfmt import strip_ansi

            tmp.write_text(strip_ansi(payload), encoding="utf-8")
            os.replace(tmp, path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except Exception:
                    pass

    def save_results(self, output_file: Path, data: list[str]) -> Path:
        """
        Incrementally save results.

        Existing lines are kept; new lines are added; duplicates are removed.
        Values are canonicalised and scope-filtered first.  A non-empty file is
        never truncated by an empty result set.
        """
        existing = self.normalise(self._read_existing_lines(output_file))
        if isinstance(data, str):
            data = [data]
        new_lines = self.normalise(data)

        merged = sorted(set(existing) | set(new_lines))
        self.new_values |= set(new_lines) - set(existing)
        self.last_output = output_file
        self.saved_count = len(merged)

        if not merged:
            return output_file

        self._atomic_write(output_file, merged)
        logger.debug(
            f"[+] Incremental save: {len(existing)} existing + {len(new_lines)} new "
            f"= {len(merged)} lines in {output_file}"
        )
        return output_file

    def save_json(self, output_file: Path, payload) -> Path:
        """Atomically write JSON."""
        output_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = output_file.with_name(f".{output_file.name}.tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True, default=str), encoding="utf-8")
            os.replace(tmp, output_file)
        except Exception as exc:
            logger.error(f"[-] Error saving JSON to {output_file}: {exc}")
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except Exception:
                    pass
        return output_file

    def store_existing(self, collection: str) -> set[str]:
        """Values already persisted for *collection* (used to count new assets)."""
        if not self.scope:
            return set()
        try:
            from core.store import AssetStore

            return set(AssetStore(self.scope).get(collection).keys())
        except Exception:
            path = CACHE_DIR / self.scope / "store" / "assets.json"
            data = self.load_json(path, default={}) or {}
            values = data.get(collection) if isinstance(data, dict) else None
            return set(values.keys()) if isinstance(values, dict) else set()

    def load_json(self, path: Path, default=None):
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning(f"[-] Could not read JSON {path}: {exc}")
            return default

    # ── memory ───────────────────────────────────────────────────────────
    def update_recon_memory(self, memory, values: list | str | set):
        if not self.memory_key:
            logger.warning(f"[-] No memory_key defined for role {self.name}, skipping memory update.")
            return
        self.update_memory(memory, "recon", self.memory_key, values)

    # ── status / manifest ────────────────────────────────────────────────
    def mark_status(self, status: str, reason: str = "") -> None:
        self.status = status
        self.status_reason = reason

    def mark_failed(self, reason: str) -> None:
        self.mark_status("failed", reason)

    def mark_skipped(self, reason: str) -> None:
        self.mark_status("skipped", reason)

    def effective_status(self) -> str:
        if self.status in {"failed", "skipped", "partial"}:
            return self.status
        if self.tool_results:
            failures = [
                r for r in self.tool_results
                if not r.success and not r.skipped
            ]
            if failures:
                return "partial" if self.items or len(failures) < len(self.tool_results) else "failed"
        if self.items == 0:
            return "empty"
        return "ok"

    #: Collections whose values are plain asset identifiers (so the whole
    #: result file can be reconciled into the store, not just new values).
    canonical_collections = frozenset(
        {"urls", "hosts", "ports", "js_files", "screenshots", "endpoints", "assets", "origins"}
    )

    def _stage_inventory(self) -> set[str]:
        """Full set of values this stage currently reports."""
        inventory = set(self.new_values)
        output = self.last_output
        is_text_list = bool(output and Path(output).suffix.lower() in {".txt", ".list", ".urls"})
        if (
            self.store_collection in self.canonical_collections
            and is_text_list
            and output
        ):
            try:
                inventory |= set(
                    self.normalise(self._read_existing_lines(output))
                )
            except Exception as exc:
                logger.debug(f"[-] Could not read {self.name} inventory: {exc}")
        return inventory

    def finalize_stage(self, store, run_id: str) -> dict:
        """Record this stage in the run manifest and reconcile its assets."""
        status = self.effective_status()
        inventory = self._stage_inventory()
        new_items = len(self.new_values)

        if store is not None and self.store_collection:
            try:
                known = set(store.get(self.store_collection).keys())
                new_items = len({str(value) for value in inventory} - known)
                if new_items == 0 and inventory and not known:
                    new_items = len(inventory)
            except Exception:
                pass

        stage = {
            "name": self.name,
            "role": self.__class__.__name__,
            "cache_subdir": self.cache_subdir,
            "memory_key": self.memory_key,
            "status": status,
            "reason": self.status_reason,
            "items": self.items,
            "new_items": new_items,
            "filtered_out": self.filtered_out,
            "runtime": self.get_runtime(),
            "output": str(self.last_output) if self.last_output else None,
            "tools": [
                {
                    "tool": result.tool,
                    "success": result.success,
                    "skipped": result.skipped,
                    "runtime": result.runtime,
                    "command": result.command,
                    "items": len(result.data or []),
                    "attempts": getattr(result, "attempts", 1),
                    "error": (result.stderr or "")[:300],
                }
                for result in self.tool_results
            ],
        }

        if store is not None:
            try:
                try:
                    store.record_stage(run_id, stage, flush=False)
                except TypeError:
                    # Lightweight test doubles without `flush` kwarg.
                    store.record_stage(run_id, stage)
                if self.store_collection:
                    for value in sorted(inventory):
                        meta = dict(self.store_metadata.get(value, {}) or {})
                        # ``source`` is reserved for the writing stage name.
                        meta.pop("source", None)
                        store.upsert(
                            self.store_collection,
                            value,
                            source=self.name,
                            **meta,
                        )
                        # A URL implies its host; keep the host inventory complete.
                        if self.store_collection in {"urls", "endpoints", "js_files", "screenshots"}:
                            host = host_of(value)
                            if host:
                                store.upsert("hosts", host, source=self.name)
                for collection, value, meta in self.extra_upserts:
                    extra_meta = dict(meta or {})
                    extra_meta.pop("source", None)
                    store.upsert(collection, value, source=self.name, **extra_meta)
                    if collection in {"urls", "endpoints", "js_files", "screenshots"}:
                        host = host_of(value)
                        if host:
                            store.upsert("hosts", host, source=self.name)
                if hasattr(store, "save"):
                    store.save()
            except Exception as exc:
                logger.error(f"[-] Could not update asset store for {self.name}: {exc}", exc_info=True)

        return stage

    def print_summary(self, count: int, output_file: Path | None = None):
        # ``count`` is usually the number of *new* values; the stage's asset
        # total is what the manifest/report should show.
        self.items = max(int(count or 0), int(getattr(self, "saved_count", 0) or 0))
        super().log_summary(count, output_file)
