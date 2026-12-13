"""
tools/web/javascript/sourcemaps.py
──────────────────────────────────
Source-map intelligence.

Minified bundles routinely ship a ``//# sourceMappingURL=`` reference.  When
the map is publicly reachable it contains ``sourcesContent`` — the original,
unminified source, including development-only endpoints and secrets that the
bundler tree-shook out of production code.

This tool:

1. finds ``sourceMappingURL`` references (external, inline base64 and inline
   URL-encoded data URIs),
2. fetches maps that belong to the target scope (bounded by size and timeout),
3. writes recovered sources under ``files/sourcemaps/`` so every downstream
   scanner sees them,
4. records original source paths, recovered symbol names and evidence in
   ``sourcemap_sources.json`` and ``source_maps.txt``.

Scope is enforced before any request: an out-of-scope map reference is recorded
but never downloaded.  No credential found in a recovered source is validated
or used.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from config.config import env_get, get_scope_cache_dir, logger
from config.scope import is_in_scope
from tools.base import BaseTool, ToolResult
from tools.web.javascript.sources import (
    analysis_workers,
    build_source_index,
    iter_sources,
    load_manifest,
    read_text,
    resolve_reference,
    safe_filename,
    source_url,
    TEXT_SUFFIXES,
)

SOURCE_MAPPING_REF = re.compile(
    r"(?://[#@]\s*sourceMappingURL\s*=\s*|/\*[#@]\s*sourceMappingURL\s*=\s*)"
    r"([^\s*]+)",
    re.IGNORECASE,
)
INLINE_BASE64 = re.compile(
    r"data:application/json(?:;charset=[^;,]+)?;base64,([A-Za-z0-9+/=\r\n]+)",
    re.IGNORECASE,
)
INLINE_PLAIN = re.compile(
    r"data:application/json(?:;charset=[^;,]+)?,(\{[^\r\n]{2,})",
    re.IGNORECASE,
)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _env_int(name: str, default: int) -> int:
    try:
        return int(env_get(name, str(default)) or default)
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    value = env_get(name, None)
    if value is None:
        return default
    return str(value).strip().lower() not in {"0", "false", "no", "off", ""}


class JavascriptSourceMaps(BaseTool):
    """Discover, download and unpack JavaScript source maps."""

    name = "js_sourcemaps"
    # Downloading is explicit; the tool still works fully offline for maps that
    # the downloader already cached.
    network = False

    def _fetch(self, url: str, timeout: int, max_bytes: int) -> tuple[bytes | None, str]:
        """Download one map, returning ``(body, status)``."""
        try:
            from core import http_client

            response = http_client.request(
                url,
                headers={"User-Agent": DEFAULT_UA, "Accept": "*/*"},
                timeout=timeout,
                allow_redirects=True,
            )
        except Exception as exc:
            return None, f"error: {str(exc)[:120]}"

        status = getattr(response, "status_code", None)
        if status is None:
            status = int(getattr(response, "status", 0) or 0)
        if status != 200:
            return None, f"http {status}"
        content = getattr(response, "content", None)
        if content is None:
            content = getattr(response, "body", b"") or b""
        content = bytes(content)
        if len(content) > max_bytes:
            return None, f"too-large ({len(content)} bytes)"
        return content, "200"

    def _parse_map(
        self,
        raw: bytes,
        map_url: str,
        out_root: Path,
    ) -> dict:
        """Parse a source map and persist every ``sourcesContent`` entry."""
        info = {
            "url": map_url,
            "status": "parsed",
            "size": len(raw),
            "sources": [],
            "names_count": 0,
            "files": [],
        }
        try:
            data = json.loads(raw.decode("utf-8", errors="ignore"))
        except Exception as exc:
            info["status"] = f"invalid-json: {str(exc)[:80]}"
            return info
        if not isinstance(data, dict):
            info["status"] = "invalid-shape"
            return info

        sources = data.get("sources") or []
        contents = data.get("sourcesContent") or []
        names = data.get("names") or []
        source_root = str(data.get("sourceRoot") or "")
        info["names_count"] = len(names) if isinstance(names, list) else 0
        info["sources"] = [str(s) for s in sources if isinstance(s, str)][:2000]
        info["names_sample"] = [str(n) for n in names[:40]] if isinstance(names, list) else []

        if not isinstance(contents, list):
            info["status"] = "no-sources-content"
            return info

        map_id = hashlib.sha1(map_url.encode("utf-8", errors="ignore")).hexdigest()[:10]
        recovered = 0
        for position, content in enumerate(contents):
            if not isinstance(content, str) or not content.strip():
                continue
            source_name = (
                sources[position] if position < len(sources) and isinstance(sources[position], str)
                else f"source_{position}.js"
            )
            combined = f"{source_root.rstrip('/')}/{source_name.lstrip('/')}" if source_root else source_name
            relative = safe_filename(combined)
            suffix = Path(relative).suffix.lower()
            if suffix and suffix not in TEXT_SUFFIXES:
                continue
            # Minified bundles can embed huge generated files; bound each entry.
            if len(content) > 4 * 1024 * 1024:
                continue
            destination = out_root / map_id / relative
            try:
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_text(content, encoding="utf-8")
            except OSError as exc:
                info.setdefault("errors", []).append(f"{relative}: {str(exc)[:80]}")
                continue
            recovered += 1
            if len(info["files"]) < 2000:
                info["files"].append({
                    "source": source_name,
                    "file": str(destination),
                    "size": len(content),
                })

        info["recovered"] = recovered
        if not recovered:
            # Valid map, but the build did not embed ``sourcesContent``.
            info["status"] = "no-sources-content"
        return info

    def run(
        self,
        scope: str,
        files: list[Path] | None = None,
        *,
        fetch: bool | None = None,
    ) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        if fetch is None:
            fetch = _env_bool("JS_FETCH_SOURCEMAPS", True)

        sources = iter_sources(base_dir, files, include_maps=False)
        index = build_source_index(base_dir)
        out_root = base_dir / "files" / "sourcemaps"
        out_root.mkdir(parents=True, exist_ok=True)

        # Maps already downloaded by the second wave are reused, not re-fetched.
        local_maps: dict[str, Path] = {}
        for entry in load_manifest(base_dir):
            url = str(entry.get("url") or "")
            rel = str(entry.get("file") or "")
            if url and rel and url.lower().endswith(".map"):
                candidate = base_dir / rel
                if candidate.exists():
                    local_maps[url] = candidate

        timeout = _env_int("JS_SOURCEMAP_TIMEOUT", 20)
        max_bytes = _env_int("JS_SOURCEMAP_MAX_MB", 30) * 1024 * 1024

        discovered: dict[str, dict] = {}
        inline_results: list[dict] = []

        def _record_reference(reference: str, origin: str) -> None:
            if reference.startswith("data:"):
                return
            resolved = resolve_reference(reference, origin)
            if not resolved:
                return
            # Without a manifest entry the origin is a local path; a relative
            # reference then resolves to a file path, which must never be
            # treated as an in-scope URL or handed to the HTTP client.
            if not resolved.startswith(("http://", "https://")):
                logger.debug(
                    f"[js_sourcemaps] Skipping {reference!r}: no HTTP origin "
                    f"for {origin}"
                )
                return
            resolved = resolved.split("?", 1)[0] if resolved.startswith("data:") else resolved
            if resolved not in discovered:
                discovered[resolved] = {
                    "url": resolved,
                    "reference": reference,
                    "origin": origin,
                    "in_scope": is_in_scope(resolved, scope),
                }

        for path in sources:
            text = read_text(path)
            if not text:
                continue
            origin = source_url(path, index)
            for match in SOURCE_MAPPING_REF.finditer(text):
                _record_reference(match.group(1), origin)
            for match in INLINE_BASE64.finditer(text):
                try:
                    raw = base64.b64decode(re.sub(r"\s+", "", match.group(1)))
                except Exception:
                    continue
                label = f"inline:{origin}"
                inline_results.append(self._parse_map(raw, label, out_root))
            for match in INLINE_PLAIN.finditer(text):
                try:
                    raw = unquote(match.group(1)).encode("utf-8", errors="ignore")
                except Exception:
                    continue
                label = f"inline:{origin}"
                inline_results.append(self._parse_map(raw, label, out_root))

        map_results: list[dict] = []

        def _process(item: dict) -> dict:
            url = item["url"]
            if url in local_maps:
                path = local_maps[url]
                try:
                    raw = path.read_bytes()
                except OSError as exc:
                    return {"url": url, "status": f"unreadable: {exc}", "source": str(path)}
                result = self._parse_map(raw, url, out_root)
                result["downloaded"] = False
                return result

            if not item.get("in_scope"):
                return {"url": url, "status": "out-of-scope", "downloaded": False}
            if not fetch:
                return {"url": url, "status": "not-fetched", "downloaded": False}

            raw, status = self._fetch(url, timeout, max_bytes)
            if raw is None:
                return {"url": url, "status": status, "downloaded": False}

            map_id = hashlib.sha1(url.encode("utf-8", errors="ignore")).hexdigest()[:10]
            map_path = out_root / "_maps" / f"{map_id}.map"
            try:
                map_path.parent.mkdir(parents=True, exist_ok=True)
                map_path.write_bytes(raw)
            except OSError:
                pass
            result = self._parse_map(raw, url, out_root)
            result["downloaded"] = True
            return result

        items = list(discovered.values())
        if items:
            workers = max(1, min(analysis_workers(), 6))
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = [pool.submit(_process, item) for item in items]
                for future in futures:
                    try:
                        map_results.append(future.result())
                    except KeyboardInterrupt:
                        raise
                    except Exception as exc:
                        logger.debug(f"[-] Source-map parse failed: {exc}")

        results = map_results + inline_results
        recovered_files = [
            entry for result in results for entry in result.get("files", [])
        ]

        # ``source_maps.txt`` lists external map URLs only; inline maps are
        # represented by their bundle URL so downstream stages can find them.
        maps_file = base_dir / "source_maps.txt"
        map_urls = sorted(discovered)
        tmp = maps_file.with_name(f".{maps_file.name}.tmp")
        try:
            tmp.write_text(
                "\n".join(map_urls) + ("\n" if map_urls else ""),
                encoding="utf-8",
            )
            import os

            os.replace(tmp, maps_file)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

        payload = {
            "scope": scope,
            "generated_at": _now(),
            "fetch_enabled": bool(fetch),
            "total_maps": len(results),
            "maps_downloaded": sum(1 for r in results if r.get("downloaded")),
            "sources_recovered": len(recovered_files),
            "maps": results,
            "sources": recovered_files[:5000],
        }
        out_file = base_dir / "sourcemap_sources.json"
        tmp = out_file.with_name(f".{out_file.name}.tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            import os

            os.replace(tmp, out_file)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

        runtime = round(time.time() - start_time, 2)
        logger.info(
            f"[+] JS Source Maps finished in {runtime}s: {len(results)} maps, "
            f"{len(recovered_files)} original source files recovered."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command="sourcemap_analysis",
            runtime=runtime,
            output_file=str(out_file),
            data=payload,
        )
