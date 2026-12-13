import json
import re
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

from config.config import get_scope_cache_dir, logger
from core.normalize import normalize_url
from roles.recon.base import BaseReconRole

#: Paths that are JavaScript, including versioned/hashed assets.
_JS_PATH = re.compile(r"\.(?:js|mjs)(?:$|[/?#])", re.IGNORECASE)
_MAP_PATH = re.compile(r"\.map(?:$|[?#])", re.IGNORECASE)
#: A JS URL hidden in a query parameter (?url=…, ?src=…).
_JS_IN_QUERY = re.compile(
    r"[?&](?:url|src|file|script|asset|path|load|include)=([^&]+)",
    re.IGNORECASE,
)
#: HTML script / modulepreload / preload references.
_SCRIPT_SRC = re.compile(
    r"<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)
_SCRIPT_TYPE = re.compile(
    r"<script\b[^>]*?\btype\s*=\s*[\"'](?:module|text/javascript|application/javascript)[\"']",
    re.IGNORECASE,
)


def _resolve(value: str, scope: str) -> str | None:
    """Resolve absolute/protocol-relative/root-relative references only."""
    text = (value or "").strip().strip("\"'`")
    if not text:
        return None
    if text.startswith("//"):
        text = "https:" + text
    elif text.startswith("/"):
        text = urljoin(f"https://{scope}/", text)
    elif not text.lower().startswith(("http://", "https://")):
        # A bare relative path is ambiguous without the page URL.
        return None
    return normalize_url(text)


class JavaScriptRole(BaseReconRole):
    """Collect JavaScript and source-map URLs from every recon artefact."""

    requires_network = False
    name = "JavaScript Discovery"
    cache_subdir = "javascript"
    memory_key = "javascript"
    store_collection = "js_files"
    input_paths = [
        "active/urls.txt",
        "browser/browser.txt",
        "history/urls.txt",
        "store/assets.json",
    ]

    def _store_entries(self, scope: str) -> list[dict]:
        try:
            from core.store import AssetStore

            records = AssetStore(scope).records("urls")
        except Exception:
            return []
        return [item for item in records if isinstance(item, dict)]

    def _html_files(self, scope: str) -> list[Path]:
        base = get_scope_cache_dir(scope)
        found: list[Path] = []
        for subdir in ("content", "browser", "active"):
            directory = base / subdir
            if not directory.is_dir():
                continue
            for path in directory.rglob("*.htm*"):
                if path.is_file():
                    found.append(path)
                if len(found) >= 500:
                    return found
        return found

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        js_file = out_dir / "javascript.txt"
        files_file = out_dir / "js_files.txt"
        maps_file = out_dir / "sourcemaps.txt"
        endpoints_file = out_dir / "endpoints.txt"
        sources_file = out_dir / "js_sources.txt"
        inventory_file = out_dir / "js_inventory.json"

        #: url -> first provenance label.
        provenance: dict[str, str] = {}

        def record(url: str, source: str) -> None:
            provenance.setdefault(url, source)

        all_urls: set[str] = set()
        sections = {
            "active_urls": "active",
            "browser_urls": "browser",
            "history_urls": "history",
            "passive_urls": "passive",
        }
        recon = memory.section("recon")
        for section, label in sections.items():
            for url in recon.get(section, []) or []:
                all_urls.add(str(url))
                if str(url).strip():
                    provenance.setdefault(str(url).strip(), label)

        if not all_urls:
            for subdir, filename in [
                ("active", "urls.txt"),
                ("browser", "browser.txt"),
                ("history", "urls.txt"),
                ("passive", "urls.txt"),
            ]:
                path = get_scope_cache_dir(scope, subdir) / filename
                if self.has_input(path):
                    try:
                        for line in path.read_text(errors="ignore").splitlines():
                            if line.strip():
                                all_urls.add(line.strip())
                                provenance.setdefault(line.strip(), f"{subdir}/{filename}")
                    except Exception:
                        pass

        # Store records carry content types, which catch extension-less JS.
        for entry in self._store_entries(scope):
            url = str(entry.get("url") or entry.get("value") or "").strip()
            if not url:
                continue
            all_urls.add(url)
            provenance.setdefault(url, "store")
            content_type = str(entry.get("content_type") or "").lower()
            if "javascript" in content_type or "ecmascript" in content_type:
                resolved = _resolve(url, scope)
                if resolved:
                    record(resolved, "store:content-type")

        js_urls: set[str] = set()
        sourcemaps: set[str] = set()
        endpoints: set[str] = set()

        for url in all_urls:
            url_clean = str(url).strip()
            if not url_clean:
                continue
            source = provenance.get(url_clean, "inventory")

            try:
                parts = urlsplit(url_clean)
                path = (parts.path or "").lower()
            except ValueError:
                path = url_clean.lower()

            if _JS_PATH.search(path) or _JS_PATH.search(url_clean):
                normalised = _resolve(url_clean, scope)
                if normalised:
                    js_urls.add(normalised)
                    record(normalised, source)
            if _MAP_PATH.search(path):
                normalised = _resolve(url_clean, scope)
                if normalised:
                    sourcemaps.add(normalised)
                    record(normalised, f"{source}:map")

            # Endpoints / JS URLs nested in query parameters.
            if "?" in url_clean:
                query = url_clean.split("?", 1)[1]
                for key, raw_value in re.findall(r"([^=&]+)=([^&]*)", query):
                    value = unquote(raw_value)
                    lowered = value.lower()
                    if not (
                        lowered.endswith((".js", ".mjs"))
                        or lowered.startswith(("http://", "https://", "/"))
                    ):
                        continue
                    if _JS_PATH.search(lowered):
                        resolved = _resolve(value, scope)
                        if resolved:
                            js_urls.add(resolved)
                            record(resolved, f"query:{key}")
                        continue
                    resolved = _resolve(value, scope)
                    if resolved:
                        endpoints.add(resolved)
                        record(resolved, f"query:{key}")

        # HTML references: <script src>, modulepreload, inline module imports.
        for html_path in self._html_files(scope):
            try:
                text = html_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            label = f"html:{html_path.name}"
            for match in _SCRIPT_SRC.finditer(text):
                resolved = _resolve(match.group(1), scope)
                if resolved and _JS_PATH.search(urlsplit(resolved).path):
                    js_urls.add(resolved)
                    record(resolved, label)
            # Inline module scripts can reference chunks with import()/src=.
            if _SCRIPT_TYPE.search(text):
                for ref in re.findall(
                    r"(?:import\s*\(\s*|src\s*=\s*)[\"']([^\"']+\.m?js)[\"']",
                    text,
                ):
                    resolved = _resolve(ref, scope)
                    if resolved and _JS_PATH.search(urlsplit(resolved).path):
                        js_urls.add(resolved)
                        record(resolved, f"{label}:inline")

        sorted_js = sorted(js_urls)
        sorted_maps = sorted(sourcemaps)
        sorted_endpoints = sorted(endpoints)

        before_js = set(self.normalise(self._read_existing_lines(js_file)))

        for path in (js_file, files_file):
            self.save_results(path, sorted_js)
        self.save_results(maps_file, sorted_maps)
        self.save_results(endpoints_file, sorted_endpoints)

        # Provenance is not URL-shaped, so it is written directly.
        lines = [
            f"{url} :: {provenance.get(url, 'inventory')}"
            for url in sorted_js + sorted_maps
        ]
        try:
            tmp = sources_file.with_name(f".{sources_file.name}.tmp")
            tmp.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            import os

            os.replace(tmp, sources_file)
        except OSError as exc:
            logger.warning(f"[-] Could not write js_sources.txt: {exc}")

        inventory = [
            {
                "url": url,
                "kind": "sourcemap" if url in sourcemaps else "javascript",
                "host": urlsplit(url).hostname or "",
                "source": provenance.get(url, "inventory"),
            }
            for url in sorted_js + sorted_maps
        ]
        try:
            tmp = inventory_file.with_name(f".{inventory_file.name}.tmp")
            tmp.write_text(json.dumps({
                "scope": scope,
                "javascript": len(sorted_js),
                "sourcemaps": len(sorted_maps),
                "endpoints_from_query": len(sorted_endpoints),
                "assets": inventory,
            }, indent=2), encoding="utf-8")
            import os

            os.replace(tmp, inventory_file)
        except OSError as exc:
            logger.warning(f"[-] Could not write js_inventory.json: {exc}")

        # Primary store collection is JS files; endpoints are stored separately.
        self.new_values = set(sorted_js) - before_js
        self.last_output = js_file
        for endpoint in sorted_endpoints:
            self.extra_upserts.append(("endpoints", endpoint, {}))

        self.update_recon_memory(memory, sorted_js)
        self.print_summary(len(sorted_js), js_file)

        return sorted_js
