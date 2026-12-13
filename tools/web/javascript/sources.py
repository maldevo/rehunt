"""
tools/web/javascript/sources.py
───────────────────────────────
Shared inventory helpers for the JavaScript tools.

Every analysis tool needs the same three things: which files belong to the
JavaScript workspace, what URL each file came from, and how large a file may be
before it is skipped.  Keeping that logic here means the downloader, the
endpoint extractor, the secret engine and the source-map reader cannot drift
apart.

Nothing in this module performs network I/O.  The manifest written by
``JavascriptDownloader`` is the source of truth for ``file -> URL`` mapping.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from config.config import env_get, logger

#: Extensions of files that carry JavaScript, source maps or JS configuration.
JS_SUFFIXES = frozenset({
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".vue", ".svelte", ".map",
})

#: Extensions the secret engine and the endpoint extractor may read.
TEXT_SUFFIXES = JS_SUFFIXES | frozenset({
    ".json", ".txt", ".html", ".htm", ".xml", ".yaml", ".yml",
    ".graphql", ".gql", ".css", ".env", ".config", ".conf", ".ini",
})

#: Generated artifacts are never treated as source.
ARTIFACT_NAMES = frozenset({
    "secrets.json", "secrets.txt", "secrets-raw.json", "ai_api_keys.json",
    "api_keys.json", "endpoints.json", "endpoints-detailed.txt",
    "routes.json", "routes.txt", "metadata.json", "analysis.json",
    "summary.json", "js_summary.json", "security_indicators.json",
    "sourcemap_sources.json", "source_maps.txt", "sourcemaps.txt",
    "manifest.json", "download.log", "download-errors.json",
    "orphaned_files.txt", "parser.json", "dom_sinks.json",
    "technologies.json", "frameworks.json", "graphql.json", "websocket.json",
    "parameters.json", "imports.txt", "strings.txt", "javascript.txt",
    "graphql_endpoints.txt", "websocket_endpoints.txt", "urls.txt",
    "hidden_routes.txt", "js_sources.txt", "js_inventory.json",
    "js_files.txt",
})

#: Directories holding generated copies rather than downloaded sources.
SKIP_DIRS = frozenset({"beautified", "__pycache__"})

#: Hosts that only exist in documentation, examples and test fixtures.
#: They are kept in the JSON artifacts but never presented as attack surface.
RESERVED_HOSTS = frozenset({
    "example.com", "example.net", "example.org", "example.edu", "example.test",
    "dummy.com", "hostname", "hostname.local", "some-place.com", "some-url.com",
    "somewhere.com", "yourdomain.com", "your-domain.com", "domain.com",
    "placeholder.com", "test.com", "test.example", "localhost.localdomain",
})

#: Reserved suffixes from RFC 2606 / RFC 6761.
_RESERVED_SUFFIXES = (".example", ".invalid", ".test", ".localhost")


def is_example_host(host: str) -> bool:
    """True only for documented example hosts, without the single-label rule.

    Leaked credentials often point at internal single-label hosts
    (``redis:6379``); those are real findings, while ``example.com`` is not.
    """
    name = (host or "").strip().strip(".").lower()
    if not name:
        return True
    return name in RESERVED_HOSTS or name.endswith(_RESERVED_SUFFIXES)


def is_reserved_host(host: str) -> bool:
    """True for documentation/example hosts that never carry a real service."""
    name = (host or "").strip().strip(".").lower()
    if not name:
        return True
    if is_example_host(name):
        return True
    # ``https://a`` — single-label hosts are placeholder fragments, not services.
    # ``localhost`` is deliberately kept: a hard-coded dev service is a finding.
    if "." not in name and ":" not in name and name not in {"localhost", "ip6-localhost"}:
        return True
    return False


def _int_env(name: str, default: int) -> int:
    try:
        return int(env_get(name, str(default)) or default)
    except (TypeError, ValueError):
        return default


def max_file_bytes() -> int:
    """Maximum size of a single file read by an analysis tool."""
    return _int_env("JS_MAX_FILE_MB", 8) * 1024 * 1024


def analysis_workers() -> int:
    """Bounded worker count for per-file analysis."""
    return max(1, _int_env("JS_ANALYSIS_WORKERS", 4))


def read_text(path: Path, *, limit: int | None = None) -> str | None:
    """Read *path* as text, returning ``None`` for oversized/unreadable files."""
    try:
        if limit is None:
            limit = max_file_bytes()
        if path.stat().st_size > limit:
            logger.debug(
                f"[js] Skipping oversized file {path.name} "
                f"({path.stat().st_size / 1024 / 1024:.1f}MB > "
                f"{limit / 1024 / 1024:.1f}MB)"
            )
            return None
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None


def iter_sources(
    base_dir: Path | str,
    files: list[Path] | None = None,
    *,
    include_beautified: bool = False,
    include_maps: bool = True,
) -> list[Path]:
    """
    Return the source files to analyse.

    * ``files`` given: use it (the role already enumerated the workspace).
    * otherwise: recurse ``<base_dir>/files``, skipping generated artifacts and
      (by default) the ``beautified`` copy so line numbers match the original.

    Source maps are included because recovered ``sourcesContent`` files live
    under ``files/sourcemaps/`` and are first-class analysis input.
    """
    base = Path(base_dir)
    if files is not None:
        candidates = [Path(item) for item in files]
    else:
        files_root = base / "files"
        if not files_root.exists():
            return []
        candidates = sorted(files_root.rglob("*"))

    seen: set[Path] = set()
    result: list[Path] = []
    for path in candidates:
        try:
            if not path.is_file():
                continue
            resolved = path.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        if path.name in ARTIFACT_NAMES:
            continue
        parts = set(path.parts)
        if SKIP_DIRS & parts and not include_beautified:
            continue
        suffix = path.suffix.lower()
        if suffix and suffix not in TEXT_SUFFIXES:
            continue
        if not include_maps and suffix == ".map":
            continue
        result.append(path)
    return result


def load_manifest(base_dir: Path | str) -> list[dict]:
    """Read ``manifest.json`` defensively."""
    path = Path(base_dir) / "manifest.json"
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception as exc:
        logger.debug(f"[js] Could not read manifest: {exc}")
        return []
    if isinstance(data, dict):
        data = data.get("entries") or data.get("files") or []
    if not isinstance(data, list):
        return []
    return [item for item in data if isinstance(item, dict)]


def build_source_index(base_dir: Path | str) -> dict[Path, str]:
    """
    Map resolved local paths to the URL they were downloaded from.

    Both the manifest's relative path (``files/x.js``) and the resolved path are
    indexed, so a tool holding either form finds the URL.
    """
    base = Path(base_dir)
    index: dict[Path, str] = {}
    for entry in load_manifest(base):
        url = str(entry.get("url") or "").strip()
        rel = str(entry.get("file") or "").strip()
        if not url or not rel:
            continue
        path = (base / rel).resolve()
        index[path] = url
    return index


def source_url(path: Path, index: dict[Path, str]) -> str:
    """Best URL label for *path* (manifest URL or a workspace-relative label)."""
    try:
        resolved = Path(path).resolve()
    except OSError:
        resolved = Path(path)
    label = index.get(resolved)
    if label:
        return label
    # Recovered source-map sources have no manifest entry.  A workspace-relative
    # label keeps reports portable and avoids leaking local absolute paths.
    parts = Path(path).parts
    if "files" in parts:
        position = len(parts) - 1 - parts[::-1].index("files")
        return "/".join(parts[position:])
    return str(path)


def resolve_reference(value: str, base_url: str) -> str | None:
    """
    Resolve a relative, absolute or protocol-relative reference.

    Returns ``None`` when the reference is not an http(s) URL (``data:``,
    ``blob:``, ``chrome-extension:`` …).  Resolution is purely syntactic and
    makes no request.
    """
    text = (value or "").strip().strip("\"'`")
    if not text or text.startswith(("data:", "blob:", "javascript:", "mailto:", "tel:")):
        return None
    if text.startswith("//"):
        scheme = urlsplit(base_url).scheme or "https"
        return f"{scheme}:{text}"
    if re.match(r"^https?://", text, re.I):
        return text
    if not base_url:
        return None
    try:
        return urljoin(base_url, text)
    except ValueError:
        return None


def origin_of(url: str) -> str:
    """Return ``scheme://host[:port]`` for *url* (empty when unparsable)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def same_origin(left: str, right: str) -> bool:
    return bool(left and right) and origin_of(left) == origin_of(right)


def normalise_url_light(url: str) -> str:
    """
    Normalise a URL without mangling template placeholders.

    ``core.normalize.normalize_url`` sorts query parameters and re-encodes
    them; that is desirable for inventory URLs but destroys ``{id}`` markers in
    reconstructed endpoints.  Here only the scheme/host are lower-cased and
    trailing punctuation is trimmed.
    """
    text = (url or "").strip().strip("\"'`<>")
    text = text.rstrip(".,;:\"'`)]}")
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if not parts.scheme or not parts.netloc:
        return text
    scheme = parts.scheme.lower()
    netloc = parts.netloc.lower()
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def safe_filename(value: str, *, default: str = "source") -> str:
    """Collapse a source-map path into a filesystem-safe relative name."""
    text = (value or "").replace("\\", "/").lstrip("/")
    text = re.sub(r"\.\./+", "", text)
    text = re.sub(r"[^\w./-]", "_", text)
    text = re.sub(r"/+", "/", text).strip("/")
    if not text:
        return default
    # Keep the tail, which carries the actual file name, but bound the depth.
    parts = text.split("/")
    if len(parts) > 6:
        parts = parts[-6:]
    name = "/".join(parts)
    return name[:240] or default


def text_extensions() -> frozenset[str]:
    return TEXT_SUFFIXES
