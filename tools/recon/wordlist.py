"""
tools/recon/wordlist.py
──────────────────────
Target-derived wordlist extraction.

Instead of brute-forcing a huge generic dictionary (which gets an IP blocked
and mostly produces noise), the content-discovery stage is fed a wordlist built
from the target's *own* information:

  * HTML attributes (href/src/action and data-*),
  * inline and external JavaScript string literals,
  * discovered URL paths (history/passive/active/browser),
  * robots.txt and sitemap.xml entries.

Only strings that look like path segments are kept, deduplicated and capped.
Element ids/classes are intentionally *not* harvested: they are mostly CSS
framework vocabulary and add noise without adding routes.
"""

from __future__ import annotations

import re
from collections import Counter
from urllib.parse import urlsplit, urljoin

from config.config import logger
from core import http_client
from core.rate import wait

ATTR_URL = re.compile(
    r"""(?:href|src|action|poster|data-[a-z0-9_-]+)\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)
QUOTED = re.compile(r"""["'`]([^"'`\s\\]{2,150})["'`]""")
SCRIPT_SRC = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']""", re.IGNORECASE
)
TEMPLATE_EXPR = re.compile(r"\$\{[^}]*\}")
ROBOTS = re.compile(r"^(?:Disallow|Allow):\s*(\S+)", re.IGNORECASE | re.MULTILINE)
SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)

STATIC_EXTENSIONS = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".svg", ".bmp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".mp3", ".mp4", ".webm",
)

JS_NOISE = {
    "use strict", "function", "return", "true", "false", "null", "undefined",
    "object", "string", "number", "boolean", "text/javascript",
    "application/json", "application/javascript", "text/html", "utf-8",
    "content-type", "accept", "authorization", "get", "post", "put", "delete",
}


PATH_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._~\-/]*$")
DOC_EXTENSIONS = (
    ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".json", ".xml",
    ".txt", ".do", ".action", ".cgi",
)

# Tokens that add no signal when combined into new route names.
# Terms that usually point at interesting, hunter-relevant surfaces.
HIGH_VALUE = frozenset({
    "admin", "api", "auth", "login", "signin", "signup", "account", "user",
    "users", "upload", "uploads", "backup", "backups", "config", "settings",
    "dashboard", "internal", "debug", "graphql", "swagger", "openapi",
    "docs", "private", "secret", "token", "oauth", "sso", "health", "status",
    "metrics", "actuator", "console", "manage", "manager", "portal", "billing",
    "payment", "invoice", "export", "import", "download", "profile", "wallet",
    "v1", "v2", "v3",
})

STOP_TOKENS = frozenset({
    "www", "index", "default", "html", "htm", "php", "asp", "aspx", "jsp",
    "json", "xml", "txt", "css", "js", "map", "min", "true", "false", "null",
    # English filler that shows up in harvested routes.
    "the", "and", "for", "with", "from", "this", "that", "your", "our",
    "are", "was", "were", "you", "all", "new", "get", "set", "use", "how",
    "what", "when", "where", "more", "info", "help", "read", "view", "list",
    "add", "edit", "page", "home", "about", "contact",
})

# Consonant-only abbreviations that are still meaningful route words.
VOWEL_EXEMPT = frozenset({
    "sftp", "ssh", "jwt", "sql", "svg", "cdn", "rss", "dns", "smtp", "imap",
    "ldap", "tls", "ssl", "xml", "php", "css", "js", "wp", "cms", "crm",
    "erp", "s3", "gcs", "k8s", "ci", "cd", "sso", "v1", "v2", "v3", "srv",
})


def _safe_split(value: str):
    """``urlsplit`` that tolerates malformed IPv6/IPvFuture hosts."""
    try:
        return urlsplit(value)
    except ValueError:
        return None


def _has_vowel(value: str) -> bool:
    letters = [character for character in value if character.isalpha()]
    if not letters:
        return False
    return any(character in "aeiou" for character in letters)


def _looks_like_segment(segment: str) -> bool:
    """Reject directory-listing junk, encodings and 1-2 character noise."""
    if not segment or len(segment) > 32:
        return False
    if segment.startswith((".", "-", "_")) or segment.isdigit():
        return False
    if not re.fullmatch(r"[a-z0-9][a-z0-9._~-]*", segment):
        return False
    if len(segment) < 3 and not re.fullmatch(r"v[0-9]+", segment):
        return False
    if segment[0].isdigit():
        return False
    if re.fullmatch(r"v[0-9]+", segment):
        return True
    if re.fullmatch(r"[a-z][0-9]+", segment):
        return False
    if sum(character.isdigit() for character in segment) > 4:
        return False
    if segment in STOP_TOKENS:
        return False
    if segment not in VOWEL_EXEMPT and not _has_vowel(segment):
        return False
    return True


def _looks_like_path(value: str) -> bool:
    """A string worth fuzzing: route-ish, not prose, not JS/CSS syntax."""
    if not value or len(value) > 120:
        return False
    low = value.strip().lower()
    if low in JS_NOISE:
        return False
    if not PATH_TOKEN.match(low):
        return False
    if ".." in low or "//" in low:
        return False
    if low.endswith((".", "/", "-", "_")):
        return False
    if low.isdigit():
        return False
    if low.startswith(("application/", "text/", "image/", "font/", "audio/", "video/", "multipart/")):
        return False

    segments = [segment for segment in low.split("/") if segment]
    if not segments:
        return False
    if low.startswith(("sha1-", "sha256-", "sha384-", "sha512-")):
        return False
    for segment in segments:
        if not _looks_like_segment(segment):
            return False

    # JS type unions (string/number) and date formats (mm/dd/yy) are noise.
    if len(segments) > 1 and all(
        segment in {"string", "number", "object", "boolean", "array", "function", "undefined", "null"}
        for segment in segments
    ):
        return False
    if all(segment in {"mm", "dd", "yy", "yyyy", "hh", "ss"} for segment in segments):
        return False

    # Multi-segment values are the strongest signal: real routes.
    if "/" in low:
        return True
    # Single segment with a document extension (index.php, api.json).
    if "." in low:
        return low.endswith(DOC_EXTENSIONS)
    # Slug-like single segments (contact-us, forgot_password).
    if "-" in low or "_" in low:
        return len(low) >= 4
    # Plain single tokens are only useful when reasonably long and lowercase.
    return len(low) >= 4 and low.isalnum() and low.lower() == low


def split_tokens(value: str) -> list[str]:
    """Split a route segment into lower-case word tokens (camel/snake/kebab)."""
    tokens: list[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", value or ""):
        for token in re.findall(
            r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", chunk
        ):
            token = token.lower()
            if (
                3 <= len(token) <= 20
                and token.isalpha()
                and token not in STOP_TOKENS
                and token not in tokens
            ):
                tokens.append(token)
    return tokens


def extract_script_urls(
    text: str,
    base_url: str,
    scope: str,
    limit: int = 2,
) -> list[str]:
    """Same-scope ``<script src>`` URLs referenced by a page."""
    found: list[str] = []
    for match in SCRIPT_SRC.finditer(text or ""):
        value = match.group(1).strip()
        if not value or value.startswith(("data:", "javascript:")):
            continue
        absolute = urljoin(base_url, value)
        parts = _safe_split(absolute)
        if parts is None or parts.scheme not in {"http", "https"}:
            continue
        if not _host_allowed(parts.hostname or "", scope):
            continue
        if absolute not in found:
            found.append(absolute)
        if len(found) >= limit:
            break
    return found


def _add_path(words: set[str], path: str, urls: set[str], absolute: str | None) -> None:
    path = (path or "").strip().lower()
    if not path:
        return
    path = path.lstrip("/")
    if not path:
        return
    # Static files reveal their directory, but fuzzing the file name itself is
    # noise.  Keep the parent path only.
    if path.endswith(STATIC_EXTENSIONS):
        path = path.rsplit("/", 1)[0] if "/" in path else ""
        absolute = None
        if not path:
            return
    if not _looks_like_path(path):
        return

    words.add(path)
    if absolute:
        urls.add(absolute)

    segments = [segment for segment in path.split("/") if segment]
    for index, segment in enumerate(segments):
        if _looks_like_path(segment):
            words.add(segment)
        prefix = "/".join(segments[: index + 1])
        if index and _looks_like_path(prefix):
            words.add(prefix)


def _host_allowed(host: str, scope: str) -> bool:
    host = (host or "").lower()
    scope = (scope or "").lower()
    if not host:
        return False
    return host == scope or host.endswith("." + scope)


def extract_from_text(
    text: str,
    base_url: str,
    scope: str,
) -> tuple[set[str], set[str]]:
    """Extract (words, absolute_urls) from one page or script body."""
    words: set[str] = set()
    urls: set[str] = set()
    if not text:
        return words, urls

    # HTML/JS attribute URLs.
    for match in ATTR_URL.finditer(text):
        value = match.group(1).strip()
        if not value or value.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        absolute = urljoin(base_url, value)
        parts = _safe_split(absolute)
        if parts is None or parts.scheme not in {"http", "https"}:
            continue
        if not _host_allowed(parts.hostname or "", scope):
            continue
        path = parts.path or "/"
        if path.endswith(STATIC_EXTENSIONS):
            # Static assets still reveal their directory structure.
            _add_path(words, path.rsplit("/", 1)[0], urls, None)
            continue
        _add_path(words, path, urls, absolute)

    # Quoted string literals (inline JS, JSON config, template paths).
    # Template expressions are collapsed so ``/api/${id}/users`` becomes a
    # usable route pattern instead of being discarded.
    for match in QUOTED.finditer(TEMPLATE_EXPR.sub("var", text)):
        value = match.group(1).strip()
        if value.startswith(("http://", "https://")):
            parts = _safe_split(value)
            if parts is not None and _host_allowed(parts.hostname or "", scope):
                _add_path(words, parts.path, urls, value)
            continue
        candidate = value.split("?")[0].split("#")[0]
        if candidate.startswith("//"):
            continue
        if (
            candidate.startswith("/")
            or "/" in candidate
            or candidate.endswith(STATIC_EXTENSIONS)
            or candidate.endswith(DOC_EXTENSIONS)
        ):
            _add_path(words, candidate, urls, None)

    # robots.txt / sitemap.xml.
    for match in ROBOTS.finditer(text):
        _add_path(words, match.group(1), urls, None)
    for match in SITEMAP_LOC.finditer(text):
        raw = match.group(1).strip()
        parts = _safe_split(raw)
        if parts and parts.scheme in {"http", "https"} and _host_allowed(parts.hostname or "", scope):
            _add_path(words, parts.path, urls, raw)

    return words, urls


def extract_from_urls(urls: list[str], scope: str) -> set[str]:
    """Directory/file candidates from already-discovered URLs."""
    words: set[str] = set()
    for raw in urls or []:
        try:
            parts = urlsplit(str(raw).strip())
        except ValueError:
            continue
        if parts.scheme not in {"http", "https"}:
            continue
        if not _host_allowed(parts.hostname or "", scope):
            continue
        _add_path(words, parts.path, set(), None)
    return words


def _fetch(url: str, timeout: int = 15, limit_bytes: int = 2_000_000) -> str:
    try:
        resp = http_client.get(url, timeout=timeout)
    except Exception as exc:
        logger.debug(f"[-] Wordlist fetch failed for {url}: {exc}")
        return ""
    if not resp or not resp.body:
        return ""
    content_type = (resp.header("Content-Type") or "").lower()
    if content_type and not any(
        kind in content_type for kind in ("html", "javascript", "json", "text", "xml")
    ):
        return ""
    return resp.body[:limit_bytes].decode("utf-8", errors="ignore")


def corpus_urls(live_urls: list[str], limit_origins: int = 0) -> list[str]:
    """
    Home pages plus robots.txt and sitemap.xml for each live origin.

    ``limit_origins`` caps how many distinct origins are crawled, so a large
    subdomain inventory cannot turn this stage into an unbounded fetch loop.
    """
    targets: list[str] = []
    seen_origins: set[str] = set()
    for raw in live_urls or []:
        if limit_origins and len(seen_origins) >= limit_origins:
            break
        try:
            parts = urlsplit(str(raw).strip())
        except ValueError:
            continue
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            continue
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin in seen_origins:
            continue
        seen_origins.add(origin)
        targets.append(f"{origin}/")
        targets.append(f"{origin}/robots.txt")
        targets.append(f"{origin}/sitemap.xml")
    return targets
