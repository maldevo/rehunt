"""
tools/recon/intel/model.py
──────────────────────────
Candidate model, path normalisation and scoring for the endpoint-intelligence
engine.

Every candidate keeps its provenance (which sources produced it), the evidence
that supports it, the HTTP methods seen for it and any parameters observed on
it.  Nothing is emitted without at least one concrete piece of evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

# ── limits ────────────────────────────────────────────────────────────────
MAX_PATH_LEN = 200
MAX_SEGMENTS = 10

# ── asset extensions ──────────────────────────────────────────────────────
STATIC_EXTENSIONS = (
    ".js", ".mjs", ".cjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".svg", ".bmp", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp3", ".mp4", ".webm", ".ogg", ".wav", ".avif", ".pdf", ".zip", ".gz",
    ".tar", ".rar", ".7z", ".exe", ".dmg",
)

# Document/data extensions that *are* worth fuzzing (exports, API docs).
DATA_EXTENSIONS = (
    ".json", ".xml", ".yaml", ".yml", ".txt", ".csv", ".tsv", ".xls", ".xlsx",
    ".doc", ".docx", ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".do",
    ".action", ".cgi", ".graphql", ".gql", ".wsdl", ".map.json",
)

# Words that usually point at a valuable surface.
HIGH_VALUE = frozenset({
    "admin", "administrator", "api", "auth", "login", "logout", "signin",
    "signup", "register", "account", "user", "users", "profile", "upload",
    "uploads", "download", "export", "import", "backup", "backups", "config",
    "configuration", "settings", "dashboard", "internal", "debug", "graphql",
    "swagger", "openapi", "docs", "private", "secret", "token", "oauth", "sso",
    "saml", "health", "status", "metrics", "actuator", "console", "manage",
    "manager", "portal", "billing", "payment", "payments", "invoice",
    "invoices", "wallet", "webhook", "webhooks", "reset", "password",
    "basket", "cart", "checkout", "order", "orders", "booking", "bookings",
    "tenant", "tenants", "organization", "organizations", "invite", "members",
})

# Segment values that are never routes.
NOISE_SEGMENTS = frozenset({
    "null", "undefined", "true", "false", "nan", "void", "function", "return",
    "string", "number", "boolean", "object", "array", "len", "length",
    "index", "default", "home", "en", "de", "fr", "it", "es", "nl", "pt",
    "ch", "at", "be", "de-de", "en-us", "en-gb",
})

_VALID_PATH = re.compile(r"^[A-Za-z0-9_{}$:.~\-/]*$")
_DYNAMIC_SEGMENT = re.compile(r"^\{[a-z][a-z0-9_]{0,24}\}$")

# Short abbreviations that are legitimate route segments even without vowels.
VOWEL_EXEMPT = frozenset({
    "s3", "gcs", "cdn", "ssh", "sql", "jwt", "xml", "php", "css", "js", "ts",
    "wp", "cms", "crm", "erp", "sso", "rss", "dns", "smtp", "imap", "ldap",
    "sftp", "tls", "ssl", "k8s", "ci", "cd", "v1", "v2", "v3", "v4", "v5",
    "api", "web", "app", "www",
})

_DATE_SEGMENTS = frozenset({"mm", "dd", "yy", "yyyy", "hh", "ss", "hhh"})

# Identifier shapes worth normalising instead of fuzzing verbatim.
UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I
)
HEX_RE = re.compile(r"^[0-9a-f]{16,64}$", re.I)
NUMERIC_RE = re.compile(r"^\d{1,20}$")
DATE_RE = re.compile(r"^(19|20)\d{2}(-\d{2}){1,2}$")
SLUG_RE = re.compile(r"^[a-z0-9]+(?:[-_][a-z0-9]+){2,}$")


# ── confidence tiers ─────────────────────────────────────────────────────
KIND_BASE: dict[str, int] = {
    "observed": 80,   # exact route taken from a page/JS/response
    "schema": 76,      # OpenAPI / GraphQL / Postman definition
    "api": 74,         # endpoint called by application code
    "route": 70,       # front-end route definition
    "artifact": 66,    # robots.txt, sitemap.xml, manifest, security.txt
    "parameterized": 62,  # observed route with identifiers normalised
    "history": 52,     # archived URL, not necessarily live
    "directory": 42,   # real directory prefix
    "tech": 34,        # framework default path, fingerprint-scored
    "compound": 18,    # evidence-backed combination, never observed
}

# Sources add a small amount of confidence when they agree on a path.
SOURCE_WEIGHT = {
    "html": 4,
    "form": 6,
    "js": 5,
    "js:inline": 4,
    "swagger": 8,
    "graphql": 6,
    "openapi": 8,
    "postman": 7,
    "robots": 5,
    "sitemap": 4,
    "manifest": 4,
    "sourcemap": 5,
    "history": 2,
    "passive": 2,
    "browser": 3,
    "api": 4,
}


def _has_vowel(value: str) -> bool:
    letters = [c for c in value if c.isalpha()]
    return bool(letters) and any(c in "aeiou" for c in letters)


def split_tokens(value: str) -> list[str]:
    """Split a route segment into lower-case word tokens (camel/snake/kebab)."""
    tokens: list[str] = []
    for chunk in re.split(r"[^A-Za-z0-9]+", value or ""):
        for token in re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", chunk):
            token = token.lower()
            if 3 <= len(token) <= 24 and token.isalpha() and token not in tokens:
                tokens.append(token)
    return tokens


def is_dynamic_segment(segment: str) -> bool:
    return bool(_DYNAMIC_SEGMENT.match(segment))


_COLON_PARAM = re.compile(r"^:([A-Za-z_][A-Za-z0-9_]{0,24})$")
_BRACKET_PARAM = re.compile(r"^\[([A-Za-z_][A-Za-z0-9_.-]{0,24})\]$")


def normalise_segment(segment: str) -> str:
    """
    Collapse identifier segments to a placeholder.

    ``/users/12345/orders`` -> ``/users/{id}/orders``
    ``/users/:userId`` and ``/users/[userId]`` -> ``/users/{userId}``
    ``/t/acme/…`` is kept: a slug is often a real tenant route component and is
    still useful as a concrete path, so only unambiguous identifiers change.
    """
    if is_dynamic_segment(segment):
        return segment
    match = _COLON_PARAM.match(segment) or _BRACKET_PARAM.match(segment)
    if match:
        name = re.sub(r"[^A-Za-z0-9_]", "_", match.group(1)) or "var"
        return "{" + name + "}"
    if UUID_RE.match(segment):
        return "{uuid}"
    if HEX_RE.match(segment):
        return "{hash}"
    if NUMERIC_RE.match(segment):
        return "{id}"
    if DATE_RE.match(segment):
        return "{date}"
    return segment


def normalise_path(path: str) -> tuple[str, bool]:
    """Return ``(path, changed)`` with identifier segments templated."""
    segments = [s for s in (path or "").split("/") if s]
    changed = False
    out: list[str] = []
    for segment in segments:
        new = normalise_segment(segment)
        if new != segment:
            changed = True
        out.append(new)
    return "/".join(out), changed


def clean_path(value: str, *, lower: bool = False) -> str:
    """Strip scheme/host/query, leading slashes and trailing punctuation."""
    if not value:
        return ""
    text = str(value).strip().strip("\"'`<>")
    if not text:
        return ""
    text = text.split("#", 1)[0].split("?", 1)[0]
    if "://" in text:
        try:
            from urllib.parse import urlsplit

            text = urlsplit(text).path or ""
        except ValueError:
            return ""
    text = text.replace("\\", "/").strip("/")
    text = re.sub(r"/{2,}", "/", text)
    if lower:
        text = text.lower()
    if not text or len(text) > MAX_PATH_LEN:
        return ""
    if ".." in text.split("/"):
        return ""
    return text


def is_useful_path(path: str, *, allow_dynamic: bool = True) -> bool:
    """True when *path* is a plausible route rather than asset or prose noise."""
    if not path or len(path) > MAX_PATH_LEN:
        return False
    if not _VALID_PATH.match(path):
        return False
    segments = [s for s in path.split("/") if s]
    if not 1 <= len(segments) <= MAX_SEGMENTS:
        return False
    # A path that starts with a placeholder cannot be fuzzed meaningfully.
    if is_dynamic_segment(segments[0]):
        return False

    for segment in segments:
        if is_dynamic_segment(segment):
            if not allow_dynamic:
                return False
            continue
        low = segment.lower()
        if low in NOISE_SEGMENTS:
            return False
        if low.startswith((".", "-", "_")):
            return False
        if "%" in low or "<" in low or ">" in low:
            return False
        if len(low) < 2:
            return False
        if (
            len(low) <= 4
            and low not in VOWEL_EXEMPT
            and not low.isdigit()
            and not _has_vowel(low)
        ):
            return False
        if re.fullmatch(r"[a-z][0-9]{1,3}", low) and not re.fullmatch(r"v[0-9]{1,2}", low):
            return False

    if {s.lower() for s in segments} <= _DATE_SEGMENTS:
        return False

    last = segments[-1].lower()
    if last.endswith(STATIC_EXTENSIONS) and not last.endswith(DATA_EXTENSIONS):
        return False
    if re.fullmatch(r"[0-9a-f]{20,}", last):
        return False

    # Reject word-only paths that look like prose or CSS/JS vocabulary.
    letters = "".join(segments)
    if len(segments) == 1 and not _has_vowel(letters):
        return False
    return True


@dataclass
class Candidate:
    """One endpoint candidate and everything that supports it."""

    path: str
    kind: str = "observed"
    sources: set[str] = field(default_factory=set)
    evidence: set[str] = field(default_factory=set)
    methods: set[str] = field(default_factory=set)
    parameters: set[str] = field(default_factory=set)
    dynamic: bool = False
    hits: int = 0
    score: float = 0.0
    weight: float = 0.0
    hosts: set[str] = field(default_factory=set)

    def merge(self, other: "Candidate") -> None:
        # The strongest provenance wins; evidence accumulates.
        if KIND_BASE.get(other.kind, 0) > KIND_BASE.get(self.kind, 0):
            self.kind = other.kind
        self.sources |= other.sources
        self.methods |= other.methods
        self.parameters |= other.parameters
        self.hosts |= other.hosts
        self.hits += max(1, other.hits)
        self.weight = max(self.weight, other.weight)
        self.dynamic = self.dynamic or other.dynamic
        for item in list(other.evidence)[:3]:
            if len(self.evidence) < 6:
                self.evidence.add(item)

    def finalize(self) -> "Candidate":
        score = float(KIND_BASE.get(self.kind, 30))
        score += min(14, sum(SOURCE_WEIGHT.get(s, 1) for s in self.sources))
        score += min(6, self.hits)
        score += min(6.0, max(0.0, self.weight))
        tokens = set()
        for segment in self.path.split("/"):
            tokens.update(split_tokens(segment))
        if tokens & HIGH_VALUE:
            score += 4
        if self.methods - {"GET"}:
            score += 2
        if self.parameters:
            score += 2
        depth = max(0, self.path.count("/") - 4)
        score -= depth * 4
        if self.kind == "compound":
            score = min(score, 38)
        self.score = max(1.0, min(100.0, round(score, 2)))
        return self

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "score": self.score,
            "kind": self.kind,
            "sources": sorted(self.sources),
            "methods": sorted(self.methods),
            "parameters": sorted(self.parameters),
            "dynamic": self.dynamic,
            "hits": self.hits,
            "hosts": sorted(self.hosts),
            "evidence": sorted(self.evidence)[:3],
        }


def host_in_scope(host: str, scope: str, extra_hosts: set[str] | None = None) -> bool:
    """True when *host* is the scope apex, a subdomain, or a known asset."""
    host = (host or "").lower().strip(".")
    scope = (scope or "").lower().strip(".")
    if not host:
        return False
    if extra_hosts and host in {h.lower() for h in extra_hosts}:
        return True
    if not scope:
        return True
    return host == scope or host.endswith("." + scope)
