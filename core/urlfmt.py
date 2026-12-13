"""
core/urlfmt.py
──────────────
Extract pure URLs from tool output.

Some crawlers prefix every line with a marker (``[href] - …``, ``[form] - …``)
and some print status lines mixed with results.  Saved recon files must contain
only URLs, so every URL-producing tool passes its output through these helpers
before persisting it.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

# ``[href] - https://…``, ``[form] - …``, ``link found: …``, ``url = …``
_PREFIX = re.compile(
    r"^\s*(?:"
    r"\[[^\]\r\n]{0,48}\]"
    r"|(?:href|form|url|uri|src|action|endpoint|script|link|javascript|"
    r"json|api|param|method|text|mailto|tel)"
    r")"
    r"\s*(?:-+>?|:|=)?\s*",
    re.IGNORECASE,
)

_URL = re.compile(r"https?://[^\s<>\"'`\\]+", re.IGNORECASE)

_TRAILING = ".,;:!?'\""


def extract_url(value: object) -> str | None:
    """Return the first absolute http(s) URL in *value*, or ``None``."""
    if value is None:
        return None

    text = str(value).strip().lstrip("\ufeff")
    if not text or text.startswith("#"):
        return None

    text = _PREFIX.sub("", text, count=1)
    match = _URL.search(text)
    if not match:
        return None

    url = match.group(0).rstrip(_TRAILING)

    # Strip an unmatched closing bracket left over from prose/markdown.
    for opening, closing in (("(", ")"), ("[", "]"), ("{", "}")):
        while url.endswith(closing) and url.count(opening) < url.count(closing):
            url = url[:-1]

    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return None
    return url


def clean_urls(values) -> list[str]:
    """Return sorted, deduplicated, pure URLs from *values*."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]

    found: set[str] = set()
    for item in values:
        for line in str(item).splitlines():
            url = extract_url(line)
            if url:
                found.add(url)
    return sorted(found)
