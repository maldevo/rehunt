"""
tools/recon/intel/history.py
─────────────────────────────
URL-corpus intelligence.

Turns every URL already collected by Rehunt into endpoint candidates while
keeping its provenance.  Historical/archived URLs keep a lower confidence than
URLs confirmed live, and identifiers are normalised so ``/orders/8842`` becomes
``/orders/{id}`` instead of a dead concrete path.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from tools.recon.intel.model import (
    STATIC_EXTENSIONS,
    Candidate,
    clean_path,
    host_in_scope,
    is_useful_path,
    normalise_path,
)

LIVE_SOURCES = {"live", "active", "katana", "hakrawler", "gospider", "browser"}
API_SOURCES = {"api", "graphql"}
ARCHIVE_SOURCES = {"wayback", "gau", "waymore", "urlfinder", "passive", "commoncrawl"}


@dataclass
class HistoryIntel:
    candidates: list[Candidate] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)
    skipped: int = 0
    sources: dict[str, int] = field(default_factory=dict)


def _kind_for(source: str) -> str:
    source = (source or "").lower()
    if source in API_SOURCES:
        return "api"
    if source in LIVE_SOURCES:
        return "observed"
    if source in ARCHIVE_SOURCES:
        return "history"
    return "observed"


def candidates_from_urls(
    urls: list[tuple[str, str]],
    scope: str,
    hosts: set[str] | None = None,
    *,
    add_directories: bool = True,
) -> HistoryIntel:
    """Convert ``(url, source)`` pairs into path candidates."""
    intel = HistoryIntel()
    hosts = hosts or set()
    seen_dirs: set[str] = set()

    for raw, source in urls:
        try:
            parts = urlsplit(str(raw).strip())
        except ValueError:
            intel.skipped += 1
            continue
        if parts.scheme not in {"http", "https"}:
            intel.skipped += 1
            continue
        if not host_in_scope(parts.hostname or "", scope, hosts):
            intel.skipped += 1
            continue

        intel.sources[source] = intel.sources.get(source, 0) + 1
        intel.urls.add(str(raw).strip())

        path = clean_path(parts.path or "/")
        if not path:
            continue

        last = path.rsplit("/", 1)[-1].lower()
        if last.endswith(STATIC_EXTENSIONS) and not last.endswith(
            (".json", ".xml", ".yaml", ".yml", ".csv", ".txt")
        ):
            # Keep the directory the asset lives in, not the hashed file name.
            parent = path.rsplit("/", 1)[0] if "/" in path else ""
            if parent and parent not in seen_dirs:
                seen_dirs.add(parent)
                candidate = Candidate(
                    path=parent, kind="directory", sources={source},
                    hosts={parts.hostname or ""},
                )
                candidate.evidence.add(raw[:180])
                intel.candidates.append(candidate)
            continue

        normalised, changed = normalise_path(path)
        if not is_useful_path(normalised):
            intel.skipped += 1
            continue

        candidate = Candidate(
            path=normalised,
            kind="parameterized" if changed else _kind_for(source),
            sources={source},
            parameters={key for key in parse_qs(parts.query, keep_blank_values=True) if key},
            dynamic=changed,
            hosts={parts.hostname or ""},
        )
        candidate.evidence.add(str(raw)[:180])
        intel.candidates.append(candidate)

        if add_directories and "/" in normalised:
            parent = normalised.rsplit("/", 1)[0]
            if parent and parent not in seen_dirs and normalised.count("/") >= 1:
                seen_dirs.add(parent)
                directory = Candidate(
                    path=parent, kind="directory", sources={source},
                    hosts={parts.hostname or ""},
                )
                directory.evidence.add(str(raw)[:180])
                intel.candidates.append(directory)

    return intel
