"""
tools/recon/intel/engine.py
────────────────────────────
Endpoint-intelligence orchestrator.

Takes everything Rehunt already collected (URL corpus, HTML, JavaScript,
structured artifacts, technology fingerprints) and produces one ranked,
deduplicated candidate set with provenance.  Nothing here touches the network;
fetching is the role's job.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from tools.recon.intel.artifacts import parse_artifact
from tools.recon.intel.compound import generate_compounds
from tools.recon.intel.history import candidates_from_urls
from tools.recon.intel.html import extract_html
from tools.recon.intel.javascript import extract_javascript
from tools.recon.intel.model import Candidate
from tools.recon.intel.tech import (
    candidates_from_tech,
    detect_from_text,
    detect_from_tokens,
)

# Kinds that represent something the application actually exposes; these feed
# the compound generator and the "observed" ordering.
OBSERVED_KINDS = frozenset({
    "observed", "api", "route", "artifact", "parameterized", "history", "schema",
})
KIND_ORDER = {
    "observed": 0,
    "schema": 1,
    "api": 2,
    "route": 3,
    "artifact": 4,
    "parameterized": 5,
    "history": 6,
    "directory": 7,
    "tech": 8,
    "compound": 9,
}


@dataclass
class IntelInput:
    scope: str
    hosts: set[str] = field(default_factory=set)
    urls: list[tuple[str, str]] = field(default_factory=list)
    html_docs: list[tuple[str, str]] = field(default_factory=list)
    js_docs: list[tuple[str, str]] = field(default_factory=list)
    artifacts: list[tuple[str, str]] = field(default_factory=list)
    tech_tokens: set[str] = field(default_factory=set)
    tech_texts: list[str] = field(default_factory=list)
    limit: int = 50_000
    priority_size: int = 3_000
    compound_ratio: float = 0.25


@dataclass
class IntelResult:
    candidates: list[Candidate] = field(default_factory=list)
    priority: list[Candidate] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)
    follow_urls: set[str] = field(default_factory=set)
    tech: dict[str, str] = field(default_factory=dict)
    stats: dict = field(default_factory=dict)


def build(intel_input: IntelInput) -> IntelResult:
    """Run every extractor and return the ranked candidate set."""
    scope = intel_input.scope
    hosts = intel_input.hosts
    result = IntelResult()

    bucket: dict[str, Candidate] = {}
    stats: dict = {
        "urls_in": len(intel_input.urls),
        "html_docs": len(intel_input.html_docs),
        "js_docs": len(intel_input.js_docs),
        "artifacts": len(intel_input.artifacts),
        "by_kind": {},
        "by_source": {},
        "skipped": 0,
    }

    def add(candidates) -> None:
        for candidate in candidates:
            if not candidate.path:
                continue
            key = candidate.path.lower()
            existing = bucket.get(key)
            candidate.hits += 1
            if existing is None:
                bucket[key] = candidate
            else:
                existing.merge(candidate)

    # ── 1. URL corpus (history / passive / crawl / API) ──────────────────
    history = candidates_from_urls(intel_input.urls, scope, hosts)
    add(history.candidates)
    result.urls |= history.urls
    stats["skipped"] += history.skipped
    stats["history_sources"] = history.sources

    # ── 2. HTML documents ────────────────────────────────────────────────
    inline_scripts = 0
    for url, body in intel_input.html_docs:
        html = extract_html(body, url, scope, hosts)
        add(html.candidates)
        result.urls |= html.urls
        result.follow_urls |= html.script_urls
        for script in html.inline_scripts:
            inline_scripts += 1
            js = extract_javascript(
                script, url, scope, hosts, source="js:inline", inline=True
            )
            add(js.candidates)
            result.urls |= js.urls
    stats["inline_scripts"] = inline_scripts

    # ── 3. JavaScript documents ──────────────────────────────────────────
    frameworks: set[str] = set()
    for url, body in intel_input.js_docs:
        js = extract_javascript(body, url, scope, hosts, source="js")
        add(js.candidates)
        result.urls |= js.urls
        result.follow_urls |= js.endpoints
        frameworks |= js.frameworks
    stats["frameworks"] = sorted(frameworks)

    # ── 4. Structured artifacts ──────────────────────────────────────────
    for url, body in intel_input.artifacts:
        artifact = parse_artifact(url, body, scope, hosts)
        add(artifact.candidates)
        result.urls |= artifact.urls
        result.follow_urls |= {u for u in artifact.urls if u != url}
        result.tech |= {name: "artifact" for name in artifact.tech}
    stats["tech_from_artifacts"] = sorted(result.tech)

    # ── 5. Technology fingerprint → default paths ────────────────────────
    detected = detect_from_tokens(intel_input.tech_tokens)
    for text in intel_input.tech_texts:
        detected.update(
            {name: why for name, why in detect_from_text(text).items() if name not in detected}
        )
    tech_intel = candidates_from_tech(detected)
    for candidate in tech_intel.candidates:
        candidate.weight = max(0.0, candidate.score)
        candidate.score = 0.0
    add(tech_intel.candidates)
    result.tech.update(tech_intel.evidence)
    stats["tech_detected"] = sorted(tech_intel.detected)

    # ── 6. Evidence-based compounds, per host ────────────────────────────
    # Paths from different subdomains belong to different applications; a
    # resource observed on one host must not be transplanted into another.
    host_groups: dict[str, list[str]] = {}
    for candidate in bucket.values():
        if candidate.kind not in OBSERVED_KINDS:
            continue
        for host in (candidate.hosts or {scope}):
            host_groups.setdefault(host, []).append(candidate.path)

    total_budget = int(intel_input.limit * intel_input.compound_ratio)
    share = max(1, total_budget // max(1, len(host_groups))) if host_groups else 0
    compound_candidates: list[Candidate] = []
    compound_stats = {
        "hosts": len(host_groups),
        "namespaces": 0,
        "resources": 0,
        "generated": 0,
    }
    for host, paths in host_groups.items():
        groups = generate_compounds(paths, intel_input.limit, budget=share)
        for candidate in groups.candidates:
            candidate.hosts.add(host)
        compound_candidates.extend(groups.candidates)
        compound_stats["generated"] += len(groups.candidates)
        compound_stats["namespaces"] += int(groups.stats.get("namespaces", 0))
        compound_stats["resources"] = max(
            compound_stats["resources"], int(groups.stats.get("resources", 0))
        )

    merged_compounds: dict[str, Candidate] = {}
    for candidate in compound_candidates:
        key = candidate.path.lower()
        existing = merged_compounds.get(key)
        if existing is None:
            merged_compounds[key] = candidate
        else:
            existing.merge(candidate)

    compound_stats["kept"] = min(total_budget, len(merged_compounds))
    add(
        sorted(
            merged_compounds.values(),
            key=lambda c: (-c.score, c.path),
        )[:total_budget]
    )
    stats["compound"] = compound_stats

    # ── 7. Rank, cap, summarise ──────────────────────────────────────────
    # Directory candidates are only useful when more than one observed route
    # lives under them; one-off parents are just URL noise.
    prefix_counts: Counter[str] = Counter()
    for candidate in bucket.values():
        if candidate.kind not in OBSERVED_KINDS:
            continue
        segments = [s for s in candidate.path.split("/") if s]
        for depth in range(1, len(segments)):
            prefix_counts["/".join(segments[:depth])] += 1

    for key in [
        key
        for key, candidate in bucket.items()
        if candidate.kind == "directory" and prefix_counts.get(candidate.path, 0) < 2
    ]:
        del bucket[key]

    for candidate in bucket.values():
        candidate.finalize()

    ranked = sorted(
        bucket.values(),
        key=lambda c: (
            -c.score,
            KIND_ORDER.get(c.kind, 99),
            c.path.count("/"),
            len(c.path),
            c.path,
        ),
    )
    total = len(ranked)
    limit = max(1, int(intel_input.limit))
    capped = ranked[:limit]

    by_kind: dict[str, int] = {}
    by_source: dict[str, int] = {}
    for candidate in capped:
        by_kind[candidate.kind] = by_kind.get(candidate.kind, 0) + 1
        for source in candidate.sources:
            by_source[source] = by_source.get(source, 0) + 1

    stats.update({
        "candidates": total,
        "kept": len(capped),
        "capped": total > len(capped),
        "by_kind": dict(sorted(by_kind.items(), key=lambda i: -i[1])),
        "by_source": dict(sorted(by_source.items(), key=lambda i: -i[1])),
        "observed": sum(1 for c in capped if c.kind in OBSERVED_KINDS),
    })

    result.candidates = capped
    result.priority = capped[: max(0, int(intel_input.priority_size))]
    result.stats = stats
    return result
