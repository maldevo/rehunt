"""
tools/recon/intel/compound.py
──────────────────────────────
Evidence-based compound generation.

The previous generator paired arbitrary tokens seen anywhere on the site
(``dashboard`` + ``produkte``), which produced paths that looked plausible but
had no evidence behind them.  This module only combines:

  * a **namespace** that is structurally real (a directory with >= 2 observed
    children), and
  * a **resource** that is structurally real (appears as the resource in >= 2
    observed routes, or is a high-value name seen at least once).

Action routes (``<resource>/<action>``) require the action to have been seen
with at least one other resource.  Nothing is invented from the target name,
and no token blends are produced.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from tools.recon.intel.model import (
    Candidate,
    is_dynamic_segment,
    is_useful_path,
    split_tokens,
)

ACTION_WORDS = frozenset({
    "add", "create", "edit", "update", "delete", "remove", "list", "view",
    "show", "save", "export", "import", "upload", "download", "search",
    "approve", "reject", "cancel", "assign", "invite", "reset", "verify",
    "confirm", "activate", "deactivate", "publish", "archive", "restore",
    "duplicate", "clone", "send", "print", "preview", "submit", "process",
    "status", "history", "details", "settings",
})

BUILD_WORDS = frozenset({
    "dist", "build", "builds", "static", "assets", "chunks", "src", "vendor",
    "polyfills", "runtime", "main", "bundle", "bundles", "img", "images",
    "fonts", "css", "js", "node_modules", "public", "webpack", "modules",
})

MAX_COMPOUND_RATIO = 0.25      # never spend more than 25% of the budget here
MAX_PER_NAMESPACE = 4
MAX_ACTIONS = 12


@dataclass
class CompoundResult:
    candidates: list[Candidate] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


def _resource_of(path: str) -> str:
    for segment in reversed([s for s in path.split("/") if s]):
        if not is_dynamic_segment(segment):
            return segment
    return ""


API_ROOTS = frozenset({"api", "rest", "graphql", "gql", "oauth", "auth", "openapi",
                       "v1", "v2", "v3", "v4", "v5"})


def resource_of_parent(path: str) -> str:
    """The segment before the leaf: the thing an action acts on."""
    segments = [s for s in path.split("/") if s]
    if len(segments) < 2:
        return segments[0] if segments else ""
    return segments[-2]


def _is_action(segment: str) -> bool:
    return any(token in ACTION_WORDS for token in split_tokens(segment))


def _has_evidence(segment: str, count: int) -> bool:
    """A resource is real only when it appears as the leaf in >= 2 routes."""
    return count >= 2 and len(segment) >= 3


def _is_valid_resource(segment: str) -> bool:
    """A resource name must look like an entity, not a file or build artifact."""
    import re

    if not segment or not 3 <= len(segment) <= 40:
        return False
    if "." in segment or "/" in segment:
        return False
    if segment.lower() in BUILD_WORDS:
        return False
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]*", segment):
        return False
    # Hash-like identifiers (build chunks, tenant codes) are not resources.
    if re.fullmatch(r"[A-Za-z0-9]{10,}", segment) and sum(
        character.isdigit() for character in segment
    ) >= 2:
        return False
    return True


def _is_api_namespace(prefix: str) -> bool:
    return any(part.lower() in API_ROOTS for part in prefix.split("/")[:2])


def generate_compounds(
    observed_paths: list[str],
    limit: int,
    *,
    ratio: float = MAX_COMPOUND_RATIO,
    budget: int | None = None,
) -> CompoundResult:
    """Build a small, defensible set of derived routes."""
    paths = [p for p in dict.fromkeys(observed_paths) if p]
    allowed = max(0, min(int(limit * ratio), int(limit)))
    if budget is not None:
        allowed = max(0, min(int(budget), allowed))
    budget = allowed
    if not paths or budget <= 0:
        return CompoundResult(stats={"namespaces": 0, "resources": 0, "generated": 0})

    # ── structural statistics ────────────────────────────────────────────
    children: dict[str, set[str]] = {}
    resource_counts: dict[str, int] = {}
    resource_namespaces: dict[str, set[str]] = {}
    action_counts: dict[str, int] = {}
    action_resources: dict[str, set[str]] = {}
    exact: set[str] = set()

    for path in paths:
        segments = [s for s in path.split("/") if s]
        if not segments:
            continue
        exact.add(path.lower())
        for depth in (1, 2):
            if len(segments) > depth:
                prefix = "/".join(segments[:depth])
                child = segments[depth]
                if not is_dynamic_segment(child):
                    children.setdefault(prefix, set()).add(child)
        resource = _resource_of(path)
        if resource and not is_dynamic_segment(resource):
            root = segments[0].lower()
            if _is_action(resource):
                action_counts[resource] = action_counts.get(resource, 0) + 1
                action_resources.setdefault(resource, set()).add(
                    resource_of_parent(path)
                )
            else:
                resource_counts[resource] = resource_counts.get(resource, 0) + 1
                resource_namespaces.setdefault(resource, set()).add(root)

    # Namespaces need real structure: three children, or two for an API
    # namespace (``api``, ``api/v1``, ``rest`` …) where siblings are expected.
    namespaces = {
        prefix: sorted(kids)
        for prefix, kids in children.items()
        if len(kids) >= 3 or (len(kids) >= 2 and _is_api_namespace(prefix))
    }

    generated: list[Candidate] = []
    seen: set[str] = set()

    def _add(path: str, evidence: str, score: float = 0.0) -> None:
        key = path.lower()
        if key in exact or key in seen:
            return
        if not is_useful_path(path):
            return
        candidate = Candidate(
            path=path,
            kind="compound",
            sources={"compound"},
            evidence={evidence},
        )
        candidate.score = score
        generated.append(candidate)
        seen.add(key)

    # ── namespace + resource transplants ─────────────────────────────────
    # Only API namespaces are predictable enough to extend: an endpoint under
    # /api or /api/v1 is a sibling, a route under /image is not.
    for prefix in sorted(namespaces):
        if not _is_api_namespace(prefix):
            continue
        added = 0
        for resource, count in sorted(
            resource_counts.items(), key=lambda item: (-item[1], item[0])
        ):
            if added >= MAX_PER_NAMESPACE:
                break
            if resource in namespaces[prefix]:
                continue
            if not _has_evidence(resource, count) or not _is_valid_resource(resource):
                continue
            # The resource must be a real entity across the application, not
            # a leaf that happens to repeat inside one namespace.
            if len(resource_namespaces.get(resource, set())) < 2:
                continue
            _add(
                f"{prefix}/{resource}",
                f"{resource} observed in {count} route(s); {prefix} has "
                f"{len(namespaces[prefix])} children",
                30.0,
            )
            added += 1

    # ── resource + action routes ─────────────────────────────────────────
    useful_actions = [
        action
        for action, count in sorted(action_counts.items(), key=lambda i: (-i[1], i[0]))
        if count >= 2
        and len(action_resources.get(action, set())) >= 2
        and _is_valid_resource(action)
    ][:MAX_ACTIONS]
    for resource, count in sorted(resource_counts.items(), key=lambda i: (-i[1], i[0])):
        if not _has_evidence(resource, count) or not _is_valid_resource(resource):
            continue
        for action in useful_actions:
            if len(generated) >= budget:
                break
            _add(
                f"{resource}/{action}",
                f"{resource} observed {count}x; action '{action}' observed "
                f"{action_counts[action]}x",
                24.0,
            )

    # ── bounded, deterministic output ────────────────────────────────────
    generated.sort(key=lambda c: (-c.score, c.path))
    kept = generated[:budget]
    return CompoundResult(
        candidates=kept,
        stats={
            "namespaces": len(namespaces),
            "resources": len(resource_counts),
            "actions": len(action_counts),
            "generated": len(kept),
            "capped": len(generated) > len(kept),
        },
    )
