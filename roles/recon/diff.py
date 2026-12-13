"""
roles/recon/diff.py
───────────────────
Run-to-run diff helper for the JSON asset store.

The pipeline writes a snapshot at the end of every run.  This module compares
two snapshots (by default the two most recent) and returns a structured diff
that the CLI can print or emit as JSON.
"""

from __future__ import annotations

import json

from core.store import AssetStore


def diff_scope(scope: str, from_run: str | None = None, to_run: str | None = None) -> dict:
    store = AssetStore(scope)
    result = store.diff(from_run=from_run, to_run=to_run)
    result["snapshots"] = store.list_snapshots()
    return result


def format_diff(diff: dict) -> str:
    lines = []
    source = diff.get("from") or "(empty)"
    target = diff.get("to") or "(none)"
    lines.append(f"Diff: {source} -> {target}")

    if diff.get("error"):
        lines.append(f"  ! {diff['error']}")
        return "\n".join(lines)

    collections = diff.get("collections") or {}
    if not collections:
        lines.append("  No changes.")
        return "\n".join(lines)

    for name in sorted(collections):
        changes = collections[name]
        added = changes.get("added", [])
        removed = changes.get("removed", [])
        changed = changes.get("changed", [])
        if not (added or removed or changed):
            continue
        lines.append(f"  {name}: +{len(added)} -{len(removed)} ~{len(changed)}")
        for value in added[:10]:
            lines.append(f"      + {value}")
        for value in removed[:10]:
            lines.append(f"      - {value}")
        for value in changed[:10]:
            lines.append(f"      ~ {value}")
    return "\n".join(lines)


def diff_json(scope: str, from_run: str | None = None, to_run: str | None = None) -> str:
    return json.dumps(diff_scope(scope, from_run, to_run), indent=2, sort_keys=True)
