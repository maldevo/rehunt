"""
tools/recon/vuln/engine.py
──────────────────────────
Orchestration for the AI-assisted vulnerability analysis layer.

Runs after the existing probes inside the Vulnerability Hunt stage:

    candidates → (optional) model decision → validated actions
              → evidence-based status/confidence → findings

It never replaces the stage's HTTP probes and never sends a request the
existing proxy/scope rules would not allow.
"""

from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from config.config import env_get, logger
from config.vulns import VulnConfig
from core.ai import AICache, cache_key, current
from core.ai.client import (
    AIDisabled,
    AIError,
    AIInvalidResponse,
    AIUnavailable,
    build_provider,
)
from tools.recon.hunt import record_key
from tools.recon.vuln import analyzer, findings as findings_mod, skills
from tools.recon.vuln.actions import ActionContext, ActionRegistry, tool_manifest
from tools.recon.vuln.candidate import build_candidates
from tools.recon.vuln.context import build_context, callback_list, context_fingerprint


@dataclass
class AnalysisResult:
    updates: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    summary: dict = field(default_factory=dict)


def _env_int(name: str, default: int) -> int:
    try:
        return int(env_get(name, str(default)) or default)
    except (TypeError, ValueError):
        return default


def _enabled_categories() -> set[str]:
    raw = (env_get("VULN_CATEGORIES", "open_redirect,ssrf,xss") or "").strip()
    if not raw or raw.lower() in {"all", "*"}:
        return {"open_redirect", "ssrf", "xss"}
    return {item.strip().lower() for item in raw.split(",") if item.strip()}


def _stats() -> dict:
    return {
        "ai_requests": 0,
        "ai_cache_hits": 0,
        "ai_fallbacks": 0,
        "ai_errors": 0,
        "actions_run": 0,
        "actions_failed": 0,
        "candidates": 0,
    }


def analyze(
    scope: str,
    urls: list[str],
    findings: list[dict],
    config: VulnConfig,
    *,
    timeout: int = 10,
    out_dir: Path | None = None,
    cached_bodies: list[tuple[str, str]] | None = None,
    proxy: str | None = None,
    enabled: bool = True,
) -> AnalysisResult:
    """Analyse the stage's candidates and return record updates + findings."""
    started = time.time()
    if not enabled:
        return AnalysisResult(summary={"enabled": False})

    ai = current()
    provider = build_provider(ai)
    if ai.enabled and not ai.active:
        logger.warning(
            "[!] AI analysis is enabled but no provider/model is configured; "
            "falling back to deterministic analysis"
        )
    stats = _stats()

    # ── candidates ───────────────────────────────────────────────────────
    candidates = [
        candidate
        for candidate in build_candidates(
            scope,
            urls,
            findings,
            cached_bodies or [],
            limit=max(50, _env_int("VULN_CANDIDATE_LIMIT", 200)),
        )
        if candidate.category in _enabled_categories()
    ]
    stats["candidates"] = len(candidates)
    if not candidates:
        return AnalysisResult(summary={"enabled": True, "candidates": 0, "ai": ai.safe_dict()})

    record_index = {
        record_key(record): record
        for record in findings
        if isinstance(record, dict) and record.get("url")
    }

    cache = None
    if ai.active and ai.cache and out_dir:
        cache = AICache(Path(out_dir) / "analysis-cache.json")

    action_ctx = ActionContext(
        scope=scope,
        config=config,
        timeout=timeout,
        proxy=proxy,
        out_dir=out_dir,
        cached_bodies=cached_bodies or [],
        browser_enabled=bool(ai.browser_validation),
        per_host_limit=max(1, _env_int("VULN_ACTIONS_PER_HOST", 6)),
    )
    registry = ActionRegistry(action_ctx)

    # ── deterministic decisions for every candidate ──────────────────────
    decisions: list[dict] = []
    for candidate in candidates:
        decisions.append(
            analyzer.deterministic_decision(candidate, has_callback=config.active)
        )

    # ── optional model decisions (parallel, cached) ──────────────────────
    model_meta: dict[int, dict] = {}
    ai_used: set[int] = set()
    skill_text: dict[str, str] = {}
    tool_text: dict[str, list[dict]] = {}

    def skill_for(category: str) -> tuple[str, list[dict], str]:
        if category not in skill_text:
            skill_text[category] = skills.load_skill(
                category, "analysis", max_chars=max(4000, ai.max_context * 2)
            )
            tool_text[category] = tool_manifest(category)
        return skill_text[category], tool_text[category], skills.skill_version(category)

    def model_decision(index: int) -> tuple[int, dict | None, dict]:
        candidate = candidates[index]
        text, tools, version = skill_for(candidate.category)
        prior = [
            record_index[key]
            for key in candidate.records
            if key in record_index
        ]
        context = build_context(
            candidate,
            scope,
            cached_bodies or [],
            prior,
            max_chars=ai.max_context,
            callbacks=callback_list(config),
        )
        key = cache_key(
            ai.provider, ai.model, version, candidate.category,
            context_fingerprint(context),
        )
        if cache is not None:
            cached = cache.get(key)
            if cached and isinstance(cached.get("decision"), dict):
                stats["ai_cache_hits"] += 1
                return index, cached["decision"], cached.get("meta") or {"source": "cache"}
        try:
            data, meta = analyzer.ask_decision(
                provider, candidate.category, text, context, tools, timeout=ai.timeout
            )
            stats["ai_requests"] += 1
            if cache is not None:
                cache.put(key, {"decision": data}, meta=meta)
            return index, data, meta | {"source": "model"}
        except (AIDisabled, AIUnavailable, AIInvalidResponse, AIError) as exc:
            stats["ai_errors"] += 1
            logger.debug(f"[-] AI decision failed for {candidate.url}: {exc}")
            return index, None, {"source": "fallback", "error": str(exc)[:200]}

    if ai.active and ai.max_candidates > 0:
        selected = list(range(min(len(candidates), ai.max_candidates)))
        workers = max(1, min(ai.concurrency, len(selected)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            for index, data, meta in pool.map(model_decision, selected):
                if data is not None:
                    decisions[index] = analyzer.merge_decisions(data, decisions[index])
                    decisions[index]["_source"] = "model"
                    model_meta[index] = meta
                    ai_used.add(index)
                else:
                    stats["ai_fallbacks"] += 1

    # ── validation actions ───────────────────────────────────────────────
    concurrency = max(1, min(8, _env_int("VALIDATION_CONCURRENCY", 1)))
    budget = [max(0, _env_int("VALIDATION_BUDGET", 120))]
    budget_lock = threading.Lock()

    def take_budget() -> bool:
        with budget_lock:
            if budget[0] <= 0:
                return False
            budget[0] -= 1
            return True

    def run_actions(index: int) -> tuple[int, list[dict]]:
        candidate = candidates[index]
        decision = decisions[index]
        items: list[dict] = []
        for action in list(decision.get("next_actions") or [])[:3]:
            if not take_budget():
                break
            tool = str(action.get("tool") or "")
            args = action.get("args") or {}
            if not isinstance(args, dict):
                continue
            # Fill defaults so a terse model call still works.
            args.setdefault("url", candidate.url)
            if "param" not in args and candidate.param:
                args.setdefault("param", candidate.param)
            try:
                output = registry.run(tool, args, category=candidate.category)
                items.append(_as_evidence(tool, output))
            except Exception as exc:
                items.append(
                    {
                        "kind": "action_error",
                        "performed": False,
                        "confirmed": False,
                        "status": None,
                        "detail": {"tool": tool, "error": str(exc)[:200]},
                        "error": str(exc)[:200],
                    }
                )
        return index, items

    action_evidence: dict[int, list[dict]] = {}
    indices = [
        index for index in range(len(candidates))
        if decisions[index].get("next_actions")
    ]
    if indices:
        if concurrency > 1 and len(indices) > 1:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                for index, items in pool.map(run_actions, indices):
                    action_evidence[index] = items
        else:
            for index in indices:
                i, items = run_actions(index)
                action_evidence[i] = items

    # ── evaluation ───────────────────────────────────────────────────────
    results: list[dict] = []
    updates: dict = {}
    for index, candidate in enumerate(candidates):
        decision = decisions[index]
        evidence: list[dict] = []
        for key in candidate.records:
            record = record_index.get(key)
            if record is None:
                continue
            item = analyzer.record_evidence(record)
            if item:
                evidence.append(item)
        evidence.extend(action_evidence.get(index, []))

        result = analyzer.evaluate(
            candidate, decision, evidence, ai_used=index in ai_used
        )
        _text, _tools, version = skill_for(candidate.category)
        meta = model_meta.get(index) or {
            "provider": "none",
            "model": "",
            "source": decision.get("_source", "deterministic"),
        }
        finding = findings_mod.build_finding(
            candidate,
            result,
            decision,
            evidence,
            skill_version=version,
            model_meta=meta,
        )
        results.append(finding)

        for key in candidate.records:
            updates[key] = {
                "status": result["status"],
                "confidence_score": result["confidence"],
                "severity": result["severity"],
                "finding_id": finding["id"],
                "analysis": {
                    "assessment": decision.get("assessment"),
                    "reasoning": str(decision.get("reasoning") or "")[:400],
                    "false_positive_notes": str(
                        decision.get("false_positive_notes") or ""
                    )[:300],
                    "source": decision.get("_source", "deterministic"),
                    "skill_version": version,
                },
            }

    # ── merge with previous findings and persist ─────────────────────────
    previous: list[dict] = []
    if out_dir:
        previous_path = Path(out_dir) / "findings.json"
        if previous_path.exists():
            try:
                loaded = json.loads(previous_path.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    previous = loaded
            except Exception as exc:
                logger.debug(f"[-] Could not read previous findings: {exc}")

    merged = findings_mod.merge_findings(previous, results)
    counts: dict[str, int] = {}
    for finding in merged:
        status = str(finding.get("status") or "UNKNOWN")
        counts[status] = counts.get(status, 0) + 1

    all_action_items = [
        item for items in action_evidence.values() for item in items
    ]
    stats["actions_run"] = sum(
        1 for item in all_action_items if item.get("kind") != "action_error"
    )
    stats["actions_failed"] = sum(
        1 for item in all_action_items if item.get("kind") == "action_error"
    )

    summary = {
        "enabled": True,
        "engine_version": findings_mod.ENGINE_VERSION,
        "candidates": len(candidates),
        "findings": len(merged),
        "counts": counts,
        "ai": ai.safe_dict(),
        "model": {
            "provider": provider.name,
            "active": ai.active,
        },
        "usage": stats,
        "validation_budget_remaining": budget[0],
        "skills": skills.available(),
        "duration_ms": int((time.time() - started) * 1000),
    }

    if out_dir:
        paths = findings_mod.write_outputs(Path(out_dir), merged, summary)
        summary["artifacts"] = {key: str(value) for key, value in paths.items()}
    if cache is not None:
        cache.save()

    return AnalysisResult(updates=updates, findings=merged, summary=summary)


def _as_evidence(tool: str, output: dict) -> dict:
    """Normalise an action result into the evidence shape used by evaluate()."""
    kind = {
        "validate_redirect_candidate": "redirect",
        "inspect_redirect_behavior": "redirect",
        "validate_ssrf_candidate": "ssrf",
        "inspect_ssrf_candidate": "ssrf",
        "analyze_xss_context": "xss",
        "validate_xss_candidate": "xss",
        "collect_browser_evidence": "xss_browser",
    }.get(tool, "http")
    if isinstance(output, dict) and "kind" in output and "performed" in output:
        return output
    detail = dict(output or {})
    return {
        "kind": kind,
        "performed": bool(detail.get("performed", True)),
        "confirmed": bool(detail.get("confirmed", False)),
        "status": detail.get("status"),
        "detail": detail,
        "error": detail.get("error", ""),
    }
