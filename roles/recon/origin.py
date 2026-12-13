"""Recon stage: passive origin-IP discovery.

Wraps ``tools/recon/originip.py`` (the vendored OriginIP 2.0 engine) so origin
candidates are collected next to the rest of the attack surface.

The stage is deliberately passive.  Rehunt recon never validates candidates,
never contacts a discovered address, and never claims a CDN/WAF can be
bypassed.  A candidate is an evidence-backed hypothesis for later, authorized
testing.
"""

from __future__ import annotations

from pathlib import Path

from config.config import logger
from core.normalize import normalize_values
from roles.recon.base import BaseReconRole
from tools.recon.originip import OriginIPDiscovery


class OriginExposureRole(BaseReconRole):
    name = "Origin Exposure Discovery"
    cache_subdir = "origin"
    memory_key = "origin_ips"
    store_collection = "origins"
    # Candidate IPs are outside the target's name scope by construction.
    scope_filter_strict = False
    input_paths = []
    # Discovery is time-sensitive; do not fingerprint-skip it.
    resume_skip = False

    def __init__(self):
        super().__init__()
        self.origin = OriginIPDiscovery()
        self.tools = [self.origin]

    def normalise(self, values, strict: bool | None = None) -> list[str]:
        """Normalise candidates without the domain scope filter.

        Origin candidates are IP addresses, so a hostname scope can never match
        them.  The upstream hostname discovery is already limited to the target
        by the OriginIP engine; the addresses are the output being collected.
        """
        return normalize_values(values)

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "origins.txt"
        evidence_file = out_dir / "origins-evidence.txt"
        run_file = out_dir / "origin-run.json"
        candidates_file = out_dir / "origin-candidates.json"
        report_file = out_dir / "origin-report.md"

        try:
            from config.network import NetworkConfig

            timeout = float(NetworkConfig.timeout)
            rate_limit = max(0.5, min(10.0, float(self.limit("rate", 10.0))))
        except Exception:
            timeout = 20.0
            rate_limit = 2.0

        results = self.run_tools(
            [self.origin],
            domain=scope,
            output_file=run_file,
            candidates_file=candidates_file,
            report_file=report_file,
            scope=scope,
            max_candidates=int(self.limit("origin_limit", 500)),
            max_hostnames=int(self.limit("origin_hostnames", 200)),
            concurrency=self.workers,
            rate_limit=rate_limit,
            timeout=timeout,
            dns_timeout=min(5.0, timeout),
            cache_ttl=int(self.limit("origin_cache_ttl", 3600)),
            no_cache=bool(self.profile.get("origin_no_cache", False)),
            verbose=bool(self.profile.get("origin_verbose", False)),
        )

        if not any(result.success for result in results):
            error = next((r.stderr for r in results if r.stderr), "discovery failed")
            self.mark_failed(error)
            self.print_summary(0, output_file)
            return []

        payload = self.load_json(candidates_file, default={}) or {}
        candidates = payload.get("candidates") if isinstance(payload, dict) else []
        if not isinstance(candidates, list):
            candidates = []

        ip_values: list[str] = []
        evidence_lines: list[str] = []
        for candidate in candidates:
            if not isinstance(candidate, dict):
                continue
            ip = str(candidate.get("ip", "")).strip()
            if not ip:
                continue
            state = str(candidate.get("state", "") or "UNKNOWN")
            # Edge/negative evidence is kept in JSON for auditing but is not a
            # usable origin candidate.
            if state == "NOT_SUPPORTED":
                continue

            confidence = candidate.get("confidence") or {}
            label = str(confidence.get("label") or "").strip()
            score = confidence.get("score")
            cdn = candidate.get("cdn") or {}
            sources = [str(item) for item in (candidate.get("sources") or []) if str(item)]
            evidence_classes = [
                str(item) for item in (candidate.get("evidence_classes") or []) if str(item)
            ]
            hostnames = [str(item) for item in (candidate.get("hostnames") or []) if str(item)]

            ip_values.append(ip)
            score_text = str(score) if score is not None else "—"
            evidence_lines.append(
                f"{ip} :: {state} :: confidence={label or 'n/a'} ({score_text}) "
                f":: cdn={cdn.get('verdict', 'unknown')} "
                f":: sources={','.join(sources) or 'none'}"
            )

            self.store_metadata[ip] = {
                "state": state,
                "confidence": label,
                "confidence_score": score,
                "evidence_classes": evidence_classes,
                "evidence_sources": sources,
                "cdn_verdict": str(cdn.get("verdict", "") or ""),
                "cdn_provider": str(cdn.get("provider", "") or ""),
                "currently_resolves": bool(candidate.get("currently_resolves", False)),
                "hostnames": hostnames,
                "observation_count": len(candidate.get("observations") or []),
            }

        self.save_results(output_file, ip_values)
        if evidence_lines:
            self._atomic_write(evidence_file, evidence_lines)
        self.last_output = output_file

        self.update_recon_memory(memory, ip_values)

        if payload:
            summary = payload.get("summary") or {}
            logger.info(
                f"    │   · run: {payload.get('run_id', 'unknown')} "
                f"({summary.get('candidate_count', len(candidates))} candidate(s))"
            )
        self.print_summary(len(ip_values), output_file)
        return ip_values
