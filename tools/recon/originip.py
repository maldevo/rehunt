"""Passive origin-exposure discovery.

This tool wraps the vendored OriginIP 2.0 discovery engine
(``tools/recon/originip_engine``) so the Rehunt recon phase can collect
origin-IP candidates alongside every other asset.

Recon is collection-only, so the wrapper **always** runs OriginIP in passive
mode:

* no target HTTP request (favicon/WAF probes are disabled by passive mode);
* no connection to a discovered candidate address;
* no validation, bypass claim, or exploitation.

Candidates are evidence, not proof.  The output keeps every observation so a
later, explicitly authorized phase can decide what to do with them.
"""

from __future__ import annotations

import functools
import ipaddress
import json
import os
import time
from pathlib import Path

from config.config import env_get, logger
from config.scope import is_in_scope, load_scope
from core import rate as core_rate
from tools.base import BaseTool, ToolResult
from tools.recon.originip_engine.cache import ResponseCache
from tools.recon.originip_engine.confidence import assess_candidate
from tools.recon.originip_engine.config import (
    PROVIDER_KEY_NAMES,
    Config,
    ProviderKeys,
    load_keys,
)
from tools.recon.originip_engine.dnsutil import DnsError, parse_target
from tools.recon.originip_engine.engine import DiscoveryEngine
from tools.recon.originip_engine.http import HttpClient
from tools.recon.originip_engine.report import build_candidates_document, write_report
from tools.recon.originip_engine.research import build_run_record, write_run
from tools.recon.originip_engine.validation import ValidationSummary
from tools.recon.originip_engine.waf import WafResult


def _write_json(path: Path, payload: dict) -> Path:
    """Atomically write a JSON document."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.tmp")
    try:
        temporary.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass
    return path


def _provider_keys(scope: str | None) -> ProviderKeys:
    """Merge OriginIP's own key sources with Rehunt's API-key store.

    OriginIP environment variables (and an optional ``ORIGINIP_CONFIG`` key
    file) keep precedence.  Rehunt's ``config.apis`` keys are used to fill
    every provider OriginIP has in common, so operators configure a key once.
    """
    values = dict(load_keys(os.environ.get("ORIGINIP_CONFIG") or None).values)

    try:
        from config import apis

        for name in PROVIDER_KEY_NAMES:
            if values.get(name):
                continue
            try:
                value = apis.get_key(name, scope)
            except Exception:
                value = None
            if value:
                values[name] = value
    except Exception as exc:  # key discovery must never stop the stage
        logger.debug(f"[-] OriginIP: could not load Rehunt API keys: {exc}")

    return ProviderKeys(values)


def _requests_session():
    """Reuse Rehunt's proxy/TLS/UA-aware requests session when available."""
    try:
        from config.network import NetworkConfig

        session = NetworkConfig.get_requests_session()
        if session is not None and not getattr(session, "_rehunt_rate_hooked", False):
            orig_request = session.request

            @functools.wraps(orig_request)
            def _paced_request(*args, **kwargs):
                core_rate.wait()
                return orig_request(*args, **kwargs)

            session.request = _paced_request
            session._rehunt_rate_hooked = True
        return session, float(NetworkConfig.timeout)
    except Exception as exc:
        logger.debug(f"[-] OriginIP: falling back to a plain requests session: {exc}")
        return None, 20.0


class _ProxyBlockedDnsResolver:
    """DnsResolver stub that refuses direct UDP DNS when socks5h proxy policy applies."""

    def __init__(self) -> None:
        self.blocked_queries: list[tuple[str, str]] = []

    def resolve(self, name: str, rdtype: str) -> list[str]:
        self.blocked_queries.append((name, rdtype))
        raise DnsError(
            "skipped direct UDP DNS query while socks5h proxy policy is active",
            "proxy_policy",
        )


def _proxy_blocks_direct_dns() -> bool:
    """Return True when active proxy requires remote DNS (socks5h / Tor)."""
    if (env_get("ORIGIN_ALLOW_DIRECT_DNS", "0") or "0").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }:
        return False
    try:
        from config.network import NetworkConfig

        proxy = (NetworkConfig.proxy or "").strip().lower()
        return NetworkConfig.is_proxy_enabled() and proxy.startswith("socks5h://")
    except Exception:
        return False


def _ip_excluded(ip: str, scope_cfg) -> bool:
    if not getattr(scope_cfg, "out_of_scope", None):
        return False
    if ip in scope_cfg.out_of_scope:
        return True
    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for pattern in scope_cfg.out_of_scope:
        if "/" in pattern:
            try:
                if ip_obj in ipaddress.ip_network(pattern, strict=False):
                    return True
            except ValueError:
                continue
    return False


def _filter_candidates_by_scope(discovery, scope_cfg) -> int:
    """Prune candidates and observations outside Rehunt's configured scope."""
    kept = []
    dropped = 0
    for candidate in discovery.candidates:
        if _ip_excluded(candidate.ip, scope_cfg):
            dropped += 1
            continue
        if candidate.observations:
            filtered_obs = [
                obs
                for obs in candidate.observations
                if not obs.target or is_in_scope(obs.target, scope_cfg)
            ]
            if not filtered_obs:
                dropped += 1
                continue
            candidate.observations = filtered_obs
        kept.append(candidate)
    discovery.candidates = kept
    return dropped


class OriginIPDiscovery(BaseTool):
    """Native-Python tool that records passive origin candidates."""

    name = "originip"
    # The engine performs its own retries with bounded backoff.
    network = True

    def run(
        self,
        domain: str,
        output_file: Path | str | None = None,
        candidates_file: Path | str | None = None,
        report_file: Path | str | None = None,
        scope: str | None = None,
        providers: list[str] | None = None,
        exclude_providers: list[str] | None = None,
        max_candidates: int = 500,
        max_hostnames: int = 200,
        concurrency: int = 5,
        rate_limit: float = 2.0,
        timeout: float | None = None,
        dns_timeout: float = 3.0,
        retries: int = 2,
        cache_ttl: int = 3600,
        no_cache: bool = False,
        no_subdomains: bool = False,
        no_splitdns: bool = False,
        no_txtleak: bool = False,
        verbose: bool = False,
        write_markdown: bool = True,
    ) -> ToolResult:
        start = time.time()
        result = ToolResult(
            tool=self.name,
            success=False,
            command=f"originip passive {domain}",
            runtime=0,
        )

        try:
            target = parse_target(domain)
        except ValueError as exc:
            result.stderr = f"invalid target: {exc}"
            logger.error(f"[-] OriginIP: {result.stderr}")
            return result

        scope_name = scope or target
        scope_cfg = load_scope(scope_name)
        if not is_in_scope(target, scope_cfg):
            result.stderr = f"target '{target}' is out of scope for '{scope_name}'"
            logger.warning(f"[-] OriginIP: {result.stderr}")
            return result

        run_file = Path(output_file) if output_file else None
        candidate_path = (
            Path(candidates_file)
            if candidates_file
            else (run_file.parent / "origin-candidates.json" if run_file else None)
        )
        base_dir = candidate_path.parent if candidate_path else Path.cwd()
        cache_dir = base_dir / "http_cache"

        session, network_timeout = _requests_session()
        effective_timeout = float(timeout) if timeout else network_timeout
        effective_rate = max(0.0, float(rate_limit))
        global_rate = getattr(core_rate, "_rate", 0.0) or 0.0
        if global_rate > 0:
            effective_rate = (
                min(effective_rate, global_rate) if effective_rate > 0 else global_rate
            )

        config = Config(
            target=target,
            mode="passive",
            keys=_provider_keys(scope),
            timeout=effective_timeout,
            dns_timeout=float(dns_timeout),
            retries=max(0, int(retries)),
            concurrency=max(1, min(int(concurrency), 32)),
            rate_limit=effective_rate,
            max_candidates=max(1, int(max_candidates)),
            max_hostnames=max(1, int(max_hostnames)),
            cache_dir=str(cache_dir),
            cache_ttl=max(0, int(cache_ttl)),
            use_cache=not no_cache,
            results_dir=str(base_dir),
            verbose=bool(verbose),
            favicon=False,
            subdomain_discovery=not no_subdomains,
            split_dns_discovery=not no_splitdns,
            txt_leak_discovery=not no_txtleak,
            include_providers=set(providers or []),
            exclude_providers=set(exclude_providers or []),
        )
        try:
            config.validate()
        except Exception as exc:
            result.stderr = f"invalid OriginIP configuration: {exc}"
            logger.error(f"[-] OriginIP: {result.stderr}")
            return result

        user_agent = ""
        if session is not None:
            user_agent = str(session.headers.get("User-Agent") or "").strip()

        cache = ResponseCache(config.cache_dir, ttl=config.cache_ttl) if config.use_cache else None
        http_kwargs = dict(
            timeout=config.timeout,
            retries=config.retries,
            rate_limit=config.rate_limit,
            cache=cache,
            session=session,
        )
        if user_agent:
            http_kwargs["user_agent"] = user_agent
        http = HttpClient(**http_kwargs)

        def progress(message: str) -> None:
            logger.info(f"    │   · {message}")

        engine_kwargs = {"http": http, "progress": progress}
        if _proxy_blocks_direct_dns():
            logger.warning(
                "[!] OriginIP: socks5h:// proxy is active — direct UDP DNS resolution "
                "disabled to prevent local DNS leaks (set REHUNT_ORIGIN_ALLOW_DIRECT_DNS=1 to override)."
            )
            engine_kwargs["resolver"] = _ProxyBlockedDnsResolver()

        engine: DiscoveryEngine | None = None
        try:
            engine = DiscoveryEngine(config, **engine_kwargs)
            discovery = engine.run()
            dropped = _filter_candidates_by_scope(discovery, scope_cfg)
            if dropped:
                logger.info(f"    │   · filtered {dropped} out-of-scope candidate(s)")

            # Passive discovery only: every candidate is classified without
            # claiming that validation happened.
            for candidate in discovery.candidates:
                assess_candidate(candidate, validation_performed=False, waf_detected=False)

            waf = WafResult(errors=["recon phase is passive: no WAF/CDN probe was sent"])
            validation = ValidationSummary(
                considered=len(discovery.candidates),
                skipped=len(discovery.candidates),
            ).to_public_dict()
            validation["reason"] = "passive recon discovery; candidates are never contacted"

            record = build_run_record(
                config,
                discovery,
                waf=waf,
                validation_summary=validation,
            )
            run_document = record.to_dict()

            written: list[str] = []
            if run_file:
                write_run(record, run_file)
                written.append(str(run_file))
            if candidate_path:
                _write_json(candidate_path, build_candidates_document(run_document))
                written.append(str(candidate_path))
            if write_markdown and report_file:
                write_report(run_document, report_file)
                written.append(str(report_file))

            candidates = run_document.get("candidates") or []
            result.data = candidates
            result.stdout = "\n".join(
                f"{item.get('ip', '')} {item.get('state', '')} "
                f"{item.get('confidence', {}).get('label') or ''}".strip()
                for item in candidates
            )
            result.success = True
            if written:
                result.output_file = written[-1]
            logger.info(
                f"    │   · {len(candidates)} candidate(s), "
                f"{discovery.observation_count} observation(s), "
                f"{len(discovery.errors)} error(s)"
            )
        except Exception as exc:
            result.stderr = f"{type(exc).__name__}: {exc}"
            logger.error(f"[-] OriginIP failed for {target}: {exc}")
            if verbose:
                logger.debug("OriginIP traceback", exc_info=True)
        finally:
            try:
                http.close()
            except Exception:
                pass
            if engine is not None:
                try:
                    engine.close()
                except Exception:
                    pass

        result.runtime = round(time.time() - start, 2)
        return result
