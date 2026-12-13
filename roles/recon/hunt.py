"""
roles/recon/hunt.py
───────────────────
Vulnerability Hunt stage.

This stage is *triage*: it flags URLs that look like SSRF, open-redirect or
XSS sinks from data Rehunt already collected.  Active probes are optional and
come from ``vulns.conf`` (or the ``REHUNT_*`` environment variables):

    ssrf=<link>            base link for SSRF out-of-band probes
    bxss=<link>            base link for blind-XSS (Referer) probes
    referer_payload=<link> Referer link; overrides ``bxss``

With no links configured the stage runs static analysis only and never sends a
request.  Static findings and dynamic (active) findings are labelled separately
in JSON and written to separate text files.  A sent probe is always reported as
``probe_sent`` — never as a confirmed vulnerability; the callback listener must
be checked manually.

Every matching SSRF/open-redirect parameter name is probed (not just the first
N targets) and each probe follows redirects to the end, recording the chain.
The per-host cap and block handling still apply.

Outputs:

    targets/<scope>/hunt/hunt.txt                 all findings
    targets/<scope>/hunt/hunt-static.txt          static-only findings
    targets/<scope>/hunt/hunt-dynamic.txt         active-probe findings
    targets/<scope>/hunt/hunt.json                structured findings
    targets/<scope>/hunt/hunt-tests.txt           how each candidate was tested
    targets/<scope>/hunt/hunt-tests.json          structured test log
    targets/<scope>/hunt/chain-urls.txt           URLs mined from redirect chains
    targets/<scope>/hunt/findings.json            enriched findings (status/confidence/evidence)
    targets/<scope>/hunt/findings.md              human-readable validated findings
    targets/<scope>/hunt/analysis.json            analysis run: model, skills, counts, budget
    targets/<scope>/hunt/analysis-audit.jsonl     every tool call requested by the model

Store collection: ``hunt_vulns`` (key ``<category>|<url>|<param>``).
"""

from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import unquote, urlsplit

from config.config import env_get, get_scope_cache_dir, logger
from config.scope import is_in_scope
from config.vulns import callback_url, load_vuln_config, redact_callback
from core.normalize import host_of, normalize_host, normalize_url
from core.urlfmt import extract_url
from roles.recon.base import BaseReconRole
from tools.recon.hunt import (
    BLOCKED_STATUS,
    REDIRECT_PARAMS,
    SSRF_PARAMS,
    analyze_url,
    begin_probe_trace,
    chain_urls,
    end_probe_trace,
    fetch_once,
    finding_line,
    html_injection_payload,
    inject_param,
    is_unsafe_path,
    param_name_matches,
    probe_open_redirect,
    probe_html_injection,
    probe_reflection,
    probe_referer,
    probe_ssrf,
    query_pairs,
    record_key,
    scan_text,
)

# Extensions that cannot carry a vulnerability signal here.
_STATIC_SUFFIXES = frozenset({
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".bmp", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav", ".avi", ".mov", ".pdf", ".zip", ".gz",
    ".tar", ".7z", ".rar", ".exe", ".dmg", ".apk",
})

# Where already-discovered URLs live (relative to targets/<scope>).
_URL_SOURCES = (
    ("live", "live.txt"),
    ("active", "urls.txt"),
    ("browser", "browser.txt"),
    ("history", "urls.txt"),
    ("passive", "urls.txt"),
    ("api", "endpoints.txt"),
    ("javascript", "javascript.txt"),
    ("javascript", "endpoints.txt"),
)

_LOG_PER_CATEGORY = 10

# Endpoint-level refusals (403/406/451) allowed before a host is skipped.
_ENDPOINT_BLOCK_LIMIT = 3


def _is_host_block(reason: str) -> bool:
    """
    True when a blocking response means the whole host should be skipped.

    Rate limits (429/503) and server-wide refusals stop the host; a 403, 406
    or 451 can be specific to one path (WAF rule, bad route) and must not hide
    the rest of the surface.
    """
    for status in ("(403)", "(406)", "(451)"):
        if reason.startswith(f"blocked {status}"):
            return False
    return True


def _hunt_env(name: str, legacy: str, default: str = "") -> str:
    val = env_get(name)
    if val is not None:
        return val
    legacy_val = env_get(legacy)
    return legacy_val if legacy_val is not None else default


class HuntVulnsRole(BaseReconRole):
    requires_network = False
    name = "Vulnerability Hunt"
    cache_subdir = "hunt"
    memory_key = "hunt_vulns"
    store_collection = ""  # findings are written through extra_upserts
    scope_filter_strict = False
    input_paths = [f"{subdir}/{name}" for subdir, name in _URL_SOURCES]
    resume_skip = True

    # ── input helpers ────────────────────────────────────────────────────
    @staticmethod
    def _read_lines(path: Path) -> list[str]:
        try:
            return [
                line.strip()
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            ]
        except OSError:
            return []

    def _gather_urls(self, scope: str) -> list[str]:
        """Collect, normalise, scope-filter and de-duplicate known URLs."""
        seen: set[str] = set()
        urls: list[str] = []

        for subdir, filename in _URL_SOURCES:
            path = get_scope_cache_dir(scope, subdir) / filename
            for line in self._read_lines(path):
                # Legacy save files can carry status suffixes ("url [rendered]",
                # "url -> status=200").  Keep the URL only.
                line = extract_url(line) or line
                normalised = normalize_url(line)
                if normalised is None:
                    # Relative endpoints from the JS stage and bare hosts.
                    if line.startswith("/"):
                        normalised = normalize_url(
                            f"https://{str(scope).strip('/')}/{line.lstrip('/')}"
                        )
                    else:
                        host = normalize_host(line)
                        if host:
                            normalised = normalize_url(f"https://{host}/")
                if normalised is None:
                    continue
                if normalised in seen:
                    continue
                seen.add(normalised)

                if not is_in_scope(normalised, scope):
                    self.filtered_out += 1
                    continue
                if self._is_static(normalised):
                    continue
                urls.append(normalised)
        return urls

    @staticmethod
    def _is_static(url: str) -> bool:
        try:
            path = (urlsplit(url).path or "").lower()
        except ValueError:
            return False
        suffix = Path(path).suffix
        return bool(suffix) and suffix in _STATIC_SUFFIXES

    @staticmethod
    def _is_parameterized(url: str) -> bool:
        try:
            return bool(urlsplit(url).query)
        except ValueError:
            return False

    def _mine_redirect_urls(
        self,
        records: list[dict],
        scope: str,
        callback_markers: list[str],
        known: set[str],
    ) -> list[str]:
        """
        Parameterized in-scope URLs exposed by redirect chains.

        A login/error redirect often carries its own URL or redirect parameter
        (``login.php?success_redirect_url=...``) that the crawler never
        linked.  Those are first-class probe targets, not just evidence.
        Callback URLs are excluded so our own injection is never re-probed.
        """
        mined: list[str] = []
        for record in records:
            for value in chain_urls(record):
                haystack = f"{value} {unquote(value)}"
                if any(
                    marker and marker in haystack for marker in callback_markers
                ):
                    continue
                normalised = normalize_url(value)
                if not normalised or normalised in known:
                    continue
                if not is_in_scope(normalised, scope):
                    continue
                if self._is_static(normalised) or is_unsafe_path(normalised):
                    continue
                if not self._is_parameterized(normalised):
                    continue
                known.add(normalised)
                mined.append(normalised)
        return mined

    def _cached_bodies(self, scope: str, budget: int = 4_000_000):
        """Yield (label, text) for cached JavaScript bodies, bounded by *budget*."""
        js_dir = get_scope_cache_dir(scope, "javascript") / "files"
        if not js_dir.exists():
            return
        for path in sorted(js_dir.glob("*")):
            if budget <= 0:
                return
            if not path.is_file() or path.suffix.lower() in {".json", ".txt", ".map"}:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            budget -= len(text)
            yield str(path), text[:1_500_000]

    # ── persistence ──────────────────────────────────────────────────────
    @staticmethod
    def _load_existing(path: Path) -> dict[tuple[str, str, str], dict]:
        if not path.exists():
            return {}
        try:
            import json

            payload = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning(f"[-] Could not read previous findings from {path}: {exc}")
            return {}

        records: dict[tuple[str, str, str], dict] = {}
        if isinstance(payload, list):
            for item in payload:
                if not isinstance(item, dict):
                    continue
                url = item.get("url")
                if url:
                    clean = extract_url(url)
                    if not clean:
                        # Drop records saved by older versions with non-URL
                        # text mixed into the field; they cannot be probed.
                        continue
                    item["url"] = clean
                records[record_key(item)] = item
        return records

    def fingerprint_extra(self, scope: str) -> str:
        """Include callback/probe configuration so changes re-run the stage."""
        config = load_vuln_config(scope)
        try:
            from core.ai import current as ai_current
            from tools.recon.vuln.findings import ENGINE_VERSION

            ai = ai_current()
            ai_state = (
                f"{ai.active}:{ai.provider}:{ai.model}:{ai.max_candidates}:"
                f"{ai.browser_validation}:{ENGINE_VERSION}"
            )
        except Exception:
            ai_state = "unavailable"
        return "|".join(
            (
                "v10",  # bump when probe/analysis semantics change
                config.ssrf or "",
                config.bxss or "",
                config.referer_payload or "",
                config.openredirect or "",
                _hunt_env("HUNT_PER_HOST", "POTENTIAL_PER_HOST", "10") or "10",
                _hunt_env("HUNT_BLOCK_SLEEP", "POTENTIAL_BLOCK_SLEEP", "15") or "15",
                _hunt_env("HUNT_BROWSER_TARGETS", "POTENTIAL_BROWSER_TARGETS", "25") or "25",
                env_get("VULN_ANALYSIS", "1") or "1",
                ai_state,
            )
        )

    def _merge(self, existing: dict, new_records: list[dict]) -> dict:
        """
        Additive merge by ``(category, url, param)``.

        A previously sent probe is never downgraded by a later static pass.
        """
        merged = dict(existing)
        for record in new_records:
            key = record_key(record)
            previous = merged.get(key)
            if previous:
                if previous.get("confidence") == "probe_sent":
                    if record.get("confidence") != "probe_sent":
                        continue
                    # A fresh probe (for example after a callback change)
                    # replaces the probe metadata but keeps the original first_seen.
                    first_seen = previous.get("first_seen")
                    if first_seen:
                        record["first_seen"] = first_seen
                    merged[key] = record
                    continue
                first_seen = previous.get("first_seen")
                if first_seen:
                    record["first_seen"] = first_seen
            merged[key] = record
        return merged

    @staticmethod
    def _timestamp() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    # ── test log (how each candidate was tested) ─────────────────────────
    @staticmethod
    def _observed_value(record: dict) -> str:
        """Original value of the flagged parameter, for the test log."""
        url = str(record.get("url") or "")
        param = str(record.get("param") or "")
        if not param:
            return ""
        for name, value in query_pairs(url):
            if name == param:
                return value
        return ""

    @staticmethod
    def _would_be_request(record: dict, config) -> tuple[str, str]:
        """
        The request static analysis would send with the configured callback.

        Static candidates are never sent, so this is informational: it shows
        the operator exactly what a manual test would look like.  Returns
        ``(url, note)``; ``note`` carries a header hint when the payload is
        not a query value (Referer probes).
        """
        url = str(record.get("url") or "")
        param = str(record.get("param") or "")
        category = str(record.get("category") or "")
        if not url.lower().startswith(("http://", "https://")) or not param:
            return "", ""
        try:
            if category == "open_redirect" and config.openredirect:
                return inject_param(url, param, callback_url(config.openredirect)), ""
            if category == "ssrf" and config.ssrf:
                return inject_param(url, param, callback_url(config.ssrf)), ""
            if category == "html_injection" and config.openredirect:
                payload = html_injection_payload(callback_url(config.openredirect))
                return inject_param(url, param, payload), ""
            if category == "xss_blind" and config.referer:
                return url, f"Referer: {callback_url(config.referer)}"
        except Exception:
            return "", ""
        return "", ""

    def _test_entry(self, record: dict, config) -> dict:
        probe = record.get("probe")
        probe = probe if isinstance(probe, dict) else {}
        request_url = str(probe.get("request_url") or "")
        headers = probe.get("headers") if isinstance(probe.get("headers"), dict) else {}
        would_be, note = ("", "")
        if not request_url:
            would_be, note = self._would_be_request(record, config)
        return {
            "category": str(record.get("category") or "unknown"),
            "test_type": (
                "dynamic"
                if str(record.get("test_type") or "").lower() == "dynamic"
                or record.get("source") == "active"
                else "static"
            ),
            "confidence": str(record.get("confidence") or "info"),
            "original_url": str(record.get("url") or ""),
            "param": str(record.get("param") or ""),
            "observed_value": self._observed_value(record),
            "tested_request": request_url,
            "would_be_request": would_be,
            "would_be_note": note,
            "payload": str(probe.get("payload") or probe.get("callback") or ""),
            "headers": headers,
            "result": str(record.get("evidence") or ""),
            "final_url": str(
                probe.get("final_url")
                or probe.get("location")
                or probe.get("browser_url")
                or ""
            ),
        }

    @staticmethod
    def _render_test_log(
        scope: str,
        entries: list[dict],
        trace: list[dict],
        config,
        generated: str,
    ) -> list[str]:
        bar = "=" * 78
        sub = "-" * 78
        lines = [
            "Rehunt hunt-phase test log",
            f"scope:       {scope}",
            f"generated:   {generated}",
            f"ssrf:         {config.ssrf or '(disabled)'}",
            f"openredirect: {config.openredirect or '(disabled)'}",
            f"referer:      {config.referer or '(disabled)'}",
            "",
            "Each candidate below shows the URL Rehunt collected and the exact",
            "request that was put on the wire. Static-only candidates were not",
            "sent; their \"would-be\" line shows the request the configured",
            "callback would produce. Authorized testing only.",
            bar,
            "",
            "CANDIDATES AND RESULTS",
            sub,
        ]
        if not entries:
            lines.append("  (no candidates)")
            lines.append("")
        for entry in entries:
            confidence = entry["confidence"]
            if entry["test_type"] == "static" and confidence in {"high", "medium", "low"}:
                confidence = f"candidate, {confidence}"
            lines.append(
                f"[{entry['category']}/{entry['test_type']}] {confidence}"
            )
            lines.append(f"  original: {entry['original_url']}")
            lines.append(f"  param:    {entry['param'] or '-'}")
            if entry["observed_value"]:
                lines.append(f"  observed: {entry['observed_value']}")
            if entry["tested_request"]:
                lines.append(f"  tested:   {entry['tested_request']}")
            else:
                lines.append("  tested:   not sent (static analysis only)")
            if entry["would_be_request"]:
                note = f"  ({entry['would_be_note']})" if entry["would_be_note"] else ""
                lines.append(f"  would-be: {entry['would_be_request']}{note}")
            if entry["payload"] and entry["payload"] != entry["tested_request"]:
                lines.append(f"  payload:  {entry['payload']}")
            for name, value in entry["headers"].items():
                lines.append(f"  header:   {name}: {value}")
            lines.append(f"  result:   {entry['result'] or 'n/a'}")
            if entry["final_url"]:
                lines.append(f"  final:    {entry['final_url']}")
            lines.append("")

        lines.extend(["", "PROBES SENT (chronological)", sub])
        if not trace:
            lines.append("  (no active probes were sent)")
        for index, item in enumerate(trace, 1):
            category = item.get("category") or "unknown"
            via = item.get("via") or "http"
            method = item.get("method") or "GET"
            lines.append(
                f"{index:>3}. [{via}/{category}] {method} {item.get('request_url') or ''}"
            )
            payload = item.get("payload") or ""
            if payload and payload != item.get("request_url"):
                lines.append(f"     payload: {payload}")
            for name, value in (item.get("headers") or {}).items():
                lines.append(f"     header:  {name}: {value}")
            status = item.get("status")
            outcome = item.get("outcome") or ""
            lines.append(
                "     status:  "
                + (str(status) if status is not None else "n/a")
                + (f"   result: {outcome}" if outcome else "")
            )
        lines.append(bar)
        return lines

    def _write_test_log(
        self,
        out_dir: Path,
        scope: str,
        ordered_records: list[dict],
        trace: list[dict],
        config,
        generated: str,
    ) -> Path:
        entries = [self._test_entry(record, config) for record in ordered_records]
        text_path = out_dir / "hunt-tests.txt"
        self._atomic_write(
            text_path,
            self._render_test_log(scope, entries, trace, config, generated),
        )
        self.save_json(
            out_dir / "hunt-tests.json",
            {
                "scope": scope,
                "generated_at": generated,
                "callbacks": {
                    "ssrf": config.ssrf or "",
                    "openredirect": config.openredirect or "",
                    "referer": config.referer or "",
                },
                "candidates": entries,
                "probes": trace,
            },
        )
        return text_path

    # ── run ──────────────────────────────────────────────────────────────
    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        json_file = out_dir / "hunt.json"
        legacy_json_file = out_dir.parent / "potential" / "potential.json"
        text_file = out_dir / "hunt.txt"
        static_file = out_dir / "hunt-static.txt"
        dynamic_file = out_dir / "hunt-dynamic.txt"

        limit = int(self.limit("hunt_targets", self.limit("potential_targets", 80)) or 0)
        if limit <= 0:
            self.mark_skipped("disabled by profile")
            self.print_summary(0, text_file)
            return []

        config = load_vuln_config(scope)
        probe_val = self.profile.get("hunt_probe", self.profile.get("potential_probe", True))
        probe_enabled = bool(probe_val)
        timeout = int(self.limit("hunt_timeout", self.limit("potential_timeout", 20)) or 20)
        try:
            per_host_limit = max(
                1, int(_hunt_env("HUNT_PER_HOST", "POTENTIAL_PER_HOST", "10") or 10)
            )
        except ValueError:
            per_host_limit = 10
        try:
            block_sleep = max(
                0.0, float(_hunt_env("HUNT_BLOCK_SLEEP", "POTENTIAL_BLOCK_SLEEP", "15") or 15)
            )
        except ValueError:
            block_sleep = 15.0

        urls = self._gather_urls(scope)
        if not urls:
            logger.warning(
                "[!] Hunt: no input URLs "
                "(live/active/browser/history/passive/api are all empty); "
                "skipping SSRF / XSS / open-redirect probes"
            )
            self.mark_skipped("no input URLs to analyse")
            self.print_summary(0, text_file)
            return []

        logger.info(
            f"[*] Hunt: {len(urls)} candidate URL(s); "
            f"ssrf={redact_callback(config.ssrf)}, "
            f"openredirect={redact_callback(config.openredirect)}, "
            f"referer={redact_callback(config.referer)}, "
            f"active={'on' if probe_enabled else 'off'}"
        )

        # Parameterised URLs first, then plain pages.
        parameterized = [url for url in urls if self._is_parameterized(url)]
        plain = [url for url in urls if not self._is_parameterized(url)]
        ordered = parameterized + plain

        findings: list[dict] = []
        #: Request-level trace of every active probe (written as hunt-tests.*)
        trace: list[dict] = []

        # ── static pass over every candidate ─────────────────────────────
        for url in ordered:
            findings.extend(analyze_url(url, source="urls"))

        indicator_budget = 25
        for label, body in self._cached_bodies(scope):
            if indicator_budget <= 0:
                break
            found = scan_text(body, label, source="javascript")
            indicator_budget -= len(found)
            findings.extend(found)

        # ── active pass over every candidate ─────────────────────────────
        # SSRF/open-redirect probes run first so the per-host budget is not
        # consumed by reflection canaries.  Every matching parameter name is
        # tested; volume is bounded only by the per-host cap and block handling.
        blocked_hosts: set[str] = set()
        seen_probes: set[tuple] = set()
        probes_sent = 0
        kind_counts: dict[str, int] = {}
        host_slots: dict[str, dict[str, int]] = {
            "redirect": {},
            "canary": {},
            "referer": {},
            "browser": {},
        }

        try:
            bypass_limit = max(
                0,
                int(_hunt_env("HUNT_BYPASS_PER_HOST", "POTENTIAL_BYPASS_PER_HOST", "25") or 25),
            )
        except ValueError:
            bypass_limit = 25
        bypass_hosts: dict[str, int] = {}

        def take_bypass(host: str) -> bool:
            """Spend one bypass budget slot for *host* when still available."""
            used = bypass_hosts.get(host, 0)
            if used >= bypass_limit:
                return False
            bypass_hosts[host] = used + 1
            return True

        def take_slot(kind: str, host: str) -> bool:
            counter = host_slots[kind]
            if counter.get(host, 0) >= per_host_limit:
                return False
            counter[host] = counter.get(host, 0) + 1
            return True

        def probe_key(kind: str, url: str, name: str) -> tuple:
            """Deduplicate identical injections, not every URL sharing a path."""
            parts = urlsplit(url)
            others = tuple(
                sorted(
                    (key, value)
                    for key, value in query_pairs(url)
                    if key != name
                )
            )
            return (kind, parts.netloc.lower(), parts.path, name, others)

        # Alternate egress per host: a proxy URL, or "aws" for API Gateway.
        host_egress: dict[str, str] = {}
        rotate_checked = False

        def proxy_for(host: str) -> str | None:
            egress = host_egress.get(host, "")
            return egress if egress and egress != "aws" else None

        def _unblocked(status: int | None) -> bool:
            return bool(status) and status not in BLOCKED_STATUS

        def detect_egress(host: str, url: str) -> str | None:
            """
            Classify a block and pick an alternate egress.

            Returns a proxy URL, ``"aws"`` for API Gateway rotation, or ``None``
            when the host should be skipped.  A block is treated as IP-based
            only when a different egress gets through; if the alternate egress
            is blocked too, the block follows the client and the host is skipped.
            """
            nonlocal rotate_checked
            parts = urlsplit(url)
            control = f"{parts.scheme or 'https'}://{parts.netloc}/" if parts.netloc else url

            proxy: str | None = None
            try:
                from config.network import NetworkConfig

                proxy = NetworkConfig.proxy
            except Exception:
                proxy = None
            if proxy:
                status, _location, _body = fetch_once(
                    control, timeout=timeout, proxy=proxy
                )
                if _unblocked(status):
                    logger.info(
                        f"    │   └── {host}: IP block detected; retrying through "
                        "the configured proxy"
                    )
                    host_egress[host] = proxy
                    return proxy
                logger.info(
                    f"    │   └── {host}: still blocked through the proxy; "
                    "not an IP block"
                )
                return None

            # Opt-in AWS rotation (--rotate / REHUNT_ROTATE_MODE).
            manager = None
            try:
                from core import rotate

                manager = rotate.get_manager()
                if manager.mode == "off" or not manager.available():
                    manager = None
            except Exception as exc:
                logger.debug(f"[-] AWS rotation unavailable: {exc}")
                manager = None
            if manager is not None:
                rotate_checked = True
                try:
                    if manager.enable(url):
                        status, _location, _body = fetch_once(
                            control, timeout=timeout
                        )
                        if _unblocked(status):
                            logger.info(
                                f"    │   └── {host}: IP block detected; retrying "
                                "through AWS API Gateway"
                            )
                            host_egress[host] = "aws"
                            return "aws"
                        logger.info(
                            f"    │   └── {host}: still blocked through AWS; "
                            "not an IP block"
                        )
                except Exception as exc:
                    logger.debug(f"[-] AWS rotation failed for {host}: {exc}")

            if not rotate_checked:
                logger.debug(
                    f"[-] {host} blocked and no proxy/AWS egress configured"
                )
            return None

        def escalate_and_retry(host: str, url: str, reason: str | None, retry):
            """
            On a block, detect whether it is IP-based and retry once when an
            alternate egress works.  Returns the retried ``(result, reason)``.
            """
            if not reason or not reason.startswith("blocked"):
                return None, reason
            if host in blocked_hosts:
                return None, reason
            if not host_egress.get(host) and not detect_egress(host, url):
                return None, reason
            return retry()

        def mark_blocked(host: str, reason: str) -> None:
            if host in blocked_hosts:
                return
            blocked_hosts.add(host)
            logger.warning(
                f"    │   └── {host} blocked ({reason}); "
                "skipping remaining probes for this host"
            )
            if block_sleep:
                time.sleep(block_sleep)

        block_hits: dict[str, int] = {}

        def note_block(host: str, reason: str) -> bool:
            """
            Record a blocking response.  Returns True when the whole host
            should be skipped, False when only the current endpoint failed.
            """
            if _is_host_block(reason) or host in host_egress:
                mark_blocked(host, reason)
                return True
            block_hits[host] = block_hits.get(host, 0) + 1
            if block_hits[host] >= _ENDPOINT_BLOCK_LIMIT:
                mark_blocked(
                    host, f"{reason} on {block_hits[host]} endpoints"
                )
                return True
            logger.debug(
                f"[-] {host}: endpoint refused the probe ({reason}); "
                "trying the remaining paths"
            )
            return False

        def record(kind: str, result: dict | None) -> None:
            kind_counts[kind] = kind_counts.get(kind, 0) + 1
            if result:
                result["source"] = "active"
                findings.append(result)

        active_urls: list[str] = []
        mined_urls: list[str] = []
        if probe_enabled:
            trace = begin_probe_trace()
            active_urls = [url for url in ordered if not is_unsafe_path(url)]

            # ── per-URL probes (reused for redirect-chain discoveries) ───
            def probe_redirect_sinks(url: str) -> None:
                nonlocal probes_sent
                host = host_of(url) or ""
                if not host or host in blocked_hosts:
                    return
                unique_params = list(
                    dict.fromkeys(name for name, _ in query_pairs(url))
                )
                for name in unique_params:
                    if config.ssrf and param_name_matches(name, SSRF_PARAMS):
                        key = probe_key("ssrf", url, name)
                        if key not in seen_probes:
                            if not take_slot("redirect", host):
                                logger.debug(
                                    f"[-] SSRF per-host probe cap reached for {host}"
                                )
                                return
                            seen_probes.add(key)
                            result, reason = probe_ssrf(
                                url,
                                name,
                                config,
                                timeout=timeout,
                                proxy=proxy_for(host),
                            )
                            probes_sent += 1
                            if reason and reason.startswith("blocked"):
                                result, reason = escalate_and_retry(
                                    host,
                                    url,
                                    reason,
                                    lambda: probe_ssrf(
                                        url,
                                        name,
                                        config,
                                        timeout=timeout,
                                        proxy=proxy_for(host),
                                    ),
                                )
                            if reason:
                                if reason.startswith("blocked"):
                                    if note_block(host, reason):
                                        return
                                else:
                                    logger.debug(
                                        f"[-] SSRF probe skipped for {url}: {reason}"
                                    )
                                record("ssrf", None)
                            else:
                                record("ssrf", result)

                    if config.openredirect and param_name_matches(
                        name, REDIRECT_PARAMS
                    ):
                        key = probe_key("open_redirect", url, name)
                        if key not in seen_probes:
                            if not take_slot("redirect", host):
                                logger.debug(
                                    "[-] Open-redirect per-host probe cap "
                                    f"reached for {host}"
                                )
                                return
                            seen_probes.add(key)
                            allow_bypass = take_bypass(host)
                            result, reason = probe_open_redirect(
                                url,
                                name,
                                config,
                                timeout=timeout,
                                proxy=proxy_for(host),
                                bypass=allow_bypass,
                            )
                            probes_sent += 1
                            if reason and reason.startswith("blocked"):
                                result, reason = escalate_and_retry(
                                    host,
                                    url,
                                    reason,
                                    lambda: probe_open_redirect(
                                        url,
                                        name,
                                        config,
                                        timeout=timeout,
                                        proxy=proxy_for(host),
                                        bypass=allow_bypass,
                                    ),
                                )
                            if reason:
                                if reason.startswith("blocked"):
                                    if note_block(host, reason):
                                        return
                                else:
                                    logger.debug(
                                        f"[-] Open-redirect probe skipped for "
                                        f"{url}: {reason}"
                                    )
                                record("open_redirect", None)
                            else:
                                record("open_redirect", result)

            # Reflection canary, HTML injection and Referer blind XSS.
            def probe_injection(url: str) -> None:
                nonlocal probes_sent
                host = host_of(url) or ""
                if not host or host in blocked_hosts:
                    return
                path = urlsplit(url).path
                unique_params = list(
                    dict.fromkeys(name for name, _ in query_pairs(url))
                )

                for name in unique_params:
                    key = probe_key("xss_reflected", url, name)
                    if key in seen_probes:
                        continue
                    if not take_slot("canary", host):
                        logger.debug(
                            f"[-] Reflection per-host probe cap reached for {host}"
                        )
                        return
                    seen_probes.add(key)
                    if config.openredirect:
                        result, reason = probe_html_injection(
                            url,
                            name,
                            config,
                            timeout=timeout,
                            proxy=proxy_for(host),
                        )
                        kind = "html_injection"
                        retry = lambda: probe_html_injection(
                            url,
                            name,
                            config,
                            timeout=timeout,
                            proxy=proxy_for(host),
                        )
                    else:
                        result, reason = probe_reflection(
                            url,
                            name,
                            timeout=timeout,
                            proxy=proxy_for(host),
                        )
                        kind = "xss_reflected"
                        retry = lambda: probe_reflection(
                            url,
                            name,
                            timeout=timeout,
                            proxy=proxy_for(host),
                        )
                    probes_sent += 1
                    if reason and reason.startswith("blocked"):
                        result, reason = escalate_and_retry(
                            host, url, reason, retry
                        )
                    if reason:
                        if reason.startswith("blocked"):
                            if note_block(host, reason):
                                return
                        record(kind, None)
                        continue
                    record(kind, result)

                if config.referer and host not in blocked_hosts:
                    key = ("xss_blind", host, path)
                    # Own budget: reflection canaries must not starve the
                    # Referer probe, which is the only blind-XSS signal.
                    if key not in seen_probes and take_slot("referer", host):
                        seen_probes.add(key)
                        result, reason = probe_referer(
                            url,
                            config,
                            timeout=timeout,
                            proxy=proxy_for(host),
                        )
                        probes_sent += 1
                        if reason and reason.startswith("blocked"):
                            result, reason = escalate_and_retry(
                                host,
                                url,
                                reason,
                                lambda: probe_referer(
                                    url,
                                    config,
                                    timeout=timeout,
                                    proxy=proxy_for(host),
                                ),
                            )
                        if reason:
                            if reason.startswith("blocked"):
                                note_block(host, reason)
                            else:
                                record("xss_blind", None)
                        else:
                            record("xss_blind", result)

            for url in active_urls:
                probe_redirect_sinks(url)
            for url in active_urls:
                probe_injection(url)

            # ── redirect-chain expansion ────────────────────────────────
            # Redirects frequently land on a login/error page that carries its
            # own URL parameter.  Mine those sinks, probe them, and repeat for
            # chains of chains, so a parameter hidden behind a redirect is not
            # left untested until the next crawl.
            callback_markers: list[str] = []
            for value in (config.ssrf, config.referer, config.openredirect):
                if not value:
                    continue
                marker = callback_url(value)
                callback_markers.append(marker)
                marker_host = urlsplit(marker).hostname or ""
                if marker_host:
                    callback_markers.append(marker_host)

            try:
                redirect_budget = max(
                    0,
                    int(
                        _hunt_env(
                            "HUNT_REDIRECT_TARGETS", "POTENTIAL_REDIRECT_TARGETS", "200"
                        )
                        or 200
                    ),
                )
            except ValueError:
                redirect_budget = 200

            known_urls = set(active_urls)
            pending = self._mine_redirect_urls(
                findings, scope, callback_markers, known_urls
            )
            round_number = 0
            while pending and redirect_budget > 0 and round_number < 3:
                round_number += 1
                batch = pending[:redirect_budget]
                redirect_budget -= len(batch)
                pending = []
                start = len(findings)
                for url in batch:
                    findings.extend(analyze_url(url, source="redirect"))
                    active_urls.append(url)
                mined_urls.extend(batch)
                names = sorted(
                    {name for url in batch for name, _ in query_pairs(url)}
                )
                logger.info(
                    f"    ├── redirect-chain pass {round_number}: "
                    f"{len(batch)} new URL(s)"
                    + (f" [{', '.join(names[:8])}]" if names else "")
                )
                for url in batch:
                    probe_redirect_sinks(url)
                for url in batch:
                    probe_injection(url)
                pending = self._mine_redirect_urls(
                    findings[start:], scope, callback_markers, known_urls
                )

        # ── phase 3: real headless browser ───────────────────────────────
        # The HTTP probes above cannot see JavaScript-created XSS or
        # client-side redirects.  Open the same candidates in a real,
        # background Chromium instance and watch execution/navigation.
        browser_views = 0
        browser_timeout = int(
            self.limit("hunt_browser_timeout", self.limit("potential_browser_timeout", 15)) or 15
        )
        raw_browser_budget = (
            _hunt_env("HUNT_BROWSER_TARGETS", "POTENTIAL_BROWSER_TARGETS", "") or ""
        ).strip().lower()
        all_browser_views = raw_browser_budget in {"all", "*", "unlimited"}
        default_browser_budget = int(
            self.limit("hunt_browser_targets", self.limit("potential_browser_targets", 25)) or 0
        )
        if all_browser_views:
            # Cover every parameter view plus the open-redirect and Referer
            # checks, so no candidate link is skipped by the view budget.
            browser_budget = sum(
                2 * len(query_pairs(url)) + 2 for url in active_urls
            )
            browser_budget += sum(
                1 for item in findings if item.get("category") == "html_injection"
            )
            browser_budget = max(1, browser_budget)
        elif raw_browser_budget:
            try:
                browser_budget = max(0, int(raw_browser_budget))
            except ValueError:
                browser_budget = default_browser_budget
        else:
            browser_budget = default_browser_budget
        if probe_enabled and browser_budget > 0 and active_urls:
            try:
                from tools.recon.browser_test import BrowserHuntTester
            except Exception as exc:  # Playwright is optional
                logger.debug(f"[-] Browser probe unavailable: {exc}")
            else:
                tester = BrowserHuntTester(
                    timeout=browser_timeout,
                    budget=browser_budget,
                )
                if not tester.start():
                    logger.debug(
                        "[-] Browser probe unavailable: "
                        f"{tester.error or 'Playwright/Chromium not available'}"
                    )
                else:
                    logger.info(
                        f"[*] Real-browser probe: headless Chromium ready "
                        f"({browser_budget} view budget"
                        f"{', all candidate links' if all_browser_views else ''})"
                    )
                    try:
                        # Confirm reflected meta-refresh payloads first: a real
                        # navigation proves HTML injection and is stronger than
                        # a DOM-reflection heuristic.
                        html_candidates = list(
                            dict.fromkeys(
                                (str(item.get("url") or ""), str(item.get("param") or ""))
                                for item in findings
                                if item.get("category") == "html_injection"
                                and item.get("url")
                                and item.get("param")
                            )
                        )
                        for html_url, html_param in html_candidates:
                            if tester.exhausted:
                                break
                            html_host = host_of(html_url) or ""
                            if not html_host or html_host in blocked_hosts:
                                continue
                            if not take_slot("browser", html_host):
                                continue
                            result = tester.test_html_injection(
                                html_url, html_param, config.openredirect
                            )
                            browser_views += 1
                            probes_sent += 1
                            record("html_injection", result)

                        for url in active_urls:
                            if tester.exhausted:
                                break
                            host = host_of(url) or ""
                            if not host or host in blocked_hosts:
                                continue
                            path = urlsplit(url).path
                            params = list(
                                dict.fromkeys(
                                    name for name, _ in query_pairs(url)
                                )
                            )

                            # Callback-driven redirects first: they are the
                            # strongest signal and deserve the budget.
                            if config.openredirect:
                                for name in params:
                                    if tester.exhausted:
                                        break
                                    if not param_name_matches(
                                        name, REDIRECT_PARAMS
                                    ):
                                        continue
                                    if not take_slot("browser", host):
                                        break
                                    result = tester.test_open_redirect(
                                        url, name, config.openredirect
                                    )
                                    browser_views += 1
                                    probes_sent += 1
                                    record("open_redirect", result)

                            # Real browser execution / DOM reflection.
                            for name in params:
                                if tester.exhausted:
                                    break
                                if not take_slot("browser", host):
                                    break
                                result = tester.test_xss(url, name)
                                browser_views += 1
                                probes_sent += 1
                                record("xss_reflected", result)

                            # Referer-driven execution, once per host/path.
                            if config.referer and not tester.exhausted:
                                key = ("browser_referer", host, path)
                                if key not in seen_probes and take_slot(
                                    "browser", host
                                ):
                                    seen_probes.add(key)
                                    result = tester.test_referer(
                                        url, config.referer
                                    )
                                    browser_views += 1
                                    probes_sent += 1
                                    record("xss_blind", result)
                    finally:
                        tester.close()

        end_probe_trace()

        # ── merge and persist ────────────────────────────────────────────
        if mined_urls:
            self._atomic_write(out_dir / "chain-urls.txt", mined_urls)
        now = self._timestamp()
        for record in findings:
            record.setdefault("first_seen", now)

        existing = (
            self._load_existing(json_file)
            if json_file.exists()
            else self._load_existing(legacy_json_file)
        )
        merged = self._merge(existing, findings)

        # ── AI-assisted analysis and validation ──────────────────────────
        # Optional layer: deterministic rules always run; a configured model
        # enriches the decision and may request allowlisted validation tools.
        # It analyses the *merged* records, so evidence collected by earlier
        # runs (including probe_sent) is never lost or downgraded.
        analysis_updates: dict = {}
        analysis_summary: dict = {}
        analysis_enabled = (
            (env_get("VULN_ANALYSIS", "1") or "1").strip().lower()
            not in {"0", "false", "no", "off"}
        )
        if analysis_enabled:
            try:
                from tools.recon.vuln.engine import analyze as analyze_vulns

                analysis_result = analyze_vulns(
                    scope,
                    ordered,
                    list(merged.values()),
                    config,
                    timeout=timeout,
                    out_dir=out_dir,
                    cached_bodies=list(self._cached_bodies(scope)),
                    proxy=None,
                )
                analysis_updates = analysis_result.updates
                analysis_summary = analysis_result.summary
            except Exception as exc:  # never break the stage
                logger.warning(f"[-] Vulnerability analysis layer failed: {exc}")

        # Attach the analysis verdict to the records that produced it.
        for key, record in merged.items():
            update = analysis_updates.get(key)
            if update:
                record.update(update)

        ordered_records = [merged[key] for key in sorted(merged)]
        text_lines = [finding_line(record) for record in ordered_records]
        self.new_values = {
            finding_line(merged[key]) for key in merged if key not in existing
        }

        def _test_type(record: dict) -> str:
            value = str(record.get("test_type") or "").lower()
            if value in {"static", "dynamic"}:
                return value
            return "dynamic" if record.get("source") == "active" else "static"

        static_records = [r for r in ordered_records if _test_type(r) == "static"]
        dynamic_records = [r for r in ordered_records if _test_type(r) == "dynamic"]
        static_lines = [finding_line(record) for record in static_records]
        dynamic_lines = [finding_line(record) for record in dynamic_records]

        self.save_json(json_file, ordered_records)
        self._atomic_write(text_file, text_lines)
        self._atomic_write(static_file, static_lines)
        self._atomic_write(dynamic_file, dynamic_lines)
        test_log = self._write_test_log(
            out_dir, scope, ordered_records, trace, config, now
        )
        self.last_output = text_file
        self.saved_count = len(text_lines)

        # Store upserts (key is unique per category/url/param).
        for record in ordered_records:
            category = str(record.get("category") or "unknown")
            url = str(record.get("url") or "")
            param = str(record.get("param") or "")
            if not url:
                continue
            self.extra_upserts.append(
                (
                    "hunt_vulns",
                    f"{category}|{url}|{param}",
                    {
                        "category": category,
                        "confidence": record.get("confidence", "info"),
                        "param": param,
                        "url": url,
                        "test_type": _test_type(record),
                        "evidence": record.get("evidence", ""),
                    },
                )
            )

        # ── status ───────────────────────────────────────────────────────
        reasons: list[str] = []
        if blocked_hosts:
            reasons.append(
                f"{len(blocked_hosts)} host(s) stopped after a blocking response"
            )
        if reasons:
            self.mark_status("partial", "; ".join(reasons))
        elif ordered_records:
            self.mark_status("ok", f"{len(ordered_records)} finding(s)")
        else:
            self.mark_status("empty", "no candidates found")

        # ── log summary (max 10 lines per category) ──────────────────────
        by_category: dict[str, list[dict]] = {}
        for record in ordered_records:
            by_category.setdefault(str(record.get("category")), []).append(record)
        for category, records in by_category.items():
            for record in records[:_LOG_PER_CATEGORY]:
                test_type = _test_type(record)
                confidence = record.get("confidence") or "info"
                if test_type == "static" and confidence in {"high", "medium", "low"}:
                    confidence = f"candidate, {confidence}"
                logger.info(
                    f"    ├── [{category}/{test_type}] {record.get('url')} "
                    f"(param={record.get('param') or '-'}, {confidence})"
                )
            if len(records) > _LOG_PER_CATEGORY:
                logger.info(
                    f"    └── [{category}/{_test_type(records[0])}] "
                    f"… {len(records) - _LOG_PER_CATEGORY} more"
                )

        breakdown = ", ".join(
            f"{kind}={count}" for kind, count in sorted(kind_counts.items())
        )
        if analysis_summary.get("enabled"):
            counts = analysis_summary.get("counts") or {}
            counts_text = ", ".join(
                f"{name}={value}" for name, value in sorted(counts.items())
            ) or "none"
            usage = analysis_summary.get("usage") or {}
            logger.info(
                f"[*] Vulnerability analysis: {counts_text}; "
                f"candidates={analysis_summary.get('candidates', 0)}, "
                f"ai_requests={usage.get('ai_requests', 0)}, "
                f"cache_hits={usage.get('ai_cache_hits', 0)}, "
                f"actions={usage.get('actions_run', 0)}"
            )
        logger.info(
            f"[*] Hunt: {len(ordered_records)} finding(s) "
            f"({len(static_records)} static, {len(dynamic_records)} dynamic), "
            f"{probes_sent} active probe(s) sent"
            + (f" ({breakdown})" if breakdown else "")
            + (f", {browser_views} real-browser view(s)" if browser_views else "")
        )

        self.update_recon_memory(memory, text_lines)
        self.print_summary(len(ordered_records), text_file)
        logger.info(f"[*] Hunt: test log -> {test_log}")
        return text_lines
