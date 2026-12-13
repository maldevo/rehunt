import re
import secrets
from pathlib import Path

from config.config import env_get, get_scope_cache_dir, logger
from core.normalize import normalize_host
from core.textfmt import normalize_dns_line
from roles.recon.base import BaseReconRole
from tools.network.dnsx import DNSX

# Matches bare hostnames anywhere in a line, even when dnsx concatenates records.
DOMAIN_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9._-]*[a-zA-Z0-9])?\.[a-zA-Z]{2,}")
RECORD_RE = re.compile(r"\[(?P<type>[A-Za-z]+)\]\s*\[(?P<value>[^\]]+)\]")
PLAIN_RECORD_RE = re.compile(
    r"^(?P<host>\S+)\s+(?P<type>[A-Za-z]+)\s+(?P<value>\S+)$"
)


def _extract_host_records(line: str) -> tuple[str | None, list[tuple[str, str]]]:
    plain = PLAIN_RECORD_RE.match(line.strip())
    if plain:
        host = normalize_host(plain.group("host"))
        return host, [(plain.group("type").upper(), plain.group("value").strip())]
    tokens = line.split()
    host = normalize_host(tokens[0]) if tokens else None
    if not host:
        matches = DOMAIN_RE.findall(line)
        host = normalize_host(matches[0]) if matches else None
    records = [(rtype.upper(), val.strip()) for rtype, val in RECORD_RE.findall(line)]
    return host, records


def _apex_for(host: str, scope_apex: str) -> str:
    clean_scope = normalize_host(scope_apex) or scope_apex.strip().lower()
    if host == clean_scope or host.endswith("." + clean_scope):
        return clean_scope
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def detect_wildcard_ips(
    apex_domains: set[str],
    probe_fn,
) -> dict[str, set[str]]:
    """
    Probe impossible random canary labels for each apex domain.

    Returns ``{apex: {wildcard_ip, ...}}`` only when multiple random canaries
    resolve to the same non-empty A/AAAA IP set.
    """
    canaries_by_apex: dict[str, list[str]] = {}
    all_canaries: list[str] = []
    for apex in sorted(apex_domains):
        if not apex or "." not in apex:
            continue
        labels = [
            f"rehunt-wc-{secrets.token_hex(6)}.{apex}",
            f"rehunt-wc-{secrets.token_hex(6)}.{apex}",
            f"rehunt-wc-{secrets.token_hex(6)}.{apex}",
        ]
        canaries_by_apex[apex] = labels
        all_canaries.extend(labels)

    if not all_canaries:
        return {}

    lines = probe_fn(all_canaries) or []
    ips_by_host: dict[str, set[str]] = {}
    for line in lines:
        host, records = _extract_host_records(line)
        if not host:
            continue
        ips = {val for rtype, val in records if rtype in {"A", "AAAA"} and val}
        if ips:
            ips_by_host.setdefault(host, set()).update(ips)

    wildcards: dict[str, set[str]] = {}
    for apex, canaries in canaries_by_apex.items():
        resolved_sets = [ips_by_host.get(c, set()) for c in canaries]
        if all(resolved_sets) and resolved_sets[0] == resolved_sets[1] == resolved_sets[2]:
            wildcards[apex] = resolved_sets[0]
    return wildcards


def filter_wildcard_hosts(
    host_ips: dict[str, set[str]],
    host_cnames: dict[str, set[str]],
    wildcards: dict[str, set[str]],
    scope_apex: str,
) -> set[str]:
    """Return the set of subdomains whose resolution matches wildcard noise."""
    if not wildcards:
        return set()
    flagged: set[str] = set()
    for host, ips in host_ips.items():
        apex = _apex_for(host, scope_apex)
        if host == apex:
            continue
        wc_ips = wildcards.get(apex)
        if not wc_ips or not ips:
            continue
        # Only prune if host resolves strictly to the wildcard IP set and has no CNAME record
        # (explicit CNAMEs often point to real services/takeover candidates).
        if ips == wc_ips and not host_cnames.get(host):
            flagged.add(host)
    return flagged


class DNSRole(BaseReconRole):
    name = "DNS Resolution"
    cache_subdir = "dns"
    memory_key = "resolved"
    store_collection = "hosts"
    input_paths = ["assets/subdomains.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.dnsx = DNSX()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        try:
            from config.network import NetworkConfig

            if NetworkConfig.is_proxy_enabled():
                logger.warning(
                    "[!] DNS resolution (dnsx) queries resolvers directly and "
                    "does not use the HTTP proxy: this stage egresses directly."
                )
        except Exception:
            pass
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "resolved.txt"

        assets_dir = get_scope_cache_dir(scope, "assets")
        input_file = assets_dir / "subdomains.txt"

        if not self.has_input(input_file):
            mem_assets = memory.section("recon").get("assets", [])
            if mem_assets:
                input_file = out_dir / "temp_input.txt"
                self.save_text(input_file, mem_assets)
            else:
                self.mark_skipped("no assets to resolve")
                self.print_summary(0, output_file)
                return []

        dnsx_file = out_dir / "dnsx.txt"
        results = self.run_tools([self.dnsx], hosts_file=input_file, output_file=dnsx_file)

        raw_lines = [
            line for res in results if res.success and res.data for line in res.data
        ]

        host_ips: dict[str, set[str]] = {}
        host_cnames: dict[str, set[str]] = {}
        host_records: dict[str, set[str]] = {}
        for line in raw_lines:
            host, records = _extract_host_records(line)
            if not host:
                continue
            ips = {val for rtype, val in records if rtype in {"A", "AAAA"} and val}
            cnames = {val for rtype, val in records if rtype == "CNAME" and val}
            host_ips.setdefault(host, set()).update(ips)
            host_cnames.setdefault(host, set()).update(cnames)
            host_records.setdefault(host, set()).update(
                f"{rtype}:{val}" for rtype, val in records
            )

        wildcard_filter_on = (
            (env_get("DNS_WILDCARD_FILTER", "1") or "1").strip().lower()
            not in {"0", "false", "no", "off"}
        )
        wildcard_dropped: set[str] = set()
        if wildcard_filter_on and len(host_ips) > 1:
            apex_set = {_apex_for(h, scope) for h in host_ips}
            wildcards = detect_wildcard_ips(
                apex_set, lambda canaries: self.dnsx.probe_hosts(canaries, out_dir)
            )
            wildcard_dropped = filter_wildcard_hosts(host_ips, host_cnames, wildcards, scope)
            for apex, ips in wildcards.items():
                count = sum(1 for h in wildcard_dropped if _apex_for(h, scope) == apex)
                if count:
                    logger.info(
                        f"    ├── wildcard DNS detected on {apex} ({', '.join(sorted(ips))}): "
                        f"filtered {count} wildcard host(s)"
                    )

        cleaned = set(host_ips.keys()) | set(host_cnames.keys()) | set(host_records.keys())
        cleaned -= wildcard_dropped

        if raw_lines:
            kept_dnsx_lines = []
            for item in raw_lines:
                h, _ = _extract_host_records(item)
                if h and h in wildcard_dropped:
                    continue
                norm = normalize_dns_line(item)
                if norm:
                    kept_dnsx_lines.append(norm)
            self._atomic_write(dnsx_file, kept_dnsx_lines)

        for host in sorted(cleaned):
            meta = self.store_metadata.setdefault(host, {})
            if host_ips.get(host):
                meta["ips"] = sorted(set(meta.get("ips", [])) | host_ips[host])
            if host_cnames.get(host):
                meta["cnames"] = sorted(set(meta.get("cnames", [])) | host_cnames[host])
            if host_records.get(host):
                meta["dns_records"] = sorted(
                    set(meta.get("dns_records", [])) | host_records[host]
                )

        merged = sorted(cleaned)
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
