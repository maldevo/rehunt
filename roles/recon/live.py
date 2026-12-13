import json
from pathlib import Path

from config.config import get_scope_cache_dir, logger
from core.normalize import normalize_url
from roles.recon.base import BaseReconRole
from tools.web.httpx import Httpx

# Fields worth keeping from httpx -json output.
_HTTPX_FIELDS = (
    "status_code",
    "title",
    "tech",
    "webserver",
    "content_length",
    "host",
    "port",
    "scheme",
    "cdn_name",
    "response_time",
    "failed",
    "error",
)


_WEB_PORTS = {80, 443, 3000, 5000, 7001, 8000, 8008, 8080, 8081, 8082, 8088, 8443, 8888, 9000, 9090, 9443}

# Ports always worth one probe when a port scan only found non-standard ones.
_CANONICAL_PORTS = (443, 80)


def _split_host_port(value: str) -> tuple[str, int | None]:
    """Split ``host:port`` (including ``[IPv6]:port``) into host and port."""
    token = value.strip()
    if not token:
        return "", None
    if token.startswith("["):
        host, sep, rest = token.partition("]")
        host = f"{host}]"
        if sep and rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, None
    if token.count(":") == 1:
        host, _, port = token.partition(":")
        if port.isdigit():
            return host, int(port)
    return token, None


def _with_canonical_ports(values: list[str]) -> list[str]:
    """
    Add 443/80 for hosts whose only scanned ports are non-standard.

    A port scan that only reports (say) 8443 would otherwise hide the main
    application on 443, which is exactly what happened on Plesk-style hosts.
    """
    out = list(values)
    seen = {value.strip() for value in values if value.strip()}
    host_ports: dict[str, set[int]] = {}
    plain_hosts: set[str] = set()

    for value in values:
        host, port = _split_host_port(value)
        if not host:
            continue
        if port is None:
            plain_hosts.add(host)
            host_ports.setdefault(host, set())
        else:
            host_ports.setdefault(host, set()).add(port)

    for host, ports in host_ports.items():
        if ports & set(_CANONICAL_PORTS):
            continue
        for port in _CANONICAL_PORTS:
            # A bare hostname already makes httpx try HTTPS (443).
            if port == 443 and host in plain_hosts:
                continue
            candidate = f"{host}:{port}"
            if candidate in seen:
                continue
            out.append(candidate)
            seen.add(candidate)

    return out


def _is_web_target(value: str) -> bool:
    """Keep hostnames and host:port pairs that plausibly speak HTTP."""
    token = value.strip()
    if not token:
        return False
    if token.count(":") == 1 and not token.startswith("["):
        host, _, port = token.partition(":")
        if port.isdigit():
            number = int(port)
            return number in _WEB_PORTS or 8000 <= number <= 9999
    return True


class LiveHostsRole(BaseReconRole):
    name = "Live Host Detection"
    cache_subdir = "live"
    memory_key = "live_hosts"
    store_collection = "urls"
    input_paths = ["ports/ports.txt", "dns/resolved.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.httpx = Httpx()

    def _absorb(self, results, live_hosts: set[str]) -> None:
        """Parse httpx JSON lines into *live_hosts* and store metadata."""
        for res in results:
            if not (res.success and res.data):
                continue
            for line in res.data:
                line = line.strip()
                if not line:
                    continue

                record = None
                if line.startswith("{"):
                    try:
                        record = json.loads(line)
                    except Exception:
                        record = None

                if isinstance(record, dict):
                    raw_url = record.get("url") or record.get("input") or ""
                    url = normalize_url(raw_url)
                    if not url:
                        continue
                    live_hosts.add(url)

                    meta = {}
                    for field in _HTTPX_FIELDS:
                        value = record.get(field)
                        if value not in (None, "", [], {}):
                            meta[field] = value
                    if isinstance(meta.get("tech"), list):
                        meta["tech"] = sorted({str(t) for t in meta["tech"] if str(t)})
                    tls = record.get("tls")
                    if isinstance(tls, dict):
                        meta["tls"] = {
                            k: tls.get(k)
                            for k in ("issuer_cn", "subject_cn", "subject_an", "expired", "self_signed")
                            if tls.get(k) not in (None, "", [])
                        }
                    if record.get("hash"):
                        meta["body_hash"] = record["hash"]
                    self.store_metadata[url] = meta
                else:
                    # Backwards-compatible text output fallback.
                    token = line.split()[0].strip()
                    url = normalize_url(token) or token
                    live_hosts.add(url)

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "live.txt"
        httpx_file = out_dir / "httpx.json"

        ports_dir = get_scope_cache_dir(scope, "ports")
        input_file = ports_dir / "ports.txt"

        if not self.has_input(input_file):
            dns_dir = get_scope_cache_dir(scope, "dns")
            input_file = dns_dir / "resolved.txt"
            if not self.has_input(input_file):
                mem_hosts = (
                    memory.section("recon").get("ports", [])
                    or memory.section("recon").get("resolved", [])
                )
                if mem_hosts:
                    input_file = out_dir / "temp_hosts.txt"
                    self.save_text(input_file, mem_hosts)
                else:
                    self.mark_skipped("no hosts or ports to probe")
                    self.print_summary(0, output_file)
                    return []

        targets = self._read_existing_lines(input_file)
        targets = _with_canonical_ports(targets)
        if targets:
            web_targets = [value for value in targets if _is_web_target(value)]
            dropped = len(targets) - len(web_targets)
            if dropped:
                logger.info(f"    ├── skipping {dropped} non-HTTP port(s)")
            if web_targets:
                filtered_file = out_dir / "http-targets.txt"
                self.save_text(filtered_file, web_targets)
                input_file = filtered_file

        results = self.run_tools([self.httpx], hosts_file=input_file, output_file=httpx_file)

        live_hosts: set[str] = set()
        self._absorb(results, live_hosts)

        # A port scan can briefly exhaust the local DNS resolver, which makes
        # every host:port probe time out.  Retry once with plain hostnames
        # before accepting an empty result.
        if not live_hosts:
            dns_dir = get_scope_cache_dir(scope, "dns")
            fallback = dns_dir / "resolved.txt"
            if self.has_input(fallback) and fallback != input_file:
                logger.info("    ├── httpx (hostname fallback after empty port probe)")
                retry = self.run_tools(
                    [self.httpx],
                    hosts_file=fallback,
                    output_file=out_dir / "httpx-fallback.json",
                )
                self._absorb(retry, live_hosts)

        # Refresh metadata for existing live URLs too (tech/TLS can change).
        for url, meta in self.store_metadata.items():
            if meta:
                self.extra_upserts.append(("urls", url, meta))

        merged = sorted(live_hosts)
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
