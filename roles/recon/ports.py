import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from config.config import get_scope_cache_dir, logger
from roles.recon.base import BaseReconRole
from tools.network.naabu import Naabu

# Ports every web assessment needs, checked with a plain TCP connect when the
# SYN scan did not report them.  naabu is unreliable on filtered hosts and
# behind CDNs: on a host with 80 open it can return nothing (or a bogus 21).
_CANONICAL_PORTS = (80, 443)
_MAX_RESCUE_HOSTS = 200


def _split_host(value: str) -> tuple[str, int | None]:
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


def _tcp_open(host: str, port: int, timeout: float, attempts: int = 2) -> bool:
    """Plain TCP connect that bypasses any configured SOCKS tunnel."""
    from config.network import NetworkConfig

    for attempt in range(max(1, attempts)):
        try:
            sock = NetworkConfig.direct_connect((host, port), timeout=timeout)
        except Exception:
            if attempt + 1 < attempts:
                continue
            return False
        try:
            return True
        finally:
            try:
                sock.close()
            except Exception:
                pass
    return False


def _rescue_canonical_ports(
    hosts: list[str],
    found: set[str],
    timeout: float = 3.0,
    workers: int = 8,
) -> list[str]:
    """
    Verify 80/443 with a TCP connect for hosts whose scan lacked both.

    Returns ``host:port`` values to add to the scan results.
    """
    present: dict[str, set[int]] = {}
    for value in found:
        host, port = _split_host(value)
        if not host or port is None:
            continue
        present.setdefault(host, set()).add(port)

    candidates: list[tuple[str, int]] = []
    for raw in hosts[:_MAX_RESCUE_HOSTS]:
        host, port = _split_host(raw)
        if not host:
            continue
        existing = set(present.get(host, set()))
        if port is not None:
            existing.add(port)
        for candidate_port in _CANONICAL_PORTS:
            if candidate_port in existing:
                continue
            candidates.append((host, candidate_port))

    if not candidates:
        return []

    rescued: list[str] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {
            pool.submit(_tcp_open, host, port, timeout): (host, port)
            for host, port in candidates
        }
        for future, (host, port) in futures.items():
            try:
                if future.result():
                    rescued.append(f"{host}:{port}")
            except Exception:
                continue

    if rescued:
        logger.info(f"    ├── tcp fallback: {len(rescued)} canonical port(s) the scan missed")
    return rescued


class PortScanRole(BaseReconRole):
    name = "Port Scanning"
    cache_subdir = "ports"
    memory_key = "ports"
    store_collection = "ports"
    input_paths = ["dns/resolved.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.naabu = Naabu()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        try:
            from config.network import NetworkConfig

            if NetworkConfig.is_proxy_enabled():
                logger.warning(
                    "[!] Port scanning uses raw TCP (naabu + TCP fallback) and "
                    "does not use the HTTP proxy: this stage egresses directly."
                )
        except Exception:
            pass
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "ports.txt"
        json_file = out_dir / "naabu.json"

        dns_dir = get_scope_cache_dir(scope, "dns")
        input_file = dns_dir / "resolved.txt"

        if not self.has_input(input_file):
            mem_resolved = memory.section("recon").get("resolved", [])
            if mem_resolved:
                input_file = out_dir / "temp_resolved.txt"
                self.save_text(input_file, mem_resolved)
            else:
                self.mark_skipped("no resolved hosts")
                self.print_summary(0, output_file)
                return []

        # Verify the canonical web ports *before* the SYN scan.  naabu's burst
        # makes small/filtered targets throttle follow-up connects, and its SYN
        # results are unreliable on CDN-fronted hosts (it can miss 80/443
        # entirely, or invent a port 21 on Cloudflare).
        scanned_hosts = self._read_existing_lines(input_file)

        # Shared-hosting scopes can resolve to thousands of hosts; a top-1000
        # scan of every one of them can run for hours.  Cap the list so one
        # scope cannot stall the batch (0 = unlimited).
        naabu_input = input_file
        try:
            max_hosts = int(os.getenv("REHUNT_PORT_SCAN_MAX_HOSTS", "1000") or 0)
        except ValueError:
            max_hosts = 1000
        if max_hosts > 0 and len(scanned_hosts) > max_hosts:
            naabu_input = out_dir / "hosts-capped.txt"
            self.save_text(naabu_input, scanned_hosts[:max_hosts])
            logger.info(
                f"    ├── port scan limited to {max_hosts} hosts "
                "(REHUNT_PORT_SCAN_MAX_HOSTS; more hosts in scope)"
            )
            scanned_hosts = scanned_hosts[:max_hosts]

        canonical_ports = (
            _rescue_canonical_ports(scanned_hosts, set(), workers=self.workers)
            if scanned_hosts
            else []
        )

        results = self.run_tools([self.naabu], hosts_file=naabu_input, output_file=json_file)

        open_ports = set()
        for res in results:
            if not (res.success and res.data):
                continue
            for line in res.data:
                line = line.strip()
                if not line:
                    continue
                if line.startswith("{") and line.endswith("}"):
                    try:
                        data = json.loads(line)
                    except Exception as e:
                        logger.debug(f"Could not parse JSON line from naabu: {e}")
                        continue
                    host = data.get("host", "")
                    port = data.get("port", "")
                    if host and port:
                        value = f"{host}:{port}"
                        open_ports.add(value)
                        meta = self.store_metadata.setdefault(value, {})
                        if data.get("service"):
                            meta["service"] = data["service"]
                        if data.get("tls") is not None:
                            meta["tls"] = bool(data["tls"])
                elif ":" in line:
                    open_ports.add(line)

        merged = sorted(open_ports)
        if canonical_ports:
            merged = sorted(set(merged) | set(canonical_ports))
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
