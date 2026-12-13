"""
tools/network/asn.py
────────────────────
IP -> ASN / organisation lookup with two keyless providers.

Primary   : ipinfo.io  (``https://ipinfo.io/<ip>/json``)
Fallback  : BGPView    (``https://api.bgpview.io/ip/<ip>``)

Both endpoints are free and do not require an API key, so this stage works on
a fresh install.  Lookups are rate limited and failures are tolerated: an IP
that cannot be resolved simply carries no ASN metadata.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from config.config import env_get, logger
from core import http_client
from core.normalize import is_ip, normalize_host
from tools.base import BaseTool, ToolResult

_PRIVATE_SOURCES = {"private", "loopback", "link-local"}

_bgpview_failed = False
_bgpview_lock = threading.Lock()


def _socks5h_active() -> bool:
    if (env_get("ALLOW_DIRECT_DNS", "0") or "0").strip().lower() in {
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


def _bgpview_reachable() -> bool:
    with _bgpview_lock:
        return not _bgpview_failed


def _mark_bgpview_failed() -> None:
    global _bgpview_failed
    with _bgpview_lock:
        if not _bgpview_failed:
            _bgpview_failed = True
            logger.info("[-] ASN: api.bgpview.io unavailable; using ipinfo only")


# ipinfo free tier enforces a monthly quota plus per-minute limits.  When it
# answers 429 (or keeps failing), stop looking up every remaining IP or a
# single hosting scope with thousands of addresses stalls the whole batch.
_IPINFO_FAIL_LIMIT = 25
_ipinfo_blocked = False
_ipinfo_fail_streak = 0
_ipinfo_lock = threading.Lock()


def _ipinfo_is_blocked() -> bool:
    with _ipinfo_lock:
        return _ipinfo_blocked


def _block_ipinfo(reason: str) -> None:
    global _ipinfo_blocked
    with _ipinfo_lock:
        if not _ipinfo_blocked:
            _ipinfo_blocked = True
            logger.info(
                f"[-] ASN: {reason}; skipping remaining ipinfo lookups for this run"
            )


def _note_ipinfo_result(ok: bool) -> None:
    global _ipinfo_fail_streak, _ipinfo_blocked
    with _ipinfo_lock:
        if ok:
            _ipinfo_fail_streak = 0
            return
        _ipinfo_fail_streak += 1
        if _ipinfo_fail_streak >= _IPINFO_FAIL_LIMIT and not _ipinfo_blocked:
            _ipinfo_blocked = True
            logger.info(
                "[-] ASN: ipinfo unreachable after "
                f"{_IPINFO_FAIL_LIMIT} attempts; skipping remaining lookups"
            )


def _classify_ip(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return ""
    if addr.is_private:
        return "private"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link-local"
    return "public"


def _get_json(url: str, timeout: int = 12) -> dict | None:
    is_ipinfo = "ipinfo.io" in url
    is_bgpview = "bgpview.io" in url
    try:
        resp = http_client.get(
            url,
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
        if resp.status >= 400:
            if is_ipinfo:
                if resp.status == 429:
                    _block_ipinfo("ipinfo returned HTTP 429 (quota/rate limit)")
                else:
                    _note_ipinfo_result(False)
            elif is_bgpview:
                _mark_bgpview_failed()
            logger.debug(f"[-] ASN lookup returned HTTP {resp.status} for {url}")
            return None
        data = json.loads(resp.text or "{}")
        if is_ipinfo:
            _note_ipinfo_result(True)
        return data if isinstance(data, dict) else None
    except Exception as exc:
        if is_ipinfo:
            _note_ipinfo_result(False)
        elif is_bgpview:
            _mark_bgpview_failed()
        logger.debug(f"[-] ASN lookup failed for {url}: {exc}")
        return None


def _lookup_ip(ip: str) -> dict:
    record = {
        "ip": ip,
        "asn": "",
        "org": "",
        "country": "",
        "source": "",
        "scope": _classify_ip(ip),
    }

    if record["scope"] in _PRIVATE_SOURCES:
        record["org"] = "private address space"
        return record

    if _ipinfo_is_blocked():
        return record

    data = _get_json(f"https://ipinfo.io/{ip}/json")
    if data:
        org = str(data.get("org") or "")
        if org:
            parts = org.split(" ", 1)
            if parts[0].upper().startswith("AS"):
                record["asn"] = parts[0].upper()
                record["org"] = parts[1] if len(parts) > 1 else ""
            else:
                record["org"] = org
        record["country"] = str(data.get("country") or "")
        record["source"] = "ipinfo"
        if record["asn"]:
            return record

    if not _bgpview_reachable():
        return record

    data = _get_json(f"https://api.bgpview.io/ip/{ip}")
    if data and isinstance(data.get("data"), dict):
        prefixes = data["data"].get("prefixes") or []
        if prefixes and isinstance(prefixes[0], dict):
            first = prefixes[0]
            asn = first.get("asn") or {}
            record["asn"] = f"AS{asn.get('asn')}" if asn.get("asn") else ""
            record["org"] = str(asn.get("description") or asn.get("name") or "")
            record["country"] = str(asn.get("country_code") or "")
            record["source"] = "bgpview"
            return record

    return record


def _resolve(host: str) -> list[str]:
    if _socks5h_active():
        return []
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return []
    ips = []
    for info in infos:
        address = info[4][0]
        if is_ip(address) and address not in ips:
            ips.append(address)
    return ips


class ASNLookup(BaseTool):
    name = "asn"

    def run(
        self,
        hosts_file: Path | str,
        output_file: Path | str | None = None,
        workers: int = 6,
    ) -> ToolResult:
        start = time.time()
        path = Path(hosts_file)
        result = ToolResult(
            tool=self.name,
            success=False,
            command=f"asn lookup {path}",
            runtime=0,
        )

        if not path.exists():
            result.stderr = f"input not found: {path}"
            return result

        try:
            lines = [
                line.strip()
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            ]
        except OSError as exc:
            result.stderr = str(exc)
            return result

        hosts = []
        ips: list[str] = []
        host_to_ip: dict[str, list[str]] = {}

        for line in lines:
            parts = line.split()
            token = parts[0] if parts else line
            host = normalize_host(token) or token
            if not host:
                continue
            # Support ``dnsx.txt`` lines (``host A 1.2.3.4``) so cached DNS
            # IPs are reused directly without local UDP DNS lookups.
            if len(parts) >= 3 and parts[1].upper() in {"A", "AAAA"} and is_ip(parts[2]):
                ip_val = parts[2]
                if ip_val not in ips:
                    ips.append(ip_val)
                host_to_ip.setdefault(host, [])
                if ip_val not in host_to_ip[host]:
                    host_to_ip[host].append(ip_val)
                continue
            if is_ip(host):
                if host not in ips:
                    ips.append(host)
                host_to_ip.setdefault(host, [host])
            elif host not in host_to_ip and host not in hosts:
                hosts.append(host)

        # Resolve hostnames missing pre-resolved IPs (skip raw UDP DNS under socks5h://).
        if hosts:
            if _socks5h_active():
                logger.warning(
                    "[!] ASN: socks5h:// proxy is active — skipping uncached local UDP DNS "
                    "lookups (set REHUNT_ALLOW_DIRECT_DNS=1 to allow); using pre-resolved IPs only."
                )
            else:
                with ThreadPoolExecutor(max_workers=max(1, min(workers, 16))) as pool:
                    resolved = list(pool.map(_resolve, hosts))
                for host, addresses in zip(hosts, resolved):
                    if not addresses:
                        continue
                    host_to_ip.setdefault(host, [])
                    for address in addresses:
                        if address not in ips:
                            ips.append(address)
                        if address not in host_to_ip[host]:
                            host_to_ip[host].append(address)

        records: list[dict] = []
        if ips:
            # Hosting scopes can resolve to thousands of addresses.  Cap the
            # number of external lookups so one scope cannot stall the batch
            # (0 = unlimited).  Override with REHUNT_ASN_MAX_IPS.
            try:
                max_ips = int(os.getenv("REHUNT_ASN_MAX_IPS", "1000") or 0)
            except ValueError:
                max_ips = 1000
            if max_ips > 0 and len(ips) > max_ips:
                logger.info(
                    f"    ├── asn: limiting lookups to {max_ips} of {len(ips)} "
                    "unique IPs (REHUNT_ASN_MAX_IPS)"
                )
                ips = ips[:max_ips]
            with ThreadPoolExecutor(max_workers=max(1, min(workers, 8))) as pool:
                records = list(pool.map(_lookup_ip, ips))

        result.success = True
        result.runtime = round(time.time() - start, 2)
        result.data = records
        result.stdout = "\n".join(
            f"{r['ip']} {r['asn']} {r['org']}".strip() for r in records
        )

        if output_file:
            out = Path(output_file)
            out.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "hosts": host_to_ip,
                "ips": records,
            }
            tmp = out.with_name(f".{out.name}.tmp")
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, out)
            result.output_file = str(out)

        return result
