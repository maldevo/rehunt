"""
tools/recon/api_sources.py
──────────────────────────
Optional API-backed subdomain providers.

A provider is only instantiated when its key is present (environment first,
then the key file).  Missing keys are silently skipped — no errors, no empty
rows.  Keys are never printed; commands are redacted.

Implemented subdomain sources: Shodan, SecurityTrails, VirusTotal, AlienVault
OTX, FullHunt, ZoomEye, CertSpotter.  ``chaos`` is handled by the existing
``Chaos`` binary tool; Censys/GreyNoise/ViewDNS/WhoisFreaks are context-only.
"""

from __future__ import annotations

import json
import time
import urllib.parse
from pathlib import Path
from typing import Callable

from config.apis import get_key, enabled_providers, redact
from core import http_client
from core.normalize import normalize_host
from tools.base import BaseTool, ToolResult


def _as_hosts(values, domain: str) -> list[str]:
    hosts = set()
    for value in values or []:
        if not isinstance(value, str):
            continue
        host = normalize_host(value)
        if not host:
            continue
        if host == domain or host.endswith("." + domain):
            hosts.add(host)
    return sorted(hosts)


def _extract_shodan(data, domain: str) -> list[str]:
    return _as_hosts([f"{sub}.{domain}" for sub in data.get("subdomains", [])], domain)


def _extract_securitytrails(data, domain: str) -> list[str]:
    return _as_hosts([f"{sub}.{domain}" for sub in data.get("subdomains", [])], domain)


def _extract_virustotal(data, domain: str) -> list[str]:
    hosts = []
    for item in data.get("data", []) or []:
        if isinstance(item, dict):
            hosts.append(item.get("id") or (item.get("attributes") or {}).get("id"))
    return _as_hosts(hosts, domain)


def _extract_alienvault(data, domain: str) -> list[str]:
    hosts = [row.get("hostname") for row in data.get("passive_dns", []) or [] if isinstance(row, dict)]
    return _as_hosts(hosts, domain)


def _extract_fullhunt(data, domain: str) -> list[str]:
    return _as_hosts(data.get("hosts", []) or [], domain)


def _extract_zoomeye(data, domain: str) -> list[str]:
    hosts = []
    for item in data.get("list", []) or []:
        if isinstance(item, dict):
            hosts.append(item.get("name") or item.get("domain"))
    return _as_hosts(hosts, domain)


def _extract_certspotter(data, domain: str) -> list[str]:
    hosts = []
    if isinstance(data, list):
        for issuance in data:
            if isinstance(issuance, dict):
                hosts.extend(issuance.get("dns_names", []) or [])
    return _as_hosts(hosts, domain)


class ProviderSpec:
    def __init__(
        self,
        name: str,
        url: str,
        extract: Callable[[dict, str], list[str]],
        header: str = "",
        header_prefix: str = "",
        key_in_url: bool = False,
    ):
        self.name = name
        self.url = url
        self.extract = extract
        self.header = header
        self.header_prefix = header_prefix
        self.key_in_url = key_in_url


PROVIDERS: dict[str, ProviderSpec] = {
    "shodan": ProviderSpec(
        "shodan",
        "https://api.shodan.io/dns/domain/{domain}?key={key}",
        _extract_shodan,
        key_in_url=True,
    ),
    "securitytrails": ProviderSpec(
        "securitytrails",
        "https://api.securitytrails.com/v1/domain/{domain}/subdomains",
        _extract_securitytrails,
        header="APIKEY",
    ),
    "virustotal": ProviderSpec(
        "virustotal",
        "https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=40",
        _extract_virustotal,
        header="x-apikey",
    ),
    "alienvault": ProviderSpec(
        "alienvault",
        "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
        _extract_alienvault,
        header="X-OTX-API-KEY",
    ),
    "fullhunt": ProviderSpec(
        "fullhunt",
        "https://fullhunt.io/api/v1/domain/{domain}/subdomains",
        _extract_fullhunt,
        header="X-API-KEY",
    ),
    "zoomeye": ProviderSpec(
        "zoomeye",
        "https://api.zoomeye.org/domain/search?q=domain:{domain}&type=1",
        _extract_zoomeye,
        header="API-KEY",
    ),
    "certspotter": ProviderSpec(
        "certspotter",
        "https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
        _extract_certspotter,
        header="Authorization",
        header_prefix="Bearer ",
    ),
}


class ProviderTool(BaseTool):
    """A single API provider, presented as a normal recon tool."""

    def __init__(self, provider: str, key: str):
        self.provider = provider
        self.key = key
        self.name = provider
        self.spec = PROVIDERS[provider]

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        domain = normalize_host(domain) or domain

        url = self.spec.url.format(domain=urllib.parse.quote(domain), key=urllib.parse.quote(self.key, safe=""))
        headers = {"Accept": "application/json"}
        if self.spec.header and not self.spec.key_in_url:
            headers[self.spec.header] = f"{self.spec.header_prefix}{self.key}"

        command = f"{self.provider} subdomains {domain} (key {redact(self.key)})"

        try:
            from config.network import NetworkConfig

            timeout = min(int(getattr(NetworkConfig, "timeout", 30) or 30), 60)
        except Exception:
            timeout = 30

        try:
            response = http_client.get(url, headers=headers, timeout=timeout)
            runtime = round(time.time() - start, 2)
            if response.status >= 400:
                reason = {401: "invalid key", 403: "forbidden/quota", 429: "rate limited"}.get(
                    response.status, f"HTTP {response.status}"
                )
                return ToolResult(
                    tool=self.name,
                    success=False,
                    command=command,
                    runtime=runtime,
                    stderr=reason,
                )
            data = json.loads(response.text or "{}")
            hosts = self.spec.extract(data, domain)

            if output_file:
                self.merge_output(output_file, hosts)

            return ToolResult(
                tool=self.name,
                success=True,
                command=command,
                runtime=runtime,
                stdout="\n".join(hosts),
                output_file=str(output_file) if output_file else None,
                data=hosts,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                success=False,
                command=command,
                runtime=round(time.time() - start, 2),
                stderr=str(exc),
            )


def build_provider_tools(scope: str | None = None) -> list[ProviderTool]:
    """Instantiate tools for every enabled subdomain provider."""
    tools: list[ProviderTool] = []
    for provider in enabled_providers(scope, kind="subdomain"):
        if provider not in PROVIDERS:
            continue
        key = get_key(provider, scope)
        if key:
            tools.append(ProviderTool(provider, key))
    return tools
