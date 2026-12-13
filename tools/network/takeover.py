"""
tools/network/takeover.py
─────────────────────────
Subdomain takeover detection based on CNAME fingerprints plus provider-specific
HTTP unclaimed-resource signatures.

Requires BOTH a known dangling-prone CNAME provider AND a provider-specific
unclaimed-resource response signature; never treats generic HTTP 404/410 or
generic "does not exist" text as proof of takeover.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from config.config import logger
from core import http_client
from core.textfmt import normalize_dns_line
from tools.base import BaseTool, ToolResult, _atomic_write_lines

CNAME_FINGERPRINTS = {
    "s3.amazonaws.com": "AWS S3",
    "s3-website": "AWS S3 website",
    "cloudfront.net": "AWS CloudFront",
    "elasticbeanstalk.com": "AWS Elastic Beanstalk",
    "azurewebsites.net": "Azure App Service",
    "cloudapp.azure.com": "Azure Cloud App",
    "trafficmanager.net": "Azure Traffic Manager",
    "github.io": "GitHub Pages",
    "herokuapp.com": "Heroku",
    "herokudns.com": "Heroku",
    "pantheonsite.io": "Pantheon",
    "fastly.net": "Fastly",
    "unbouncepages.com": "Unbounce",
    "wordpress.com": "WordPress",
    "myshopify.com": "Shopify",
    "readme.io": "Readme",
    "surge.sh": "Surge",
    "bitbucket.io": "Bitbucket",
    "statuspage.io": "Statuspage",
    "ngrok.io": "ngrok",
    "webflow.io": "Webflow",
    "netlify.app": "Netlify",
    "vercel.app": "Vercel",
}

PROVIDER_SIGNATURES: dict[str, tuple[str, ...]] = {
    "AWS S3": ("nosuchbucket", "the specified bucket does not exist"),
    "AWS S3 website": ("nosuchbucket", "the specified bucket does not exist"),
    "GitHub Pages": (
        "there isn't a github pages site here.",
        "for root urls (like http://example.com/) you must provide an index.html file",
    ),
    "Heroku": ("no such app", "there is no app here", "no-such-app.html"),
    "Azure App Service": ("error 404 - web app not found", "404 web site not found"),
    "Azure Cloud App": ("404 web site not found",),
    "Azure Traffic Manager": ("404 web site not found",),
    "Fastly": ("fastly error: unknown domain",),
    "Shopify": (
        "sorry, this shop is currently unavailable",
        "only one step left! to finish setting up your new web address",
    ),
    "Pantheon": (
        "404 error unknown site!",
        "the gods are wise, but do not know of the site which you seek.",
    ),
    "Surge": ("project not found",),
    "Bitbucket": ("repository not found",),
    "Netlify": ("not found - request id:",),
    "Readme": ("project doesnt exist... yet!",),
    "WordPress": ("do you want to register",),
    "Webflow": ("the page you are looking for doesn't exist or has been moved",),
    "Statuspage": ("hosted status pages for your company", "better luck next time"),
    "Unbounce": ("the requested url was not found on this server",),
}

CNAME_RE = re.compile(
    r"^\S+\s+(?:\[CNAME\]\s+\[(?P<legacy>[^\]]+)\]|CNAME\s+(?P<plain>\S+))",
    re.IGNORECASE,
)


def match_provider_signature(provider: str, body_lower: str) -> str:
    """Return matching provider-specific unclaimed marker, or '' if none matches."""
    if not body_lower:
        return ""
    for marker in PROVIDER_SIGNATURES.get(provider, ()):
        if marker in body_lower:
            return marker
    return ""


class SubdomainTakeover(BaseTool):
    name = "takeover"

    def run(self, hosts_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        hosts_path = Path(hosts_file)
        result = ToolResult(
            tool=self.name,
            success=False,
            command=f"takeover scan {hosts_path}",
            runtime=0,
        )

        if not hosts_path.exists():
            result.stderr = f"input not found: {hosts_path}"
            return result

        binary = self.resolve_binary("dnsx")
        cname_file = hosts_path.with_suffix(".cname.txt")
        command = [
            binary,
            "-silent",
            "-l", str(hosts_path),
            "-cname",
            "-resp",
            "-o", str(cname_file),
        ]

        try:
            self.execute(command, timeout=1800)
        except Exception as exc:
            logger.debug(f"[-] dnsx CNAME lookup failed: {exc}")

        findings: list[dict] = []
        try:
            lines = cname_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            lines = []

        normalized = [normalize_dns_line(line) for line in lines]
        normalized = [line for line in normalized if line]
        if normalized and normalized != lines:
            try:
                _atomic_write_lines(cname_file, normalized)
            except Exception as exc:
                logger.debug(f"[-] Could not normalise {cname_file}: {exc}")
        lines = normalized

        for line in lines:
            match = CNAME_RE.search(line)
            if not match:
                continue
            host = line.split()[0].strip()
            target = (match.group("legacy") or match.group("plain") or "").strip().lower().rstrip(".")

            provider = None
            for suffix, name in CNAME_FINGERPRINTS.items():
                if target == suffix or target.endswith("." + suffix):
                    provider = name
                    break
            if not provider:
                continue

            status, body = self._probe(host)
            marker = match_provider_signature(provider, body)
            vulnerable = bool(marker)

            findings.append(
                {
                    "host": host,
                    "cname": target,
                    "provider": provider,
                    "http_status": status,
                    "marker": marker,
                    "vulnerable": vulnerable,
                }
            )

        result.success = True
        result.runtime = round(time.time() - start, 2)
        result.data = findings
        result.stdout = "\n".join(
            f"{item['host']} -> {item['cname']} ({item['provider']}) "
            f"{'VULNERABLE' if item['vulnerable'] else 'claimed'}"
            for item in findings
        )
        if output_file:
            path = Path(output_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(findings, indent=2), encoding="utf-8")
            result.output_file = str(path)
        return result

    @staticmethod
    def _probe(host: str) -> tuple[int, str]:
        for scheme in ("https", "http"):
            try:
                resp = http_client.get(
                    f"{scheme}://{host}/",
                    timeout=10,
                    allow_redirects=True,
                )
                return int(resp.status or 0), resp.body[:65536].decode("utf-8", errors="ignore").lower()
            except Exception:
                continue
        return 0, ""
