from __future__ import annotations

import json
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from config.config import logger
from core import http_client
from tools.base import BaseTool, ToolResult

_COLLINFO_URL = "https://index.commoncrawl.org/collinfo.json"
_FALLBACK_INDEXES = (
    "https://index.commoncrawl.org/CC-MAIN-2026-04-index",
    "https://index.commoncrawl.org/CC-MAIN-2025-51-index",
)


def _in_domain(url: str, domain: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return bool(host) and (host == domain or host.endswith("." + domain))


def _resolve_cdx_endpoints() -> list[str]:
    """Fetch the newest Common Crawl CDX endpoints, with static fallback."""
    try:
        resp = http_client.get(_COLLINFO_URL, headers={"Accept": "application/json"}, timeout=15)
        if resp.status == 200 and resp.body:
            data = json.loads(resp.text or "[]")
            if isinstance(data, list):
                endpoints = [
                    str(item.get("cdx-api") or "").strip()
                    for item in data
                    if isinstance(item, dict) and item.get("cdx-api")
                ]
                if endpoints:
                    return endpoints[:2]
    except Exception as exc:
        logger.debug(f"[-] CommonCrawl collinfo lookup failed ({exc}); using fallback index")
    return list(_FALLBACK_INDEXES)


def _extract_urls(raw_text: str, domain: str) -> set[str]:
    urls: set[str] = set()
    for line in (raw_text or "").splitlines():
        text = line.strip()
        if not text:
            continue
        candidate = ""
        if text.startswith("{"):
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    candidate = str(obj.get("url") or "").strip()
            except Exception:
                candidate = ""
        elif text.startswith(("http://", "https://")):
            candidate = text.split()[0].strip()
        if candidate and candidate.startswith(("http://", "https://")) and _in_domain(candidate, domain):
            urls.add(candidate)
    return urls


class CommonCrawl(BaseTool):
    name = "commoncrawl"
    url_output = True

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        clean_domain = domain.strip().lower().lstrip("*.")
        endpoints = _resolve_cdx_endpoints()
        urls: set[str] = set()
        used_endpoint = endpoints[0]
        last_error = ""

        pattern = quote(f"*.{clean_domain}/*", safe="")
        for cdx_api in endpoints:
            query_url = f"{cdx_api}?url={pattern}&fl=url&output=text"
            used_endpoint = query_url
            try:
                resp = http_client.get(query_url, timeout=45)
                if resp.status == 200 and resp.body:
                    urls |= _extract_urls(resp.text, clean_domain)
                    if urls:
                        break
                elif resp.status == 404:
                    # Unknown or retired index id; try the next endpoint.
                    continue
                elif resp.status >= 400:
                    last_error = f"HTTP {resp.status}"
            except Exception as exc:
                last_error = str(exc)
                continue

        sorted_urls = sorted(urls)
        out_str = None
        if output_file:
            merged_path = self.merge_output(output_file, sorted_urls)
            out_str = str(merged_path) if merged_path else None

        return ToolResult(
            tool=self.name,
            success=not last_error or bool(sorted_urls),
            command=used_endpoint,
            runtime=round(time.time() - start, 2),
            stdout="\n".join(sorted_urls),
            stderr=last_error if not sorted_urls else "",
            output_file=out_str,
            data=sorted_urls,
        )
