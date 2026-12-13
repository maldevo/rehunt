"""
tools/recon/favicon.py
──────────────────────
Fetch ``/favicon.ico`` for a list of live URLs and hash the response body.

Identical favicon hashes are a reliable signal that multiple hosts belong to
the same application / deployment, which is what the host-clustering stage
uses them for.  A plain SHA-256 is used so no third-party dependency is needed.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urlsplit

from config.config import logger
from core import http_client
from core.normalize import normalize_url
from tools.base import BaseTool, ToolResult


def _favicon_url(url: str) -> str | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if not parts.scheme or not parts.netloc:
        return None
    return f"{parts.scheme}://{parts.netloc}/favicon.ico"


def _probe(url: str, timeout: int = 10) -> dict | None:
    favicon = _favicon_url(url)
    if not favicon:
        return None

    try:
        resp = http_client.get(favicon, timeout=timeout)
    except Exception as exc:
        logger.debug(f"[-] Favicon fetch failed for {favicon}: {exc}")
        return None

    status = int(resp.status or 0)
    if status >= 400 or not resp.body:
        return {"url": url, "favicon": favicon, "status": status, "hash": "", "size": 0}

    body = resp.body[:2_000_000]

    return {
        "url": url,
        "favicon": favicon,
        "status": status,
        "hash": hashlib.sha256(body).hexdigest(),
        "size": len(body),
    }


class FaviconHash(BaseTool):
    name = "favicon"

    def run(
        self,
        hosts_file: Path | str,
        output_file: Path | str | None = None,
        workers: int = 8,
        limit: int = 500,
    ) -> ToolResult:
        start = time.time()
        path = Path(hosts_file)
        result = ToolResult(
            tool=self.name,
            success=False,
            command=f"favicon hash {path}",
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

        urls = []
        for line in lines:
            value = normalize_url(line.split()[0]) or line.split()[0]
            if value and value not in urls:
                urls.append(value)
        urls = urls[: max(1, int(limit))]

        records: list[dict] = []
        if urls:
            with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 16))) as pool:
                for item in pool.map(_probe, urls):
                    if item:
                        records.append(item)

        result.success = True
        result.runtime = round(time.time() - start, 2)
        result.data = records
        result.stdout = "\n".join(
            f"{item.get('hash', '')} {item.get('url', '')}" for item in records if item.get("hash")
        )

        if output_file:
            out = Path(output_file)
            out.parent.mkdir(parents=True, exist_ok=True)
            tmp = out.with_name(f".{out.name}.tmp")
            tmp.write_text(json.dumps(records, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, out)
            result.output_file = str(out)

        return result
