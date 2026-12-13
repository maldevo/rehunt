from __future__ import annotations

import time
from pathlib import Path

from config.config import logger
from core import http_client
from tools.base import BaseTool, ToolResult


class Robots(BaseTool):
    name = "robots"
    url_output = True

    def run(self, live_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        live_path = Path(live_file)
        hosts: list[str] = []
        if live_path.exists():
            try:
                hosts = [line.strip() for line in live_path.read_text(errors="ignore").splitlines() if line.strip()]
            except Exception as e:
                logger.error(f"[-] Error reading live_file {live_path} for Robots: {e}")

        found_urls: set[str] = set()
        for host in hosts:
            base = host.rstrip("/")
            if not base.startswith(("http://", "https://")):
                base = f"https://{base}"
            url = f"{base}/robots.txt"

            try:
                resp = http_client.get(url, timeout=10)
            except Exception:
                continue

            if resp.status == 200 and resp.body:
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.lower().startswith(("allow:", "disallow:")):
                        parts = line.split(":", 1)
                        if len(parts) > 1:
                            p = parts[1].strip()
                            if p and p != "/":
                                found_urls.add(f"{base}{p if p.startswith('/') else '/' + p}")
                    elif line.lower().startswith("sitemap:"):
                        parts = line.split(":", 1)
                        if len(parts) > 1:
                            sm = parts[1].strip()
                            if sm.startswith(("http://", "https://")):
                                found_urls.add(sm)

        sorted_urls = sorted(found_urls)
        out_str = None
        if output_file:
            merged_path = self.merge_output(output_file, sorted_urls)
            out_str = str(merged_path) if merged_path else None

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"robots.txt fetch on {len(hosts)} hosts",
            runtime=round(time.time() - start, 2),
            stdout="\n".join(sorted_urls),
            output_file=out_str,
            data=sorted_urls,
        )
