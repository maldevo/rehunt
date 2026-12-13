from __future__ import annotations

import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from tools.web.browser._fetch import fetch_page, load_hosts


class CookiesTool(BaseTool):
    name = "cookies"

    def run(self, input_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        hosts = load_hosts(input_file)
        cookies_found: set[str] = set()
        for host in hosts:
            resp = fetch_page(host, timeout=10.0)
            if not resp:
                continue
            for header, val in resp.headers.items():
                if header.lower() == "set-cookie":
                    cookie_name = val.split("=")[0].strip()
                    if cookie_name:
                        cookies_found.add(f"{host} -> {cookie_name}")

        sorted_data = sorted(cookies_found)
        out_str = None
        if output_file:
            merged_path = self.merge_output(output_file, sorted_data)
            out_str = str(merged_path) if merged_path else None

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"cookie extraction on {len(hosts)} targets",
            runtime=round(time.time() - start, 2),
            stdout="\n".join(sorted_data),
            output_file=out_str,
            data=sorted_data,
        )
