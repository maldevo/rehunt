from __future__ import annotations

import re
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from tools.web.browser._fetch import fetch_page, load_hosts


class FormsTool(BaseTool):
    name = "forms"

    def run(self, input_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        hosts = load_hosts(input_file)
        forms_found: set[str] = set()
        for host in hosts:
            resp = fetch_page(host, timeout=10.0)
            if not resp or not resp.body:
                continue
            matches = re.findall(
                r'<form[^>]+action=["\']([^"\']+)["\']',
                resp.text,
                re.IGNORECASE,
            )
            for m in matches:
                forms_found.add(f"{host} -> action={m}")

        sorted_data = sorted(forms_found)
        out_str = None
        if output_file:
            merged_path = self.merge_output(output_file, sorted_data)
            out_str = str(merged_path) if merged_path else None

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"form extraction on {len(hosts)} targets",
            runtime=round(time.time() - start, 2),
            stdout="\n".join(sorted_data),
            output_file=out_str,
            data=sorted_data,
        )
