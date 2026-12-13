from __future__ import annotations

import json
import time
from pathlib import Path

from config.config import logger
from core import http_client
from tools.base import BaseTool, ToolResult


class CRTSH(BaseTool):
    name = "crtsh"

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        clean_domain = domain.strip().lower().lstrip("*.")
        url = f"https://crt.sh/?q=%25.{clean_domain}&output=json"

        result = ToolResult(
            tool=self.name,
            success=False,
            command=url,
            runtime=0,
        )

        try:
            resp = http_client.get(url, headers={"Accept": "application/json"})
            if resp.status != 200:
                raise RuntimeError(f"crt.sh returned HTTP {resp.status}")
            data = json.loads(resp.text or "[]")
            if not isinstance(data, list):
                data = []

            subs: set[str] = set()
            suffix = f".{clean_domain}"
            for item in data:
                if not isinstance(item, dict):
                    continue
                name_val = str(item.get("name_value", "") or "")
                for host in name_val.splitlines():
                    host = host.strip().lower().rstrip(".")
                    if host.startswith("*."):
                        host = host[2:]
                    if host == clean_domain or host.endswith(suffix):
                        if host != clean_domain:
                            subs.add(host)

            sorted_subs = sorted(subs)

            if output_file:
                merged_path = self.merge_output(output_file, sorted_subs)
                result.output_file = str(merged_path) if merged_path else None

            result.success = True
            result.data = sorted_subs
            result.stdout = "\n".join(sorted_subs)

        except Exception as e:
            result.stderr = str(e)
            logger.error(f"[-] CRTSH failed for {domain}: {e}")

        result.runtime = round(time.time() - start, 2)
        return result
