import json
from pathlib import Path
from tools.base import BaseTool, ToolResult
from config.config import logger


class AlienVault(BaseTool):
    name = "alienvault"
    url_output = True

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("curl")
        url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/url_list?limit=10000"
        command = [binary, "-s", "--compressed", url]

        result = self.execute(command, timeout=120)
        urls = set()

        if result.success and result.stdout:
            # Parse JSON cleanly in Python instead of using shell jq & sort
            try:
                data = json.loads(result.stdout)
                for item in data.get("url_list", []):
                    u = item.get("url")
                    if u and isinstance(u, str):
                        urls.add(u.strip())
            except Exception as e:
                logger.error(f"[-] Error parsing AlienVault JSON for {domain}: {e}")

        sorted_urls = sorted(urls)
        result.data = sorted_urls

        if output_file:
            merged_path = self.merge_output(output_file, sorted_urls)
            result.output_file = str(merged_path) if merged_path else None

        return result