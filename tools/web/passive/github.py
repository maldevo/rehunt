import re
from pathlib import Path
from tools.base import BaseTool, ToolResult
from config.config import logger


class GithubSearch(BaseTool):
    name = "github"
    url_output = True

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("gh")
        command = [binary, "search", "code", domain, "--limit", "1000"]

        result = self.execute(command, timeout=300)
        urls = set()

        if result.success and result.stdout:
            # Parse URLs cleanly in Python instead of using shell grep & sort
            found = re.findall(r"https?://[^\s\"'<>]+", result.stdout)
            for url in found:
                urls.add(url.strip())

        sorted_urls = sorted(urls)
        result.data = sorted_urls

        if output_file:
            merged_path = self.merge_output(output_file, sorted_urls)
            result.output_file = str(merged_path) if merged_path else None

        return result