from pathlib import Path
from tools.base import BaseTool, ToolResult


class WaybackUrls(BaseTool):
    name = "waybackurls"
    url_output = True

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("waybackurls")
        command = [binary, domain]

        return self.execute(command, output_file=output_file, timeout=3600)