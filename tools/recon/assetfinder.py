from pathlib import Path
from tools.base import BaseTool, ToolResult


class Assetfinder(BaseTool):
    name = "assetfinder"

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("assetfinder")
        # Do not use shell redirection '>'
        command = [binary, "--subs-only", domain]

        # BaseTool.execute will capture stdout and save to output_file if provided
        return self.execute(command, output_file=output_file)