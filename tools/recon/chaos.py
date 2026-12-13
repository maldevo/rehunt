from pathlib import Path
from tools.base import BaseTool, ToolResult


class Chaos(BaseTool):
    name = "chaos"

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("chaos")
        command = [binary, "-d", domain, "-silent"]
        if output_file:
            command.extend(["-o", str(output_file)])

        return self.execute(command, output_file=output_file)