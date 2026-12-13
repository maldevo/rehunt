from pathlib import Path
from tools.base import BaseTool, ToolResult


class Subfinder(BaseTool):
    name = "subfinder"

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("subfinder")
        command = [binary, "-silent", "-all", "-d", domain]
        if output_file:
            command.extend(["-o", str(output_file)])

        return self.execute(command, output_file=output_file)