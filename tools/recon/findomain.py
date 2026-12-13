from pathlib import Path
from tools.base import BaseTool, ToolResult


class Findomain(BaseTool):
    name = "findomain"

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("findomain")
        command = [binary, "-t", domain, "-q"]
        if output_file:
            command.extend(["-u", str(output_file)])

        return self.execute(command, output_file=output_file)