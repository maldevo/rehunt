from pathlib import Path
from tools.base import BaseTool, ToolResult


class Waymore(BaseTool):
    name = "waymore"
    url_output = True

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("waymore")
        command = [
            binary,
            "-i",
            domain,
            "-mode",
            "U",
            "-wrlr",
            "0",
            "-urlr",
            "0",
            "-lr",
            "1",
            "-xcc",
            "-p",
            "3",
            "-t",
            "5",
        ]
        if output_file:
            command.extend(["-oU", str(output_file)])

        return self.execute(command, output_file=output_file, timeout=600)