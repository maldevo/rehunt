from pathlib import Path
from tools.base import BaseTool, ToolResult
from core.identity import batch_identity


class Katana(BaseTool):
    name = "katana"
    url_output = True

    def run(self, live_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("katana")
        _user_agent, headers = batch_identity(str(live_file))
        command = [
            binary,
            "-list",
            str(live_file),
            "-silent",
            "-depth",
            "3",
            "-tlsi",
            "-timeout",
            "15",
        ]
        for header in headers:
            command.extend(["-H", header])
        if output_file:
            command.extend(["-o", str(output_file)])

        return self.execute(command, output_file=output_file, timeout=7200)