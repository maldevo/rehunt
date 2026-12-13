from pathlib import Path
from tools.base import BaseTool, ToolResult


class GoWitness(BaseTool):
    name = "gowitness"

    def run(self, input_file: Path | str, output_dir: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("gowitness")
        target_dir = Path(output_dir) if output_dir else Path("screenshots")
        target_dir.mkdir(parents=True, exist_ok=True)

        command = [
            binary,
            "scan",
            "file",
            "-f",
            str(input_file),
            "--screenshot-path",
            str(target_dir),
            "--screenshot-format",
            "png",
            "--no-http",
            "--write-none",
        ]

        return self.execute(command, timeout=3600)