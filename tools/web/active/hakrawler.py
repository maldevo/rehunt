from pathlib import Path
from tools.base import BaseTool, ToolResult
from config.config import logger
from core.identity import batch_identity


class Hakrawler(BaseTool):
    name = "hakrawler"
    url_output = True

    def run(self, live_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("hakrawler")
        _user_agent, headers = batch_identity(str(live_file))
        command = [
            binary,
            "-d",
            "4",
            "-subs",
            "-u",
        ]
        if headers:
            command.extend(["-h", ";;".join(headers)])

        live_path = Path(live_file)
        stdin_data = ""
        if live_path.exists():
            try:
                stdin_data = live_path.read_text(encoding="utf-8", errors="ignore")
            except Exception as e:
                logger.error(f"[-] Error reading live_file {live_path} for Hakrawler: {e}")

        # Pass stdin_data directly to subprocess without shell pipe 'cat ... |' or '>'
        return self.execute(command, output_file=output_file, timeout=3600, stdin_data=stdin_data)