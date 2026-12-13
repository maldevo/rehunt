from pathlib import Path
from tools.base import BaseTool, ToolResult
from core.identity import batch_identity


class GoSpider(BaseTool):
    name = "gospider"
    url_output = True

    def run(self, live_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("gospider")
        user_agent, headers = batch_identity(str(live_file))
        command = [
            binary,
            "-S",
            str(live_file),
            "-t",
            "3",
            "-c",
            "5",
            "-d",
            "3",
            "--user-agent",
            user_agent,
            "-k",
            "1",
        ]
        for header in headers:
            command.extend(["-H", header])
        if output_file:
            out_p = Path(output_file)
            if out_p.exists() and out_p.is_dir():
                import shutil
                shutil.rmtree(out_p, ignore_errors=True)

        result = self.execute(command, output_file=output_file, timeout=1800)
        if result.success and result.data:
            from core.urlfmt import clean_urls

            sorted_urls = clean_urls(result.data)
            result.data = sorted_urls
            if output_file and sorted_urls:
                self.merge_output(output_file, sorted_urls)
        return result