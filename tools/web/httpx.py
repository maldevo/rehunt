from pathlib import Path

from config.config import resolve_httpx_binary
from core.identity import batch_identity
from tools.base import BaseTool, ToolResult


class Httpx(BaseTool):
    name = "httpx"

    def run(self, hosts_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        binary = resolve_httpx_binary()
        user_agent, headers = batch_identity(str(hosts_file))
        command = [
            binary,
            "-silent",
            "-l",
            str(hosts_file),
            "-follow-redirects",
            "-title",
            "-tech-detect",
            "-status-code",
            "-content-length",
            "-web-server",
            "-json",
            "-timeout",
            "10",
            "-retries",
            "2",
            "-random-agent=false",
            "-H",
            f"User-Agent: {user_agent}",
        ]
        for header in headers:
            command.extend(["-H", header])
        if output_file:
            command.extend(["-o", str(output_file)])

        try:
            from config.network import NetworkConfig

            command.extend(NetworkConfig.get_httpx_args())
        except Exception:
            pass

        return self.execute(command, output_file=output_file, timeout=3600)
