from pathlib import Path
from tools.base import BaseTool, ToolResult


class Gau(BaseTool):
    name = "gau"
    url_output = True

    def run(self, domain: str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("gau")
        command = [binary, "--subs", domain]
        try:
            from config.network import NetworkConfig

            # gau ignores HTTP_PROXY; it must be told explicitly or the
            # archive APIs are queried from the operator's real address.
            command.extend(NetworkConfig.get_gau_args())
            # gau's default per-request timeout is 45 s, which a slow proxy
            # multiplies across providers and pages.  Bound it to the run's
            # network timeout and retry once.
            command.extend(
                ["--timeout", str(max(5, min(120, int(NetworkConfig.timeout))))]
            )
            command.extend(["--retries", "1"])
        except Exception:
            pass
        if output_file:
            command.extend(["--o", str(output_file)])

        return self.execute(command, output_file=output_file, timeout=3600)
