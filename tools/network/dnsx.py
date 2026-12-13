from pathlib import Path
from tools.base import BaseTool, ToolResult


class DNSX(BaseTool):
    name = "dnsx"

    def run(self, hosts_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("dnsx")
        command = [
            binary,
            "-silent",
            "-l",
            str(hosts_file),
            "-resp",
        ]
        if output_file:
            command.extend(["-o", str(output_file)])

        return self.execute(command, output_file=output_file, timeout=3600)

    def probe_hosts(self, hosts: list[str], work_dir: Path) -> list[str]:
        """Resolve an ad-hoc list of candidate hostnames (e.g., wildcard canaries)."""
        clean = [str(h).strip() for h in hosts if str(h).strip()]
        if not clean:
            return []
        in_file = work_dir / ".dnsx_probe_in.txt"
        out_file = work_dir / ".dnsx_probe_out.txt"
        in_file.write_text("\n".join(clean) + "\n", encoding="utf-8")
        try:
            res = self.run(in_file, output_file=out_file)
            return list(res.data or []) if res.success else []
        finally:
            for tmp in (in_file, out_file):
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    pass
