import os
from pathlib import Path

from tools.base import BaseTool, ToolResult


class Naabu(BaseTool):
    name = "naabu"

    def run(self, hosts_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        binary = self.resolve_binary("naabu")
        # Defaults preserve the historical behaviour (top-1000, fastest rate).
        # Subdomain-expansion runs lower these to stay light on port scanning:
        #   REHUNT_NAABU_TOP_PORTS=100 REHUNT_NAABU_RATE=100
        top_ports = (os.getenv("REHUNT_NAABU_TOP_PORTS", "1000") or "1000").strip()
        command = [
            binary,
            "-silent",
            "-list",
            str(hosts_file),
            "-top-ports",
            top_ports,
            "-exclude-cdn",
            "-json",
        ]
        rate = (os.getenv("REHUNT_NAABU_RATE", "") or "").strip()
        if rate:
            try:
                if int(rate) > 0:
                    command.extend(["-rate", rate])
            except ValueError:
                pass
        concurrency = (os.getenv("REHUNT_NAABU_CONCURRENCY", "") or "").strip()
        if concurrency:
            try:
                if int(concurrency) > 0:
                    command.extend(["-c", concurrency])
            except ValueError:
                pass
        port_timeout = (os.getenv("REHUNT_NAABU_PORT_TIMEOUT", "") or "").strip()
        if port_timeout:
            try:
                if int(port_timeout) > 0:
                    command.extend(["-timeout", port_timeout])
            except ValueError:
                pass
        scan_type = (os.getenv("REHUNT_NAABU_SCAN_TYPE", "") or "").strip().lower()
        if scan_type in {"s", "syn"}:
            command.extend(["-s", "s"])
        elif scan_type in {"c", "connect"}:
            command.extend(["-s", "c"])
        if (os.getenv("REHUNT_NAABU_SKIP_DISCOVERY", "") or "").strip().lower() in {
            "1",
            "true",
            "yes",
        }:
            command.append("-Pn")
        if output_file:
            command.extend(["-o", str(output_file)])

        # Keep a single slow scope from holding the batch for up to 2h.
        try:
            timeout = int(os.getenv("REHUNT_NAABU_TIMEOUT", "1800") or 0)
        except ValueError:
            timeout = 1800
        return self.execute(command, output_file=output_file, timeout=timeout or 7200)