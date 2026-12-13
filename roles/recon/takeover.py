from pathlib import Path

from config.config import get_scope_cache_dir
from roles.recon.base import BaseReconRole
from tools.network.takeover import SubdomainTakeover


class TakeoverRole(BaseReconRole):
    name = "Subdomain Takeover"
    cache_subdir = "takeover"
    memory_key = "takeovers"
    store_collection = "takeovers"
    scope_filter_strict = False
    input_paths = ["assets/subdomains.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.tool = SubdomainTakeover()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "takeover.txt"
        json_file = out_dir / "takeover.json"

        assets_dir = get_scope_cache_dir(scope, "assets")
        input_file = assets_dir / "subdomains.txt"
        if not self.has_input(input_file):
            self.mark_skipped("no subdomains to test")
            self.print_summary(0, output_file)
            return []

        lines = [
            line.strip()
            for line in input_file.read_text(encoding="utf-8", errors="ignore").splitlines()
            if line.strip()
        ]
        limit = int(self.limit("takeover_hosts", 100))
        if len(lines) > limit:
            self.mark_status("partial", f"takeover check limited to {limit} of {len(lines)} hosts")
            lines = lines[:limit]

        limited_file = out_dir / "targets.txt"
        self.save_text(limited_file, lines)

        results = self.run_tools([self.tool], hosts_file=limited_file, output_file=json_file)

        findings: list[dict] = []
        for result in results:
            if result.success and isinstance(result.data, list):
                findings.extend(item for item in result.data if isinstance(item, dict))

        text_lines: list[str] = []
        vulnerable_hosts: list[str] = []
        for item in findings:
            host = str(item.get("host", "")).strip()
            if not host:
                continue
            state = "VULNERABLE" if item.get("vulnerable") else "claimed"
            marker = f" marker={item['marker']!r}" if item.get("marker") else ""
            text_lines.append(
                f"{state} :: {host} :: {item.get('cname', '?')} :: "
                f"{item.get('provider', '?')} :: HTTP {item.get('http_status', '?')}{marker}"
            )
            if item.get("vulnerable"):
                vulnerable_hosts.append(host)
                meta = {
                    "cname": item.get("cname", ""),
                    "provider": item.get("provider", ""),
                    "http_status": item.get("http_status"),
                    "marker": item.get("marker", ""),
                    "vulnerable": True,
                }
                self.store_metadata[host] = meta
                self.extra_upserts.append(("takeovers", host, meta))

        before = self.store_existing("takeovers")
        self.save_results(output_file, text_lines)
        self.new_values = set(vulnerable_hosts) - before
        self.last_output = output_file

        self.update_recon_memory(memory, text_lines)
        self.print_summary(len(vulnerable_hosts), output_file)
        return text_lines
