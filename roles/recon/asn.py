from pathlib import Path

from config.config import get_scope_cache_dir
from roles.recon.base import BaseReconRole
from tools.network.asn import ASNLookup


class ASNRole(BaseReconRole):
    name = "ASN Discovery"
    cache_subdir = "asn"
    memory_key = "asn"
    store_collection = "asn"
    scope_filter_strict = False
    input_paths = ["dns/dnsx.txt", "dns/resolved.txt", "assets/subdomains.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.lookup = ASNLookup()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "asn.txt"
        json_file = out_dir / "asn.json"

        input_file = get_scope_cache_dir(scope, "dns") / "dnsx.txt"
        if not self.has_input(input_file):
            input_file = get_scope_cache_dir(scope, "dns") / "resolved.txt"
        if not self.has_input(input_file):
            input_file = get_scope_cache_dir(scope, "assets") / "subdomains.txt"
        if not self.has_input(input_file):
            self.mark_skipped("no resolved hosts")
            self.print_summary(0, output_file)
            return []

        results = self.run_tools(
            [self.lookup],
            hosts_file=input_file,
            output_file=json_file,
            workers=self.workers,
        )

        payload = self.load_json(json_file, default={}) or {}
        hosts_map = payload.get("hosts", {}) if isinstance(payload, dict) else {}
        records = payload.get("ips", []) if isinstance(payload, dict) else []
        if not records:
            for result in results:
                if result.success and isinstance(result.data, list):
                    records = result.data
                    break

        lines: list[str] = []
        ip_values: list[str] = []
        for record in records:
            if not isinstance(record, dict):
                continue
            ip = str(record.get("ip", "")).strip()
            if not ip:
                continue
            ip_values.append(ip)

            attached = sorted(
                host for host, ips in hosts_map.items() if ip in (ips or [])
            )
            asn = str(record.get("asn", "")).strip()
            org = str(record.get("org", "")).strip()
            country = str(record.get("country", "")).strip()
            label = " ".join(part for part in (asn, org) if part) or "unattributed"
            if country:
                label = f"{label} · {country}"
            host_text = f" ({', '.join(attached)})" if attached else ""
            lines.append(f"{label} -> {ip}{host_text}")

            meta = {
                "asn": asn,
                "org": org,
                "country": country,
                "lookup_source": record.get("source", ""),
                "hosts": attached,
            }
            self.store_metadata[ip] = meta
            self.extra_upserts.append(("asn", ip, meta))

        before = self.store_existing("asn")
        self.save_results(output_file, lines)
        self.new_values = set(ip_values) - before
        self.last_output = output_file

        self.update_recon_memory(memory, lines)
        self.print_summary(len(lines), output_file)
        return lines
