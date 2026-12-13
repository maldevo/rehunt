import json
from pathlib import Path
from urllib.parse import urlsplit

from config.config import get_scope_cache_dir
from roles.recon.base import BaseReconRole


class TechnologyRole(BaseReconRole):
    requires_network = False
    name = "Technology Inventory"
    cache_subdir = "tech"
    memory_key = "technologies"
    store_collection = "technologies"
    scope_filter_strict = False
    input_paths = ["store/assets.json", "live/httpx.json"]
    resume_skip = True

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "technologies.txt"
        json_file = out_dir / "technologies.json"

        host_tech: dict[str, list[str]] = {}

        # Primary source: the asset store (httpx metadata written by Live Hosts).
        from core.store import AssetStore

        try:
            store = AssetStore(scope)
            for record in store.records("urls"):
                techs = record.get("tech") or record.get("technologies") or []
                if isinstance(techs, str):
                    techs = [techs]
                if not techs:
                    continue
                value = str(record.get("value", ""))
                if value:
                    host_tech[value] = sorted({str(t) for t in techs if str(t)})
            for record in store.records("technologies"):
                tech = str(record.get("value", "")).strip()
                hosts = record.get("hosts") or []
                for host in hosts:
                    host_tech.setdefault(str(host), [])
                    if tech and tech not in host_tech[str(host)]:
                        host_tech[str(host)].append(tech)
        except Exception:
            pass

        # Fallback: raw httpx JSON lines.
        if not host_tech:
            httpx_file = get_scope_cache_dir(scope, "live") / "httpx.json"
            if self.has_input(httpx_file):
                try:
                    for line in httpx_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = line.strip()
                        if not line.startswith("{"):
                            continue
                        item = json.loads(line)
                        techs = item.get("tech") or []
                        url = item.get("url") or item.get("input") or ""
                        if url and techs:
                            host_tech[str(url)] = sorted({str(t) for t in techs if str(t)})
                except Exception:
                    pass

        if not host_tech:
            self.mark_skipped("no technology data collected by live host detection")
            self.print_summary(0, output_file)
            return []

        tech_hosts: dict[str, list[str]] = {}
        for host, techs in host_tech.items():
            for tech in techs:
                tech_hosts.setdefault(tech, []).append(host)

        lines: list[str] = []
        for tech in sorted(tech_hosts, key=str.lower):
            hosts = sorted(set(tech_hosts[tech]))
            lines.append(f"{tech} ({len(hosts)} host{'s' if len(hosts) != 1 else ''}): {', '.join(hosts)}")

        before = self.store_existing("technologies")
        self.save_results(output_file, lines)
        self.new_values = set(tech_hosts) - before
        self.last_output = output_file

        for tech, hosts in tech_hosts.items():
            meta = {"hosts": sorted(set(hosts))}
            self.store_metadata[tech] = meta
            self.extra_upserts.append(("technologies", tech, meta))

        payload = {
            name: sorted(set(tech_hosts[name])) for name in sorted(tech_hosts, key=str.lower)
        }
        tmp = json_file.with_name(f".{json_file.name}.tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
            import os

            os.replace(tmp, json_file)
        except Exception:
            pass

        self.update_recon_memory(memory, lines)
        self.print_summary(len(tech_hosts), output_file)
        return lines
