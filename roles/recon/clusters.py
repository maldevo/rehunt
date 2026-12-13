import json
import os
from pathlib import Path

from config.config import get_scope_cache_dir
from roles.recon.base import BaseReconRole
from tools.recon.favicon import FaviconHash


class HostClusteringRole(BaseReconRole):
    name = "Host Clustering"
    cache_subdir = "clusters"
    memory_key = "clusters"
    store_collection = "clusters"
    scope_filter_strict = False
    input_paths = ["live/live.txt", "store/assets.json"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.favicon = FaviconHash()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "clusters.txt"
        json_file = out_dir / "clusters.json"
        favicon_file = out_dir / "favicon.json"

        live_file = get_scope_cache_dir(scope, "live") / "live.txt"
        if not self.has_input(live_file):
            self.mark_skipped("no live hosts")
            self.print_summary(0, output_file)
            return []

        limit = int(self.limit("cluster_limit", 300))
        results = self.run_tools(
            [self.favicon],
            hosts_file=live_file,
            output_file=favicon_file,
            workers=self.workers,
            limit=limit,
        )

        favicon_records: list[dict] = []
        for result in results:
            if result.success and isinstance(result.data, list):
                favicon_records = [item for item in result.data if isinstance(item, dict)]
                break

        buckets: dict[str, dict] = {}

        def add(kind: str, key: str, host: str) -> None:
            key = str(key or "").strip()
            host = str(host or "").strip()
            if not key or not host:
                return
            bucket_key = f"{kind}:{key}"
            bucket = buckets.setdefault(bucket_key, {"key": bucket_key, "type": kind, "hosts": set()})
            bucket["hosts"].add(host)

        for item in favicon_records:
            if item.get("hash"):
                add("favicon", item["hash"], item.get("url", ""))

        # Server + page-title pairs from httpx metadata.
        try:
            from core.store import AssetStore

            store = AssetStore(scope)
            for record in store.records("urls"):
                host = str(record.get("value", ""))
                server = str(record.get("webserver", "") or "").strip()
                title = str(record.get("title", "") or "").strip()
                if server or title:
                    add("server-title", f"{server}|{title}", host)
            for record in store.records("asn"):
                hosts = record.get("hosts") or []
                asn = str(record.get("asn", "") or "").strip()
                if asn and len(hosts) >= 2:
                    for host in hosts:
                        add("asn", asn, host)
        except Exception:
            pass

        clusters = []
        for bucket in buckets.values():
            hosts = sorted(bucket["hosts"])
            if len(hosts) < 2:
                continue
            clusters.append({"key": bucket["key"], "type": bucket["type"], "hosts": hosts})

        clusters.sort(key=lambda item: (-len(item["hosts"]), item["key"]))

        lines = [
            f"{cluster['type']} :: {cluster['key'].split(':', 1)[1]} :: "
            f"{len(cluster['hosts'])} hosts :: {', '.join(cluster['hosts'])}"
            for cluster in clusters
        ]

        before = self.store_existing("clusters")
        self.save_results(output_file, lines)
        self.new_values = {cluster["key"] for cluster in clusters} - before
        self.last_output = output_file

        for cluster in clusters:
            meta = {
                "type": cluster["type"],
                "hosts": cluster["hosts"],
                "size": len(cluster["hosts"]),
            }
            self.store_metadata[cluster["key"]] = meta
            self.extra_upserts.append(("clusters", cluster["key"], meta))

        tmp = json_file.with_name(f".{json_file.name}.tmp")
        try:
            tmp.write_text(json.dumps(clusters, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, json_file)
        except Exception:
            pass

        self.update_recon_memory(memory, lines)
        self.print_summary(len(clusters), output_file)
        return lines
