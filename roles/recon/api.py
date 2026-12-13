from pathlib import Path
from urllib.parse import urlsplit

from config.config import get_scope_cache_dir
from roles.recon.base import BaseReconRole

API_SEGMENTS = {"api", "rest", "swagger", "openapi", "v1", "v2", "v3", "config", "query"}
GRAPHQL_SEGMENTS = {"graphql", "gql"}


class APIDiscoveryRole(BaseReconRole):
    requires_network = False
    name = "API Discovery"
    cache_subdir = "api"
    memory_key = "api"
    store_collection = "endpoints"
    input_paths = [
        "history/urls.txt",
        "passive/urls.txt",
        "active/urls.txt",
        "browser/browser.txt",
        "store/assets.json",
    ]

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "endpoints.txt"
        graphql_file = out_dir / "graphql.txt"

        all_urls: set[str] = set()
        for section in ["history_urls", "passive_urls", "active_urls", "browser_urls"]:
            all_urls.update(memory.section("recon").get(section, []) or [])

        if not all_urls:
            for subdir in ["history", "passive", "active", "browser"]:
                directory = get_scope_cache_dir(scope, subdir)
                for filename in ("urls.txt", "browser.txt"):
                    p = directory / filename
                    if self.has_input(p):
                        try:
                            all_urls.update(p.read_text(errors="ignore").splitlines())
                        except Exception:
                            pass

        if not all_urls:
            try:
                from core.store import AssetStore

                all_urls.update(AssetStore(scope).values("urls"))
            except Exception:
                pass

        api_endpoints: set[str] = set()
        graphql_endpoints: set[str] = set()

        for url in all_urls:
            url_clean = str(url).strip()
            if not url_clean:
                continue
            is_api, is_graphql = self._classify(url_clean)
            if is_api:
                api_endpoints.add(url_clean)
            if is_graphql:
                graphql_endpoints.add(url_clean)

        sorted_api = sorted(api_endpoints)
        sorted_graphql = sorted(graphql_endpoints)

        before = set(self.normalise(self._read_existing_lines(output_file)))

        self.save_results(output_file, sorted_api)
        self.save_results(graphql_file, sorted_graphql)

        self.new_values = set(sorted_api) - before
        self.last_output = output_file
        for endpoint in sorted_graphql:
            self.extra_upserts.append(("endpoints", endpoint, {"graphql": True}))

        self.update_memory(memory, "recon", "api", sorted_api)
        self.update_memory(memory, "recon", "graphql", sorted_graphql)

        self.print_summary(len(sorted_api), output_file)
        return sorted_api

    @staticmethod
    def _classify(url: str) -> tuple[bool, bool]:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False, False

        path = (parts.path or "").lower()
        segments = [seg for seg in path.strip("/").split("/") if seg]
        segment_set = set(segments)

        is_graphql = bool(segment_set & GRAPHQL_SEGMENTS)
        if parts.query:
            query = parts.query.lower()
            if "query=" in query or "operationname=" in query:
                is_graphql = True

        is_api = (
            is_graphql
            or bool(segment_set & API_SEGMENTS)
            or path.endswith((".json", ".xml"))
            or "/api/" in path
        )
        return is_api, is_graphql
