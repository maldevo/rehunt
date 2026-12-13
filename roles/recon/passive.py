from pathlib import Path

from config.config import env_get, get_scope_cache_dir
from roles.recon.base import BaseReconRole
from tools.web.passive.alienvault import AlienVault
from tools.web.passive.commoncrawl import CommonCrawl
from tools.web.passive.github import GithubSearch


class PassiveRole(BaseReconRole):
    name = "Passive URL Discovery"
    cache_subdir = "passive"
    memory_key = "passive_urls"
    store_collection = "urls"
    input_paths = []

    def __init__(self):
        super().__init__()
        self.tools = [
            AlienVault(),
            GithubSearch(),
            CommonCrawl(),
        ]

    def _selected_tools(self, scope: str) -> list:
        all_passive = (env_get("ALL_PASSIVE", "0") or "0").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        profile_name = str(self.profile.get("name", "")).lower()
        if all_passive or profile_name == "deep":
            return list(self.tools)

        # Skip redundant AlienVault OTX query when gau already collected history in this scope.
        gau_ran = (get_scope_cache_dir(scope, "history") / "gau.txt").is_file()
        if gau_ran and [getattr(t, "name", "") for t in self.tools] == [
            "alienvault",
            "github",
            "commoncrawl",
        ]:
            return [t for t in self.tools if getattr(t, "name", "") != "alienvault"]
        return list(self.tools)

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "urls.txt"

        tools = self._selected_tools(scope)
        output_files = {tool.name: out_dir / f"{tool.name}.txt" for tool in tools}
        results = self.run_tools(tools, domain=scope, output_files=output_files)

        merged = self.merge_results(results)
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
