import shutil
from pathlib import Path

from config.config import env_get
from roles.recon.base import BaseReconRole
from tools.web.passive.gau import Gau
from tools.web.passive.waybackurls import WaybackUrls
from tools.web.passive.waymore import Waymore


class HistoryRole(BaseReconRole):
    name = "Historical URL Collection"
    cache_subdir = "history"
    memory_key = "history_urls"
    store_collection = "urls"
    input_paths = []

    def __init__(self):
        super().__init__()
        # gau already aggregates Wayback, CommonCrawl, OTX, and URLScan;
        # fall back to waybackurls only when gau is absent unless opted in.
        self.tools = [Gau()] if shutil.which("gau") else [WaybackUrls()]
        self._explicit_tools = False

    def _selected_tools(self) -> list:
        all_history = (env_get("ALL_HISTORY", "0") or "0").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        profile_name = str(self.profile.get("name", "")).lower()
        # Preserve caller/test overrides of self.tools
        default_names = {"gau", "waybackurls"}
        current_names = {getattr(t, "name", "") for t in self.tools}
        if not current_names.issubset(default_names):
            return list(self.tools)

        tools = list(self.tools)
        if all_history:
            names = {getattr(t, "name", "") for t in tools}
            if "gau" not in names:
                tools.append(Gau())
            if "waybackurls" not in names:
                tools.append(WaybackUrls())
            tools.append(Waymore())
        elif profile_name == "deep" and shutil.which("waymore"):
            tools.append(Waymore())
        return tools

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "urls.txt"

        tools = self._selected_tools()
        output_files = {tool.name: out_dir / f"{tool.name}.txt" for tool in tools}
        results = self.run_tools(tools, domain=scope, output_files=output_files)

        merged = self.merge_results(results)
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
