import shutil
from pathlib import Path

from config.config import env_get, get_scope_cache_dir
from core.urlfmt import clean_urls
from roles.recon.base import BaseReconRole
from tools.web.active.gospider import GoSpider
from tools.web.active.hakrawler import Hakrawler
from tools.web.active.katana import Katana
from tools.web.active.robots import Robots
from tools.web.active.sitemap import Sitemap


class ActiveRole(BaseReconRole):
    name = "Active Crawling"
    cache_subdir = "active"
    memory_key = "active_urls"
    store_collection = "urls"
    input_paths = ["live/live.txt"]

    def __init__(self):
        super().__init__()
        self.tools = [
            Robots(),
            Sitemap(),
            Katana(),
            Hakrawler(),
            GoSpider(),
        ]

    def _selected_tools(self) -> list:
        all_crawlers = (env_get("ALL_CRAWLERS", "0") or "0").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        profile_name = str(self.profile.get("name", "")).lower()
        default_order = ["robots", "sitemap", "katana", "hakrawler", "gospider"]
        if [getattr(t, "name", "") for t in self.tools] != default_order:
            return list(self.tools)
        if all_crawlers or profile_name == "deep":
            return list(self.tools)

        # Katana covers active crawling; avoid triple-crawling every live host by default.
        selected = [t for t in self.tools if getattr(t, "name", "") in {"robots", "sitemap"}]
        if shutil.which("katana"):
            selected.extend(t for t in self.tools if getattr(t, "name", "") == "katana")
        else:
            selected.extend(
                t for t in self.tools if getattr(t, "name", "") in {"hakrawler", "gospider"}
            )
        return selected

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "urls.txt"

        live_dir = get_scope_cache_dir(scope, "live")
        input_file = live_dir / "live.txt"

        if not self.has_input(input_file):
            mem_live = memory.section("recon").get("live_hosts", [])
            if mem_live:
                input_file = out_dir / "temp_live.txt"
                self.save_text(input_file, mem_live)
            else:
                self.mark_skipped("no live hosts")
                self.print_summary(0, output_file)
                return []

        tools = self._selected_tools()
        output_files = {tool.name: out_dir / f"{tool.name}.txt" for tool in tools}
        results = self.run_tools(tools, live_file=input_file, output_files=output_files)

        for tool, result in zip(tools, results):
            path = output_files.get(tool.name)
            if path is None:
                continue
            cleaned = clean_urls(result.data or [])
            existing = clean_urls(self._read_existing_lines(path))
            merged_tool = sorted(set(existing) | set(cleaned))
            if merged_tool:
                self.save_text(path, merged_tool)

        merged = clean_urls(self.merge_results(results))
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
