from pathlib import Path

from roles.recon.base import BaseReconRole
from tools.web.browser._fetch import begin_page_cache, end_page_cache
from tools.web.browser.cookies import CookiesTool
from tools.web.browser.forms import FormsTool
from tools.web.browser.graphql import GraphQLTool
from tools.web.browser.network import NetworkTool
from tools.web.browser.playwright import PlaywrightTool
from tools.web.browser.storage import StorageTool
from tools.web.browser.websocket import WebsocketTool
from config.config import get_scope_cache_dir


class BrowserRole(BaseReconRole):
    name = "Browser Runtime"
    cache_subdir = "browser"
    memory_key = "browser_urls"
    store_collection = "urls"
    input_paths = ["live/live.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.tools = [
            PlaywrightTool(),
            NetworkTool(),
            FormsTool(),
            CookiesTool(),
            StorageTool(),
            GraphQLTool(),
            WebsocketTool(),
        ]

    def fingerprint_extra(self, scope: str) -> str:
        # v2: Playwright now lets Chromium generate per-request Accept and
        # Sec-Fetch-* headers (static ones blocked images/scripts and broke
        # DOM-XSS execution).  Invalidate cached Browser Runtime output once.
        return "v2"

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "browser.txt"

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

        # Keep runtime bounded on large scopes; every browser sub-tool fetches
        # up to this many hosts.
        limit = int(self.limit("browser_host_limit", 100))
        lines = input_file.read_text(errors="ignore").splitlines()
        if len(lines) > limit:
            logger_note = f"browser stage limited to {limit} of {len(lines)} hosts"
            self.mark_status("partial", logger_note)
            input_file = out_dir / "targets_limited.txt"
            self.save_text(input_file, [line for line in lines if line.strip()][:limit])

        output_files = {tool.name: out_dir / f"{tool.name}.txt" for tool in self.tools}
        begin_page_cache()
        try:
            results = self.run_tools(self.tools, input_file=input_file, output_files=output_files)
        finally:
            end_page_cache()

        merged = self.merge_results(results)
        self.save_results(output_file, merged)
        self.update_recon_memory(memory, merged)
        self.print_summary(len(merged), output_file)

        return merged
