import os
from pathlib import Path

from config.apis import enabled_providers, export_env, has_key
from config.config import logger
from roles.recon.base import BaseReconRole
from tools.recon.api_sources import build_provider_tools
from tools.recon.assetfinder import Assetfinder
from tools.recon.chaos import Chaos
from tools.recon.crtsh import CRTSH
from tools.recon.findomain import Findomain
from tools.recon.subfinder import Subfinder


class AssetDiscoveryRole(BaseReconRole):
    name = "Asset Discovery"
    cache_subdir = "assets"
    memory_key = "assets"
    store_collection = "assets"
    input_paths = []

    def fingerprint_extra(self, scope: str) -> str:
        """Re-run Asset Discovery when the set of configured providers changes."""
        from config.apis import enabled_providers

        try:
            return ",".join(sorted(enabled_providers(scope)))
        except Exception:
            return ""

    def __init__(self):
        super().__init__()
        self.tools = [
            Subfinder(),
            Assetfinder(),
            CRTSH(),
            Findomain(),
            Chaos(),
        ]

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "subdomains.txt"

        tools = []
        for tool in self.tools:
            # chaos requires an API key; a missing key simply disables it.
            if tool.name == "chaos" and not has_key("chaos", scope):
                logger.info("    ├── chaos (skipped: no API key)")
                continue
            tools.append(tool)

        # Export provider keys so external binaries (chaos, subfinder, …) use
        # the same configuration, including keys that came from apis.conf
        # rather than the environment.
        exported = export_env(scope)
        if exported:
            os.environ.update(exported)
            logger.debug(
                "[+] Exported API credentials for binaries: "
                + ", ".join(sorted(exported))
            )

        # Optional API-backed subdomain providers (auto-enabled when keys exist).
        api_tools = build_provider_tools(scope)
        if api_tools:
            logger.info(
                "    ├── API providers: "
                + ", ".join(tool.name for tool in api_tools)
            )
        tools.extend(api_tools)

        if not tools:
            self.mark_failed("no asset sources available (all binaries/keys missing)")
            self.print_summary(0, output_file)
            return []

        output_files = {tool.name: out_dir / f"{tool.name}.txt" for tool in tools}
        results = self.run_tools(tools, domain=scope, output_files=output_files)

        merged = self.merge_results(results)
        if not merged:
            self.mark_failed("all asset sources returned no in-scope data")
        else:
            self.save_results(output_file, merged)
            self.update_recon_memory(memory, merged)

        self.print_summary(len(merged), output_file)
        return merged
