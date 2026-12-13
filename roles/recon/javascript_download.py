from pathlib import Path
from roles.recon.base import BaseReconRole
from config.config import logger


class JavascriptDownloadRole(BaseReconRole):
    """
    Role responsible for orchestrating JavaScript file downloads and updating recon memory.
    """
    name = "JavaScript Downloader"
    cache_subdir = "javascript"
    memory_key = "javascript"
    store_collection = "js_files"
    input_paths = ["javascript/javascript.txt"]
    resume_skip = True

    def run(
        self,
        scope: str,
        memory,
        cache_dir: Path | None = None,
        thread_count: int = 10,
        timeout: int = 15,
        retries: int = 2,
    ) -> list[dict]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)

        # Imported lazily so an optional JS dependency cannot break the js command
        # at import time.
        from tools.web.javascript.downloader import JavascriptDownloader

        downloader = JavascriptDownloader()
        logger.info(f"    ├── {downloader.name}")

        try:
            res = downloader.run(scope=scope, thread_count=thread_count, timeout=timeout, retries=retries)
            manifest = res.data if res.success and isinstance(res.data, list) else []
            logger.info(f"    │   └── {len(manifest)} JS files downloaded and indexed")
        except Exception as e:
            logger.error(f"    │   └── Exception executing {downloader.name}: {e}", exc_info=True)
            manifest = []

        url_list = [entry["url"] for entry in manifest if entry.get("url")]
        file_list = [entry["file"] for entry in manifest if entry.get("file")]

        # Update recon memory with the structured dictionary required by architecture.
        # Existing entries are kept; only genuinely new URLs/files are added so a
        # partial or failed download run cannot shrink previously collected intel.
        previous = memory.section("recon").get("javascript")
        old_urls: list[str] = []
        old_files: list[str] = []
        if isinstance(previous, dict):
            old_urls = previous.get("urls", []) or []
            old_files = previous.get("files", []) or []
        elif isinstance(previous, list):
            old_urls = previous

        structured_val = {
            "urls": sorted(set(old_urls) | set(url_list)),
            "files": sorted(set(old_files) | set(file_list)),
            "manifest": "manifest.json",
        }
        try:
            memory.set("recon", "javascript", structured_val)
            logger.debug(f"[+] Updated memory [recon][javascript] with {len(file_list)} files.")
        except Exception as e:
            logger.error(f"[-] Error updating recon memory for JS downloader: {e}")

        manifest_path = out_dir / "manifest.json"

        # Store integration: new downloads are counted once, while metadata for
        # every manifest entry is refreshed (a re-download may change the hash).
        before = self.store_existing("js_files")
        self.new_values = set(url_list) - before
        self.last_output = manifest_path if manifest_path.exists() else None
        for entry in manifest:
            url = entry.get("url")
            if not url:
                continue
            meta = {}
            for field in ("file", "sha256", "size", "content_type"):
                if entry.get(field) not in (None, "", []):
                    meta[field] = entry[field]
            if meta:
                self.store_metadata[url] = meta
                self.extra_upserts.append(("js_files", url, meta))

        self.print_summary(len(manifest), manifest_path if manifest_path.exists() else None)

        return manifest
