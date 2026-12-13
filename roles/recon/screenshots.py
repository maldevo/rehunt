import json
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from config.config import get_scope_cache_dir, logger
from roles.recon.base import BaseReconRole
from tools.vision.gowitness import GoWitness


def _screenshot_candidates(url: str) -> list[str]:
    """
    Filenames gowitness is expected to produce for *url*.

    gowitness names files ``<scheme>---<host>-<port>.png``; generating the name
    ourselves avoids the old heuristic that mapped an ``http`` target to the
    ``https:443`` screenshot of the same host.
    """
    try:
        parts = urlsplit(url if "//" in url else f"//{url}")
    except ValueError:
        return []
    host = (parts.hostname or "").strip()
    if not host:
        return []
    scheme = (parts.scheme or "http").lower()
    port = parts.port or (443 if scheme == "https" else 80)
    return [
        f"{scheme}---{host}-{port}.png",
        f"{scheme}---{host}-{port}.jpeg",
        f"{scheme}---{host}-{port}.jpg",
    ]


class ScreenshotRole(BaseReconRole):
    name = "Screenshots"
    cache_subdir = "screenshots"
    memory_key = "screenshots"
    store_collection = "screenshots"
    input_paths = ["live/live.txt"]
    resume_skip = True

    def __init__(self):
        super().__init__()
        self.gowitness = GoWitness()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        index_json = out_dir / "index.json"
        index_md = out_dir / "index.md"

        all_targets = set(memory.section("recon").get("live_hosts", []) or [])
        if not all_targets:
            p = get_scope_cache_dir(scope, "live") / "live.txt"
            if self.has_input(p):
                try:
                    all_targets.update(p.read_text(errors="ignore").splitlines())
                except Exception:
                    pass

        limit = int(self.limit("screenshot_limit", 200))
        target_list = sorted(u.strip() for u in all_targets if u.strip())
        if len(target_list) > limit:
            self.mark_status("partial", f"screenshots limited to {limit} of {len(target_list)} targets")
            target_list = target_list[:limit]

        if not target_list:
            self.mark_skipped("no live hosts")
            self.print_summary(0, index_md)
            return []

        input_file = out_dir / "targets.txt"
        self.save_text(input_file, target_list)

        self.run_tools([self.gowitness], input_file=input_file, output_dir=out_dir)

        image_files = sorted(
            list(out_dir.glob("*.png")) + list(out_dir.glob("*.jpeg")) + list(out_dir.glob("*.jpg"))
        )
        available_images = {img.name: img for img in image_files}

        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        metadata = []

        for idx, url in enumerate(target_list, 1):
            matched_img = None

            # 1) Exact filename gowitness should have produced.
            for candidate in _screenshot_candidates(url):
                if candidate in available_images:
                    matched_img = candidate
                    break

            # 2) Same host and explicit port, any scheme spelling.
            if not matched_img:
                host = (urlsplit(url if "//" in url else f"//{url}").hostname or "")
                port = urlsplit(url if "//" in url else f"//{url}").port
                if host:
                    suffix = f"-{port}." if port else None
                    for img_name in sorted(available_images):
                        if host in img_name and (suffix is None or suffix in img_name):
                            matched_img = img_name
                            break

            status = "captured" if matched_img and (out_dir / matched_img).exists() else "failed"
            metadata.append(
                {
                    "url": url,
                    "screenshot": matched_img if status == "captured" else "",
                    "timestamp": timestamp,
                    "status": status,
                }
            )

        # Merge with the previous index so earlier screenshots are retained and
        # re-captured URLs simply update their entry (no duplicates).
        previous: list[dict] = []
        if index_json.exists():
            try:
                loaded = json.loads(index_json.read_text(encoding="utf-8"))
                if isinstance(loaded, list):
                    previous = [e for e in loaded if isinstance(e, dict)]
            except Exception as e:
                logger.warning(f"[-] Could not read existing screenshot index {index_json}: {e}")

        merged_by_url = {entry.get("url"): entry for entry in previous if entry.get("url")}
        for entry in metadata:
            merged_by_url[entry["url"]] = entry
        merged_metadata = sorted(merged_by_url.values(), key=lambda e: e.get("url", ""))

        captured_urls = [
            entry["url"] for entry in merged_metadata if entry.get("status") == "captured"
        ]
        previous_captured = {
            entry.get("url") for entry in previous if entry.get("status") == "captured"
        }

        md_lines = [
            "# Screenshot Index",
            "",
            "| Target URL | Screenshot Path | Status | Timestamp |",
            "|---|---|---|---|",
        ]
        for entry in merged_metadata:
            img_display = f"`{entry['screenshot']}`" if entry.get("screenshot") else "N/A"
            md_lines.append(
                f"| {entry.get('url', '')} | {img_display} | "
                f"{entry.get('status', 'failed')} | {entry.get('timestamp', '')} |"
            )

        try:
            tmp_json = index_json.with_name(f".{index_json.name}.tmp")
            tmp_json.write_text(json.dumps(merged_metadata, indent=4), encoding="utf-8")
            os.replace(tmp_json, index_json)
            self.save_text(index_md, md_lines)
            logger.debug(f"[+] Saved screenshot metadata index to {index_json} and {index_md}")
        except Exception as e:
            logger.error(f"[-] Error saving screenshot index: {e}")

        # Store integration
        self.new_values = set(captured_urls) - previous_captured
        self.last_output = index_md
        for entry in merged_metadata:
            if entry.get("status") == "captured":
                self.store_metadata[entry["url"]] = {
                    "screenshot": entry.get("screenshot", ""),
                    "status": "captured",
                }

        self.update_recon_memory(memory, captured_urls)
        self.print_summary(len(captured_urls), index_md)

        return captured_urls
