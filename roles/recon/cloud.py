import re
from pathlib import Path

from config.config import env_get, get_scope_cache_dir, logger
from roles.recon.base import BaseReconRole
from tools.base import ToolResult
from tools.cloud.buckets import CloudBuckets, provider_label

_CLOUD_HOST_RE = re.compile(
    r"https?://([a-z0-9.-]+(?:\.s3[a-z0-9.-]*\.amazonaws\.com|s3\.amazonaws\.com/[^\s\"'<>]+|"
    r"storage\.googleapis\.com/[^\s\"'<>]+|[a-z0-9-]+\.storage\.googleapis\.com|"
    r"[a-z0-9-]+\.blob\.core\.windows\.net|[a-z0-9-]+\.[a-z0-9-]+\.digitaloceanspaces\.com|"
    r"[a-z0-9-]+\.r2\.cloudflarestorage\.com))",
    re.IGNORECASE,
)


def _referenced_cloud_urls(scope: str) -> list[str]:
    """Collect cloud object-storage URLs explicitly referenced in already-collected artifacts."""
    found: set[str] = set()
    sources = (
        get_scope_cache_dir(scope, "passive") / "urls.txt",
        get_scope_cache_dir(scope, "active") / "urls.txt",
        get_scope_cache_dir(scope, "history") / "urls.txt",
        get_scope_cache_dir(scope, "browser") / "browser.txt",
        get_scope_cache_dir(scope, "javascript") / "endpoints.txt",
        get_scope_cache_dir(scope, "javascript") / "javascript.txt",
        get_scope_cache_dir(scope, "dns") / "dnsx.txt",
    )
    for src in sources:
        if not src.is_file():
            continue
        try:
            text = src.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for m in _CLOUD_HOST_RE.finditer(text):
            found.add(m.group(0).rstrip("/.,;)"))
    return sorted(found)[:100]


class CloudAssetRole(BaseReconRole):
    name = "Cloud Asset Discovery"
    cache_subdir = "cloud"
    memory_key = "cloud"
    store_collection = "cloud"
    scope_filter_strict = False
    input_paths = ["assets/subdomains.txt"]

    def __init__(self):
        super().__init__()
        self.buckets = CloudBuckets()

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "cloud.txt"
        json_file = out_dir / "cloud.json"

        referenced = _referenced_cloud_urls(scope)
        bruteforce_opt = (env_get("CLOUD_BRUTEFORCE", "") or "").strip().lower()
        profile_name = str(self.profile.get("name", "")).lower()
        do_bruteforce = (
            bruteforce_opt in {"1", "true", "yes", "on"}
            or (not bruteforce_opt and profile_name == "deep")
        )

        lines: list[str] = []
        urls: list[str] = []
        seen_urls: set[str] = set()

        for ref_url in referenced:
            seen_urls.add(ref_url)
            urls.append(ref_url)
            lines.append(f"REFERENCED :: Cloud Storage :: {ref_url}")
            meta = {"provider": "referenced", "provider_label": "Cloud Storage", "public": None}
            self.store_metadata[ref_url] = meta
            self.extra_upserts.append(("cloud", ref_url, meta))

        if do_bruteforce:
            limit = int(self.limit("cloud_limit", 500))
            timeout = int(self.limit("cloud_timeout", 8))

            extra_names: list[str] = []
            assets_file = get_scope_cache_dir(scope, "assets") / "subdomains.txt"
            if assets_file.exists():
                seen: set[str] = set()
                root_label = scope.split(".")[0].lower()
                for line in assets_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    host = line.strip().lower()
                    if not host:
                        continue
                    label = host.split(".")[0]
                    if not label or label == root_label or label in seen:
                        continue
                    seen.add(label)
                    extra_names.append(label)

                storage_terms = (
                    "cdn", "static", "asset", "media", "file", "upload", "img",
                    "image", "data", "backup", "storage", "s3", "download", "web",
                )
                extra_names.sort(
                    key=lambda value: (
                        not any(term in value for term in storage_terms),
                        value,
                    )
                )
                extra_names = extra_names[:20]

            logger.info("    ├── cloud-buckets")
            try:
                result = self.buckets.run(
                    domain=scope,
                    output_file=json_file,
                    limit=limit,
                    workers=self.workers,
                    extra_names=extra_names,
                    timeout=timeout,
                )
            except Exception as exc:
                result = ToolResult(
                    tool=self.buckets.name,
                    success=False,
                    command="exception",
                    runtime=0,
                    stderr=str(exc),
                )

            self.tool_results.append(result)
            if result.success:
                logger.info(f"    │   └── {len(result.data or [])} item(s) found")
            else:
                logger.warning(f"    │   └── Failed: {result.stderr or 'unknown error'}")

            records: list[dict] = []
            if result.success and isinstance(result.data, list):
                records.extend(item for item in result.data if isinstance(item, dict))

            for item in records:
                url = str(item.get("url", "")).strip()
                if not url or url in seen_urls:
                    continue
                seen_urls.add(url)
                urls.append(url)
                state = "PUBLIC" if item.get("public") else "private"
                label = provider_label(str(item.get("provider", "")))
                lines.append(f"{state} :: {label} :: {url} :: HTTP {item.get('status', '?')}")
                meta = {
                    "provider": item.get("provider", ""),
                    "provider_label": label,
                    "name": item.get("name", ""),
                    "endpoint": item.get("endpoint", ""),
                    "status": item.get("status"),
                    "public": bool(item.get("public")),
                }
                self.store_metadata[url] = meta
                self.extra_upserts.append(("cloud", url, meta))

            public = sum(1 for item in records if item.get("public"))
            if records:
                logger.info(
                    f"    ├── {len(records)} storage endpoint(s): "
                    f"{public} public, {len(records) - public} private"
                )
        else:
            logger.info(
                "    ├── cloud-buckets permutation brute-force skipped "
                "(opt in with REHUNT_CLOUD_BRUTEFORCE=1 or --profile deep)"
            )

        before = self.store_existing("cloud")
        self.save_results(output_file, lines)
        self.new_values = set(urls) - before
        self.last_output = output_file

        self.update_recon_memory(memory, lines)
        self.print_summary(len(lines), output_file)
        return lines
