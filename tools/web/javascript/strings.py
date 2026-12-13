import re
import time
import hashlib
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger

# Maximum file size to process (5 MB) — skip huge webpack bundles
MAX_FILE_SIZE = 5 * 1024 * 1024


class JavascriptStrings(BaseTool):
    """
    Tool responsible for extracting interesting strings (localhost, admin, debug, staging, bucket names, actuators) from JS files.
    """
    name = "js_strings"

    # Pre-compiled regex patterns for performance
    _COMPILED_PATTERNS = [
        # Localhost / internal networks
        re.compile(
            r"\b(?:localhost|127\.0\.0\.1|0\.0\.0\.0"
            r"|10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"
            r"|192\.168\.[0-9]{1,3}\.[0-9]{1,3}"
            r"|172\.(?:1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3})\b",
            re.I,
        ),
        # Internal / environment names / debug / admin / swagger / metrics
        re.compile(
            r"\b(?:internal|admin|superadmin|debug|stage|staging|dev|development"
            r"|beta|swagger|openapi|metrics|health|actuator|prometheus|grafana"
            r"|jenkins|elastic|kibana)\b",
            re.I,
        ),
        re.compile(r"s3://[a-zA-Z0-9_-]{1,64}", re.I),
        re.compile(r"gs://[a-zA-Z0-9_-]{1,64}", re.I),
    ]

    # Bucket patterns are gated by a literal substring check.  Running them
    # unconditionally on a 5 MB minified line is quadratic: ``[a-z0-9_-]+``
    # restarts at every character of every identifier when the literal suffix
    # is absent, which is the normal case for a front-end bundle.
    _BUCKET_PATTERNS = [
        (
            "amazonaws.com",
            re.compile(
                r"(?<![a-zA-Z0-9_-])[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}"
                r"\.s3\.(?:[a-zA-Z0-9-]{1,63}\.)?amazonaws\.com",
                re.I,
            ),
        ),
        (
            "storage.googleapis.com",
            re.compile(
                r"(?<![a-zA-Z0-9_-])[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}"
                r"\.storage\.googleapis\.com",
                re.I,
            ),
        ),
        (
            "blob.core.windows.net",
            re.compile(
                r"(?<![a-zA-Z0-9_-])[a-zA-Z0-9][a-zA-Z0-9_-]{1,62}"
                r"\.blob\.core\.windows\.net",
                re.I,
            ),
        ),
    ]

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "strings.txt"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        found_strings = set()
        skipped_large = 0
        skipped_dup = 0
        seen_hashes: set[str] = set()

        eligible = [
            p for p in files
            if p.is_file()
            and not p.name.endswith(".json")
            and not p.name.endswith(".txt")
        ]

        for idx, file_path in enumerate(eligible, 1):
            try:
                file_size = file_path.stat().st_size

                # Skip files that are too large (e.g. huge webpack bundles)
                if file_size > MAX_FILE_SIZE:
                    skipped_large += 1
                    logger.debug(f"    [js_strings] Skipping {file_path.name} ({file_size / 1024 / 1024:.1f}MB > {MAX_FILE_SIZE / 1024 / 1024:.0f}MB limit)")
                    continue

                content = file_path.read_text(encoding="utf-8", errors="ignore")

                # Deduplicate identical files (common with multi-subdomain bundles)
                content_hash = hashlib.md5(content[:8192].encode()).hexdigest()
                if content_hash in seen_hashes:
                    skipped_dup += 1
                    continue
                seen_hashes.add(content_hash)

                for pat in self._COMPILED_PATTERNS:
                    matches = pat.findall(content)
                    for m in matches:
                        clean = m.strip().rstrip(",;\\\"\\'")
                        if len(clean) > 2:
                            found_strings.add(f"{clean} (in {file_path.name})")

                lowered = content.lower()
                for needle, pat in self._BUCKET_PATTERNS:
                    if needle not in lowered:
                        continue
                    for m in pat.findall(content):
                        clean = m.strip().rstrip(",;\\\"\\'")
                        if len(clean) > 2:
                            found_strings.add(f"{clean} (in {file_path.name})")
            except Exception as e:
                logger.debug(f"[-] Error extracting strings in {file_path.name}: {e}")

        sorted_strings = sorted(found_strings)

        try:
            output_file.write_text("\n".join(sorted_strings), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving strings.txt: {e}")

        runtime = round(time.time() - start_time, 2)
        skip_msg = ""
        if skipped_large or skipped_dup:
            skip_msg = f" (skipped {skipped_large} oversized, {skipped_dup} duplicates)"
        logger.info(f"[+] JS Strings finished in {runtime}s: {len(sorted_strings)} interesting strings extracted.{skip_msg}")

        return ToolResult(
            tool=self.name,
            success=True,
            command="string_extraction",
            runtime=runtime,
            output_file=str(output_file),
            data=sorted_strings,
        )
