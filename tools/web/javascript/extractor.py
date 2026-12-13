import json
import re
import time
import hashlib
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger

# Maximum file size to process (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024


class JavascriptExtractor(BaseTool):
    """
    Tool responsible for extracting DOM sinks, web storage access, and client-side event listeners from JS files.
    """
    name = "js_extractor"

    DOM_SINKS = {
        "innerHTML": r"\.innerHTML\s*=",
        "outerHTML": r"\.outerHTML\s*=",
        "document_write": r"document\.write(?:ln)?\s*\(",
        "eval": r"(?:^|[^\w$.])eval\s*\(",
        "setTimeout_exec": r"setTimeout\s*\(\s*[\"']",
        "setInterval_exec": r"setInterval\s*\(\s*[\"']",
        "postMessage": r"\.postMessage\s*\(",
        "localStorage": r"localStorage\.(?:getItem|setItem|removeItem|clear)",
        "sessionStorage": r"sessionStorage\.(?:getItem|setItem|removeItem|clear)",
        "document_cookie": r"document\.cookie",
    }

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "dom_sinks.json"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        findings_by_file = {}
        total_sinks = 0

        seen_hashes: set[str] = set()

        for file_path in files:
            if not file_path.is_file() or file_path.name.endswith(".json") or file_path.name.endswith(".txt"):
                continue

            try:
                file_size = file_path.stat().st_size
                if file_size > MAX_FILE_SIZE:
                    continue

                content = file_path.read_text(encoding="utf-8", errors="ignore")

                content_hash = hashlib.md5(content[:8192].encode()).hexdigest()
                if content_hash in seen_hashes:
                    continue
                seen_hashes.add(content_hash)
                file_sinks = {}

                for sink_name, pat in self.DOM_SINKS.items():
                    matches = re.findall(pat, content)
                    if matches:
                        file_sinks[sink_name] = len(matches)
                        total_sinks += len(matches)

                if file_sinks:
                    findings_by_file[file_path.name] = file_sinks
            except Exception as e:
                logger.debug(f"[-] Error extracting DOM sinks in {file_path.name}: {e}")

        result_data = {
            "scope": scope,
            "total_files_with_sinks": len(findings_by_file),
            "total_sinks_found": total_sinks,
            "files": findings_by_file,
        }

        try:
            output_file.write_text(json.dumps(result_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving dom_sinks.json: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Extractor finished in {runtime}s: extracted {total_sinks} DOM/storage sinks.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="dom_sink_extraction",
            runtime=runtime,
            output_file=str(output_file),
            data=result_data,
        )
