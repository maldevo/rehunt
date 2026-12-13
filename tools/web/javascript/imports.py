import re
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger


class JavascriptImports(BaseTool):
    """
    Tool responsible for extracting static/dynamic imports, webpack chunk names, lazy loading, and web workers from JS files.
    """
    name = "js_imports"

    IMPORT_PATTERNS = [
        # dynamic import("...")
        r"import\s*\(\s*[\"']([^\"'<>]+)[\"']\s*\)",
        # static import ... from "..."
        r"import\s+(?:[^\"'<>]+from\s+)?[\"']([^\"'<>]+)[\"']",
        # require("...")
        r"require\s*\(\s*[\"']([^\"'<>]+)[\"']\s*\)",
        # webpackChunkName: "..."
        r"webpackChunkName\s*:\s*[\"']([^\"'<>]+)[\"']",
        # React.lazy(() => import("..."))
        r"lazy\s*\(\s*\(\s*\)\s*=>\s*import\s*\(\s*[\"']([^\"'<>]+)[\"']",
        # new Worker("...") or importScripts("...")
        r"(?:new\s+Worker|importScripts)\s*\(\s*[\"']([^\"'<>]+)[\"']",
    ]

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "imports.txt"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        imports = set()

        for file_path in files:
            if not file_path.is_file() or file_path.name.endswith(".json") or file_path.name.endswith(".txt"):
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                for pat in self.IMPORT_PATTERNS:
                    matches = re.findall(pat, content)
                    for m in matches:
                        clean = m.strip().rstrip(",;\\\"'")
                        if len(clean) > 1 and not clean in ["react", "vue", "angular", "next", "lodash"]:
                            imports.add(clean)
            except Exception as e:
                logger.debug(f"[-] Error extracting imports in {file_path.name}: {e}")

        sorted_imports = sorted(imports)

        try:
            output_file.write_text("\n".join(sorted_imports), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving imports.txt: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Imports finished in {runtime}s: {len(sorted_imports)} unique imports extracted.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="import_extraction",
            runtime=runtime,
            output_file=str(output_file),
            data=sorted_imports,
        )
