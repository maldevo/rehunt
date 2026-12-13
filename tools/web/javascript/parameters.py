import json
import re
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger


class JavascriptParameters(BaseTool):
    """
    Tool responsible for extracting security-sensitive parameter names and request keys from JS files.
    """
    name = "js_parameters"

    TARGET_PARAMS = {
        "id", "token", "redirect", "callback", "return", "continue",
        "next", "url", "dest", "file", "path", "image", "api",
        "username", "email", "password", "otp", "key", "secret",
        "query", "search", "filter", "order", "sort", "page",
        "limit", "offset", "action", "cmd", "exec", "target"
    }

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "parameters.json"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        found_params = {p: [] for p in self.TARGET_PARAMS}
        total_occurrences = 0

        for file_path in files:
            if not file_path.is_file() or file_path.name.endswith(".json") or file_path.name.endswith(".txt"):
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                # Find URL query params: ?foo=bar or &foo=bar
                url_params = re.findall(r"[?&]([a-zA-Z0-9_-]+)=", content)
                # Find object property assignments or destructuring: { token: ... } or token: "..."
                obj_params = re.findall(r"(?:^|[,{\s])([a-zA-Z0-9_-]+)\s*:\s*(?:[\"']|[a-zA-Z0-9_$-]+)", content)
                # Find getParameter / URLSearchParams.get("...")
                search_params = re.findall(r"\.get\(\s*[\"']([a-zA-Z0-9_-]+)[\"']\s*\)", content)

                all_found = set(url_params + obj_params + search_params)
                for p in all_found:
                    p_lower = p.lower()
                    if p_lower in self.TARGET_PARAMS:
                        found_params[p_lower].append(file_path.name)
                        total_occurrences += 1
            except Exception as e:
                logger.debug(f"[-] Error extracting parameters in {file_path.name}: {e}")

        # Clean up empty entries and sort occurrences
        cleaned_params = {k: sorted(set(v)) for k, v in found_params.items() if v}

        result_data = {
            "scope": scope,
            "total_unique_params_found": len(cleaned_params),
            "total_occurrences": total_occurrences,
            "parameters": cleaned_params,
        }

        try:
            output_file.write_text(json.dumps(result_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving parameters.json: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Parameters finished in {runtime}s: {len(cleaned_params)} target parameters found.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="parameter_extraction",
            runtime=runtime,
            output_file=str(output_file),
            data=result_data,
        )
