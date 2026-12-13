import json
import re
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger


class JavascriptParser(BaseTool):
    """
    Tool responsible for AST and structural token parsing of JavaScript files to identify functions, classes, and symbols.
    """
    name = "js_parser"

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "parser.json"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        parsed_symbols = {}
        total_functions = 0
        total_classes = 0

        for file_path in files:
            if not file_path.is_file() or file_path.name.endswith(".json") or file_path.name.endswith(".txt"):
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                
                # Extract named functions: function foo(...) or const foo = (...) => or foo(...) {
                funcs = re.findall(r"(?:function\s+([a-zA-Z0-9_$-]+)\s*\(|const\s+([a-zA-Z0-9_$-]+)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[a-zA-Z0-9_$-]+)\s*=>)", content)
                cleaned_funcs = sorted({f[0] or f[1] for f in funcs if (f[0] or f[1]) and len(f[0] or f[1]) > 1})

                # Extract classes: class Foo {
                classes = sorted({c for c in re.findall(r"class\s+([a-zA-Z0-9_$-]+)(?:\s+extends|\s*\{)", content) if len(c) > 1})

                # Extract exports: export const/default/function foo
                exports = sorted({e for e in re.findall(r"export\s+(?:default\s+)?(?:const|let|var|function|class)\s+([a-zA-Z0-9_$-]+)", content) if len(e) > 1})

                parsed_symbols[file_path.name] = {
                    "functions": cleaned_funcs[:100],  # cap per file for memory cleanliness
                    "function_count": len(cleaned_funcs),
                    "classes": classes,
                    "exports": exports,
                }
                total_functions += len(cleaned_funcs)
                total_classes += len(classes)
            except Exception as e:
                logger.debug(f"[-] Error parsing AST in {file_path.name}: {e}")

        result_data = {
            "scope": scope,
            "total_files_parsed": len(parsed_symbols),
            "total_functions": total_functions,
            "total_classes": total_classes,
            "files": parsed_symbols,
        }

        try:
            output_file.write_text(json.dumps(result_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving parser.json: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Parser finished in {runtime}s: extracted {total_functions} functions and {total_classes} classes.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="ast_parsing",
            runtime=runtime,
            output_file=str(output_file),
            data=result_data,
        )
