import shutil
import time
from pathlib import Path

try:  # optional dependency: only needed for the beautify stage
    import jsbeautifier
except Exception:  # pragma: no cover - environment without jsbeautifier
    jsbeautifier = None

from tools.base import BaseTool, ToolResult
from tools.web.javascript.encoding import is_compressed_stream
from config.config import get_scope_cache_dir, logger

INSTALL_HINT = "pip install jsbeautifier (or: sudo apt install python3-jsbeautifier)"


class JavascriptBeautifier(BaseTool):
    """
    Tool responsible for beautifying downloaded JavaScript files for offline inspection and AST analysis.
    """

    name = "js_beautifier"
    # Purely local formatting: a retry on "network" errors makes no sense.
    network = False
    _cli_warned = False

    def _cli_binary(self) -> str | None:
        """Return an external js-beautify binary, if one is installed."""
        return shutil.which("js-beautify") or shutil.which("jsbeautifier")

    def _beautify_with_cli(self, binary: str, file_path: Path) -> str | None:
        """Format one file through the js-beautify CLI (no Python module needed)."""
        result = self.execute(
            [binary, "--indent-size", "2", str(file_path)],
            timeout=60,
        )
        if result.success and result.stdout.strip():
            return result.stdout
        if not self._cli_warned:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            logger.warning(
                f"[-] {binary} could not beautify JS: "
                f"{(detail[0] if detail else 'no output')[:200]}"
            )
            logger.warning(f"    Install the Python module instead: {INSTALL_HINT}")
            type(self)._cli_warned = True
        return None

    def run(
        self,
        scope: str | None = None,
        files: list[Path] | None = None,
        base_dir: Path | str | None = None,
    ) -> ToolResult:
        start_time = time.time()
        cli = None
        if jsbeautifier is None:
            cli = self._cli_binary()
        if jsbeautifier is None and cli is None:
            msg = (
                "jsbeautifier is not installed; JS beautification was skipped and "
                "the offline stages fall back to the raw (minified) sources. "
                f"Install it with: {INSTALL_HINT}"
            )
            logger.warning(f"[-] {msg}")
            print(f"[-] {msg}")
            return ToolResult(
                tool=self.name,
                success=False,
                command="jsbeautifier",
                runtime=round(time.time() - start_time, 2),
                stderr=msg,
            )
        # Explicit base_dir allows beautifying a cache-shaped tree that lives outside
        # the target workspace, matching the repair tool.
        if base_dir is not None:
            base_dir = Path(base_dir)
        else:
            if not scope:
                raise ValueError("run() needs either a scope or a base_dir")
            base_dir = get_scope_cache_dir(scope, "javascript")

        files_dir = base_dir / "files"
        beautified_dir = base_dir / "beautified"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        opts = None
        if jsbeautifier is not None:
            opts = jsbeautifier.default_options()
            opts.indent_size = 2
            opts.space_in_empty_paren = True

        beautified_paths = []
        for file_path in files:
            if not file_path.is_file():
                continue
            dest_path = beautified_dir / file_path.name
            # Rebuild when the source is newer, otherwise a repaired or re-downloaded
            # file would keep serving its stale beautified copy.
            if (
                dest_path.exists()
                and dest_path.stat().st_size > 0
                and dest_path.stat().st_mtime >= file_path.stat().st_mtime
            ):
                beautified_paths.append(str(dest_path))
                continue
            try:
                raw = file_path.read_bytes()
                # A body still carrying a compressed stream cannot be beautified;
                # formatting it would emit mojibake that reads as source code to
                # later stages. Evidence-based, so JS with embedded binary passes.
                codec = is_compressed_stream(raw)
                if codec is not None:
                    logger.warning(
                        f"[-] Skipping {file_path.name}: still {codec}-compressed. "
                        f"Run `python3 -m tools.web.javascript.repair {scope or base_dir}` first."
                    )
                    continue

                if jsbeautifier is not None:
                    content = raw.decode("utf-8", errors="ignore")
                    formatted = jsbeautifier.beautify(content, opts)
                else:
                    formatted = self._beautify_with_cli(cli, file_path)
                    if formatted is None:
                        continue

                # Create the directory only once there is something to put in it:
                # downstream stages fall back to files/ only while beautified/ is
                # absent, so an empty beautified/ would silently hide every file.
                dest_path.parent.mkdir(parents=True, exist_ok=True)
                dest_path.write_text(formatted, encoding="utf-8")
                beautified_paths.append(str(dest_path))
            except Exception as e:
                logger.debug(f"[-] Could not beautify {file_path.name}: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Beautifier finished in {runtime}s: {len(beautified_paths)} files beautified.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="jsbeautifier",
            runtime=runtime,
            output_file=str(beautified_dir) if beautified_paths else None,
            data=beautified_paths,
        )
