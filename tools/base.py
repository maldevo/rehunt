import os
import shlex
import subprocess
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from config.config import get_binary_path, logger
from core.textfmt import strip_ansi
from core.urlfmt import clean_urls


def _atomic_write_text(path: Path, text: str) -> None:
    """Write text atomically via a temp file + rename (ANSI codes removed)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    try:
        tmp.write_text(strip_ansi(text), encoding="utf-8")
        os.replace(tmp, path)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except Exception:
                pass


def _atomic_write_lines(path: Path, lines: list[str]) -> None:
    payload = "\n".join(lines)
    if payload:
        payload += "\n"
    _atomic_write_text(path, payload)


@dataclass
class ToolResult:
    tool: str
    success: bool
    command: str
    runtime: float

    stdout: str = ""
    stderr: str = ""

    output_file: str | None = None
    data: list = field(default_factory=list)
    #: True when the tool deliberately did not run (for example the target
    #: blocks probe requests).  Skipped results are not failures.
    skipped: bool = False
    #: How many times the command was executed (network recovery can retry).
    attempts: int = 1


class BaseTool(ABC):
    name: str = "base"
    #: True for tools whose failures can be caused by a dropped connection.
    #: Set to False for purely local tools so they are never retried.
    network: bool = True
    #: True for tools whose output is a list of URLs.  Such output is cleaned
    #: to pure URLs before it is written, so crawler markers like "[href] -"
    #: never reach a saved file.
    url_output: bool = False

    @abstractmethod
    def run(self, *args, **kwargs) -> ToolResult:
        """
        Execute the tool and return a standardized ToolResult.
        """
        pass

    def execute(
        self,
        command: str | list,
        output_file: Path | str | None = None,
        timeout: int = 3600,
        stdin_data: str | None = None,
    ) -> ToolResult:
        """
        Execute a command cleanly without shell redirection misuse, supporting timeouts, optional stdin data, and automatic file parsing.
        """
        start = time.time()

        if isinstance(command, str):
            args = shlex.split(command)
            command_str = command
        else:
            args = [str(x) for x in command]
            command_str = " ".join(args)

        # Snapshot any previous output so a failed run cannot destroy it and a
        # successful run can merge new lines with the existing ones.
        out_path = Path(output_file) if output_file else None
        merge_text = bool(
            out_path and out_path.suffix.lower() in {".txt", ".list", ".urls"}
        )
        old_raw: str | None = None
        old_lines: list[str] = []
        old_sig: tuple[int, int] | None = None
        if out_path and out_path.exists() and out_path.is_file():
            try:
                old_sig = (out_path.stat().st_mtime_ns, out_path.stat().st_size)
                old_raw = out_path.read_text(encoding="utf-8", errors="ignore")
                if merge_text:
                    old_lines = [
                        line.strip()
                        for line in old_raw.splitlines()
                        if line.strip()
                    ]
                    if self.url_output:
                        old_lines = clean_urls(old_lines)
            except Exception as e:
                logger.warning(f"[-] Could not snapshot existing output {out_path}: {e}")

        attempts = 1
        try:
            logger.debug(f"[+] Executing command: {command_str}")
            # Inject proxy env vars so all binaries inherit proxy settings from NetworkConfig
            try:
                from config.network import NetworkConfig  # lazy import avoids circular deps
                _env = NetworkConfig.get_env()
            except Exception:
                _env = None

            from core import connectivity  # lazy import keeps tools/base lightweight

            deadline: float | None = None
            attempts = 0
            while True:
                attempts += 1
                transient: bool | None = None
                timed_out = False

                try:
                    process = subprocess.run(
                        args,
                        input=stdin_data,
                        capture_output=True,
                        text=True,
                        timeout=timeout,
                        env=_env,
                    )
                    success = process.returncode == 0
                    stdout = process.stdout
                    stderr = process.stderr
                except subprocess.TimeoutExpired:
                    timed_out = True
                    transient = True
                    success = False
                    stdout = ""
                    stderr = f"Command timed out after {timeout} seconds: {command_str}"
                    logger.warning(f"[-] Timeout: {command_str}")
                except FileNotFoundError:
                    success = False
                    stdout = ""
                    stderr = f"Command binary not found: {args[0] if args else 'empty command'}"
                    logger.warning(f"[-] Binary not found: {args[0] if args else 'empty'}")
                    break
                except Exception as e:
                    success = False
                    stdout = ""
                    stderr = str(e)
                    transient = connectivity.is_transient_error(e)
                    logger.error(f"[-] Exception running {command_str}: {e}")
                    if not transient:
                        break

                if success:
                    connectivity.mark_online()
                    break

                if transient is None:
                    transient = connectivity.is_transient_text(stderr)
                if not (self.network and connectivity.network_retry_enabled() and transient):
                    break

                if deadline is None:
                    deadline = time.monotonic() + connectivity.max_wait()

                detail = (stderr or "").strip().splitlines()
                detail = detail[0][:200] if detail else "command failed"

                if connectivity.probe():
                    connectivity.mark_online()
                    # The network is up, so this is a target-level timeout or a
                    # short blip: allow only a few quick retries.
                    if timed_out or attempts > connectivity.fast_retries():
                        break
                    delay = min(10.0, connectivity.base_delay() * attempts)
                    logger.warning(
                        f"[-] {self.name}: {detail}; retrying in {delay:.1f}s "
                        f"(attempt {attempts})"
                    )
                    if delay > 0:
                        time.sleep(delay)
                else:
                    connectivity.mark_offline(detail)
                    remaining = max(0.0, deadline - time.monotonic())
                    if remaining <= 0 or not connectivity.wait_until_ready(remaining):
                        break
                    logger.info(f"[+] Network restored; retrying {self.name}.")

                # A failed attempt may have truncated the previous output.
                if out_path and old_raw is not None:
                    try:
                        _atomic_write_text(out_path, old_raw)
                    except Exception:
                        pass
                continue

        except Exception as e:
            success = False
            stdout = ""
            stderr = str(e)
            logger.error(f"[-] Exception running {command_str}: {e}")

        runtime = round(time.time() - start, 2)

        data = []
        out_str = None
        if out_path:
            # Did this run actually write the file?  Stdout-only binaries
            # (assetfinder, waybackurls, hakrawler, …) leave an old file alone,
            # so we must prefer their fresh stdout instead of re-reading stale
            # contents.
            wrote_file = False
            if out_path.exists() and out_path.is_file():
                try:
                    sig = (out_path.stat().st_mtime_ns, out_path.stat().st_size)
                    wrote_file = old_sig is None or sig != old_sig
                except Exception:
                    wrote_file = True

            new_lines: list[str] = []
            if success:
                if wrote_file:
                    try:
                        new_lines = [
                            strip_ansi(line.strip())
                            for line in out_path.read_text(
                                encoding="utf-8", errors="ignore"
                            ).splitlines()
                            if line.strip()
                        ]
                    except Exception as e:
                        logger.error(f"[-] Error reading output file {out_path}: {e}")
                elif stdout:
                    new_lines = [
                        strip_ansi(line.strip())
                        for line in stdout.splitlines()
                        if line.strip()
                    ]

                if self.url_output:
                    new_lines = clean_urls(new_lines)

                if not merge_text and new_lines:
                    try:
                        _atomic_write_lines(out_path, new_lines)
                    except Exception as e:
                        logger.error(f"[-] Error writing stdout to {out_path}: {e}")

                if merge_text:
                    if new_lines:
                        merged = sorted(set(old_lines) | set(new_lines))
                        try:
                            _atomic_write_lines(out_path, merged)
                            data = merged
                            out_str = str(out_path)
                        except Exception as e:
                            logger.error(f"[-] Error merging output to {out_path}: {e}")
                    else:
                        # Nothing new this run — restore the previous contents if
                        # the tool truncated the file and report no new data.
                        restore = old_raw
                        if self.url_output and old_lines:
                            restore = "\n".join(old_lines) + "\n"
                        if restore is not None and restore.strip():
                            try:
                                _atomic_write_text(out_path, restore)
                            except Exception as e:
                                logger.error(f"[-] Error restoring {out_path}: {e}")
                        data = []
                        out_str = str(out_path) if out_path.exists() else None
                else:
                    data = new_lines
                    if out_path.exists():
                        out_str = str(out_path)
            else:
                # Failure: restore the previous contents and never surface
                # stale data as if it were a fresh result.
                restore = old_raw
                if self.url_output and old_lines:
                    restore = "\n".join(old_lines) + "\n"
                if restore is not None:
                    try:
                        _atomic_write_text(out_path, restore)
                    except Exception as e:
                        logger.error(f"[-] Error restoring {out_path}: {e}")
                data = []
                out_str = str(out_path) if out_path.exists() else None

        elif success and stdout:
            data = [strip_ansi(line.strip()) for line in stdout.splitlines() if line.strip()]
            if self.url_output:
                data = clean_urls(data)

        return ToolResult(
            tool=self.name,
            success=success,
            command=command_str,
            runtime=runtime,
            stdout=stdout,
            stderr=stderr,
            output_file=out_str,
            data=data,
            attempts=attempts,
        )

    def merge_output(self, output_file: Path | str, lines: list[str]) -> Path | None:
        """
        Merge new lines into an existing text output file.

        Keeps previously collected lines, adds new ones, removes duplicates and
        writes atomically.  Used by native-Python tools that write their own
        result file instead of going through execute(output_file=...).
        """
        path = Path(output_file)
        raw_existing: list[str] = []
        if path.exists() and path.is_file():
            try:
                raw_existing = [
                    line.strip()
                    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                    if line.strip()
                ]
            except Exception as e:
                logger.warning(f"[-] Could not read existing output {path}: {e}")

        if isinstance(lines, str):
            lines = [lines]
        new_lines = [str(line).strip() for line in (lines or []) if str(line).strip()]
        existing = raw_existing
        if self.url_output:
            existing = clean_urls(raw_existing)
            new_lines = clean_urls(new_lines)
        merged = sorted(set(existing) | set(new_lines))

        # Compare against the raw contents on disk so a file that still holds
        # legacy decorations is rewritten even when no new line was added.
        if merged and merged != raw_existing:
            try:
                _atomic_write_lines(path, merged)
            except Exception as e:
                logger.error(f"[-] Error merging output to {path}: {e}")
                return None

        return path if path.exists() else None

    def resolve_binary(self, *candidates: str) -> str:
        """
        Resolve binary name using PATH checks.
        """
        resolved = get_binary_path(*candidates)
        return resolved if resolved else (candidates[0] if candidates else self.name)