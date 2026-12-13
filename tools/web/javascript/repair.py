import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from tools.web.javascript.encoding import (
    available_codecs,
    looks_like_binary,
    sniff_and_decode,
    sniff_compression,
)
from config.config import CACHE_DIR, get_scope_cache_dir, logger


class JavascriptCacheRepair(BaseTool):
    """
    Tool that repairs JavaScript already cached in a compressed state.

    Downloads made before the downloader decoded Content-Encoding explicitly can
    be sitting on disk as raw brotli/gzip/zstd streams. Those files are unreadable
    and any parser pointed at them produces nonsense, so this rewrites them in
    place and refreshes the manifest and beautified copies that describe them.
    """

    name = "js_cache_repair"

    def run(
        self,
        scope: str | None = None,
        base_dir: Path | str | None = None,
        dry_run: bool = False,
        refresh_beautified: bool = True,
    ) -> ToolResult:
        start_time = time.time()
        # Explicit base_dir allows repairing a cache-shaped tree that lives outside
        # the target workspace (e.g. output collected under an engagement folder).
        if base_dir is not None:
            base_dir = Path(base_dir)
        else:
            if not scope:
                raise ValueError("run() needs either a scope or a base_dir")
            base_dir = get_scope_cache_dir(scope, "javascript")

        label = scope or str(base_dir)
        files_dir = base_dir / "files"
        beautified_dir = base_dir / "beautified"
        manifest_file = base_dir / "manifest.json"

        if not files_dir.exists():
            msg = f"[-] No cached JavaScript files for {label} at {files_dir}"
            logger.warning(msg)
            return ToolResult(tool=self.name, success=False, command="repair", runtime=0, stderr=msg)

        manifest: list[dict] = []
        if manifest_file.exists():
            try:
                manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            except Exception as e:
                logger.warning(f"[-] Could not parse manifest.json for {label}: {e}")
                manifest = []
        entries_by_file = {e.get("file"): e for e in manifest if e.get("file")}

        repaired: list[str] = []
        unrecoverable: list[str] = []
        unverified: list[str] = []
        untouched = 0

        # Brotli bodies carry no magic number, so without the codec a brotli stream
        # is indistinguishable from JavaScript that legitimately embeds raw bytes.
        # Reporting those as "already readable" would be a false all-clear.
        can_try_brotli = available_codecs().get("br", False)

        for file_path in sorted(files_dir.glob("*")):
            if not file_path.is_file():
                continue

            raw = file_path.read_bytes()

            # Evidence-based: only a successful decode identifies a file that was
            # cached compressed. JS carrying embedded binary is left alone.
            sniffed = sniff_and_decode(raw)
            if sniffed is None:
                magic = sniff_compression(raw)
                if magic is not None and looks_like_binary(raw):
                    unrecoverable.append(f"{file_path.name} ({magic} stream, decode failed)")
                elif not can_try_brotli and looks_like_binary(raw):
                    unverified.append(file_path.name)
                else:
                    untouched += 1
                continue

            content, decoding = sniffed
            rel_path = f"files/{file_path.name}"
            if not dry_run:
                file_path.write_bytes(content)

                entry = entries_by_file.get(rel_path)
                if entry is not None:
                    entry["size"] = len(content)
                    entry["sha256"] = hashlib.sha256(content).hexdigest()
                    entry["decoding"] = decoding
                    entry["raw_size"] = len(raw)
                    entry["repaired"] = True

                # A stale beautified copy was produced from the compressed bytes and
                # would otherwise be reused verbatim, so drop it to force a rebuild.
                if refresh_beautified:
                    stale = beautified_dir / file_path.name
                    if stale.exists():
                        stale.unlink()

            repaired.append(rel_path)

        if not dry_run and repaired and manifest:
            try:
                manifest_file.write_text(json.dumps(manifest, indent=4), encoding="utf-8")
            except Exception as e:
                logger.error(f"[-] Error writing manifest.json for {label}: {e}")

        for name in unrecoverable:
            logger.warning(f"[-] {label}: could not repair {name}")

        if unverified:
            logger.warning(
                f"[-] {label}: {len(unverified)} file(s) left unverified because the brotli "
                f"codec is unavailable (e.g. {unverified[0]}). Install it "
                f"(`apt install python3-brotli`) and re-run to classify them."
            )

        runtime = round(time.time() - start_time, 2)
        action = "Would repair" if dry_run else "Repaired"
        logger.info(
            f"[+] JS Cache Repair ({label}) finished in {runtime}s: "
            f"{action.lower()} {len(repaired)}, {untouched} already readable, "
            f"{len(unrecoverable)} unrecoverable"
            + (f", {len(unverified)} unverified (no brotli)" if unverified else "")
            + "."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"repair{' --dry-run' if dry_run else ''} {label}",
            runtime=runtime,
            output_file=str(manifest_file) if manifest_file.exists() else None,
            data=repaired,
        )


def _iter_scopes() -> list[str]:
    """Scopes that have a JavaScript cache directory on disk."""
    if not CACHE_DIR.exists():
        return []
    return sorted(
        p.name for p in CACHE_DIR.iterdir() if (p / "javascript" / "files").is_dir()
    )


def _find_cache_dirs(root: Path) -> list[Path]:
    """Locate every `<...>/javascript/files` cache under an arbitrary root."""
    found = []
    for candidate in sorted(root.rglob("javascript")):
        if (candidate / "files").is_dir():
            found.append(candidate)
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Repair JavaScript cached as raw compressed streams (Content-Encoding bug)."
    )
    parser.add_argument("scope", nargs="?", help="Scope/domain to repair, e.g. eventcore.io")
    parser.add_argument("--all", action="store_true", help="Repair every cached scope")
    parser.add_argument("--scan", metavar="ROOT", help="Repair every javascript cache dir under ROOT")
    parser.add_argument("--dry-run", action="store_true", help="Report without writing changes")
    args = parser.parse_args(argv)

    if not args.scope and not args.all and not args.scan:
        parser.error("provide a scope, --all, or --scan ROOT")

    tool = JavascriptCacheRepair()
    total = 0

    if args.scan:
        root = Path(args.scan).expanduser()
        if not root.is_dir():
            logger.error(f"[-] Not a directory: {root}")
            return 1
        cache_dirs = _find_cache_dirs(root)
        if not cache_dirs:
            logger.warning(f"[-] No javascript cache directories found under {root}")
            return 1
        for cache_dir in cache_dirs:
            res = tool.run(base_dir=cache_dir, dry_run=args.dry_run)
            if res.success:
                total += len(res.data)
        target_count = len(cache_dirs)
    else:
        scopes = _iter_scopes() if args.all else [args.scope]
        if not scopes:
            logger.warning("[-] No cached JavaScript scopes found.")
            return 1
        for scope in scopes:
            res = tool.run(scope=scope, dry_run=args.dry_run)
            if res.success:
                total += len(res.data)
        target_count = len(scopes)

    action = "would be repaired" if args.dry_run else "repaired"
    logger.info(f"[+] Done: {total} file(s) {action} across {target_count} cache dir(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
