import json
from pathlib import Path

from config.config import logger
from roles.recon.base import BaseReconRole
from tools.web.javascript.secret_engine import (
    compat_view,
    scan_paths,
    scan_signature,
    write_artifacts,
)


class SecretScanRole(BaseReconRole):
    """
    Canonical secret-discovery stage for the JavaScript workspace.

    Delegates detection to the shared provider-aware engine and writes the
    masked/raw artifact set:

        secrets.json          masked (safe to share)
        secrets.txt           masked, one line per finding
        secrets-raw.json      unmasked, chmod 0600, local only
        ai_api_keys.json      AI-provider subset
        api_keys.json         cloud / payment / comms / VCS subset
    """

    requires_network = False
    name = "Secret Scanning"
    cache_subdir = "javascript"
    memory_key = "secrets"
    store_collection = "secrets"
    scope_filter_strict = False
    input_paths = ["javascript/files"]
    resume_skip = True

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)

        files_dir = out_dir / "files"
        if not files_dir.exists():
            self.mark_skipped(
                "no downloaded JavaScript files "
                "(run: python3 rehunt.py recon <scope>)"
            )
            self.print_summary(0, out_dir / "secrets.txt")
            return []

        signature = scan_signature(files_dir)
        records = scan_paths(files_dir)

        try:
            write_artifacts(
                out_dir,
                scope,
                records,
                files_scanned=signature.get("files", 0),
                signature=signature,
            )
        except Exception as exc:
            logger.error(f"[-] Error writing secret artifacts: {exc}", exc_info=True)
            self.mark_failed(f"could not write secret artifacts: {exc}")
            self.print_summary(0, out_dir / "secrets.txt")
            return []

        try:
            wrapper = json.loads((out_dir / "secrets.json").read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning(f"[-] Could not read secrets.json after scan: {exc}")
            wrapper = {}

        findings = [
            item for item in wrapper.get("findings", []) if isinstance(item, dict)
        ]
        lines = [
            f"[{item.get('severity', 'info')}] {item.get('provider', 'Unknown')} "
            f"{item.get('type', 'Secret')} :: {item.get('masked_value', '')} :: "
            f"{item.get('file', '')}:{item.get('line', 0)}"
            for item in findings
        ]

        txt_file = out_dir / "secrets.txt"
        self.new_values = set(lines)
        self.last_output = txt_file
        self.saved_count = len(lines)

        for line, item in zip(lines, findings):
            self.store_metadata[line] = {
                "rule": item.get("rule"),
                "provider": item.get("provider"),
                "type": item.get("type"),
                "category": item.get("category"),
                "severity": item.get("severity"),
                "confidence": item.get("confidence"),
                "file": item.get("file"),
                "line": item.get("line"),
                "masked_value": item.get("masked_value"),
                "publishable": item.get("publishable"),
                "entropy": item.get("entropy"),
            }

        self.update_recon_memory(memory, lines)
        self.print_summary(len(lines), txt_file)

        # Keep the AI-compatible view available to callers that use the role
        # directly (the agent's analyse phase reuses the artifacts).
        try:
            memory.set(
                "analysis",
                "javascript_secrets",
                {
                    "total": len(lines),
                    "summary": wrapper.get("summary", {}),
                    "files": compat_view(findings),
                },
            )
        except Exception as exc:
            logger.debug(f"[-] Could not cache secret summary in memory: {exc}")

        return lines
