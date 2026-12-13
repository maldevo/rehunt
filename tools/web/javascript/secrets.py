"""
tools/web/javascript/secrets.py
───────────────────────────────
JavaScript analysis stage for secret discovery.

The detection rules live in ``secret_rules`` and the filesystem walk / artifact
writing lives in ``secret_engine``.  This tool only owns the workspace contract:
scan ``<scope>/javascript/files`` (including recovered source-map sources),
reuse a fresh result instead of scanning twice, and return a payload that keeps
the legacy ``secrets`` mapping working for the AI stage.

Raw credential values are only ever persisted in ``secrets-raw.json``
(mode ``0600``); the default view is masked.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from config.config import get_scope_cache_dir, logger
from tools.base import BaseTool, ToolResult
from tools.web.javascript.secret_engine import (
    cached_artifacts,
    compat_view,
    load_records,
    scan_paths,
    scan_signature,
    write_artifacts,
)


class JavascriptSecrets(BaseTool):
    """
    Detect hardcoded API keys, OAuth tokens, JWTs, cloud credentials, database
    connection strings and private keys in downloaded JavaScript.
    """

    name = "js_secrets"
    network = False

    def run(
        self,
        scope: str,
        files: list[Path] | None = None,
        *,
        force: bool = False,
        gitleaks: bool | None = None,
    ) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        root = base_dir / "files"

        if not root.exists():
            msg = f"[-] No downloaded JavaScript found in {root}."
            logger.warning(msg)
            return ToolResult(
                tool=self.name,
                success=False,
                command="secret_detection",
                runtime=0,
                stderr=msg,
            )

        signature = scan_signature(root)
        cached = None if force else cached_artifacts(base_dir, root, signature)

        if cached is not None:
            records = load_records(base_dir) or []
            data = dict(cached)
            data["cached"] = True
            logger.info(
                f"[+] JS Secrets: reusing cached results "
                f"({data.get('total', 0)} findings, sources unchanged)."
            )
        else:
            records = scan_paths(root, gitleaks=gitleaks)
            write_artifacts(
                base_dir,
                scope,
                records,
                files_scanned=signature.get("files", 0),
                signature=signature,
            )
            try:
                data = json.loads(
                    (base_dir / "secrets.json").read_text(encoding="utf-8")
                )
            except Exception as exc:
                logger.error(f"[-] Error reading newly written secrets.json: {exc}")
                data = {
                    "scope": scope,
                    "total": len(records),
                    "findings": [],
                }
            data["cached"] = False

        findings = [item for item in data.get("findings", []) if isinstance(item, dict)]
        data["secrets"] = compat_view(findings)
        data["total_secrets_found"] = len(findings)
        data["total_files_with_secrets"] = len(data["secrets"])

        runtime = round(time.time() - start_time, 2)
        failed = sum(1 for item in findings if item.get("severity") == "critical")
        logger.info(
            f"[+] JS Secrets finished in {runtime}s: {len(findings)} findings "
            f"({failed} critical)."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command="secret_detection",
            runtime=runtime,
            output_file=str(base_dir / "secrets.json"),
            data=data,
        )
