"""
tools/web/javascript/secret_scanner.py
──────────────────────────────────────
Secret scanning shared by the recon phase and the JavaScript agent.

Historically this module carried its own small regex list, which drifted from
the JavaScript analysis stage.  It now delegates to the shared provider-aware
engine (``secret_rules`` + ``secret_engine``) so both phases detect exactly the
same credentials.

The tool API is unchanged: ``SecretScanner().run(root, output_file=None)``
returns structured records and optionally writes a JSON list.  Callers that
want the canonical masked/raw artifact set use ``secret_engine.write_artifacts``
(the recon secret role does).
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from tools.web.javascript.secret_engine import scan_paths


class SecretScanner(BaseTool):
    name = "secrets"
    network = False

    def run(
        self,
        root: Path | str,
        output_file: Path | str | None = None,
        *,
        gitleaks: bool | None = None,
    ) -> ToolResult:
        start = time.time()
        root_path = Path(root)
        result = ToolResult(
            tool=self.name,
            success=False,
            command=f"secret scan {root_path}",
            runtime=0,
        )

        if not root_path.exists():
            result.stderr = f"path not found: {root_path}"
            return result

        records = scan_paths(root_path, gitleaks=gitleaks)

        result.success = True
        result.data = records
        result.runtime = round(time.time() - start, 2)
        result.stdout = "\n".join(
            f"[{item.get('provider', 'Unknown')}] {item.get('file', '')}:"
            f"{item.get('line', 0)} {item.get('masked_value', '')}"
            for item in records
        )
        if output_file:
            path = Path(output_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(f".{path.name}.tmp")
            try:
                tmp.write_text(json.dumps(records, indent=2), encoding="utf-8")
                import os

                os.replace(tmp, path)
            finally:
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass
            result.output_file = str(path)
        return result
