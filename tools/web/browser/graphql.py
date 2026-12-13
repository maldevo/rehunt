from __future__ import annotations

import json
import time
from pathlib import Path

from core import http_client
from tools.base import BaseTool, ToolResult
from tools.web.browser._fetch import load_hosts, normalize_url

_GRAPHQL_PROBE_BODY = b'{"query":"query{__typename}"}'
_IDE_MARKERS = (
    "graphiql",
    "apollo-sandbox",
    "graphql-playground",
    "altair-graphql",
    "graphql-voyager",
)
_GRAPHQL_ERROR_MARKERS = (
    "cannot query field",
    "must provide query string",
    "syntax error",
    "graphql",
    "validation error",
    "expected name",
    "unexpected <eof>",
)


def _is_graphql_response(status: int, content_type: str, text: str) -> bool:
    """Return True only on verifiable GraphQL engine/IDE signatures (never bare 400/405)."""
    lower_ct = (content_type or "").lower()
    stripped = (text or "").strip()
    if not stripped:
        return False

    # JSON response (or JSON body) from GraphQL runtime
    if "json" in lower_ct or stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except Exception:
            payload = None
        if isinstance(payload, dict):
            data = payload.get("data")
            if isinstance(data, dict) and "__typename" in data:
                return True
            errors = payload.get("errors")
            if isinstance(errors, list) and errors:
                for entry in errors:
                    if not isinstance(entry, dict):
                        continue
                    msg = str(entry.get("message") or "").lower()
                    if (
                        "locations" in entry
                        or "extensions" in entry
                        or any(marker in msg for marker in _GRAPHQL_ERROR_MARKERS)
                    ):
                        return True

    # GraphQL interactive IDE HTML on 200 OK
    if status == 200 and "html" in lower_ct:
        lower_body = stripped.lower()
        if any(marker in lower_body for marker in _IDE_MARKERS):
            return True

    return False


class GraphQLTool(BaseTool):
    name = "graphql"

    COMMON_PATHS = [
        "/graphql",
        "/api/graphql",
        "/v1/graphql",
        "/query",
        "/gql",
    ]

    def run(self, input_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        hosts = load_hosts(input_file)
        found: set[str] = set()
        for host in hosts:
            base = normalize_url(host).rstrip("/")
            for path in self.COMMON_PATHS:
                url = f"{base}{path}"
                try:
                    resp = http_client.request(
                        url,
                        method="POST",
                        headers={
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                        },
                        data=_GRAPHQL_PROBE_BODY,
                        timeout=6,
                    )
                except Exception:
                    continue

                ct = resp.header("content-type", "")
                if _is_graphql_response(resp.status, ct, resp.text):
                    found.add(url)
                    continue

                # If POST isn't accepted (405) or returned 200 without JSON, inspect GET for IDE only
                if resp.status == 405:
                    try:
                        get_resp = http_client.get(url, timeout=6)
                    except Exception:
                        continue
                    if _is_graphql_response(
                        get_resp.status,
                        get_resp.header("content-type", ""),
                        get_resp.text,
                    ):
                        found.add(url)

        sorted_data = sorted(found)
        out_str = None
        if output_file:
            merged_path = self.merge_output(output_file, sorted_data)
            out_str = str(merged_path) if merged_path else None

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"graphql discovery on {len(hosts)} targets",
            runtime=round(time.time() - start, 2),
            stdout="\n".join(sorted_data),
            output_file=out_str,
            data=sorted_data,
        )
