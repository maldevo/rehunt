import json
import re
import time
import hashlib
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger

# Maximum file size to process (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024


class JavascriptWebSocket(BaseTool):
    """
    Tool responsible for detecting WebSocket endpoints (ws://, wss://, socket.io, signalR, stomp) in JS files.
    """
    name = "js_websocket"

    WS_PATTERNS = {
        "ws_urls": r"[\"'](wss?://[^\"'<>]+)[\"']",
        "socket_io": r"(?:io\s*\(\s*[\"'][^\"'<>]*[\"']|\bsocket\.io\b|\.on\s*\(\s*[\"'](?:connect|message|disconnect)[\"'])",
        "signalr": r"(?:HubConnectionBuilder|@microsoft/signalr|\.withUrl\s*\(\s*[\"'][^\"'<>]+[\"'])",
        "stomp": r"(?:Stomp\.client|@stomp/stompjs|stompClient\.connect)",
    }

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "websocket.json"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        ws_findings = {
            "detected": False,
            "protocols": [],
            "endpoints": [],
            "files": {}
        }

        all_endpoints = set()
        detected_protocols = set()

        seen_hashes: set[str] = set()

        for file_path in files:
            if not file_path.is_file() or file_path.name.endswith(".json") or file_path.name.endswith(".txt"):
                continue

            try:
                file_size = file_path.stat().st_size
                if file_size > MAX_FILE_SIZE:
                    continue

                content = file_path.read_text(encoding="utf-8", errors="ignore")

                content_hash = hashlib.md5(content[:8192].encode()).hexdigest()
                if content_hash in seen_hashes:
                    continue
                seen_hashes.add(content_hash)
                file_has = {}

                ws_urls = re.findall(self.WS_PATTERNS["ws_urls"], content, re.I)
                if ws_urls:
                    ws_findings["detected"] = True
                    detected_protocols.add("Native WebSocket (ws/wss)")
                    file_has["ws_urls"] = sorted(set(ws_urls))
                    all_endpoints.update(ws_urls)

                if re.search(self.WS_PATTERNS["socket_io"], content, re.I):
                    ws_findings["detected"] = True
                    detected_protocols.add("Socket.IO")
                    file_has["socket_io"] = True

                if re.search(self.WS_PATTERNS["signalr"], content, re.I):
                    ws_findings["detected"] = True
                    detected_protocols.add("SignalR")
                    file_has["signalr"] = True

                if re.search(self.WS_PATTERNS["stomp"], content, re.I):
                    ws_findings["detected"] = True
                    detected_protocols.add("STOMP")
                    file_has["stomp"] = True

                if file_has:
                    ws_findings["files"][file_path.name] = file_has
            except Exception as e:
                logger.debug(f"[-] Error detecting WebSockets in {file_path.name}: {e}")

        ws_findings["protocols"] = sorted(detected_protocols)
        ws_findings["endpoints"] = sorted(all_endpoints)

        result_data = {
            "scope": scope,
            "websocket_detected": ws_findings["detected"],
            "details": ws_findings,
        }

        try:
            output_file.write_text(json.dumps(result_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving websocket.json: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS WebSocket finished in {runtime}s: Detected = {ws_findings['detected']}.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="websocket_detection",
            runtime=runtime,
            output_file=str(output_file),
            data=result_data,
        )
