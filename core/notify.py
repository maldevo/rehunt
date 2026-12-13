"""core/notify.py — webhook notifications for recon diffs.

Enabled automatically when REHUNT_WEBHOOK (or a Slack/Discord alias) is set.
"""

from __future__ import annotations

import json
import urllib.request

from config.config import env_get, logger
from core.identity import identity_for


def webhook_url() -> str | None:
    return (
        env_get("WEBHOOK")
        or env_get("SLACK_WEBHOOK")
        or env_get("DISCORD_WEBHOOK")
    )


def send(message: str, payload: dict | None = None, timeout: int = 8) -> bool:
    """
    POST a notification.  Failures are logged and swallowed — notifications
    must never break a recon run.
    """
    url = webhook_url()
    if not url:
        return False

    body = {"text": message}
    if payload:
        body["payload"] = payload

    try:
        from config.network import NetworkConfig

        request = urllib.request.Request(
            url,
            data=json.dumps(body).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": identity_for(url).user_agent,
            },
            method="POST",
        )
        if NetworkConfig.is_proxy_enabled():
            opener = NetworkConfig.get_urllib_opener(retry=False)
            with opener.open(request, timeout=timeout) as response:
                return 200 <= response.status < 300
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except Exception as exc:
        logger.debug(f"[-] Webhook notification failed: {exc}")
        return False


def notify_diff(scope: str, diff: dict) -> bool:
    collections = diff.get("collections") or {}
    parts = []
    for name, changes in collections.items():
        added = len(changes.get("added", []))
        removed = len(changes.get("removed", []))
        changed = len(changes.get("changed", []))
        if added or removed or changed:
            parts.append(f"{name}: +{added} -{removed} ~{changed}")
    if not parts:
        return False
    message = f"[Rehunt] {scope} recon diff ({diff.get('from')} -> {diff.get('to')})\n" + "\n".join(parts)
    return send(message, payload={"scope": scope, "diff": diff})
