import json

import core.notify as notify


class _Response:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_webhook_sends_automatically_when_env_is_set(monkeypatch):
    monkeypatch.setenv("REHUNT_WEBHOOK", "https://example.net/webhooks/rehunt/test")
    captured = {}

    def fake_urlopen(request, timeout=8):
        captured["url"] = request.full_url
        captured["body"] = json.loads(request.data.decode())
        return _Response()

    monkeypatch.setattr(notify.urllib.request, "urlopen", fake_urlopen)

    diff = {
        "from": "run-1",
        "to": "run-2",
        "collections": {"hosts": {"added": ["a.example.com"], "removed": [], "changed": []}},
    }
    assert notify.notify_diff("example.com", diff) is True
    assert captured["url"] == "https://example.net/webhooks/rehunt/test"
    assert captured["body"]["payload"]["scope"] == "example.com"
    assert "hosts: +1" in captured["body"]["text"]


def test_missing_webhook_is_not_an_error(monkeypatch):
    for name in ("REHUNT_WEBHOOK", "REHUNT_SLACK_WEBHOOK", "REHUNT_DISCORD_WEBHOOK"):
        monkeypatch.delenv(name, raising=False)
    assert notify.notify_diff("example.com", {"collections": {}}) is False
