"""Shared, thread-safe, proxy/TLS/rate-limit compliant page fetcher for browser recon tools."""

from __future__ import annotations

import threading
from pathlib import Path

from config.config import logger
from core import http_client
from core.http_client import Response

_CACHE_LOCK = threading.Lock()
_ACTIVE_CACHE: dict[str, Response | None] | None = None
_INFLIGHT: dict[str, threading.Event] = {}


def begin_page_cache() -> dict[str, Response | None]:
    global _ACTIVE_CACHE
    with _CACHE_LOCK:
        _ACTIVE_CACHE = {}
        _INFLIGHT.clear()
        return _ACTIVE_CACHE


def end_page_cache() -> None:
    global _ACTIVE_CACHE
    with _CACHE_LOCK:
        _ACTIVE_CACHE = None
        for ev in _INFLIGHT.values():
            ev.set()
        _INFLIGHT.clear()


def normalize_url(host: str) -> str:
    raw = (host or "").strip()
    if raw.startswith(("http://", "https://")):
        return raw
    return f"https://{raw}"


def load_hosts(input_file: Path | str) -> list[str]:
    target_path = Path(input_file)
    if not target_path.exists():
        return []
    try:
        return [
            line.strip()
            for line in target_path.read_text(errors="ignore").splitlines()
            if line.strip()
        ]
    except Exception as exc:
        logger.error(f"[-] Error reading input {target_path}: {exc}")
        return []


def fetch_page(host_or_url: str, *, timeout: float = 10.0) -> Response | None:
    """Fetch a host page once via core.http_client (respects proxy/Tor/TLS/rate)."""
    url = normalize_url(host_or_url)
    wait_event: threading.Event | None = None
    own_event: threading.Event | None = None
    cache: dict[str, Response | None] | None = None

    while True:
        with _CACHE_LOCK:
            cache = _ACTIVE_CACHE
            if cache is None:
                break
            if url in cache:
                return cache[url]
            wait_event = _INFLIGHT.get(url)
            if wait_event is None:
                own_event = threading.Event()
                _INFLIGHT[url] = own_event
                break
        wait_event.wait(timeout=max(float(timeout) + 2.0, 5.0))

    try:
        resp = http_client.get(url, timeout=timeout)
    except Exception:
        resp = None
    finally:
        if own_event is not None:
            with _CACHE_LOCK:
                if _ACTIVE_CACHE is cache and cache is not None:
                    cache[url] = resp
                _INFLIGHT.pop(url, None)
                own_event.set()
    return resp
