"""
core/connectivity.py
────────────────────
Transient network-failure detection and recovery.

The recon pipeline must survive a Wi-Fi drop, a VPN reconnect or a short ISP
outage.  Instead of failing a tool immediately, Rehunt:

  1. classifies the error (DNS/route/reset/timeout = transient; HTTP 401/403
     and ordinary command errors = not transient),
  2. probes connectivity to a stable endpoint,
  3. waits with exponential backoff while the network is down (bounded by
     ``REHUNT_NET_MAX_WAIT``), and
  4. retries the same request/tool once connectivity returns.

Environment (``REHUNT_*``; legacy ``HUNTERGPT_*`` still works):

    REHUNT_NET_RETRY=1              enable recovery (0 disables it)
    REHUNT_NET_MAX_WAIT=600         max seconds to wait per outage
    REHUNT_NET_HTTP_WAIT=60         max seconds per urllib request
    REHUNT_NET_RETRIES=2            fast retries while the network is up
    REHUNT_NET_BACKOFF=2            base backoff in seconds
    REHUNT_NET_PROBE=1.1.1.1        connectivity probe host
    REHUNT_NET_PROBE_PORT=443       connectivity probe port

Nothing here retries HTTP 4xx/5xx responses or non-network command failures.
"""

from __future__ import annotations

import errno
import http.client
import random
import socket
import ssl
import threading
import time
import urllib.error
from typing import Callable, TypeVar

from config.config import env_get, logger

T = TypeVar("T")

_TRANSIENT_ERRNOS = frozenset(
    {
        errno.ENETDOWN,
        errno.ENETUNREACH,
        errno.EHOSTUNREACH,
        errno.ECONNREFUSED,
        errno.ECONNRESET,
        errno.ECONNABORTED,
        errno.ETIMEDOUT,
        errno.EAI_AGAIN if hasattr(errno, "EAI_AGAIN") else errno.EAGAIN,
    }
)

# Text fragments emitted by Python, curl, Go tools (httpx/subfinder/naabu) and
# Playwright when the network is the problem.
_TRANSIENT_TEXT = (
    "name or service not known",
    "temporary failure in name resolution",
    "nodename nor servname",
    "no address associated with hostname",
    "could not resolve",
    "failed to resolve",
    "network is unreachable",
    "network is down",
    "no route to host",
    "connection refused",
    "connection reset",
    "connection aborted",
    "connection timed out",
    "i/o timeout",
    "timed out",
    "timeout",
    "deadline exceeded",
    "eai_again",
    "eai again",
    "temporary failure",
    "ssl handshake",
    "handshake timeout",
    "remote end closed connection",
    "server closed the connection",
    "connection closed",
    "eof occurred",
    "proxy connect",
    "tunnel connection failed",
    "underlying connection was closed",
)


def _env_float(name: str, default: float) -> float:
    try:
        return max(0.0, float(env_get(name, str(default)) or default))
    except (TypeError, ValueError):
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(env_get(name, str(default)) or default))
    except (TypeError, ValueError):
        return default


def network_retry_enabled() -> bool:
    value = (env_get("NET_RETRY", "1") or "1").strip().lower()
    return value not in {"0", "false", "no", "off"}


def max_wait() -> float:
    """Longest wait (seconds) for the internet to return, per outage."""
    return _env_float("NET_MAX_WAIT", 600.0)


def http_wait() -> float:
    """Longest wait for a single Python HTTP request."""
    return _env_float("NET_HTTP_WAIT", 60.0)


def fast_retries() -> int:
    """Retries allowed while the network is reachable but a request failed."""
    return _env_int("NET_RETRIES", 2)


def base_delay() -> float:
    return _env_float("NET_BACKOFF", 2.0)


def probe_host() -> str:
    return (env_get("NET_PROBE", "1.1.1.1") or "1.1.1.1").strip()


def probe_port() -> int:
    return _env_int("NET_PROBE_PORT", 443) or 443


# ── state ────────────────────────────────────────────────────────────────────
_lock = threading.RLock()
_wait_lock = threading.Lock()
_offline = False
_offline_reason = ""
_offline_since = 0.0
_last_wait_failed_at = 0.0
_probe_at = 0.0
_probe_ok = True
_PROBE_CACHE = 2.0
_WAIT_COOLDOWN = 30.0


def is_offline() -> bool:
    with _lock:
        return _offline


def mark_offline(reason: str = "") -> None:
    global _offline, _offline_reason, _offline_since
    with _lock:
        was_offline = _offline
        _offline = True
        _offline_reason = (reason or "").strip()[:200]
        if not was_offline:
            _offline_since = time.monotonic()
            logger.warning(
                f"[-] Network unavailable{': ' + _offline_reason if _offline_reason else ''}. "
                "Waiting for connectivity..."
            )
        else:
            logger.debug(f"[-] Network still unavailable: {_offline_reason}")


def mark_online(reason: str = "") -> None:
    global _offline, _offline_reason, _offline_since
    with _lock:
        was_offline = _offline
        _offline = False
        _offline_reason = ""
        _offline_since = 0.0
    if was_offline:
        suffix = f" ({reason})" if reason else ""
        logger.info(f"[+] Network connectivity restored{suffix}; resuming.")


# ── classification ──────────────────────────────────────────────────────────
def is_transient_text(text: object) -> bool:
    """True when *text* looks like a connectivity failure, not an app error."""
    low = str(text or "").lower()
    if not low:
        return False
    return any(pattern in low for pattern in _TRANSIENT_TEXT)


def is_transient_error(exc: BaseException | None) -> bool:
    """True when *exc* is a DNS/route/reset/timeout failure."""
    if exc is None:
        return False
    if isinstance(exc, (KeyboardInterrupt, SystemExit)):
        return False
    # HTTP responses are decisions, not connectivity problems.
    if isinstance(exc, urllib.error.HTTPError):
        return False

    reason = getattr(exc, "reason", exc)
    for obj in (exc, reason):
        if isinstance(obj, socket.gaierror):
            return True
        if isinstance(obj, (TimeoutError, socket.timeout, ConnectionError)):
            return True
        if isinstance(obj, http.client.RemoteDisconnected):
            return True
        if isinstance(obj, ssl.SSLError):
            text = str(obj).lower()
            if "timed out" in text or "handshake" in text:
                return True
        err_no = getattr(obj, "errno", None)
        if err_no in _TRANSIENT_ERRNOS:
            return True

    return is_transient_text(reason) or is_transient_text(f"{type(exc).__name__}: {exc}")


def _detail(exc: BaseException) -> str:
    reason = getattr(exc, "reason", None) or exc
    return f"{type(exc).__name__}: {reason}".replace("\n", " ")[:200]


# ── probing ─────────────────────────────────────────────────────────────────
def _probe_target() -> tuple[str, int]:
    """Probe the proxy when one is configured, otherwise a stable public host."""
    try:
        from config.network import NetworkConfig
    except Exception:
        NetworkConfig = None  # type: ignore[assignment]

    if NetworkConfig is not None and NetworkConfig.proxy:
        import urllib.parse

        parts = urllib.parse.urlsplit(NetworkConfig.proxy)
        if parts.hostname:
            return parts.hostname, parts.port or probe_port()
    return probe_host(), probe_port()


def _do_probe() -> bool:
    host, port = _probe_target()
    try:
        # With a SOCKS proxy PySocks replaces socket.socket globally, which
        # would send this connect *through* Tor (asking it to reach the proxy
        # itself).  Use the untouched socket class for the local probe.
        try:
            from config.network import NetworkConfig
        except Exception:
            NetworkConfig = None  # type: ignore[assignment]

        if NetworkConfig is not None and hasattr(NetworkConfig, "direct_connect"):
            with NetworkConfig.direct_connect((host, port), timeout=3.0):
                pass
            return True

        with socket.create_connection((host, port), timeout=3.0):
            pass
        return True
    except OSError:
        return False


def probe(force: bool = False) -> bool:
    """
    Cheap connectivity check (cached for two seconds).

    A reachable probe means the local network/route is usable; it does not
    mean the target host itself is reachable.
    """
    global _probe_at, _probe_ok
    now = time.monotonic()
    with _lock:
        if not force and now - _probe_at < _PROBE_CACHE:
            return _probe_ok
        _probe_at = now
        _probe_ok = _do_probe()
        return _probe_ok


# ── waiting ─────────────────────────────────────────────────────────────────
def backoff_delay(attempt: int) -> float:
    delay = base_delay() * (2 ** min(max(0, attempt), 5))
    delay = min(delay, 30.0)
    # ±20% jitter avoids many workers retrying in lockstep.
    return max(0.0, delay * (0.8 + random.random() * 0.4))


def wait_until_ready(max_wait_seconds: float | None = None) -> bool:
    """
    Block until the network is reachable or the budget expires.

    Returns ``True`` immediately when online, and ``False`` when another
    worker recently exhausted its wait (so the caller can fail fast instead of
    stalling every remaining request).
    """
    global _last_wait_failed_at

    with _lock:
        if not _offline:
            return True
        reason = _offline_reason
        if time.monotonic() - _last_wait_failed_at < _WAIT_COOLDOWN:
            return False
        budget = max_wait() if max_wait_seconds is None else max(0.0, max_wait_seconds)

    with _wait_lock:
        with _lock:
            if not _offline:
                return True
            reason = _offline_reason
            budget = max_wait() if max_wait_seconds is None else max(0.0, max_wait_seconds)

        # The network may already be back; check before sleeping.
        if probe(force=True):
            mark_online("probe reachable")
            return True

        logger.warning(
            f"[-] Network is down{': ' + reason if reason else ''}. "
            f"Waiting up to {int(budget)}s for it to return..."
        )
        deadline = time.monotonic() + budget
        attempt = 0
        while time.monotonic() < deadline:
            delay = min(backoff_delay(attempt), max(0.0, deadline - time.monotonic()))
            if delay <= 0:
                break
            time.sleep(delay)
            if probe(force=True):
                mark_online("probe reachable")
                return True
            attempt += 1

        with _lock:
            _last_wait_failed_at = time.monotonic()
        logger.warning(
            f"[-] Network still unavailable after {int(budget)}s; "
            "deferring network work (completed results are kept)."
        )
        return False


# ── generic retry helper ────────────────────────────────────────────────────
def retry_call(
    func: Callable[[], T],
    description: str = "network request",
    max_wait_seconds: float | None = None,
) -> T:
    """
    Call *func*, retrying transient connectivity failures.

    Raises the last transient exception when the retry budget is exhausted.
    Non-transient exceptions and HTTP errors are raised immediately.
    """
    if not network_retry_enabled():
        return func()

    budget = http_wait() if max_wait_seconds is None else max_wait_seconds
    deadline = time.monotonic() + budget
    attempt = 0

    while True:
        try:
            result = func()
        except BaseException as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            try:
                from config.network import NetworkConfig

                NetworkConfig.note_tls_error(exc)
            except Exception:
                pass
            if not is_transient_error(exc):
                raise
            detail = _detail(exc)
            attempt += 1

            if probe():
                mark_online()
                if attempt > fast_retries():
                    raise
                delay = min(10.0, base_delay() * attempt)
                logger.warning(
                    f"[-] {description}: {detail}; retrying in {delay:.1f}s "
                    f"(attempt {attempt})"
                )
                if delay > 0:
                    time.sleep(delay)
                continue

            mark_offline(detail)
            remaining = max(0.0, deadline - time.monotonic())
            if remaining <= 0 or not wait_until_ready(remaining):
                raise
            logger.info(f"[+] Network restored; retrying {description}.")
            continue

        mark_online()
        return result


class RetryingOpener:
    """Drop-in wrapper for ``urllib`` openers that retries transient outages."""

    def __init__(self, opener, max_wait_seconds: float | None = None, description: str = "HTTP request"):
        self._opener = opener
        self._max_wait = max_wait_seconds
        self._description = description

    def open(self, fullurl, data=None, timeout=None):  # noqa: A003 (urllib API)
        return retry_call(
            lambda: self._opener.open(fullurl, data=data, timeout=timeout),
            description=self._description,
            max_wait_seconds=self._max_wait,
        )

    def __getattr__(self, name):
        return getattr(self._opener, name)
