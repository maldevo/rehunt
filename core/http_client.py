"""
core/http_client.py
───────────────────
TLS- and HTTP/2-consistent HTTP client.

Headers alone are not enough: WAFs also fingerprint the TLS ClientHello
(JA3/JA4) and the HTTP/2 settings.  Python's ``urllib``/``ssl`` stack and Go
tools have very distinctive handshakes, no matter which User-Agent they send.

``curl_cffi`` performs a real browser handshake (OpenSSL/BoringSSL profile,
HTTP/2 settings and header order).  This module wraps it with:

* the same per-host browser identity as the rest of Rehunt,
* one cookie jar per host (solved challenges are reused),
* proxy/SSL settings from :class:`config.network.NetworkConfig`,
* a transparent fallback to the urllib path when ``curl_cffi`` is missing.

Usage::

    from core.http_client import get, get_once, available

    status, location, body = get_once(url, timeout=10)
"""

from __future__ import annotations

import threading
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin, urlsplit

from core.identity import Identity, identity_for
from core.rate import wait as _rate_wait

try:  # optional dependency
    from curl_cffi import requests as _cffi  # type: ignore

    _AVAILABLE = True
except Exception:  # pragma: no cover - depends on the environment
    _cffi = None  # type: ignore
    _AVAILABLE = False


_SESSIONS: dict[tuple[str, str], Any] = {}
_LOCK = threading.Lock()


def available() -> bool:
    """True when TLS impersonation is usable in this interpreter."""
    return _AVAILABLE


@dataclass
class Response:
    """Minimal response container shared by both backends."""

    status: int = 0
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    history: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="ignore")

    def header(self, name: str, default: str = "") -> str:
        wanted = name.lower()
        for key, value in self.headers.items():
            if key.lower() == wanted:
                return value
        return default


def impersonate_for(identity: Identity | None, target: str = "") -> str:
    """
    Map a Rehunt identity to the closest curl_cffi browser profile.

    Only profiles shipped by the installed curl_cffi build are returned; the
    generic aliases ("chrome", "firefox", "safari") exist in every version.
    """
    ident = identity or identity_for(target)
    ua = ident.user_agent
    if ident.is_firefox:
        return "firefox144" if "Firefox/145" in ua or "Firefox/144" in ua else "firefox"
    if ident.is_safari:
        if "iPhone" in ua or "iPad" in ua:
            return "safari260_ios" if "Version/26" in ua else "safari_ios"
        return "safari2601" if "Version/26" in ua else "safari"
    if "Edg/" in ua:
        return "chrome136"
    if "Chrome/142" in ua:
        return "chrome142"
    if "Chrome/141" in ua:
        # Nearest shipped profile: one minor version ahead of the UA.
        return "chrome142"
    return "chrome"


def _session_key(url: str, proxy: str | None = None) -> tuple[str, str, str]:
    from urllib.parse import urlsplit

    try:
        host = (urlsplit(url).hostname or "").lower()
    except ValueError:
        host = ""
    return host, impersonate_for(None, url), proxy or ""


def session_for(url: str, proxy: str | None = None):
    """Return a cached session (its own cookie jar) for the URL's host."""
    if not _AVAILABLE:
        return None
    key = _session_key(url, proxy)
    with _LOCK:
        session = _SESSIONS.get(key)
        if session is None:
            session = _cffi.Session(impersonate=key[1])
            try:
                from config.network import NetworkConfig

                active_proxy = proxy or NetworkConfig.proxy
                if active_proxy:
                    session.proxies = {
                        "http": active_proxy,
                        "https": active_proxy,
                    }
                session.verify = NetworkConfig.verify_ssl
                session.timeout = NetworkConfig.timeout
            except Exception:
                pass
            _SESSIONS[key] = session
        return session


def _cffi_request(
    url: str,
    *,
    method: str,
    headers: dict[str, str] | None,
    timeout: float | int,
    allow_redirects: bool,
    max_redirects: int,
    proxy: str | None = None,
    data: bytes | None = None,
) -> Response:
    session = session_for(url, proxy=proxy)
    if session is None:
        raise RuntimeError("curl_cffi unavailable")
    kwargs: dict[str, Any] = {
        "headers": headers or {},
        "timeout": timeout,
        "allow_redirects": allow_redirects,
    }
    if data is not None:
        kwargs["data"] = data
    if allow_redirects:
        kwargs["max_redirects"] = max_redirects
    raw = session.request(method, url, **kwargs)
    body = raw.content if isinstance(raw.content, (bytes, bytearray)) else bytes(raw.content or b"")
    return Response(
        status=int(raw.status_code or 0),
        url=str(raw.url or url),
        headers={str(k): str(v) for k, v in (raw.headers or {}).items()},
        body=bytes(body),
        history=[str(item.url) for item in (raw.history or [])],
    )


def _urllib_request(
    url: str,
    *,
    method: str,
    headers: dict[str, str] | None,
    timeout: float | int,
    allow_redirects: bool,
    max_redirects: int,
    proxy: str | None = None,
    data: bytes | None = None,
) -> Response:
    from config.network import NetworkConfig

    if allow_redirects:
        opener = NetworkConfig.get_urllib_opener(retry=False, proxy=proxy)
    else:
        from tools.recon.hunt import _NoRedirect  # local import, no cycle at import time

        opener = NetworkConfig.get_urllib_opener(
            redirect_handler=_NoRedirect(), retry=False, proxy=proxy
        )
    if headers:
        # ``request()`` already built the complete, identity-coherent header
        # block for the *logical* URL (important when routing through a
        # gateway, whose host must not replace the target's identity).
        request = urllib.request.Request(url, data=data, headers=headers)
    else:
        request = NetworkConfig.make_request(url)
        if data is not None:
            request.data = data
    if method.upper() != "GET":
        request.method = method.upper()
    try:
        with opener.open(request, timeout=timeout) as response:
            return Response(
                status=int(getattr(response, "status", 0) or 0),
                url=str(getattr(response, "url", url) or url),
                headers={str(k): str(v) for k, v in (response.headers or {}).items()},
                body=response.read(),
            )
    except Exception as exc:
        status = int(getattr(exc, "code", 0) or 0)
        exc_headers = getattr(exc, "headers", None) or {}
        try:
            body = exc.read()
        except Exception:
            body = b""
        if not status:
            try:
                from config.network import NetworkConfig

                NetworkConfig.note_tls_error(exc)
            except Exception:
                pass
            raise
        return Response(
            status=status,
            url=url,
            headers={str(k): str(v) for k, v in exc_headers.items()},
            body=bytes(body or b""),
        )


def _send_once(
    url: str,
    *,
    method: str,
    headers: dict[str, str] | None,
    timeout: float | int,
    allow_redirects: bool,
    max_redirects: int,
    proxy: str | None = None,
    data: bytes | None = None,
) -> Response:
    """Send one request with the best available backend (no rotation logic)."""
    merged = dict(headers or {})
    if _AVAILABLE:
        try:
            merged.pop("Accept-Encoding", None)
            cffi_kwargs: dict[str, Any] = {
                "method": method,
                "headers": merged,
                "timeout": timeout,
                "allow_redirects": allow_redirects,
                "max_redirects": max_redirects,
                "proxy": proxy,
            }
            if data is not None:
                cffi_kwargs["data"] = data
            return _cffi_request(url, **cffi_kwargs)
        except Exception as exc:
            try:
                from config.network import NetworkConfig

                NetworkConfig.note_tls_error(exc)
            except Exception:
                pass
    urllib_kwargs: dict[str, Any] = {
        "method": method,
        "headers": headers,
        "timeout": timeout,
        "allow_redirects": allow_redirects,
        "max_redirects": max_redirects,
        "proxy": proxy,
    }
    if data is not None:
        urllib_kwargs["data"] = data
    return _urllib_request(url, **urllib_kwargs)


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.netloc}".lower()


def _same_origin(a: str, b: str) -> bool:
    return bool(_origin(a)) and _origin(a) == _origin(b)


def _send_rotated(
    logical_url: str,
    *,
    method: str,
    headers: dict[str, str],
    timeout: float | int,
    max_redirects: int,
    rotation,
) -> Response:
    """
    Follow redirects manually while keeping same-origin hops on the gateway.

    A gateway is bound to one origin, so a cross-origin redirect is followed
    directly; same-origin redirects must be re-mapped or the target would see
    the scanner IP again.
    """
    current = logical_url
    history: list[str] = []
    for _ in range(max_redirects + 1):
        send_url = rotation.route_url(current) or current
        routed = send_url != current
        send_headers = rotation.sanitize_headers(headers) if routed else headers
        response = _send_once(
            send_url,
            method=method,
            headers=send_headers,
            timeout=min(timeout, 28) if routed else timeout,
            allow_redirects=False,
            max_redirects=0,
        )
        response.url = current
        location = response.header("Location")
        if response.status in {301, 302, 303, 307, 308} and location:
            next_url = urljoin(current, location)
            history.append(current)
            if _same_origin(next_url, logical_url):
                current = next_url
                continue
            # External hop: follow directly (it is not the target origin).
            response = _send_once(
                next_url,
                method=method,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
                max_redirects=max(0, max_redirects - len(history)),
            )
            response.url = next_url
            response.history = history + list(response.history or [])
            return response
        response.history = history + list(response.history or [])
        return response
    return response


def request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float | int | None = None,
    allow_redirects: bool = True,
    max_redirects: int = 10,
    proxy: str | None = None,
    data: bytes | None = None,
) -> Response:
    """
    Perform an HTTP request with a browser-consistent TLS/HTTP2 fingerprint.

    When rotation is enabled (``--rotate``), the request may be sent through an
    AWS API Gateway; auto mode escalates once after a genuine block response.
    ``proxy`` overrides the configured proxy for this request and disables
    rotation (used to retry a host through an alternate egress).
    Falls back to the urllib stack when ``curl_cffi`` is unavailable.
    """
    _rate_wait()
    if timeout is None:
        try:
            from config.network import NetworkConfig

            timeout = NetworkConfig.timeout
        except Exception:
            timeout = 20

    merged = dict(headers or {})
    try:
        from config.network import NetworkConfig

        base = NetworkConfig.identity_headers(url, accept="document")
        merged = {**base, **merged}
    except Exception:
        pass
    try:
        from core.identity import apply_fetch_metadata

        apply_fetch_metadata(url, merged)
    except Exception:
        pass

    try:
        from core import rotate

        rotation = rotate.get_manager()
    except Exception:
        rotation = None

    # An explicit proxy is an egress override: never combine it with rotation.
    if proxy:
        rotation = None

    retry_after_escalation = True
    logical_url = url
    while True:
        routed = False
        if rotation is not None and rotation.mode != "off":
            try:
                routed = rotation.route_url(logical_url) is not None
            except Exception:
                routed = False

        once_kwargs: dict[str, Any] = {
            "method": method,
            "headers": merged,
            "timeout": timeout,
            "allow_redirects": allow_redirects,
            "max_redirects": max_redirects,
            "proxy": proxy,
        }
        if data is not None:
            once_kwargs["data"] = data
        if routed:
            try:
                response = _send_rotated(
                    logical_url,
                    method=method,
                    headers=merged,
                    timeout=timeout,
                    max_redirects=max_redirects if allow_redirects else 0,
                    rotation=rotation,
                )
            except Exception:
                # Gateway failure must never break the scan: retry direct.
                routed = False
                response = _send_once(logical_url, **once_kwargs)
                response.url = logical_url
        else:
            response = _send_once(logical_url, **once_kwargs)
            response.url = logical_url

        if rotation is None or rotation.mode != "auto":
            return response

        snippet = response.body[:65536].decode("utf-8", errors="ignore")
        if routed:
            challenge = bool(snippet) and any(
                marker in snippet.lower() for marker in rotate.CHALLENGE_MARKERS
            )
            if response.status in {403, 429, 503} or challenge:
                rotation.marked_blocked(logical_url)
            return response
        if retry_after_escalation and rotation.note_response(
            logical_url, int(response.status or 0), snippet
        ):
            retry_after_escalation = False
            continue
        return response


def get(url: str, **kwargs: Any) -> Response:
    return request(url, **kwargs)


def get_once(
    url: str,
    *,
    timeout: float | int = 10,
    limit_bytes: int = 1_000_000,
    extra_headers: dict[str, str] | None = None,
    proxy: str | None = None,
) -> tuple[int | None, str, str]:
    """GET without following redirects: ``(status, Location, body)``."""
    try:
        response = request(
            url,
            headers=extra_headers,
            timeout=timeout,
            allow_redirects=False,
            proxy=proxy,
        )
    except Exception:
        return None, "", ""
    status = int(response.status or 0) or None
    location = response.header("Location")
    body = response.body[:limit_bytes].decode("utf-8", errors="ignore")
    return status, location, body
