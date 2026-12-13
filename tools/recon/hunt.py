"""
tools/recon/hunt.py
──────────────────
Patterns and safe probes behind the Vulnerability Hunt stage.

The stage is triage, not exploitation:

  * static analysis flags parameters whose names/values look like SSRF or open
    redirect sinks, using the same URL shape a proxy match-and-replace rule
    would use;
  * reflection checks send a harmless ``rhx…`` canary and look for the raw
    payload in the response; when an open-redirect callback is configured, a
    meta-refresh payload is used instead so the browser pass can prove HTML
    injection by navigating to the callback;
  * SSRF, open-redirect and blind-XSS probes only run when the operator
    configured a callback link in ``vulns.conf``; SSRF/blind-XSS are reported
    as ``probe_sent`` and an observed redirect is reported as ``high``.

Active probes follow the redirect chain to the end and record every hop.  The
SSRF probe stops before the callback host because the target's backend already
fetched it; the open-redirect probe follows *through* the callback so the
operator's listener records a real hit as well.  Redirects may leave the target
scope: the operator opted into full-chain following.

No POST, no cookies, no auth headers, no state-changing paths.
"""

from __future__ import annotations

import html
import re
import secrets
import urllib.error
import urllib.request
from contextvars import ContextVar
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from config.network import NetworkConfig
from config.vulns import VulnConfig, callback_url
from core.normalize import looks_like_host_token
from core.rate import wait

#: Per-run buffer of probe attempts.  ``None`` means "not recording".
_PROBE_TRACE: ContextVar[list[dict] | None] = ContextVar(
    "rehunt_probe_trace", default=None
)


def begin_probe_trace() -> list[dict]:
    """Start recording probes in this context and return the shared buffer."""
    entries: list[dict] = []
    _PROBE_TRACE.set(entries)
    return entries


def end_probe_trace() -> None:
    """Stop recording probes for the current context."""
    _PROBE_TRACE.set(None)


def record_probe(
    category: str,
    url: str,
    param: str,
    request_url: str,
    *,
    payload: str = "",
    method: str = "GET",
    status: int | None = None,
    outcome: str = "",
    headers: dict[str, str] | None = None,
    via: str = "http",
) -> None:
    """
    Record one request that was sent (or attempted) by an active probe.

    The buffer is only written by the hunt phase; calling this from a
    plain unit test or another agent is a no-op.  ``request_url`` is the exact
    URL put on the wire, which is what makes the test log reproducible.
    """
    trace = _PROBE_TRACE.get()
    if trace is None:
        return
    trace.append(
        {
            "via": via,
            "category": category,
            "method": method,
            "url": url,
            "param": param,
            "request_url": request_url,
            "payload": payload,
            "status": status,
            "outcome": outcome,
            "headers": dict(headers or {}),
        }
    )

# Same shape as the proxy match-and-replace rule: full http(s) URLs.
URL_RE = re.compile(
    r"https?:\/\/(www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}"
    r"\b([-a-zA-Z0-9()@:%_\+.~#?&\/=]*)",
    re.IGNORECASE,
)

# Internal/staged targets worth flagging when they appear in a value.
INTERNAL_RE = re.compile(
    r"(?<![\w.-])"
    r"(?:"
    r"localhost"
    r"|127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|0\.0\.0\.0"
    r"|\[::1\]"
    r"|169\.254\.169\.254"
    r"|metadata\.google\.internal"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r")"
    r"(?![\w.-])"
    r"|(?:file|gopher|dict|ftp)://",
    re.IGNORECASE,
)

# Parameter names that commonly receive a URL/path.
SSRF_PARAMS = frozenset({
    "url", "uri", "link", "src", "source", "dest", "destination",
    "callback", "webhook", "proxy", "fetch", "feed", "host", "site",
    "target", "image", "img", "path", "file", "load", "open", "domain",
    "endpoint", "api", "request", "resource", "preview", "download",
    "avatar", "logo", "window", "reference", "remote",
})

# Redirect/return sinks used to classify open-redirect candidates.  Keep this
# list to names that are actually navigation targets: generic parameters like
# ``q``, ``r``, ``u``, ``page`` or ``ref`` are search/filter inputs on most
# sites and would only add noise (and steer the XSS payload into the wrong
# context).
REDIRECT_PARAMS = frozenset({
    "redirect", "redirect_uri", "redirect_url", "redirecturl", "redirecturi",
    "redirectto", "redir", "redirect_after_login", "logoutredirecturl",
    "returnurl", "return_url", "returnto", "return_to", "return", "returnpath",
    "next", "continue", "continue_url", "continue_uri", "continueto",
    "forward", "goto", "jump", "destination", "dest", "url", "uri",
    "link", "href", "location", "target", "callback", "out",
    "successurl", "failurl", "image_url",
    "client_uri", "post_logout_redirect_uri", "initiate_login_uri",
    "request_uri", "sector_identifier_uri", "jwks_uri",
    "relay", "relaystate",
})

# Statuses that mean "the host is refusing this client", not "the endpoint
# answered".  401 is deliberately absent: authenticated services (CalDAV, APIs)
# answer 401 to every request and are still worth probing.
BLOCKED_STATUS = frozenset({403, 406, 429, 451, 503})


def _param_tokens(name: str) -> list[str]:
    """Split a parameter name on separators and camelCase boundaries."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", str(name or ""))
    return [
        token
        for token in re.split(r"[^A-Za-z0-9]+", spaced.lower())
        if token
    ]


def param_name_matches(name: str, patterns: frozenset[str]) -> bool:
    """
    True when *name* is a known sink or ends with a composed form of one.

    Real applications use prefixed/camelCase sinks that exact matching misses:
    ``success_redirect_url``, ``redirectTo``, ``callbackUrl``, ``image_url``.
    Short generic fragments (``url``, ``uri``) only match as a whole name.
    """
    low = str(name or "").strip()
    if not low:
        return False
    if low.lower() in patterns:
        return True

    tokens = _param_tokens(low)
    if not tokens:
        return False
    compact = "".join(tokens)
    for pattern in patterns:
        key = pattern.replace("_", "")
        if len(key) < 4:
            continue
        if key in tokens or compact.endswith(key):
            return True
    return False


MAX_REDIRECT_PAYLOADS = 10


def open_redirect_payloads(callback: str, target_url: str = "") -> list[str]:
    """
    Callback variants that defeat common open-redirect validators.

    Real redirect parameters are validated in naive ways: ``startswith("/")``,
    ``startswith(target)``, a single ``urlparse().hostname`` check, or no
    decoding at all.  Every variant below still navigates a browser to the
    callback host, so a hit is a genuine redirect rather than parser trivia.
    """
    base = callback_url(callback)
    if not base:
        return []
    try:
        parts = urlsplit(base)
    except ValueError:
        return [base]
    host = parts.netloc
    path = parts.path or "/"
    if not host:
        return [base]

    scheme = parts.scheme or "https"
    target_host = ""
    try:
        target_host = urlsplit(target_url).netloc
    except ValueError:
        pass

    payloads = [
        base,                              # absolute URL
        f"//{host}{path}",                 # protocol-relative
        f"///{host}{path}",                # triple slash
        f"/\\{host}{path}",                # backslash normalised to //
        f"\\/{host}{path}",                # leading backslash
        f"{scheme}:{host}{path}",          # scheme without //
        f"%2f%2f{host}{path}",             # URL-encoded protocol-relative
        f"%252f%252f{host}{path}",         # double-encoded
    ]
    if target_host:
        # Validators that only look for the target host in the string pass,
        # while the browser still resolves the callback host.
        payloads.append(f"{scheme}://{target_host}%2f@{host}{path}")
        payloads.append(f"{scheme}://{target_host}@{host}{path}")

    return list(dict.fromkeys(payloads))[:MAX_REDIRECT_PAYLOADS]


def chain_urls(record: dict) -> list[str]:
    """
    Parameterized URLs seen inside a probe's redirect chain.

    Servers redirect to login/error pages that carry their own URL or redirect
    parameters (``login.php?success_redirect_url=...``).  Those are real sinks
    even when the crawler never linked them, so they are mined and probed.
    """
    probe = record.get("probe") or {}
    if not isinstance(probe, dict):
        return []

    raw: list[str] = []
    final_url = str(probe.get("final_url") or "")
    if final_url:
        raw.append(final_url)
    for hop in probe.get("redirects") or []:
        if not isinstance(hop, dict):
            continue
        hop_url = str(hop.get("url") or "")
        location = str(hop.get("location") or "")
        if hop_url:
            raw.append(hop_url)
        if location:
            resolved = resolve_location(hop_url, location)
            if resolved:
                raw.append(resolved)

    urls: list[str] = []
    seen: set[str] = set()
    for value in raw:
        try:
            parts = urlsplit(value)
        except ValueError:
            continue
        if (
            parts.scheme not in {"http", "https"}
            or not parts.netloc
            or not parts.query
        ):
            continue
        if value in seen:
            continue
        seen.add(value)
        urls.append(value)
    return urls



class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse implicit redirects; ``fetch_chain`` follows and records them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None

_UNSAFE_PATH_RE = re.compile(
    r"/(?:logout|signout|delete|remove|unsubscribe|checkout|pay|purchase)"
    r"(?:[/?#]|$)",
    re.IGNORECASE,
)


def is_absolute_url(value: str) -> bool:
    return bool(URL_RE.match(value or ""))


def is_scheme_relative(value: str) -> bool:
    return (value or "").startswith("//") and len(value) > 2


def is_internal_target(value: str) -> bool:
    return bool(INTERNAL_RE.search(value or ""))


def is_unsafe_path(url: str) -> bool:
    """State-changing/one-click actions must never receive a probe."""
    try:
        path = urlsplit(url).path or "/"
    except ValueError:
        return True
    return bool(_UNSAFE_PATH_RE.search(path))


def query_pairs(url: str) -> list[tuple[str, str]]:
    try:
        return parse_qsl(urlsplit(url).query, keep_blank_values=True)
    except ValueError:
        return []


def inject_param(url: str, name: str, value: str) -> str:
    """Replace query parameter *name* with *value* (append when absent)."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    updated: list[tuple[str, str]] = []
    for key, current in pairs:
        if key == name and not replaced:
            updated.append((key, value))
            replaced = True
        else:
            updated.append((key, current))
    if not replaced:
        updated.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(updated), ""))


def append_param(url: str, name: str, value: str) -> str:
    """Append a second occurrence of *name* (parameter pollution)."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


def _finding(
    category: str,
    url: str,
    param: str,
    confidence: str,
    evidence: str,
    source: str = "",
    test_type: str = "static",
) -> dict:
    return {
        "category": category,
        "url": url,
        "param": param,
        "confidence": confidence,
        "evidence": evidence,
        "source": source,
        "test_type": test_type,
        "probe": None,
    }


def analyze_url(url: str, source: str = "") -> list[dict]:
    """Static SSRF / open-redirect candidates for one URL."""
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for name, value in query_pairs(url):
        lname = name.lower()
        raw = (value or "").strip()
        if not raw:
            continue

        key = (lname, raw)
        if key in seen:
            continue
        seen.add(key)

        absolute = is_absolute_url(raw)
        internal = is_internal_target(raw)
        host_like = looks_like_host_token(raw)
        is_redirect = param_name_matches(name, REDIRECT_PARAMS)
        is_ssrf = param_name_matches(name, SSRF_PARAMS)

        # Internal/metadata targets are the strongest SSRF signal, even when
        # the parameter name is normally a redirect sink (``?next=169.254…``).
        if internal and (is_ssrf or is_redirect):
            findings.append(
                _finding(
                    "ssrf", url, name, "high",
                    "parameter value references an internal target", source,
                )
            )
            continue

        # URL-shaped parameters are SSRF sinks; redirect-only names are not.
        if is_ssrf and (absolute or host_like):
            evidence = (
                "parameter value is an absolute URL"
                if absolute
                else "parameter value is a hostname"
            )
            findings.append(_finding("ssrf", url, name, "high", evidence, source))
            continue

        if is_redirect and (absolute or is_scheme_relative(raw) or host_like):
            if absolute:
                evidence = "parameter value is an absolute URL"
                confidence = "high"
            elif is_scheme_relative(raw):
                evidence = "parameter value is a scheme-relative URL"
                confidence = "high"
            else:
                evidence = "parameter value is a hostname"
                confidence = "medium"
            findings.append(
                _finding("open_redirect", url, name, confidence, evidence, source)
            )

    return findings


def scan_text(text: str, url: str, source: str = "", limit: int = 5) -> list[dict]:
    """Flag internal target references found in cached HTML/JS bodies."""
    findings: list[dict] = []
    seen: set[str] = set()
    for match in INTERNAL_RE.finditer(text or ""):
        value = match.group(0)
        if value.lower() in seen:
            continue
        seen.add(value.lower())
        findings.append(
            _finding(
                "ssrf_indicator",
                url,
                "",
                "info",
                f"internal target reference: {value}",
                source,
            )
        )
        if len(findings) >= limit:
            break
    return findings


REDIRECT_STATUS = frozenset({301, 302, 303, 307, 308})
MAX_REDIRECT_HOPS = 10


def resolve_location(base: str, location: str) -> str | None:
    """Turn a Location header into an absolute http(s) URL, or ``None``."""
    try:
        target = urljoin(base, (location or "").strip())
        parts = urlsplit(target)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    return target


def fetch_once(
    url: str,
    timeout: int = 10,
    limit_bytes: int = 1_000_000,
    extra_headers: dict[str, str] | None = None,
    proxy: str | None = None,
) -> tuple[int | None, str, str]:
    """GET *url* once, returning ``(status, location, body)`` (no redirects)."""
    wait()
    # Prefer the TLS-impersonating client (browser JA3/JA4 + HTTP/2).  It
    # transparently falls back to urllib when curl_cffi is unavailable.
    try:
        from core import http_client

        return http_client.get_once(
            url,
            timeout=timeout,
            limit_bytes=limit_bytes,
            extra_headers=extra_headers,
            proxy=proxy,
        )
    except Exception:
        pass

    try:
        request = NetworkConfig.make_request(url, extra_headers=extra_headers)
        with NetworkConfig.get_urllib_opener(
            redirect_handler=_NoRedirect(), retry=False, proxy=proxy
        ).open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or 0)
            location = ""
            try:
                location = response.headers.get("Location", "") or ""
            except Exception:
                pass
            body = response.read(limit_bytes).decode("utf-8", errors="ignore")
            return status, location, body
    except urllib.error.HTTPError as exc:
        location = ""
        try:
            location = (exc.headers or {}).get("Location", "") or ""
        except Exception:
            pass
        try:
            body = exc.read(limit_bytes).decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        return int(exc.code), location, body
    except Exception:
        return None, "", ""


def fetch(
    url: str,
    timeout: int = 10,
    limit_bytes: int = 1_000_000,
    proxy: str | None = None,
) -> tuple[int | None, str]:
    """GET *url* once without following redirects (low-level helper)."""
    status, _location, body = fetch_once(
        url, timeout=timeout, limit_bytes=limit_bytes, proxy=proxy
    )
    return status, body


def fetch_redirect(
    url: str, timeout: int = 10, proxy: str | None = None
) -> tuple[int | None, str]:
    """GET *url* without following redirects and return ``(status, Location)``."""
    status, location, _body = fetch_once(
        url, timeout=timeout, limit_bytes=4096, proxy=proxy
    )
    return status, location


def fetch_chain(
    url: str,
    timeout: int = 10,
    max_hops: int = MAX_REDIRECT_HOPS,
    stop_hosts: tuple[str, ...] = (),
    limit_bytes: int = 200_000,
    extra_headers: dict[str, str] | None = None,
    proxy: str | None = None,
) -> tuple[int | None, str, list[dict], str]:
    """
    GET *url* and follow redirects to the end, recording every hop.

    ``stop_hosts`` ends the chain when the next hop belongs to one of those
    hosts (used for callback links: reaching them is the observation we want,
    so the listener is not hit a second time).  The return value is
    ``(final_status, final_url, hops, final_body)``; each hop is
    ``{"url", "status", "location"}`` and may carry ``"stop": "callback"``.
    """
    stop = {host.lower() for host in stop_hosts if host}
    hops: list[dict] = []
    seen: set[str] = set()
    current = url
    status: int | None = None
    body = ""

    for _ in range(max_hops + 1):
        if current in seen:
            break
        seen.add(current)
        status, location, body = fetch_once(
            current,
            timeout=timeout,
            limit_bytes=limit_bytes,
            extra_headers=extra_headers,
            proxy=proxy,
        )
        hops.append(
            {
                "url": current,
                "status": status,
                "location": (location or "")[:500],
            }
        )
        if status is None or status in BLOCKED_STATUS:
            break
        if status not in REDIRECT_STATUS or not (location or "").strip():
            break
        nxt = resolve_location(current, location)
        if not nxt:
            break
        next_host = (urlsplit(nxt).hostname or "").lower()
        if next_host in stop:
            hops.append(
                {
                    "url": nxt,
                    "status": None,
                    "location": "",
                    "stop": "callback",
                }
            )
            current = nxt
            break
        current = nxt

    return status, current, hops, body


def html_injection_payload(callback: str) -> str:
    """Meta-refresh payload used to prove HTML injection via the redirect callback."""
    return (
        '<meta http-equiv="refresh" content="0;url='
        f'{html.escape(callback, quote=True)}">'
    )


def probe_html_injection(
    url: str,
    param: str,
    config: VulnConfig,
    timeout: int = 10,
    proxy: str | None = None,
) -> tuple[dict | None, str | None]:
    """
    Inject a meta-refresh payload and look for an unencoded reflection.

    A server-side fetch cannot follow a meta refresh, so this pass records a
    medium-confidence HTML-injection candidate.  The browser pass then confirms
    it when Chromium actually navigates to the configured open-redirect
    callback.  Without a callback the check is skipped.
    """
    if not config.openredirect:
        return None, None
    callback = callback_url(config.openredirect)
    if not callback:
        return None, None
    payload = html_injection_payload(callback)
    request_url = inject_param(url, param, payload)
    status, _location, body = fetch_once(
        request_url, timeout=timeout, proxy=proxy
    )
    reflected = payload in (body or "")
    record_probe(
        "html_injection",
        url,
        param,
        request_url,
        payload=payload,
        status=status,
        outcome=(
            "unreachable"
            if status is None
            else f"blocked ({status})"
            if status in BLOCKED_STATUS
            else "reflected"
            if reflected
            else "not_reflected"
        ),
    )
    if status is None:
        return None, "unreachable"
    if status in BLOCKED_STATUS:
        return None, f"blocked ({status})"
    if not reflected:
        return None, None

    finding = _finding(
        "html_injection",
        url,
        param,
        "medium",
        "meta-refresh payload reflected unencoded",
        test_type="dynamic",
    )
    finding["probe"] = {"callback": callback, "payload": payload, "request_url": request_url}
    return finding, None


def probe_reflection(
    url: str, param: str, timeout: int = 10, proxy: str | None = None
) -> tuple[dict | None, str | None]:
    """
    Send a harmless canary and look for the raw payload in the response.

    Returns ``(finding, reason)``.  ``reason`` is ``blocked`` or ``unreachable``
    when the probe could not be evaluated.
    """
    marker = "rhx" + secrets.token_hex(5)
    payloads = (f"<b>{marker}</b>", f'"{marker}', f"'{marker}")

    for payload in payloads:
        request_url = inject_param(url, param, payload)
        current = request_url
        last_status: int | None = None
        seen: set[str] = set()
        for _ in range(MAX_REDIRECT_HOPS + 1):
            if current in seen:
                break
            seen.add(current)
            status, location, body = fetch_once(
                current, timeout=timeout, proxy=proxy
            )
            last_status = status
            if status is None:
                record_probe(
                    "xss_reflected", url, param, request_url,
                    payload=payload, status=None, outcome="unreachable",
                )
                return None, "unreachable"
            if status in BLOCKED_STATUS:
                record_probe(
                    "xss_reflected", url, param, request_url,
                    payload=payload, status=status,
                    outcome=f"blocked ({status})",
                )
                return None, f"blocked ({status})"
            if payload in (body or ""):
                record_probe(
                    "xss_reflected", url, param, request_url,
                    payload=payload, status=status, outcome="reflected",
                )
                finding = _finding(
                    "xss_reflected",
                    url,
                    param,
                    "medium",
                    f"parameter reflected unencoded (HTTP {status})",
                    test_type="dynamic",
                )
                finding["probe"] = {
                    "payload": payload,
                    "request_url": request_url,
                }
                return finding, None
            if status in REDIRECT_STATUS and (location or "").strip():
                nxt = resolve_location(current, location)
                if nxt:
                    current = nxt
                    continue
            break
        record_probe(
            "xss_reflected", url, param, request_url,
            payload=payload, status=last_status, outcome="not_reflected",
        )
    return None, None


def probe_ssrf(
    url: str,
    param: str,
    config: VulnConfig,
    timeout: int = 10,
    proxy: str | None = None,
) -> tuple[dict | None, str | None]:
    """Rewrite the parameter to the callback link, send one GET, follow redirects."""
    if not config.ssrf:
        return None, None
    callback = callback_url(config.ssrf)
    callback_host = (urlsplit(callback).hostname or "").lower()
    request_url = inject_param(url, param, callback)
    status, final_url, hops, _body = fetch_chain(
        request_url,
        timeout=timeout,
        stop_hosts=(callback_host,),
        proxy=proxy,
    )
    record_probe(
        "ssrf",
        url,
        param,
        request_url,
        payload=callback,
        status=status,
        outcome=(
            "unreachable"
            if status is None
            else f"blocked ({status})"
            if status in BLOCKED_STATUS
            else "probe_sent"
        ),
    )
    if status is None:
        return None, "unreachable"
    if status in BLOCKED_STATUS:
        return None, f"blocked ({status})"

    finding = _finding(
        "ssrf",
        url,
        param,
        "probe_sent",
        f"callback probe sent (HTTP {status}, {len(hops)} hop(s))",
        test_type="dynamic",
    )
    finding["probe"] = {
        "callback": callback,
        "request_url": request_url,
        "final_url": (final_url or "")[:500],
        "redirects": hops,
    }
    return finding, None


def _callback_hop(hops: list[dict], final_url: str, callback_host: str) -> str:
    """Return the URL that reached the callback host, or ``""``."""
    if not callback_host:
        return ""
    for hop in hops:
        location = hop.get("location") or ""
        if location:
            resolved = resolve_location(str(hop.get("url") or ""), location)
            if resolved and (urlsplit(resolved).hostname or "").lower() == callback_host:
                return resolved
    if (urlsplit(final_url or "").hostname or "").lower() == callback_host:
        return final_url
    return ""


def _callback_fetched(hops: list[dict], callback_host: str) -> bool:
    """True when the chain actually connected to the callback host."""
    if not callback_host:
        return False
    for hop in hops:
        if hop.get("status") is None:
            continue
        if (urlsplit(str(hop.get("url") or "")).hostname or "").lower() == callback_host:
            return True
    return False


def probe_open_redirect(
    url: str,
    param: str,
    config: VulnConfig,
    timeout: int = 10,
    proxy: str | None = None,
    bypass: bool = True,
) -> tuple[dict | None, str | None]:
    """
    Point a redirect parameter at the callback link, try validator bypasses,
    follow every hop and inspect each ``Location``.

    Unlike the SSRF probe, the redirect chain is followed *through* the
    callback host, so the operator's listener records a real hit.  A finding
    is produced as soon as the chain redirects to the callback; the callback
    response is a bonus and never required.

    ``bypass=False`` sends only the plain callback link (used once a host's
    bypass budget is spent, so one noisy host cannot flood the target).
    """
    if not config.openredirect:
        return None, None

    callback = callback_url(config.openredirect)
    callback_host = (urlsplit(callback).hostname or "").lower()
    attempts = 0

    def check(request_url: str, payload: str, suffix: str = ""):
        # No stop_hosts: follow the target's redirect to the callback so the
        # listener sees the request as well.
        status, final_url, hops, _body = fetch_chain(
            request_url,
            timeout=timeout,
            proxy=proxy,
        )
        # ``status`` is the final hop, which may be the (unreachable) callback.
        # The finding depends on the target's response, not the callback's.
        target_status = hops[0].get("status") if hops else status
        reached = _callback_hop(hops, final_url, callback_host)
        fetched = _callback_fetched(hops, callback_host)
        record_probe(
            "open_redirect",
            url,
            param,
            request_url,
            payload=payload,
            status=target_status,
            outcome=(
                "unreachable"
                if target_status is None
                else "callback_fetched"
                if fetched
                else "callback_reached"
                if reached
                else f"blocked ({target_status})"
                if target_status in {429, 503}
                else "no_callback_redirect"
            ),
        )
        if target_status is None:
            return None, "unreachable", False
        # Rate limits mean "stop"; 403/406/451 on a redirect value usually
        # mean the validator rejected this payload, so try the next variant.
        if target_status in {429, 503}:
            return None, f"blocked ({target_status})", False
        # A plain 200 with no redirect at all is not a redirect sink; trying
        # more encodings would only add noise.
        if target_status == 200 and not any(hop.get("location") for hop in hops):
            return None, None, False

        if not reached:
            return None, None, True

        finding = _finding(
            "open_redirect",
            url,
            param,
            "high",
            f"redirected to callback after {len(hops)} hop(s){suffix}",
            test_type="dynamic",
        )
        finding["probe"] = {
            "callback": callback,
            "payload": payload,
            "request_url": request_url,
            "callback_hit": fetched,
            "attempts": attempts,
            "location": reached[:500],
            "final_url": (final_url or "")[:500],
            "redirects": hops,
        }
        return finding, None, True

    for payload in (open_redirect_payloads(callback, url) if bypass else [callback]):
        attempts += 1
        bypass_label = (
            "" if payload == callback else " (bypass payload)"
        )
        finding, reason, retry = check(
            inject_param(url, param, payload), payload, bypass_label
        )
        if reason is not None:
            return None, reason
        if finding is not None:
            return finding, None
        if not retry:
            return None, None

    if not bypass:
        return None, None

    # Parameter pollution: some validators check the first value while the
    # application uses the last one.
    attempts += 1
    finding, reason, _retry = check(
        append_param(url, param, callback),
        callback,
        " (parameter pollution)",
    )
    return finding, reason


def probe_referer(
    url: str,
    config: VulnConfig,
    timeout: int = 10,
    proxy: str | None = None,
) -> tuple[dict | None, str | None]:
    """
    Send one GET with the configured Referer link exactly as provided.

    ``referer_payload`` is a plain link; it is never treated as HTML.
    """
    base = config.referer
    if not base:
        return None, None
    callback = callback_url(base)
    status, final_url, hops, _body = fetch_chain(
        url,
        timeout=timeout,
        limit_bytes=4096,
        extra_headers={"Referer": callback},
        proxy=proxy,
    )
    record_probe(
        "xss_blind",
        url,
        "Referer",
        url,
        payload=callback,
        status=status,
        outcome=(
            "unreachable"
            if status is None
            else f"blocked ({status})"
            if status in BLOCKED_STATUS
            else "probe_sent"
        ),
        headers={"Referer": callback},
    )
    if status is None:
        return None, "unreachable"

    if status in BLOCKED_STATUS:
        return None, f"blocked ({status})"

    finding = _finding(
        "xss_blind",
        url,
        "Referer",
        "probe_sent",
        f"Referer probe sent (HTTP {status}, {len(hops)} hop(s))",
        test_type="dynamic",
    )
    finding["probe"] = {
        "callback": callback,
        "request_url": url,
        "headers": {"Referer": callback},
        "final_url": (final_url or "")[:500],
        "redirects": hops,
    }
    return finding, None


def finding_line(record: dict) -> str:
    """Stable one-line representation used by ``hunt.txt``."""
    return " :: ".join(
        (
            str(record.get("category") or "unknown"),
            str(record.get("url") or ""),
            str(record.get("param") or "-"),
            str(record.get("confidence") or "info"),
            str(record.get("evidence") or ""),
        )
    )


def record_key(record: dict) -> tuple[str, str, str]:
    return (
        str(record.get("category") or ""),
        str(record.get("url") or ""),
        str(record.get("param") or ""),
    )
