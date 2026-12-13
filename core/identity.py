"""
core/identity.py
────────────────
Realistic, coherent browser identities.

Every outbound request should look like it came from one real device.  WAFs do
not score the *User-Agent* alone — they check that the UA, the client hints,
``Accept-*``, ``Sec-Fetch-*``, the TLS stack and the JS environment agree with
each other, and that the same device stays consistent while browsing a host.

This module provides:

* a pool of current desktop/mobile browser identities,
* :func:`identity_for` — one stable identity per host (deterministic hash, so a
  host looks like the same visitor across stages and runs),
* :func:`headers_for` — a coherent header block built for that identity,
* :func:`identity_headers_for_url` — convenience wrapper used by the network
  layer.

Nothing here identifies the tool.  Never add a custom UA token.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import urllib.parse
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Identity:
    """One coherent browser/device profile."""

    name: str
    user_agent: str
    platform: str = ""
    mobile: bool = False
    #: ``Sec-CH-UA`` value; empty means the browser sends no client hints.
    sec_ch_ua: str = ""
    accept_language: str = "en-US,en;q=0.9"
    locale: str = "en-US"
    timezone: str = "Europe/Zurich"
    viewport: tuple[int, int] = (1366, 768)
    #: Extra headers that are characteristic for this browser family.
    extra: dict[str, str] = field(default_factory=dict)

    @property
    def is_firefox(self) -> bool:
        return "Firefox/" in self.user_agent

    @property
    def is_safari(self) -> bool:
        return "Safari/" in self.user_agent and "Chrome/" not in self.user_agent

    @property
    def engine_accept_encoding(self) -> str:
        return "gzip, deflate, br" if self.is_safari else "gzip, deflate, br, zstd"


def _version_ok(module: str) -> bool:
    try:
        return importlib.util.find_spec(module) is not None
    except Exception:
        return False


def supported_encodings(engine: str = "chrome") -> str:
    """
    Return an ``Accept-Encoding`` value the local client can actually decode.

    urllib only inflates gzip automatically through a handler; brotli and zstd
    need optional packages.  Advertising an encoding we cannot decode would
    corrupt every saved result, so only claim what is usable.
    """
    if not _version_ok("brotli") and not _version_ok("brotlicffi"):
        return "gzip, deflate"
    if engine == "safari" or not _version_ok("zstandard"):
        return "gzip, deflate, br"
    return "gzip, deflate, br, zstd"


# ── Identity pool ───────────────────────────────────────────────────────────
# Current stable browsers (desktop + mobile).  Keep this list fresh: stale
# versions are themselves a fingerprint.

_CHROME_ACCEPT_LANG = "de-CH,de;q=0.9,en-US;q=0.8,en;q=0.7"
_FR_ACCEPT_LANG = "fr-CH,fr;q=0.9,en-US;q=0.8,en;q=0.7"
_EN_ACCEPT_LANG = "en-US,en;q=0.9"

# Chromium-family identities only.  Playwright launches Chromium, and a real
# Chromium always sends ``sec-ch-ua`` client hints; pairing it with a Firefox or
# Safari User-Agent would put contradictory headers on the wire.  Keeping the
# whole pipeline on Chrome/Edge also means the UA, client hints, TLS profile and
# browser engine agree for every host.
IDENTITIES: tuple[Identity, ...] = (
    Identity(
        name="chrome-142-windows",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
        ),
        platform="Windows",
        sec_ch_ua='"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"',
        accept_language=_CHROME_ACCEPT_LANG,
        locale="de-CH",
        timezone="Europe/Zurich",
        viewport=(1920, 1080),
        extra={"sec-ch-ua-full-version-list": '"Chromium";v="142.0.7444.60", "Google Chrome";v="142.0.7444.60", "Not_A Brand";v="99.0.0.0"'},
    ),
    Identity(
        name="chrome-141-windows",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"
        ),
        platform="Windows",
        sec_ch_ua='"Chromium";v="141", "Google Chrome";v="141", "Not_A Brand";v="99"',
        accept_language=_CHROME_ACCEPT_LANG,
        locale="de-CH",
        timezone="Europe/Zurich",
        viewport=(1536, 864),
    ),
    Identity(
        name="chrome-142-macos",
        user_agent=(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
        ),
        platform="macOS",
        sec_ch_ua='"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"',
        accept_language=_FR_ACCEPT_LANG,
        locale="fr-CH",
        timezone="Europe/Zurich",
        viewport=(1680, 1050),
    ),
    Identity(
        name="edge-142-windows",
        user_agent=(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"
        ),
        platform="Windows",
        sec_ch_ua='"Chromium";v="142", "Microsoft Edge";v="142", "Not_A Brand";v="99"',
        accept_language=_CHROME_ACCEPT_LANG,
        locale="de-CH",
        timezone="Europe/Zurich",
        viewport=(1600, 900),
    ),
    Identity(
        name="chrome-142-android",
        user_agent=(
            "Mozilla/5.0 (Linux; Android 15; SM-S928B) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36"
        ),
        platform="Android",
        mobile=True,
        sec_ch_ua='"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"',
        accept_language=_CHROME_ACCEPT_LANG,
        locale="de-CH",
        timezone="Europe/Zurich",
        viewport=(412, 915),
    ),
    Identity(
        name="chrome-142-linux",
        user_agent=(
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
        ),
        platform="Linux",
        sec_ch_ua='"Chromium";v="142", "Google Chrome";v="142", "Not_A Brand";v="99"',
        accept_language=_EN_ACCEPT_LANG,
        locale="en-US",
        timezone="Europe/Zurich",
        viewport=(1920, 1080),
    ),
)

# A neutral, always-valid identity for headers on non-target systems.
DEFAULT_IDENTITY: Identity = IDENTITIES[0]

_ACCEPT = {
    "document": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,image/apng,*/*;q=0.8,"
        "application/signed-exchange;v=b3;q=0.7"
    ),
    "xhr": "application/json, text/plain, */*",
    "script": "*/*",
    "image": "image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8",
    "json": "application/json",
    "any": "*/*",
}


def host_of(value: str) -> str:
    """Return a bare lower-case host from a URL, host or host:port."""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            return (urllib.parse.urlsplit(text).hostname or "").lower()
        except ValueError:
            return ""
    text = text.split("/", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip(".").lower()


def _salt() -> str:
    # Optional per-run salt: keeps identities stable within a run while
    # allowing an operator to reshuffle across runs.
    return os.environ.get("REHUNT_IDENTITY_SALT", "")


def identity_for(target: str) -> Identity:
    """Return a stable identity for *target* (host or URL)."""
    host = host_of(target) or str(target)
    digest = hashlib.sha256(f"{_salt()}|{host}".encode("utf-8")).digest()
    return IDENTITIES[int.from_bytes(digest[:4], "big") % len(IDENTITIES)]


def random_identity(seed: str | None = None) -> Identity:
    """Return an identity for a batch tool that cannot rotate per host."""
    key = seed if seed is not None else os.urandom(8).hex()
    digest = hashlib.sha256(f"{_salt()}|{key}".encode("utf-8")).digest()
    return IDENTITIES[int.from_bytes(digest[:4], "big") % len(IDENTITIES)]


def headers_for(
    target: str,
    *,
    accept: str = "document",
    referer: str | None = None,
    site: str | None = None,
    mode: str | None = None,
    dest: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """
    Build a coherent browser header block for *target*.

    ``accept`` is one of ``document``, ``xhr``, ``script``, ``image``, ``json``
    or ``any``.  Fetch metadata defaults follow the request kind.
    """
    ident = identity_for(target)
    return headers_for_identity(
        ident,
        accept=accept,
        referer=referer,
        site=site,
        mode=mode,
        dest=dest,
        extra=extra,
    )


def headers_for_identity(
    ident: Identity,
    *,
    accept: str = "document",
    referer: str | None = None,
    site: str | None = None,
    mode: str | None = None,
    dest: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build a coherent header block for a concrete identity."""
    if accept in _ACCEPT:
        accept_value = _ACCEPT[accept]
    else:
        accept_value = accept

    if mode is None:
        mode = "navigate" if accept == "document" else "cors"
    if dest is None:
        dest = {
            "document": "document",
            "xhr": "empty",
            "json": "empty",
            "script": "script",
            "image": "image",
        }.get(accept, "empty")
    if site is None:
        site = "same-origin" if referer else "none"

    engine = "safari" if ident.is_safari else "chrome"
    headers: dict[str, str] = {
        "User-Agent": ident.user_agent,
        "Accept": accept_value,
        "Accept-Language": ident.accept_language,
        "Accept-Encoding": supported_encodings(engine),
    }
    if ident.sec_ch_ua and not ident.is_firefox and not ident.is_safari:
        headers["sec-ch-ua"] = ident.sec_ch_ua
        headers["sec-ch-ua-mobile"] = "?1" if ident.mobile else "?0"
        if ident.platform:
            headers["sec-ch-ua-platform"] = f'"{ident.platform}"'
        if "sec-ch-ua-full-version-list" in ident.extra:
            headers["sec-ch-ua-full-version-list"] = ident.extra["sec-ch-ua-full-version-list"]
    if referer:
        headers["Referer"] = referer
    headers["Sec-Fetch-Site"] = site
    headers["Sec-Fetch-Mode"] = mode
    headers["Sec-Fetch-Dest"] = dest
    if mode == "navigate":
        headers["Upgrade-Insecure-Requests"] = "1"
        # Chromium and Firefox both mark user-activated navigations.
        headers["Sec-Fetch-User"] = "?1"
    headers.update(ident.extra)
    if extra:
        headers.update({k: v for k, v in extra.items() if v})
    return headers


def _header_get(headers: dict[str, str], name: str) -> str:
    wanted = name.lower()
    for key, value in headers.items():
        if key.lower() == wanted:
            return str(value or "")
    return ""


def _header_set(headers: dict[str, str], name: str, value: str) -> None:
    for key in list(headers):
        if key.lower() == name.lower():
            headers[key] = value
            return
    headers[name] = value


_MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
    "com.au", "net.au", "org.au", "co.nz", "com.br", "com.mx", "co.za",
    "com.tr", "com.sg", "com.hk", "co.in", "co.kr", "com.cn", "com.tw",
})


def _registrable_domain(host: str) -> str:
    """Approximate eTLD+1 without pulling in the public-suffix list."""
    if not host:
        return ""
    try:
        import ipaddress

        ipaddress.ip_address(host)
        return host  # IPs are their own site boundary
    except ValueError:
        pass
    labels = [label for label in host.strip(".").split(".") if label]
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def fetch_site_for(url: str, referer: str) -> str:
    """
    Return the ``Sec-Fetch-Site`` value a browser would send.

    ``same-origin`` for the same host, ``same-site`` for hosts under the same
    registrable domain, ``cross-site`` otherwise.  IP addresses are compared
    exactly.
    """
    target = host_of(url)
    source = host_of(referer)
    if not source:
        return "none"
    if source == target:
        return "same-origin"
    if _registrable_domain(source) == _registrable_domain(target):
        return "same-site"
    return "cross-site"


def apply_fetch_metadata(url: str, headers: dict[str, str]) -> dict[str, str]:
    """
    Keep ``Referer`` and the ``Sec-Fetch-*`` headers consistent.

    Callers often merge a custom Referer (blind-XSS probes) after the identity
    block.  A real browser never sends ``Referer`` with ``Sec-Fetch-Site: none``
    or a navigation without ``Sec-Fetch-User``, so fix those combinations here.
    """
    referer = _header_get(headers, "Referer")
    if referer:
        _header_set(headers, "Sec-Fetch-Site", fetch_site_for(url, referer))
    if _header_get(headers, "Sec-Fetch-Mode").lower() == "navigate":
        _header_set(headers, "Sec-Fetch-User", "?1")
        _header_set(headers, "Upgrade-Insecure-Requests", "1")
    return headers


def identity_headers_for_url(url: str, extra: dict[str, str] | None = None) -> dict[str, str]:
    """Header block for a plain URL fetch (document navigation)."""
    return apply_fetch_metadata(url, headers_for(url, accept="document", extra=extra))


def batch_identity(seed: str | None = None, accept: str = "document") -> tuple[str, list[str]]:
    """
    Identity for batch CLI tools that take one UA for many hosts.

    Returns ``(user_agent, ["Header: value", …])``.  ``Accept-Encoding`` is left
    out because Go tools negotiate their own compression.
    """
    ident = random_identity(seed)
    headers = headers_for_identity(ident, accept=accept)
    user_agent = headers.pop("User-Agent")
    headers.pop("Accept-Encoding", None)
    return user_agent, [f"{name}: {value}" for name, value in headers.items()]
