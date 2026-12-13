"""
config/network.py
──────────────────
Rehunt Framework-Wide Network Configuration.

This is the SINGLE networking abstraction layer for the entire framework.
Every tool, role, and exploit reads network settings from here.

Usage
─────
    from config.network import NetworkConfig

    # At startup (rehunt.py):
    NetworkConfig.configure(proxy="http://127.0.0.1:8080", verify_ssl=False)

    # In any tool (urllib):
    opener = NetworkConfig.get_urllib_opener()
    with opener.open(req, timeout=NetworkConfig.timeout) as resp: ...

    # In any tool (subprocess binary):
    env = NetworkConfig.get_env()         # sets HTTP_PROXY / HTTPS_PROXY
    extra_args = NetworkConfig.get_curl_args()
    extra_args = NetworkConfig.get_httpx_args()

    # In Playwright launch:
    launch_kwargs = NetworkConfig.get_playwright_launch_args()

    # In requests (if ever used):
    session = NetworkConfig.get_requests_session()

Future-ready fields
───────────────────
    retries, rate_limit, cookies, custom_headers
"""

from __future__ import annotations

import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from config.config import env_get, logger, PROJECT_ROOT
from core.identity import (
    DEFAULT_IDENTITY,
    Identity,
    apply_fetch_metadata,
    headers_for,
    identity_for,
)


# ──────────────────────────────────────────────────────────────────────────────
# YAML config file path
# ──────────────────────────────────────────────────────────────────────────────
PROXY_CONFIG_FILE = PROJECT_ROOT / "config" / "proxy.yaml"

# Kept for backwards compatibility.  It is a real, current browser UA — never a
# tool token.  Per-host selection happens in ``core.identity``.
REHUNT_UA = DEFAULT_IDENTITY.user_agent


class _DecodingResponse:
    """Minimal response wrapper that serves a decoded body."""

    def __init__(self, body: bytes, response):
        self._body = body
        self._response = response

    def read(self, amount: int | None = None) -> bytes:
        if amount is None or amount < 0:
            return self._body
        return self._body[:amount]

    def getheader(self, name: str, default=None):
        return self._response.headers.get(name, default)

    def getheaders(self):
        return self._response.headers.items()

    def geturl(self):
        return self._response.geturl()

    def getcode(self):
        return getattr(self._response, "status", None) or self._response.getcode()

    @property
    def status(self):
        return self.getcode()

    @property
    def code(self):
        return self.getcode()

    @property
    def msg(self):
        return getattr(self._response, "msg", "")

    def info(self):
        return self._response.headers

    @property
    def headers(self):
        return self._response.headers

    @property
    def url(self):
        return self._response.geturl()

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    def close(self):
        try:
            self._response.close()
        except Exception:
            pass


class _DecodingHandler(urllib.request.BaseHandler):
    """Decode gzip/deflate/br/zstd bodies from urllib responses."""

    handler_order = 1001

    def http_response(self, request, response):
        encoding = (response.headers.get("Content-Encoding") or "").lower().strip()
        if not encoding or encoding == "identity":
            return response
        try:
            raw = response.read()
        except Exception:
            return response

        body = raw
        try:
            if "gzip" in encoding:
                import gzip

                body = gzip.decompress(raw)
            elif "deflate" in encoding:
                import zlib

                try:
                    body = zlib.decompress(raw)
                except zlib.error:
                    body = zlib.decompress(raw, -zlib.MAX_WBITS)
            elif "br" in encoding:
                try:
                    import brotli  # type: ignore

                    body = brotli.decompress(raw)
                except ImportError:
                    return _DecodingResponse(raw, response)
            elif "zstd" in encoding:
                try:
                    import zstandard  # type: ignore

                    body = zstandard.ZstdDecompressor().decompress(raw)
                except ImportError:
                    return _DecodingResponse(raw, response)
        except Exception:
            return _DecodingResponse(raw, response)
        return _DecodingResponse(body, response)

    # urllib dispatches by scheme: HTTPS uses ``https_response``.
    https_response = http_response


class NetworkConfig:
    """
    Framework-wide network configuration — class-level singleton (no instantiation needed).

    Configure once at startup; every module reads from class attributes.
    """

    # ── Core settings ─────────────────────────────────────────────────────────
    proxy: str | None = None          # full proxy URL: http://host:port
    proxy_user: str | None = None
    proxy_pass: str | None = None
    proxy_ca: str | None = None       # path to CA bundle for proxy TLS
    verify_ssl: bool = True
    timeout: int = 20
    follow_redirects: bool = False
    max_redirects: int = 10
    user_agent: str = REHUNT_UA
    headers: dict[str, str] = {}
    #: Use realistic per-host browser identities.  Disable with
    #: ``REHUNT_IDENTITY=off`` for debugging only.
    use_identity: bool = True

    # ── Future-ready fields ───────────────────────────────────────────────────
    retries: int = 3
    rate_limit: float = 0.0           # seconds between requests (0 = disabled)
    cookies: dict[str, str] = {}

    # ── Internal state ────────────────────────────────────────────────────────
    _configured: bool = False
    _proxy_type: str = ""             # http | https | socks4 | socks5
    _preflight_done: bool = False
    _preflight_ok: bool = True        # True => scanning may continue
    _proxy_disabled_reason: str = ""  # why the proxy was dropped for this run
    _tls_hint_shown: bool = False
    _combined_ca_path: str = ""       # system CAs + proxy CA for subprocesses
    #: Per-attempt CONNECT timeout for the preflight (seconds).
    #: Rotating proxy pools frequently put one slow/dead hop in front of the
    #: probe; the old hard-coded 6 s caused a silent switch to direct egress.
    preflight_timeout: float = 12.0
    #: How many CONNECT attempts the preflight makes before giving up.
    preflight_attempts: int = 3

    # ──────────────────────────────────────────────────────────────────────────
    # configure()  — called once at startup from rehunt.py
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def configure(
        cls,
        proxy: str | None = None,
        proxy_user: str | None = None,
        proxy_pass: str | None = None,
        proxy_ca: str | None = None,
        proxy_insecure: bool = False,
        timeout: int | None = None,
        user_agent: str | None = None,
        headers: dict | None = None,
    ) -> None:
        """
        Apply network settings from CLI args (always takes priority over proxy.yaml).
        Safe to call multiple times; later calls override earlier ones.
        """
        # A fresh configuration invalidates any previous proxy health check.
        cls._preflight_done = False
        cls._preflight_ok = True
        cls._proxy_disabled_reason = ""
        cls._tls_hint_shown = False
        cls._combined_ca_path = ""

        # File defaults -> .env/environment -> CLI flags.
        cls._load_yaml()
        cls._load_env()

        if proxy is not None:
            cls.proxy = proxy.rstrip("/")
        if proxy_user is not None:
            cls.proxy_user = proxy_user
        if proxy_pass is not None:
            cls.proxy_pass = proxy_pass
        if proxy_ca is not None:
            cls.proxy_ca = proxy_ca
        if proxy_insecure:
            cls.verify_ssl = False
        if timeout is not None:
            cls.timeout = timeout
        if user_agent is not None:
            cls.user_agent = user_agent
        if headers is not None:
            cls.headers.update(headers)

        # Derive proxy type
        if cls.proxy:
            parsed = urllib.parse.urlparse(cls.proxy)
            cls._proxy_type = parsed.scheme.lower()   # http | https | socks4 | socks5

            # Inject credentials into proxy URL if separate flags were supplied
            if cls.proxy_user and cls.proxy_pass and "@" not in (parsed.netloc or ""):
                creds = f"{urllib.parse.quote(cls.proxy_user)}:{urllib.parse.quote(cls.proxy_pass)}"
                cls.proxy = cls.proxy.replace(
                    f"{parsed.scheme}://", f"{parsed.scheme}://{creds}@"
                )
        else:
            cls._proxy_type = ""

        cls._configured = True
        cls._print_banner()
        cls._apply_env()

    @staticmethod
    def _truthy(value: str | None) -> bool | None:
        if value is None:
            return None
        return value.strip().lower() in {"1", "true", "yes", "on"}

    @classmethod
    def _load_env(cls) -> None:
        """Apply REHUNT_* network settings from .env or the shell environment."""
        proxy = (env_get("PROXY") or "").strip()
        if proxy:
            cls.proxy = proxy.rstrip("/")
        user = (env_get("PROXY_USER") or "").strip()
        if user:
            cls.proxy_user = user
        password = (env_get("PROXY_PASS") or "").strip()
        if password:
            cls.proxy_pass = password
        ca = (env_get("PROXY_CA") or "").strip()
        if ca:
            cls.proxy_ca = ca

        insecure = cls._truthy(env_get("PROXY_INSECURE"))
        if insecure:
            cls.verify_ssl = False
        verify = cls._truthy(env_get("VERIFY_SSL"))
        if verify is not None:
            cls.verify_ssl = verify

        timeout = (env_get("TIMEOUT") or "").strip()
        if timeout:
            try:
                cls.timeout = max(1, int(timeout))
            except ValueError:
                pass

        preflight_timeout = (env_get("PROXY_PREFLIGHT_TIMEOUT") or "").strip()
        if preflight_timeout:
            try:
                cls.preflight_timeout = max(1.0, float(preflight_timeout))
            except ValueError:
                pass

        preflight_attempts = (env_get("PROXY_PREFLIGHT_ATTEMPTS") or "").strip()
        if preflight_attempts:
            try:
                cls.preflight_attempts = max(1, int(preflight_attempts))
            except ValueError:
                pass

        user_agent = (env_get("USER_AGENT") or "").strip()
        if user_agent:
            cls.user_agent = user_agent
            # An explicit UA means the operator wants full control.
            cls.use_identity = False

        identity_switch = (env_get("IDENTITY") or "").strip().lower()
        if identity_switch in {"0", "off", "false", "no"}:
            cls.use_identity = False

    # ──────────────────────────────────────────────────────────────────────────
    # YAML config loader
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def _load_yaml(cls) -> None:
        """Load config/proxy.yaml if present. CLI args override these later."""
        if not PROXY_CONFIG_FILE.exists():
            return
        try:
            import yaml  # type: ignore
            with open(PROXY_CONFIG_FILE, encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
            proxy_cfg = data.get("proxy", {})
            if not isinstance(proxy_cfg, dict):
                return
            if proxy_cfg.get("enabled", False):
                if proxy_cfg.get("url"):
                    cls.proxy = proxy_cfg["url"].rstrip("/")
                if "verify_ssl" in proxy_cfg:
                    cls.verify_ssl = bool(proxy_cfg["verify_ssl"])
                if "timeout" in proxy_cfg:
                    cls.timeout = int(proxy_cfg["timeout"])
                if "user_agent" in proxy_cfg:
                    cls.user_agent = proxy_cfg["user_agent"]
            logger.debug(f"[+] NetworkConfig: loaded proxy.yaml")
        except ImportError:
            logger.debug("[*] PyYAML not installed; proxy.yaml will be ignored.")
        except Exception as e:
            logger.warning(f"[-] NetworkConfig: could not parse proxy.yaml: {e}")

    # ──────────────────────────────────────────────────────────────────────────
    # Environment variables (fallback for binaries that read them)
    # ──────────────────────────────────────────────────────────────────────────

    # ──────────────────────────────────────────────────────────────────────────
    # Proxy health / fallback
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def proxy_connects(
        cls, host: str, port: int = 443, timeout: float = 6.0
    ) -> bool:
        """
        True when the configured proxy can tunnel a CONNECT to ``host:port``.

        A proxy that accepts the TCP connection but never answers CONNECT (a
        stalled upstream or an intercept rule) would otherwise make every
        stage return empty results.
        """
        if not cls.proxy:
            return True
        if cls._proxy_type.startswith("socks"):
            try:
                import socks  # type: ignore
            except ImportError:
                return False
            raw = (
                cls.proxy
                if "://" in cls.proxy
                else f"socks5://{cls.proxy}"
            )
            try:
                parsed = urllib.parse.urlsplit(raw)
            except ValueError:
                return False
            if not parsed.hostname:
                return False
            stype = (
                socks.SOCKS4
                if cls._proxy_type.startswith("socks4")
                else socks.SOCKS5
            )
            try:
                with socks.socksocket() as sock:
                    sock.set_proxy(
                        stype,
                        parsed.hostname,
                        parsed.port or 1080,
                        rdns=cls._proxy_type in {"socks5h", "socks4a"},
                        username=parsed.username or cls.proxy_user,
                        password=parsed.password or cls.proxy_pass,
                    )
                    sock.settimeout(timeout)
                    sock.connect((host, port))
                return True
            except OSError:
                return False

        raw = cls.proxy if "://" in cls.proxy else f"http://{cls.proxy}"
        try:
            parsed = urllib.parse.urlsplit(raw)
        except ValueError:
            return False
        proxy_host = parsed.hostname
        if not proxy_host:
            return False
        proxy_port = parsed.port or 8080

        import base64
        import socket

        user = parsed.username or cls.proxy_user
        password = parsed.password or cls.proxy_pass
        headers = [
            f"CONNECT {host}:{port} HTTP/1.1",
            f"Host: {host}:{port}",
        ]
        if user:
            token = base64.b64encode(
                f"{user}:{password or ''}".encode()
            ).decode()
            headers.append(f"Proxy-Authorization: Basic {token}")

        try:
            with socket.create_connection(
                (proxy_host, proxy_port), timeout=timeout
            ) as sock:
                sock.settimeout(timeout)
                sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())
                data = b""
                while b"\r\n" not in data and len(data) < 4096:
                    chunk = sock.recv(1024)
                    if not chunk:
                        break
                    data += chunk
        except OSError:
            return False

        first = data.split(b"\r\n", 1)[0]
        return b" 200" in first

    @classmethod
    def disable_proxy(cls, reason: str = "") -> None:
        """Drop the proxy for this process (direct egress) and clear env vars."""
        if reason:
            logger.warning(f"[!] {reason}; continuing WITHOUT the proxy (direct)")
            cls._proxy_disabled_reason = reason
        cls.proxy = None
        cls._proxy_type = ""
        for name in (
            "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy",
            "ALL_PROXY", "all_proxy",
        ):
            os.environ.pop(name, None)

    @classmethod
    def note_tls_error(cls, exc: BaseException) -> bool:
        """
        Log one actionable hint when TLS fails because a proxy intercepts it.

        A transparent/intercepting proxy (Protri, Burp, ZAP, mitmproxy) presents
        its own CA.  Without it in the trust store every HTTPS request fails
        with an opaque ``CERTIFICATE_VERIFY_FAILED``.  Detect that class of
        error once and tell the operator how to fix it instead of leaving a
        trail of empty stages.
        """
        text = f"{type(exc).__name__}: {exc}".lower()
        looks_like_cert = any(
            marker in text
            for marker in (
                "certificate_verify_failed",
                "certificate verify failed",
                "self-signed certificate",
                "self signed certificate",
                "unable to get local issuer certificate",
                "certverify",
                "certificate is not trusted",
            )
        )
        if not looks_like_cert:
            return False
        if cls._tls_hint_shown:
            return True
        cls._tls_hint_shown = True
        if cls.proxy and cls.verify_ssl and not cls.proxy_ca:
            logger.warning(
                "[!] TLS verification failed through the proxy. If the proxy "
                "intercepts TLS (Protri, Burp, ZAP, mitmproxy), trust its CA "
                "with --proxy-ca <ca.pem> or REHUNT_PROXY_CA=<ca.pem>. "
                "REHUNT_PROXY_INSECURE=1 disables verification (lab only)."
            )
        else:
            logger.debug(f"[-] TLS certificate verification failed: {exc}")
        return True

    @classmethod
    def preflight_scope(cls, scope: str, timeout: float | None = None) -> bool:
        """
        Verify the configured proxy can tunnel to *scope* before a scan.

        A proxy that accepts TCP but never answers CONNECT (stalled upstream,
        intercept rule, dead Burp listener) silently empties every HTTP stage,
        which is indistinguishable from a clean target.  This check runs once
        per process:

        * proxy works              -> keep it, return True
        * proxy broken, non-strict -> drop it, continue direct, return True
        * proxy broken, strict     -> return False (caller should abort)

        Strict mode is enabled with ``REHUNT_PROXY_STRICT=1``.

        Rotating proxy pools put a different exit in front of every request, so
        one slow hop must not discard the whole proxy.  The CONNECT probe is
        retried ``REHUNT_PROXY_PREFLIGHT_ATTEMPTS`` times (default 3) with a
        per-attempt ``REHUNT_PROXY_PREFLIGHT_TIMEOUT`` (default 12 s).

        SOCKS proxies (Tor) are judged by a neutral control host instead of the
        target, so a target that blocks Tor exits does not trigger a direct
        fallback.  If the SOCKS proxy itself is down the scan aborts unless
        ``REHUNT_PROXY_ALLOW_DIRECT=1`` is set.
        """
        if not cls.proxy:
            return True
        if cls._preflight_done:
            return cls._preflight_ok

        if timeout is None:
            timeout = cls.preflight_timeout
        attempts = max(1, int(cls.preflight_attempts))

        host = scope
        try:
            parsed = urllib.parse.urlsplit(
                scope if "://" in scope else f"//{scope}"
            )
            host = parsed.hostname or scope
        except ValueError:
            pass

        cls._preflight_done = True
        if cls._proxy_type.startswith("socks"):
            # Judge a SOCKS/Tor proxy by a neutral control host.  The target
            # itself may block Tor exits, and that must not trigger a direct
            # fallback (which would deanonymise the scan).
            #
            # Tor circuits are rebuilt constantly and a fresh circuit can take
            # several seconds (or fail) before a working exit is found, so one
            # probe is not enough evidence that Tor is down.
            control_ok = False
            for attempt in range(attempts):
                if cls.proxy_connects(
                    "example.com", 443, timeout=max(timeout, 10.0)
                ):
                    control_ok = True
                    break
                if attempt + 1 < attempts:
                    import time

                    time.sleep(1.5 * (attempt + 1))

            if control_ok:
                cls._preflight_ok = True
                if not cls.proxy_connects(host, 443, timeout=max(timeout, 10.0)):
                    logger.warning(
                        f"[!] {host} is not reachable through {cls.proxy}; "
                        "keeping the proxy (check the target's Tor policy)"
                    )
                return True
            reason = (
                f"SOCKS proxy {cls.proxy} is unreachable after {attempts} "
                "attempts (is Tor running and bootstrapped?)"
            )
            allow_direct = (
                env_get("PROXY_ALLOW_DIRECT", "0") or ""
            ).strip().lower() in {"1", "true", "yes", "on"}
            if allow_direct:
                cls.disable_proxy(reason)
                cls._preflight_ok = True
                return True
            logger.error(
                f"[!] {reason}; aborting to avoid a direct-egress leak "
                "(set REHUNT_PROXY_ALLOW_DIRECT=1 to override)"
            )
            cls._preflight_ok = False
            return False

        # Require HTTPS tunneling: discovery, crawling and every probe use
        # https:// far more than http://.  Some proxies tunnel plain HTTP on
        # 80 but stall on CONNECT :443, which silently empties those stages.
        import time

        ok = False
        for attempt in range(attempts):
            if cls.proxy_connects(host, 443, timeout=timeout):
                ok = True
                break
            if attempt + 1 < attempts:
                time.sleep(min(1.0, 0.25 * (attempt + 1)))
        if ok:
            cls._preflight_ok = True
            logger.debug(f"[+] Proxy preflight: {cls.proxy} -> {host} OK")
            return True

        http_ok = cls.proxy_connects(host, 80, timeout=timeout)
        # Distinguish "proxy is dead" from "proxy cannot route this host".
        if cls.proxy_connects("example.com", 443, timeout=timeout):
            if http_ok:
                reason = (
                    f"Proxy {cls.proxy} tunnels HTTP to {host} "
                    f"but not HTTPS (443) after {attempts} attempts"
                )
            else:
                reason = f"Proxy {cls.proxy} cannot tunnel to {host} (443)"
        else:
            reason = f"Proxy {cls.proxy} is unreachable (CONNECT failed)"

        strict = (env_get("PROXY_STRICT", "0") or "").strip().lower() in {
            "1", "true", "yes", "on",
        }
        if strict:
            logger.error(f"[!] {reason}; aborting (REHUNT_PROXY_STRICT is set)")
            cls._preflight_ok = False
            return False

        cls.disable_proxy(reason)
        cls._preflight_ok = True
        return True

    @classmethod
    def combined_ca_bundle(cls) -> str | None:
        """
        Build (once) a CA bundle that keeps the system roots and adds the
        proxy's interception CA.

        ``--proxy-ca`` only covers Rehunt's Python TLS layer.  External Go and
        curl tools read ``SSL_CERT_FILE``/``CURL_CA_BUNDLE``, which must keep
        the public roots or every direct source lookup starts failing.  The
        combined bundle is written with 0600 permissions and reused per run.
        """
        if not cls.proxy_ca:
            return None
        if cls._combined_ca_path and Path(cls._combined_ca_path).exists():
            return cls._combined_ca_path

        import hashlib
        import os
        import ssl
        import tempfile

        candidates: list[Path] = [Path(cls.proxy_ca).expanduser()]
        for name in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
            value = (os.environ.get(name) or "").strip()
            if value and not Path(value).name.startswith("rehunt-ca-"):
                candidates.append(Path(value))
        try:
            paths = ssl.get_default_verify_paths()
            if paths.cafile:
                candidates.append(Path(paths.cafile))
        except Exception:
            pass
        for extra in (
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ):
            candidates.append(Path(extra))
        try:
            import certifi  # type: ignore

            candidates.append(Path(certifi.where()))
        except Exception:
            pass

        chunks: list[bytes] = []
        seen: set[str] = set()
        for path in candidates:
            try:
                if not path.is_file():
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if not data.strip() or data in chunks:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            chunks.append(data if data.endswith(b"\n") else data + b"\n")
        if not chunks:
            return None

        payload = b"".join(chunks)
        name = hashlib.sha256(payload).hexdigest()[:16]
        target = Path(tempfile.gettempdir()) / f"rehunt-ca-{name}.pem"
        if not target.exists():
            fd, tmp_name = tempfile.mkstemp(
                prefix=".rehunt-ca-", suffix=".pem",
                dir=str(target.parent),
            )
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(payload)
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, target)
            finally:
                if Path(tmp_name).exists():
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
        cls._combined_ca_path = str(target)
        return cls._combined_ca_path

    @classmethod
    def _apply_env(cls) -> None:
        """
        Set HTTP_PROXY / HTTPS_PROXY / NO_PROXY env vars so subprocess binaries
        (httpx, curl, gospider, katana, hakrawler …) automatically inherit proxy.
        """
        if cls.proxy:
            # Go's net/http understands socks5:// but not socks5h://; curl and
            # libcurl use the socks5h form for remote DNS.  Set both so a
            # mixed toolchain stays on the proxy.
            go_proxy = (
                cls.proxy.replace("socks5h://", "socks5://", 1)
                if cls._proxy_type == "socks5h"
                else cls.proxy
            )
            os.environ["HTTP_PROXY"]  = go_proxy
            os.environ["HTTPS_PROXY"] = go_proxy
            os.environ["http_proxy"]  = cls.proxy
            os.environ["https_proxy"] = cls.proxy
            if cls._proxy_type.startswith("socks"):
                # curl and several Go tools only honour ALL_PROXY for SOCKS.
                os.environ["ALL_PROXY"] = cls.proxy
                os.environ["all_proxy"] = cls.proxy
            logger.debug(f"[+] NetworkConfig: HTTP_PROXY / HTTPS_PROXY set to {cls.proxy}")
        ca_bundle = cls.combined_ca_bundle()
        if ca_bundle:
            os.environ["SSL_CERT_FILE"] = ca_bundle
            os.environ["REQUESTS_CA_BUNDLE"] = ca_bundle
            os.environ["CURL_CA_BUNDLE"] = ca_bundle
            logger.debug(f"[+] NetworkConfig: proxy CA merged into {ca_bundle}")
        if not cls.verify_ssl:
            os.environ["PYTHONHTTPSVERIFY"] = "0"

    @classmethod
    def get_env(cls) -> dict[str, str]:
        """Return env dict to pass to subprocess.run(env=…) for binary tools."""
        env = os.environ.copy()
        if cls.proxy:
            go_proxy = (
                cls.proxy.replace("socks5h://", "socks5://", 1)
                if cls._proxy_type == "socks5h"
                else cls.proxy
            )
            env["HTTP_PROXY"]  = go_proxy
            env["HTTPS_PROXY"] = go_proxy
            env["http_proxy"]  = cls.proxy
            env["https_proxy"] = cls.proxy
            if cls._proxy_type.startswith("socks"):
                env["ALL_PROXY"] = cls.proxy
                env["all_proxy"] = cls.proxy
        ca_bundle = cls.combined_ca_bundle()
        if ca_bundle:
            env["SSL_CERT_FILE"] = ca_bundle
            env["REQUESTS_CA_BUNDLE"] = ca_bundle
            env["CURL_CA_BUNDLE"] = ca_bundle
        return env

    # ──────────────────────────────────────────────────────────────────────────
    # urllib opener (used by robots.py, sitemap.py, crtsh.py, playwright.py,
    #               openredirect._http_test, exploit base helpers)
    # ──────────────────────────────────────────────────────────────────────────

    _socks_ipv4_patched: bool = False

    @classmethod
    def _patch_socks_ipv4(cls, socket_module) -> None:
        """
        Restrict ``getaddrinfo`` to IPv4 while PySocks is active.

        PySocks cannot connect to an IPv6 literal.  ``http.client`` resolves a
        hostname before connecting, so a dual-stack name hands an IPv6 sockaddr
        to the SOCKS socket and the request dies with "PySocks doesn't support
        IPv6" (seen on crt.sh).  Dropping AAAA results keeps urllib working.
        """
        if cls._socks_ipv4_patched:
            return
        original = socket_module.getaddrinfo

        def ipv4_only(host, port, family=0, type=0, proto=0, flags=0):
            try:
                results = original(
                    host, port, socket_module.AF_INET, type, proto, flags
                )
            except OSError:
                results = []
            # An IPv6 literal or an AAAA-only host still gets a direct attempt.
            return results or original(host, port, family, type, proto, flags)

        socket_module.getaddrinfo = ipv4_only
        cls._socks_ipv4_patched = True

    @classmethod
    def raw_socket(cls):
        """
        The pre-PySocks socket class.

        Local-only connections (the proxy port, direct port probes) must bypass
        the SOCKS tunnel; otherwise the connectivity check asks Tor to reach
        127.0.0.1:9050 and always fails.
        """
        import socket as _socket

        return getattr(_socket, "_rehunt_raw_socket", _socket.socket)

    @classmethod
    def direct_connect(cls, address: tuple[str, int], timeout: float = 3.0):
        """Open a plain TCP connection that is never routed through the proxy."""
        sock = cls.raw_socket()()
        try:
            sock.settimeout(timeout)
            sock.connect(address)
        except BaseException:
            sock.close()
            raise
        return sock

    @classmethod
    def get_urllib_opener(
        cls,
        redirect_handler: urllib.request.BaseHandler | None = None,
        retry: bool = True,
        retry_max_wait: float | None = None,
        proxy: str | None = None,
    ) -> urllib.request.OpenerDirector:
        """
        Return a fully configured urllib opener:
          - proxy (HTTP/HTTPS/SOCKS4/SOCKS5)
          - SSL verification (disabled when verify_ssl=False)
          - optional custom redirect handler
          - automatic retry of transient connectivity failures

        Callers pass their own RedirectHandler to control redirect behaviour.
        Pass ``retry=False`` for fast triage probes that must not wait for a
        flaky target or a long outage.  ``proxy`` overrides the configured
        proxy for this opener only (per-host block recovery).
        """
        handlers: list[urllib.request.BaseHandler] = []

        # ── Proxy ─────────────────────────────────────────────────────────
        active_proxy = proxy or cls.proxy
        proxy_type = cls._proxy_type
        if proxy:
            proxy_type = urllib.parse.urlparse(proxy).scheme.lower()
        if active_proxy:
            if proxy_type.startswith("socks"):
                # urllib has no native SOCKS support; PySocks patches the
                # socket layer.  ``socks5h``/``socks4a`` resolve DNS remotely.
                try:
                    import socket
                    import socks  # type: ignore

                    raw = (
                        active_proxy
                        if "://" in active_proxy
                        else f"socks5://{active_proxy}"
                    )
                    parsed = urllib.parse.urlparse(raw)
                    stype = (
                        socks.SOCKS4
                        if proxy_type.startswith("socks4")
                        else socks.SOCKS5
                    )
                    socks.set_default_proxy(
                        stype,
                        parsed.hostname,
                        parsed.port or 1080,
                        rdns=proxy_type in {"socks5h", "socks4a"},
                        username=parsed.username or cls.proxy_user,
                        password=parsed.password or cls.proxy_pass,
                    )
                    # PySocks replaces the global socket class, so every
                    # in-process TCP connect would be sent through the proxy.
                    # Keep the original class for local checks (proxy port,
                    # direct port probes) which must never be tunnelled.
                    if not hasattr(socket, "_rehunt_raw_socket"):
                        socket._rehunt_raw_socket = socket.socket  # type: ignore[attr-defined]
                    cls._patch_socks_ipv4(socket)
                    socket.socket = socks.socksocket  # type: ignore
                    # build_opener() otherwise adds an env-derived
                    # ProxyHandler and treats the SOCKS URL as an HTTP proxy.
                    handlers.append(urllib.request.ProxyHandler({}))
                except ImportError:
                    logger.warning(
                        "[*] SOCKS proxy requested but PySocks not installed. "
                        "Install it with: pip install PySocks"
                    )
            else:
                proxy_handler = urllib.request.ProxyHandler({
                    "http": active_proxy,
                    "https": active_proxy,
                })
                handlers.append(proxy_handler)

        # ── SSL ───────────────────────────────────────────────────────────
        if not cls.verify_ssl:
            import ssl
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        elif cls.proxy_ca:
            try:
                import ssl
                ctx = ssl.create_default_context(cafile=cls.proxy_ca)
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            except Exception as e:
                logger.warning(f"[-] NetworkConfig: could not load proxy CA {cls.proxy_ca}: {e}")

        # ── Redirect handler ──────────────────────────────────────────────
        if redirect_handler is not None:
            handlers.append(redirect_handler)

        # ── Content decoding (gzip / deflate / br / zstd) ─────────────────
        handlers.append(_DecodingHandler())

        opener = urllib.request.build_opener(*handlers)
        if not retry:
            return opener
        try:
            from core.connectivity import RetryingOpener  # lazy import

            return RetryingOpener(opener, max_wait_seconds=retry_max_wait)
        except Exception:
            return opener

    @classmethod
    def get_identity(cls, target: str) -> Identity:
        """Return the browser identity used for *target*."""
        if cls.use_identity:
            return identity_for(target)
        return Identity(
            name="custom",
            user_agent=cls.user_agent,
            accept_language="en-US,en;q=0.9",
        )

    @classmethod
    def identity_headers(
        cls,
        target: str,
        accept: str = "document",
        extra: dict | None = None,
    ) -> dict[str, str]:
        """
        Return a coherent browser header block for *target*.

        Uses the per-host identity unless identities are disabled, in which case
        only the configured UA is returned.
        """
        if not cls.use_identity:
            headers = {"User-Agent": cls.user_agent}
            if extra:
                headers.update({k: v for k, v in extra.items() if v})
            return headers
        base_extra = dict(extra or {})
        return headers_for(target, accept=accept, extra=base_extra)

    @classmethod
    def header_pairs(
        cls,
        target: str,
        accept: str = "document",
        exclude: tuple[str, ...] = ("Accept-Encoding",),
    ) -> list[str]:
        """Return ``["Name: value", …]`` pairs for CLI tools (``-H`` flags)."""
        headers = cls.identity_headers(target, accept=accept)
        skip = {name.lower() for name in exclude}
        return [
            f"{name}: {value}"
            for name, value in headers.items()
            if name.lower() not in skip
        ]

    @classmethod
    def make_request(cls, url: str, extra_headers: dict | None = None) -> urllib.request.Request:
        """Build a urllib.request.Request with a realistic browser header block."""
        h = cls.identity_headers(url, extra=cls.headers)
        if extra_headers:
            for key, value in extra_headers.items():
                if value is None:
                    h.pop(key, None)
                else:
                    h[key] = value
        apply_fetch_metadata(url, h)
        return urllib.request.Request(url, headers=h)

    # ──────────────────────────────────────────────────────────────────────────
    # requests session helper
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def get_requests_session(cls):
        """
        Return a requests.Session pre-configured with proxy, SSL, timeout, UA.
        Import-guarded so requests is optional.
        """
        try:
            import requests  # type: ignore
        except ImportError:
            raise ImportError("requests library not installed.")

        session = requests.Session()
        if cls.proxy:
            session.proxies = {"http": cls.proxy, "https": cls.proxy}
        session.verify = cls.verify_ssl if cls.verify_ssl else False
        if cls.proxy_ca:
            session.verify = cls.proxy_ca
        session.headers.update({"User-Agent": cls.user_agent})
        session.headers.update(cls.headers)
        return session

    @classmethod
    def get_requests_kwargs(cls, target: str | None = None, **overrides) -> dict:
        """Return kwargs dict suitable for requests.get/post(**kwargs)."""
        kw: dict[str, Any] = {
            "timeout": cls.timeout,
            "verify": cls.verify_ssl if cls.verify_ssl else False,
            "allow_redirects": cls.follow_redirects,
            "headers": cls.identity_headers(target or "", extra=cls.headers),
        }
        if cls.proxy:
            kw["proxies"] = {"http": cls.proxy, "https": cls.proxy}
        if cls.proxy_ca and cls.verify_ssl:
            kw["verify"] = cls.proxy_ca
        kw.update(overrides)
        return kw

    # ──────────────────────────────────────────────────────────────────────────
    # httpx binary args
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def get_httpx_args(cls) -> list[str]:
        """
        Return extra CLI args for the ProjectDiscovery httpx binary.
        Appends -proxy when a proxy is configured.
        """
        args: list[str] = []
        if cls.proxy and cls._proxy_type in (
            "http", "https", "socks4", "socks5", "socks5h",
        ):
            proxy = cls.proxy
            if cls._proxy_type == "socks5h":
                # httpx-toolkit only understands socks5://; Go's SOCKS5
                # dialer forwards the hostname to the proxy anyway.
                proxy = proxy.replace("socks5h://", "socks5://", 1)
            args += ["-proxy", proxy]
        # If binary doesn't support -proxy, env vars (HTTP_PROXY/ALL_PROXY)
        # act as fallback.
        return args

    # ──────────────────────────────────────────────────────────────────────────
    # gau (history) args
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def get_gau_args(cls) -> list[str]:
        """
        Return extra CLI args for ``gau``.

        gau builds its own HTTP client and ignores ``HTTP_PROXY``, so a proxy
        run silently leaked direct connections to the archive APIs unless the
        hop is passed explicitly.
        """
        if not cls.proxy:
            return []
        proxy = cls.proxy
        if cls._proxy_type == "socks5h":
            # Go's SOCKS5 dialer resolves hostnames remotely; gau only accepts
            # the ``socks5://`` spelling.
            proxy = proxy.replace("socks5h://", "socks5://", 1)
        return ["--proxy", proxy]

    # ──────────────────────────────────────────────────────────────────────────
    # curl args
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def get_curl_args(cls) -> list[str]:
        """Return extra CLI args for any curl invocation."""
        args: list[str] = []
        if cls.proxy:
            args += ["-x", cls.proxy]
        if not cls.verify_ssl:
            args += ["-k"]
        elif cls.proxy_ca:
            args += ["--cacert", cls.proxy_ca]
        return args

    # ──────────────────────────────────────────────────────────────────────────
    # Playwright launch args
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def get_playwright_launch_args(cls) -> dict:
        """
        Return kwargs for playwright browser.launch().
        Merges proxy dict and any other launch options.
        """
        launch: dict[str, Any] = {"headless": True}
        if cls.proxy:
            server = cls.proxy
            # Chromium understands socks5:// (remote DNS) but not socks5h://.
            if cls._proxy_type == "socks5h":
                server = server.replace("socks5h://", "socks5://", 1)
            proxy_cfg: dict[str, str] = {"server": server}
            if cls.proxy_user:
                proxy_cfg["username"] = cls.proxy_user
            if cls.proxy_pass:
                proxy_cfg["password"] = cls.proxy_pass
            launch["proxy"] = proxy_cfg
        return launch

    @classmethod
    def get_playwright_context_args(cls, target: str | None = None) -> dict:
        """Return kwargs for browser.new_context() with a coherent identity."""
        ctx: dict[str, Any] = {}
        if not cls.verify_ssl:
            ctx["ignore_https_errors"] = True
        if cls.use_identity:
            ident = identity_for(target or "rehunt")
            width, height = ident.viewport
            ctx.setdefault("user_agent", ident.user_agent)
            ctx.setdefault("locale", ident.locale)
            ctx.setdefault("timezone_id", ident.timezone)
            ctx.setdefault("viewport", {"width": width, "height": height})
            ctx.setdefault("is_mobile", ident.mobile)
            ctx.setdefault("has_touch", ident.mobile)
            # Only static client hints belong in extra_http_headers.  Accept,
            # Accept-Language, Sec-Fetch-* and Upgrade-Insecure-Requests are
            # per-request values: overriding them for every subresource makes
            # Chromium skip images/scripts and breaks DOM-XSS execution.
            extra_headers: dict[str, str] = {}
            if ident.sec_ch_ua and not ident.is_firefox and not ident.is_safari:
                extra_headers["sec-ch-ua"] = ident.sec_ch_ua
                extra_headers["sec-ch-ua-mobile"] = "?1" if ident.mobile else "?0"
                if ident.platform:
                    extra_headers["sec-ch-ua-platform"] = f'"{ident.platform}"'
                if "sec-ch-ua-full-version-list" in ident.extra:
                    extra_headers["sec-ch-ua-full-version-list"] = ident.extra[
                        "sec-ch-ua-full-version-list"
                    ]
            if extra_headers:
                ctx.setdefault("extra_http_headers", extra_headers)
        else:
            ctx.setdefault("user_agent", cls.user_agent)
        return ctx

    # ──────────────────────────────────────────────────────────────────────────
    # Introspection helpers
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def is_proxy_enabled(cls) -> bool:
        return bool(cls.proxy)

    @classmethod
    def summary(cls) -> dict:
        return {
            "proxy": cls.proxy or "none",
            "proxy_type": cls._proxy_type or "none",
            "proxy_ca": cls.proxy_ca or "",
            "proxy_disabled_reason": cls._proxy_disabled_reason,
            "egress": "proxy" if cls.proxy else "direct",
            "preflight_timeout": cls.preflight_timeout,
            "preflight_attempts": cls.preflight_attempts,
            "verify_ssl": cls.verify_ssl,
            "timeout": cls.timeout,
            "user_agent": cls.user_agent,
            "follow_redirects": cls.follow_redirects,
            "retries": cls.retries,
        }

    # ──────────────────────────────────────────────────────────────────────────
    # Startup banner
    # ──────────────────────────────────────────────────────────────────────────

    @classmethod
    def _print_banner(cls) -> None:
        if not cls.proxy:
            return
        print("\n" + "─" * 50)
        print("[+] Proxy Enabled")
        print(f"    Proxy    : {cls.proxy}")
        print(f"    Type     : {cls._proxy_type.upper()}")
        print(f"    SSL Verify: {'yes' if cls.verify_ssl else 'NO (insecure)'}")
        print(f"    Timeout  : {cls.timeout}s")
        print(
            f"    Preflight: {cls.preflight_attempts} attempt(s) × "
            f"{cls.preflight_timeout:g}s CONNECT"
        )
        if cls.proxy_ca:
            print(f"    CA Bundle: {cls.proxy_ca}")
        if cls.proxy and not cls.proxy_ca and cls.verify_ssl:
            print(
                "    TLS CA   : not set — intercepting proxies (Protri/Burp/"
                "ZAP) need --proxy-ca"
            )
        print(
            "    Note     : DNS resolution and raw TCP port scans are NOT "
            "proxied (see README)"
        )
        print("─" * 50 + "\n")
