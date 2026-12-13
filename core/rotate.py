"""
core/rotate.py
──────────────
Opt-in rotating egress through AWS API Gateway (FireProx-style).

Why this exists
---------------
A blocked source IP (``403``/``429``/``503`` or a bot-wall page) cannot be fixed
with headers alone.  This module creates a small pool of API Gateway REST APIs
that reverse-proxy to the target origin; traffic then leaves from AWS addresses
and can be moved to a fresh endpoint when a host blocks us.

Design choices that differ from FireProx
----------------------------------------
* **Opt-in only** (``--rotate`` or ``REHUNT_ROTATE_MODE``).  No AWS calls, no
  cost and no credentials are needed otherwise.
* ``auto`` mode escalates a host only after a real block signal; ``always``
  routes the first request for each host.
* A **pool per host** across configurable regions, with request/TTL/deployment
  caps, instead of deleting and recreating an API on every request.
* Temporary credentials / assume-role are supported; static keys are a
  fallback.  Keys are never logged.
* Tagged APIs are cleaned up on exit and stale resources from crashed runs are
  removed by name prefix + TTL.
* Inbound forwarding headers are stripped and ``X-Forwarded-For`` can be fixed
  to a neutral value, so the scanner IP is not handed to the target.
* Failures degrade to direct requests; rotation never aborts a scan.

Only Rehunt's own HTTP layer (``core.http_client``) is rewritten.  A reverse
proxy is not a forward proxy, so CLI tools such as ``httpx``/``katana`` keep
connecting directly.  This is intentional and documented.
"""

from __future__ import annotations

import atexit
import hashlib
import ipaddress
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from config.config import env_get, logger
from core.identity import identity_for

# Keep the AWS metadata probe short: a VPS without an instance role must not
# stall every request while botocore tries 169.254.169.254.
os.environ.setdefault("AWS_METADATA_SERVICE_TIMEOUT", "1")
os.environ.setdefault("AWS_METADATA_SERVICE_NUM_ATTEMPTS", "1")
# Never probe the metadata service by default.  An IMDS request from an
# otherwise browser-shaped scanner is both a tool fingerprint and a needless
# delay; set REHUNT_ALLOW_IMDS=1 on an instance that really needs its role.
if not str(env_get("ALLOW_IMDS", "") or "").strip():
    os.environ.setdefault("AWS_EC2_METADATA_DISABLED", "true")

try:  # optional dependency
    import boto3  # type: ignore
    from botocore.config import Config as BotoConfig  # type: ignore

    _BOTO_AVAILABLE = True
except Exception:  # pragma: no cover - environment dependent
    boto3 = None  # type: ignore
    BotoConfig = None  # type: ignore
    _BOTO_AVAILABLE = False


def _browser_user_agent(request, **_kwargs) -> None:
    """Give botocore requests the same browser identity as the HTTP layer.

    ``User-Agent`` is not part of the SigV4 signed header set, so replacing it
    at ``before-send`` keeps the signature valid while removing
    ``Boto3/… Botocore/…`` from the wire.
    """
    headers = getattr(request, "headers", None)
    if headers is None:
        return
    url = str(getattr(request, "url", "") or "")
    try:
        agent = identity_for(url or "amazonaws.com").user_agent
    except Exception:  # pragma: no cover - identity must never break AWS calls
        return
    replace = getattr(headers, "replace_header", None)
    if replace is not None:
        try:
            replace("User-Agent", agent)
            return
        except KeyError:
            pass
    headers["User-Agent"] = agent


def _instrument_client(client):
    """Attach the browser UA hook to a boto3 client exactly once."""
    events = client.meta.events
    try:
        events.register("before-send", _browser_user_agent, unique_id="rehunt-browser-ua")
    except Exception:  # pragma: no cover - botocore internals changed
        logger.debug("[-] Could not attach browser UA hook to boto3 client")
    return client


MODES = ("off", "auto", "always")
BLOCK_STATUSES = frozenset({403, 429, 503})
CHALLENGE_MARKERS = (
    "not a bot",
    "just a moment",
    "cf-challenge",
    "cf-chl",
    "captcha",
    "datadome",
    "incapsula",
    "anubis",
    "/.within.website/",
    "attention required",
)

# Hop-by-hop and forwarding headers that must not reach the target.
DROP_REQUEST_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "transfer-encoding",
        "connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-connection",
        "te",
        "trailer",
        "upgrade",
        "via",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-real-ip",
        "x-original-url",
        "x-rewrite-url",
        "x-amzn-trace-id",
        "x-amz-cf-id",
    }
)


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(env_get(name, str(default)) or default))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    try:
        return max(minimum, float(env_get(name, str(default)) or default))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool = False) -> bool:
    value = str(env_get(name, "1" if default else "0") or "").strip().lower()
    return value in {"1", "true", "yes", "on"}


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _origin(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return ""
    return f"{parts.scheme}://{parts.netloc}"


def _is_private_host(host: str) -> bool:
    if not host:
        return True
    if host in {"localhost", "localhost.localdomain"} or host.endswith(
        (".local", ".internal", ".localhost")
    ):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
    )


def _excluded_hosts() -> set[str]:
    hosts: set[str] = set()
    for name in (
        "SSRF_URL",
        "BXSS_URL",
        "REFERER_PAYLOAD",
        "OPENREDIRECT_URL",
    ):
        value = str(env_get(name, "") or "").strip()
        if value:
            host = _host(value)
            if host:
                hosts.add(host)
    extra = str(env_get("ROTATE_EXCLUDE", "") or "")
    for item in extra.split(","):
        item = item.strip().lower()
        if item:
            hosts.add(item)
    return hosts


@dataclass
class Gateway:
    host: str
    origin: str
    region: str
    api_id: str
    stage: str
    url: str
    created: float = field(default_factory=time.time)
    requests: int = 0


@dataclass
class HostState:
    host: str
    enabled: bool = False
    gateways: list[Gateway] = field(default_factory=list)
    cursor: int = 0
    blocks: int = 0
    deploys: int = 0
    rotations: int = 0
    exhausted: bool = False
    last_block_status: int = 0
    last_block_at: float = 0.0
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)


class RotateManager:
    """Per-process gateway lifecycle, safe for the tool worker threads."""

    def __init__(self, mode: str = "off", scope: str = "") -> None:
        self.mode = mode if mode in MODES else "off"
        self.scope = scope or "global"
        self._lock = threading.RLock()
        self._hosts: dict[str, HostState] = {}
        self._clients: dict[str, object] = {}
        self._credentials = None
        self._credentials_error = ""
        self._warned: set[str] = set()
        self._requests = 0
        self._deploys = 0
        self._stale_checked = False
        self._cleanup_registered = False

        self.regions = self._parse_regions()
        self.pool_size = max(1, min(4, _env_int("ROTATE_POOL", 2, 1)))
        self.max_hosts = max(0, _env_int("ROTATE_MAX_HOSTS", 25))
        self.max_deploys = max(0, _env_int("ROTATE_MAX_DEPLOYS", 50))
        self.max_requests = max(0, _env_int("ROTATE_MAX_REQUESTS", 2000))
        self.ttl = _env_float("ROTATE_TTL", 3600.0, 30.0)
        self.block_threshold = max(1, _env_int("ROTATE_403_THRESHOLD", 2, 1))
        self.max_rotations = max(1, _env_int("ROTATE_MAX_ROTATIONS", 2, 1))
        self.keep = _env_bool("ROTATE_KEEP", False)
        self.stage = (
            str(env_get("ROTATE_STAGE", "rehunt") or "rehunt").strip() or "rehunt"
        )
        self.xff = str(env_get("ROTATE_XFF", "203.0.113.10") or "").strip()
        self._excluded = _excluded_hosts()

    # ── configuration / diagnostics ──────────────────────────────────────
    @staticmethod
    def _parse_regions() -> list[str]:
        raw = str(env_get("ROTATE_REGIONS", "") or "").strip()
        if not raw:
            raw = str(os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "")
        regions = [item.strip() for item in raw.split(",") if item.strip()]
        return list(dict.fromkeys(regions)) or ["eu-central-1"]

    def info(self) -> dict:
        return {
            "mode": self.mode,
            "enabled": self.mode != "off",
            "boto3": _BOTO_AVAILABLE,
            "regions": self.regions,
            "pool": self.pool_size,
            "max_hosts": self.max_hosts,
            "max_deploys": self.max_deploys,
            "max_requests": self.max_requests,
            "ttl": int(self.ttl),
            "hosts": len(self._hosts),
            "gateways": sum(len(state.gateways) for state in self._hosts.values()),
            "requests": self._requests,
            "deploys": self._deploys,
            "credentials": self.credentials_status()[1],
        }

    def credentials_status(self) -> tuple[bool, str]:
        if not _BOTO_AVAILABLE:
            return False, "boto3 is not installed"
        if self._credentials is not None:
            return True, "loaded"
        if self._credentials_error:
            return False, self._credentials_error
        # Never let the EC2 metadata service stall startup/doctor on a VPS that
        # simply has no instance role.
        os.environ.setdefault("AWS_METADATA_SERVICE_TIMEOUT", "1")
        os.environ.setdefault("AWS_METADATA_SERVICE_NUM_ATTEMPTS", "1")
        try:
            session = boto3.Session()
            credentials = session.get_credentials()
            if credentials is None:
                raise RuntimeError("no AWS credentials in env/profile/role")
            self._credentials = credentials
            return True, "loaded"
        except Exception as exc:
            self._credentials_error = str(exc)[:200]
            return False, self._credentials_error

    def available(self) -> bool:
        if self.mode == "off":
            return False
        ok, reason = self.credentials_status()
        if not ok:
            self._warn_once("credentials", f"[rotate] disabled: {reason}")
            return False
        return True

    def _warn_once(self, key: str, message: str) -> None:
        with self._lock:
            if key in self._warned:
                return
            self._warned.add(key)
        logger.warning(message)

    # ── boto plumbing ────────────────────────────────────────────────────
    def _client(self, region: str):
        with self._lock:
            client = self._clients.get(region)
            if client is not None:
                return client
        session = boto3.Session()
        if self._credentials is None:
            self._credentials = session.get_credentials()

        role_arn = str(env_get("ROTATE_ROLE_ARN", "") or "").strip()
        if role_arn:
            _instrument_client(session.client("sts", region_name=region))
            kwargs = {
                "RoleArn": role_arn,
                "RoleSessionName": f"rehunt-{secrets.token_hex(4)}",
            }
            external_id = str(env_get("ROTATE_EXTERNAL_ID", "") or "").strip()
            if external_id:
                kwargs["ExternalId"] = external_id
            assumed = sts.assume_role(**kwargs)["Credentials"]
            session = boto3.Session(
                aws_access_key_id=assumed["AccessKeyId"],
                aws_secret_access_key=assumed["SecretAccessKey"],
                aws_session_token=assumed["SessionToken"],
            )

        config = BotoConfig(
            connect_timeout=5,
            read_timeout=25,
            retries={"max_attempts": 2, "mode": "standard"},
        )
        client = _instrument_client(
            session.client("apigateway", region_name=region, config=config)
        )
        with self._lock:
            self._clients[region] = client
        self._cleanup_stale(region, client)
        return client

    def _cleanup_stale(self, region: str, client) -> None:
        with self._lock:
            if self._stale_checked:
                return
            self._stale_checked = True
        prefix = f"rehunt-{self._scope_hash()}-"
        try:
            apis = client.get_paginator("get_rest_apis").paginate().build_full_result()
        except Exception as exc:
            logger.debug(f"[rotate] stale cleanup skipped: {exc}")
            return
        now = time.time()
        for api in apis.get("items", []):
            name = str(api.get("name") or "")
            if not name.startswith(prefix):
                continue
            created = float(api.get("createdDate") or 0)
            if created and now - created < self.ttl:
                continue
            try:
                client.delete_rest_api(restApiId=api["id"])
                logger.info(f"[rotate] removed stale gateway {api['id']}")
            except Exception as exc:
                logger.debug(f"[rotate] could not remove stale {api['id']}: {exc}")

    def _scope_hash(self) -> str:
        return hashlib.sha256(self.scope.encode()).hexdigest()[:8]

    # ── host selection ───────────────────────────────────────────────────
    def _should_consider(self, url: str) -> bool:
        host = _host(url)
        if not host or _is_private_host(host):
            return False
        if host in self._excluded:
            return False
        if host.endswith(".amazonaws.com") and "execute-api" in host:
            return False
        return True

    def _state(self, host: str) -> HostState:
        state = self._hosts.get(host)
        if state is None:
            state = HostState(host=host)
            self._hosts[host] = state
        return state

    # ── API lifecycle ────────────────────────────────────────────────────
    def _create_gateway(self, host: str, origin: str) -> Gateway | None:
        api_id: str | None = None
        with self._lock:
            state = self._state(host)
            if self.max_deploys and self._deploys >= self.max_deploys:
                state.exhausted = True
                self._warn_once(
                    "deploys",
                    f"[rotate] deployment cap reached ({self.max_deploys}); "
                    "continuing direct",
                )
                return None
            region = self.regions[self._deploys % len(self.regions)]
            self._deploys += 1
            state.deploys += 1

        name = (
            f"rehunt-{self._scope_hash()}-"
            f"{hashlib.sha256(host.encode()).hexdigest()[:8]}-"
            f"{secrets.token_hex(3)}"
        )
        try:
            client = self._client(region)
            api = client.create_rest_api(
                name=name,
                description=f"Rehunt rotating egress for {origin}",
                endpointConfiguration={"types": ["REGIONAL"]},
                tags={
                    "rehunt:scope": self.scope,
                    "rehunt:host": host,
                    "rehunt:mode": self.mode,
                },
            )
            api_id = api["id"]
            resources = client.get_resources(restApiId=api_id)["items"]
            root_id = resources[0]["id"]

            # Root path.
            client.put_method(
                restApiId=api_id,
                resourceId=root_id,
                httpMethod="ANY",
                authorizationType="NONE",
            )
            client.put_integration(
                restApiId=api_id,
                resourceId=root_id,
                httpMethod="ANY",
                type="HTTP_PROXY",
                integrationHttpMethod="ANY",
                uri=origin,
            )

            # /{proxy+}
            proxy = client.create_resource(
                restApiId=api_id, parentId=root_id, pathPart="{proxy+}"
            )
            proxy_id = proxy["id"]
            client.put_method(
                restApiId=api_id,
                resourceId=proxy_id,
                httpMethod="ANY",
                authorizationType="NONE",
                requestParameters={"method.request.path.proxy": True},
            )
            request_parameters = {
                "integration.request.path.proxy": "method.request.path.proxy",
            }
            if self.xff:
                request_parameters[
                    "integration.request.header.X-Forwarded-For"
                ] = f"'{self.xff}'"
            try:
                client.put_integration(
                    restApiId=api_id,
                    resourceId=proxy_id,
                    httpMethod="ANY",
                    type="HTTP_PROXY",
                    integrationHttpMethod="ANY",
                    uri=f"{origin}/{{proxy}}",
                    requestParameters=request_parameters,
                )
            except Exception:
                # Some accounts reject mappings for forwarding headers; the
                # scan must still work, so retry without the XFF override.
                request_parameters.pop(
                    "integration.request.header.X-Forwarded-For", None
                )
                client.put_integration(
                    restApiId=api_id,
                    resourceId=proxy_id,
                    httpMethod="ANY",
                    type="HTTP_PROXY",
                    integrationHttpMethod="ANY",
                    uri=f"{origin}/{{proxy}}",
                    requestParameters=request_parameters,
                )

            # Pass binary bodies through unchanged where possible.  New REST
            # APIs have no binaryMediaTypes entry, so add the whole list.
            try:
                client.update_rest_api(
                    restApiId=api_id,
                    patchOperations=[
                        {
                            "op": "add",
                            "path": "/binaryMediaTypes",
                            "value": ["*/*"],
                        }
                    ],
                )
            except Exception:
                try:
                    client.update_rest_api(
                        restApiId=api_id,
                        patchOperations=[
                            {
                                "op": "add",
                                "path": "/binaryMediaTypes/-",
                                "value": "*/*",
                            }
                        ],
                    )
                except Exception as exc:
                    logger.debug(f"[rotate] binary media type not set: {exc}")

            client.create_deployment(restApiId=api_id, stageName=self.stage)
            url = (
                f"https://{api_id}.execute-api.{region}.amazonaws.com/{self.stage}"
            )
            gateway = Gateway(
                host=host,
                origin=origin,
                region=region,
                api_id=api_id,
                stage=self.stage,
                url=url,
            )
            logger.info(
                f"[rotate] gateway ready for {host} in {region} ({api_id})"
            )
            return gateway
        except Exception as exc:
            logger.warning(f"[rotate] could not create gateway for {host}: {exc}")
            if api_id:
                try:
                    self._client(region).delete_rest_api(restApiId=api_id)
                except Exception:
                    pass
            return None

    def _ensure_gateways(self, host: str, origin: str) -> HostState:
        state = self._state(host)
        state.enabled = True
        if state.exhausted:
            return state
        now = time.time()
        with state.lock:
            # Drop expired gateways.
            state.gateways = [
                gw for gw in state.gateways if now - gw.created < self.ttl
            ]
            while len(state.gateways) < self.pool_size:
                gateway = self._create_gateway(host, origin)
                if gateway is None:
                    break
                state.gateways.append(gateway)
        return state

    def enable(self, url: str) -> bool:
        """Enable rotation for the URL's host, creating the pool if allowed."""
        if not self.available():
            return False
        host = _host(url)
        origin = _origin(url)
        if not host or not origin or not self._should_consider(url):
            return False
        with self._lock:
            enabled_hosts = sum(1 for item in self._hosts.values() if item.enabled)
            if enabled_hosts >= self.max_hosts and host not in self._hosts:
                self._warn_once(
                    "hosts",
                    f"[rotate] host cap reached ({self.max_hosts}); continuing direct",
                )
                return False
            state = self._state(host)
            state.enabled = True
        state = self._ensure_gateways(host, origin)
        return bool(state.gateways)

    # ── request mapping ──────────────────────────────────────────────────
    def route_url(self, url: str) -> str | None:
        """Return the gateway URL for *url*, or ``None`` to stay direct."""
        if not self.available():
            return None
        host = _host(url)
        if not host or not self._should_consider(url):
            return None
        origin = _origin(url)
        if not origin:
            return None

        with self._lock:
            state = self._hosts.get(host)
            explicitly_enabled = state is not None and state.enabled
            if self.max_requests and self._requests >= self.max_requests:
                self._warn_once(
                    "requests",
                    f"[rotate] request cap reached ({self.max_requests}); "
                    "continuing direct",
                )
                return None
            if self.mode != "always" and not explicitly_enabled:
                return None
            enabled_hosts = sum(1 for item in self._hosts.values() if item.enabled)
            if enabled_hosts >= self.max_hosts and not explicitly_enabled:
                return None

        state = self._ensure_gateways(host, origin)
        if not state.gateways:
            return None

        with self._lock:
            # Prefer a gateway with the fewest requests; rotate when blocked.
            gateway = min(state.gateways, key=lambda item: item.requests)
            gateway.requests += 1
            self._requests += 1
            state.cursor = (state.cursor + 1) % max(1, len(state.gateways))

        parts = urlsplit(url)
        path = parts.path or "/"
        query = f"?{parts.query}" if parts.query else ""
        return f"{gateway.url}{path}{query}"

    def sanitize_headers(self, headers: dict[str, str]) -> dict[str, str]:
        """Remove origin-revealing / hop-by-hop headers before proxying."""
        cleaned: dict[str, str] = {}
        for key, value in headers.items():
            lower = key.lower()
            if lower in DROP_REQUEST_HEADERS:
                continue
            cleaned[key] = value
        if self.xff:
            cleaned["X-Forwarded-For"] = self.xff
        return cleaned

    def note_response(self, url: str, status: int, body: str = "") -> bool:
        """
        Record a response and decide whether the caller should retry via a
        gateway.  Returns ``True`` exactly once per host when escalation starts.
        """
        if self.mode != "auto" or not self.available():
            return False
        host = _host(url)
        if not host or not self._should_consider(url):
            return False

        blocked = status in BLOCK_STATUSES
        challenge = bool(body) and any(
            marker in body.lower() for marker in CHALLENGE_MARKERS
        )
        if not blocked and not challenge:
            return False

        with self._lock:
            state = self._state(host)
            if state.enabled:
                # Already on a gateway: remember that this endpoint is bad, but
                # do not escalate in a loop.
                state.last_block_status = status
                state.last_block_at = time.time()
                return False
            state.blocks += 1
            if status == 403 and not challenge and state.blocks < self.block_threshold:
                return False
        if self.enable(url):
            logger.info(
                f"[rotate] {host} blocked (HTTP {status}); retrying through "
                "AWS API Gateway"
            )
            return True
        return False

    def _delete_gateway(self, gateway: Gateway) -> None:
        try:
            self._client(gateway.region).delete_rest_api(restApiId=gateway.api_id)
            logger.info(f"[rotate] replaced blocked gateway {gateway.api_id}")
        except Exception as exc:
            logger.debug(f"[rotate] could not delete {gateway.api_id}: {exc}")

    def marked_blocked(self, url: str) -> None:
        """A gateway itself was blocked: drop its pool and rotate next time."""
        host = _host(url)
        with self._lock:
            state = self._hosts.get(host)
            if not state:
                return
            state.last_block_status = 403
            state.last_block_at = time.time()
            state.rotations += 1
            if state.rotations >= self.max_rotations:
                state.exhausted = True
                logger.warning(
                    f"[rotate] {host}: {state.rotations} gateway block(s); "
                    "continuing direct"
                )
            gateways = list(state.gateways)
            state.gateways = []
        for gateway in gateways:
            self._delete_gateway(gateway)

    # ── cleanup ──────────────────────────────────────────────────────────
    def cleanup(self) -> int:
        if self.keep:
            return 0
        removed = 0
        with self._lock:
            gateways = [
                (gw.region, gw.api_id)
                for state in self._hosts.values()
                for gw in state.gateways
            ]
            self._hosts.clear()
        for region, api_id in gateways:
            try:
                self._client(region).delete_rest_api(restApiId=api_id)
                removed += 1
                logger.info(f"[rotate] deleted gateway {api_id}")
            except Exception as exc:
                logger.debug(f"[rotate] could not delete {api_id}: {exc}")
        return removed


_manager: RotateManager | None = None
_manager_lock = threading.Lock()


def get_manager() -> RotateManager:
    global _manager
    with _manager_lock:
        if _manager is None:
            _manager = RotateManager(mode="off")
        return _manager


def configure(mode: str | None = None, scope: str = "") -> RotateManager:
    """
    Configure rotation for this process.

    ``mode=None`` reads ``REHUNT_ROTATE_MODE``; an explicit CLI value wins.
    """
    global _manager
    resolved = (mode or str(env_get("ROTATE_MODE", "off") or "off")).strip().lower()
    if resolved not in MODES:
        resolved = "off"
    with _manager_lock:
        if (
            _manager is not None
            and _manager.mode == resolved
            and (not scope or _manager.scope == scope)
        ):
            return _manager
        if _manager is not None:
            try:
                _manager.cleanup()
            except Exception:
                pass
        _manager = RotateManager(mode=resolved, scope=scope)
        if resolved != "off" and not _manager._cleanup_registered:
            atexit.register(_manager.cleanup)
            _manager._cleanup_registered = True
        return _manager


def status() -> dict:
    return get_manager().info()
