"""
tools/cloud/buckets.py
──────────────────────
Keyless cloud object-storage discovery.

Given a scope domain, generate likely bucket/container names and check them
against the object-storage services of every major cloud provider.  These are
read-only existence checks: nothing is uploaded, no object is downloaded and
no listing is paginated beyond the first page of the bucket root.

Providers covered
─────────────────
AWS S3, Google Cloud Storage, Azure Blob Storage, DigitalOcean Spaces,
Linode Object Storage, Wasabi, Backblaze B2, Cloudflare R2, Alibaba Cloud OSS,
Scaleway Object Storage, IBM Cloud Object Storage, Tencent Cloud COS and
Huawei Cloud OBS.

Design notes
────────────
* Probe hostnames are *candidate* hostnames.  A DNS failure means the bucket
  does not exist, not that the network is down, so these probes deliberately
  bypass the framework's transient-network retry wrapper and never print
  retry noise.
* One dot is written per HTTP request so long runs stay quiet but show
  progress.
* Candidate names are ranked: real scope names first, then common
  environment/backup/storage suffixes and prefixes.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit

from config.config import env_get
from core.rate import wait
from tools.base import BaseTool, ToolResult

# ── provider registry ───────────────────────────────────────────────────────
# ``kind`` selects the response classifier.  ``urls`` are endpoint templates;
# ``{name}`` is replaced with the candidate bucket/container name.
PROVIDERS: dict[str, dict] = {
    "aws": {
        "label": "AWS S3",
        "kind": "s3",
        "urls": ["https://{name}.s3.amazonaws.com/"],
    },
    "gcs": {
        "label": "Google Cloud Storage",
        "kind": "gcs",
        "urls": ["https://storage.googleapis.com/{name}/"],
    },
    "azure": {
        "label": "Azure Blob Storage",
        "kind": "azure",
        "urls": [
            "https://{name}.blob.core.windows.net/{name}?restype=container&comp=list"
        ],
    },
    "digitalocean": {
        "label": "DigitalOcean Spaces",
        "kind": "s3",
        "urls": [
            "https://{name}.nyc3.digitaloceanspaces.com/",
            "https://{name}.fra1.digitaloceanspaces.com/",
        ],
    },
    "linode": {
        "label": "Linode Object Storage",
        "kind": "s3",
        "urls": [
            "https://{name}.us-east-1.linodeobjects.com/",
            "https://{name}.eu-central-1.linodeobjects.com/",
        ],
    },
    "wasabi": {
        "label": "Wasabi",
        "kind": "s3",
        "urls": [
            "https://{name}.s3.us-east-1.wasabisys.com/",
            "https://{name}.s3.eu-central-1.wasabisys.com/",
        ],
    },
    "backblaze": {
        "label": "Backblaze B2",
        "kind": "s3",
        "urls": [
            "https://{name}.s3.us-west-004.backblazeb2.com/",
            "https://{name}.s3.eu-central-003.backblazeb2.com/",
        ],
    },
    "cloudflare": {
        "label": "Cloudflare R2",
        "kind": "s3",
        "urls": ["https://{name}.r2.cloudflarestorage.com/"],
    },
    "alibaba": {
        "label": "Alibaba Cloud OSS",
        "kind": "s3",
        "urls": [
            "https://{name}.oss-cn-hangzhou.aliyuncs.com/",
            "https://{name}.oss-ap-southeast-1.aliyuncs.com/",
        ],
    },
    "scaleway": {
        "label": "Scaleway Object Storage",
        "kind": "s3",
        "urls": [
            "https://{name}.s3.fr-par.scw.cloud/",
            "https://{name}.s3.nl-ams.scw.cloud/",
        ],
    },
    "ibm": {
        "label": "IBM Cloud Object Storage",
        "kind": "s3",
        "urls": [
            "https://{name}.s3.us-south.cloud-object-storage.appdomain.cloud/"
        ],
    },
    "tencent": {
        "label": "Tencent Cloud COS",
        "kind": "s3",
        "urls": [
            "https://{name}.cos.ap-guangzhou.myqcloud.com/",
            "https://{name}.cos.ap-singapore.myqcloud.com/",
        ],
    },
    "huawei": {
        "label": "Huawei Cloud OBS",
        "kind": "s3",
        "urls": ["https://{name}.obs.cn-north-4.myhuaweicloud.com/"],
    },
}

DEFAULT_PROVIDERS = tuple(PROVIDERS)

# Common bucket-name decorations, ordered by how often they show up in
# bug-bounty findings: environments first, then data/storage roles.
SUFFIXES = (
    "",
    "-dev",
    "-development",
    "-test",
    "-testing",
    "-staging",
    "-stage",
    "-prod",
    "-production",
    "-backup",
    "-backups",
    "-bak",
    "-old",
    "-new",
    "-assets",
    "-asset",
    "-static",
    "-media",
    "-files",
    "-file",
    "-uploads",
    "-upload",
    "-images",
    "-img",
    "-cdn",
    "-data",
    "-db",
    "-logs",
    "-log",
    "-public",
    "-private",
    "-internal",
    "-web",
    "-app",
    "-api",
    "-download",
    "-downloads",
    "-archive",
    "-store",
    "-storage",
    "-temp",
    "-tmp",
    "-s3",
    "-www",
    "-portal",
    "-admin",
    "-docs",
    "-backup-prod",
    "-prod-backup",
)

PREFIXES = (
    "dev-",
    "test-",
    "staging-",
    "prod-",
    "backup-",
    "static-",
    "assets-",
    "media-",
    "data-",
    "cdn-",
    "internal-",
)

_BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")

# TLD/prefix tokens that make meaningless bucket names ("com", "www").
_NAME_STOP = frozenset({
    "com", "net", "org", "edu", "gov", "mil", "int", "www", "http", "https",
})


def _split_label(label: str) -> list[str]:
    return [
        token
        for token in re.split(r"[-_.]+", label or "")
        if token and token not in _NAME_STOP
    ]


def _blend(first: str, second: str) -> str:
    """Portmanteau blend: start of *first* + end of *second*."""
    if len(first) < 3 or len(second) < 3:
        return f"{first}{second}"
    head = first[: max(3, len(first) // 2)]
    tail = second[len(second) // 2:]
    return f"{head}{tail}"


def _portmanteau_variants(label: str) -> list[str]:
    """
    Name blends for a hyphenated scope label.

    ``acme-business`` yields ``acmebusiness``,
    ``businessacme``, ``acmness``, ``busiacme`` and similar
    forms real teams use for buckets, in both word orders.
    """
    tokens = _split_label(label)
    if len(tokens) < 2:
        return []

    variants = [
        "".join(tokens),
        "-".join(tokens),
        "".join(reversed(tokens)),
        "-".join(reversed(tokens)),
        "".join(token[0] for token in tokens),
        _blend(tokens[0], tokens[-1]),
        _blend(tokens[-1], tokens[0]),
    ]
    for first, second in zip(tokens, tokens[1:]):
        variants.extend(
            (
                f"{first}{second}",
                _blend(first, second),
                f"{first[:4]}{second}",
                f"{first}{second[:4]}",
                f"{first[:4]}{second[:4]}",
            )
        )
    return variants


def provider_label(key: str) -> str:
    return str(PROVIDERS.get(key, {}).get("label", key))


def _base_labels(domain: str) -> list[str]:
    """Candidate base names derived from the scope domain."""
    clean = domain.lower().strip().strip(".")
    if not clean:
        return []

    parts = [part for part in clean.split(".") if part]
    if not parts:
        return []

    labels: list[str] = []

    def add(value: str) -> None:
        value = value.strip("-._").lower()
        if value and 3 <= len(value) <= 63 and value not in labels:
            labels.append(value)

    # The left-most label: app.example.com -> app
    add(parts[0])
    # The registered-domain label: app.example.com -> example
    if len(parts) >= 2:
        add(parts[-2])
    # Hyphenated variants of the scope.
    add("-".join(parts))
    if len(parts) >= 2:
        add(f"{parts[0]}-{parts[-1]}")
    if len(parts) > 2:
        add("-".join(parts[:-1]))

    # Portmanteaus of the scope name: acme-business ->
    # acmebusiness, acmness, businessacme ...  Only blend
    # the name labels, never the TLD ("businessacme", not "...-com").
    blend_sources = [parts[0]]
    if len(parts) >= 2:
        blend_sources.append(parts[-2])
    if len(parts) > 2:
        blend_sources.append("-".join(parts[:-1]))
    for label in dict.fromkeys(blend_sources):
        for token in _split_label(label):
            add(token)
        for variant in _portmanteau_variants(label):
            add(variant)

    return labels


def candidate_names(
    domain: str,
    extra_labels: list[str] | tuple[str, ...] | None = None,
) -> list[str]:
    """
    Ranked bucket/container names for *domain*.

    ``extra_labels`` lets the caller feed labels observed in discovered
    subdomains (``cdn``, ``static``, ``assets`` ...) so bucket names that match
    the real infrastructure are ranked alongside the scope labels.
    """
    labels = _base_labels(domain)
    for raw in extra_labels or []:
        label = str(raw).strip().strip("-._").lower()
        if (
            label
            and label not in labels
            and _BUCKET_NAME.fullmatch(label)
        ):
            labels.append(label)
        # A subdomain like ``webinar-ai`` also hints at ``webinarai``.
        for token in _split_label(label):
            if (
                token not in labels
                and _BUCKET_NAME.fullmatch(token)
            ):
                labels.append(token)
    # Keep the probe surface focused: the most relevant labels first.
    labels = labels[:40]

    names: list[str] = []

    def add(value: str) -> None:
        value = value.strip("-._").lower()
        if not value or value in names:
            return
        if not _BUCKET_NAME.fullmatch(value):
            return
        names.append(value)

    # Real scope names first: they are by far the most likely to exist.
    for label in labels:
        add(label)
    # Interleave decorations across every base label so a small endpoint
    # budget still covers many names instead of exhausting one label.
    for suffix in SUFFIXES:
        for label in labels:
            add(f"{label}{suffix}")
    for prefix in PREFIXES:
        for label in labels:
            add(f"{prefix}{label}")

    return names


def _enabled_providers(value: str | None) -> tuple[str, ...]:
    """Parse a comma-separated provider allow-list (empty means all)."""
    raw = (value or "").strip().lower()
    if not raw:
        return DEFAULT_PROVIDERS
    chosen = tuple(
        item.strip()
        for item in raw.split(",")
        if item.strip() in PROVIDERS
    )
    return chosen or DEFAULT_PROVIDERS


def _build_probes(
    domain: str,
    limit: int,
    providers: tuple[str, ...] = DEFAULT_PROVIDERS,
    extra_names: list[str] | tuple[str, ...] | None = None,
) -> list[tuple[str, str, str]]:
    """
    Build (name, provider, url) probes.

    Every provider is tried for a name before moving to the next name so the
    most likely names are covered across the whole provider set first.
    """
    probes: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()
    for name in candidate_names(domain, extra_names):
        for provider in providers:
            for template in PROVIDERS[provider]["urls"]:
                url = template.format(name=name)
                if (name, url) in seen:
                    continue
                seen.add((name, url))
                probes.append((name, provider, url))
                if limit > 0 and len(probes) >= limit:
                    return probes
    return probes


def _classify(kind: str, status: int, body: str, headers: dict) -> tuple[bool, bool]:
    """Return ``(exists, public)`` for a provider response."""
    if not status:
        return False, False

    lowered = (body or "").lower()
    listing = (
        "<listbucketresult" in lowered
        or "<contents>" in lowered
        or "<enumerationresults" in lowered
    )

    # Universal negative signals.  A 404 is "NoSuchBucket" on every S3-style
    # provider; some also return 404 with an ``x-amz-bucket-region`` header, so
    # the header alone must never imply existence.
    if (
        status == 404
        or "nosuchbucket" in lowered
        or "no such bucket" in lowered
        or "specified bucket does not exist" in lowered
        or "invalidbucketname" in lowered
    ):
        return False, False

    if kind == "gcs":
        public = status == 200 and listing
        exists = status in {200, 403}
        return exists, public

    if kind == "azure":
        public = status == 200 and "<enumerationresults" in lowered
        exists = status in {200, 403}
        return exists, public

    if status in {400, 405}:
        return False, False

    # Some providers reject every unauthenticated request regardless of
    # whether the bucket exists (Backblaze B2 does this for its S3 API).
    # That is an inconclusive response, not a finding.
    if status == 403 and "unauthenticated requests are not allowed" in lowered:
        return False, False

    # S3 and S3-compatible providers (AWS, Spaces, Linode, Wasabi, B2, R2,
    # Alibaba OSS, Scaleway, IBM COS, Tencent COS, Huawei OBS).
    if status in {200, 206}:
        return True, listing
    if status in {301, 307, 403}:
        return True, False
    return False, False


_CURL = shutil.which("curl")
_META = "\n__REHUNT_META__"


def _curl_probe(url: str, timeout: int) -> tuple[int, str]:
    """
    Probe with curl so the timeout is a hard total deadline.

    Python's urllib timeout is per socket address: a host with several
    unreachable IPv6/IPv4 addresses can take `timeout × addresses` seconds.
    curl's ``--max-time`` bounds the whole request (DNS + connect + TLS +
    body), which keeps a 500-endpoint stage predictable.
    """
    try:
        from config.network import NetworkConfig

        curl_args: list[str] = list(NetworkConfig.get_curl_args())
        for pair in NetworkConfig.header_pairs(url, accept="any"):
            curl_args.extend(["-H", pair])
    except Exception:
        curl_args = [
            "-A",
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
        ]

    command = [
        str(_CURL),
        "-sS",
        "-L",
        "--max-redirs",
        "5",
        "--connect-timeout",
        str(min(5, timeout)),
        "--max-time",
        str(timeout),
        "--max-filesize",
        "262144",
        *curl_args,
        "-o",
        "-",
        "-w",
        _META + "%{http_code}",
        url,
    ]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout + 3,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return 0, ""

    output = completed.stdout.decode("utf-8", errors="ignore")
    marker = output.rfind(_META)
    if marker < 0:
        return 0, output[:65536]
    body = output[:marker]
    meta = output[marker + len(_META):].strip().split()
    try:
        status = int(meta[0]) if meta else 0
    except ValueError:
        status = 0
    return status, body[:65536]


def _urllib_probe(url: str, timeout: int) -> tuple[int, str]:
    """Proxy/TLS/rate-compliant HTTP probe fallback for systems without curl."""
    from core import http_client

    try:
        resp = http_client.get(
            url,
            headers={"Accept": "*/*"},
            timeout=timeout,
            allow_redirects=True,
            max_redirects=5,
        )
        return int(resp.status or 0), resp.body[:65536].decode("utf-8", errors="ignore")
    except Exception:
        return 0, ""


def _probe(name: str, provider: str, url: str, timeout: int = 8) -> dict | None:
    """Probe one storage endpoint.  DNS/connection failures mean 'no bucket'."""
    wait()

    spec = PROVIDERS[provider]
    if _CURL:
        status, body = _curl_probe(url, timeout)
    else:
        status, body = _urllib_probe(url, timeout)

    exists, public = _classify(str(spec["kind"]), status, body, {})
    if not exists:
        return None

    return {
        "name": name,
        "provider": provider,
        "provider_label": str(spec["label"]),
        "url": url,
        "endpoint": urlsplit(url).hostname or "",
        "status": status,
        "public": bool(public),
        "exists": True,
    }


class CloudBuckets(BaseTool):
    name = "cloud-buckets"

    def run(
        self,
        domain: str,
        output_file: Path | str | None = None,
        limit: int = 500,
        workers: int = 8,
        providers: str | list[str] | None = None,
        extra_names: list[str] | tuple[str, ...] | None = None,
        timeout: int = 8,
    ) -> ToolResult:
        start = time.time()
        domain = str(domain).strip().strip(".")
        result = ToolResult(
            tool=self.name,
            success=False,
            command=f"cloud bucket discovery {domain}",
            runtime=0,
        )

        if not domain:
            result.stderr = "empty domain"
            return result

        if isinstance(providers, (list, tuple)):
            selected = tuple(item for item in providers if item in PROVIDERS)
        else:
            selected = _enabled_providers(
                providers if isinstance(providers, str) else env_get("CLOUD_PROVIDERS")
            )
        selected = selected or DEFAULT_PROVIDERS

        probes = _build_probes(domain, max(3, int(limit)), selected, extra_names)
        records: list[dict] = []
        if probes:
            # Show progress as one dot per HTTP request, then a count.
            sys.stdout.write(
                f"    │   {len(probes)} endpoint(s) across "
                f"{len(selected)} provider(s)\n"
            )
            sys.stdout.write("    │   ")
            sys.stdout.flush()

            pool_size = max(4, min(16, int(workers) * 2))
            with ThreadPoolExecutor(max_workers=pool_size) as pool:
                futures = {
                    pool.submit(_probe, name, provider, url, timeout): (name, provider, url)
                    for name, provider, url in probes
                }
                try:
                    for future in as_completed(futures):
                        sys.stdout.write(".")
                        sys.stdout.flush()
                        try:
                            item = future.result()
                        except Exception:
                            item = None
                        if item:
                            records.append(item)
                finally:
                    sys.stdout.write(f" {len(records)} found\n")
                    sys.stdout.flush()

        # Keep the most useful records first: public listings, then reachable
        # private buckets, grouped by provider and name.
        records.sort(
            key=lambda item: (
                not item.get("public"),
                item.get("provider", ""),
                item.get("name", ""),
                item.get("endpoint", ""),
            )
        )

        result.success = True
        result.runtime = round(time.time() - start, 2)
        result.data = records
        result.stdout = "\n".join(
            f"{item['provider_label']} {item['name']} "
            f"({'PUBLIC' if item['public'] else 'private'}) HTTP {item['status']}"
            for item in records
        )

        if output_file:
            out = Path(output_file)
            out.parent.mkdir(parents=True, exist_ok=True)
            tmp = out.with_name(f".{out.name}.tmp")
            tmp.write_text(json.dumps(records, indent=2, sort_keys=True), encoding="utf-8")
            os.replace(tmp, out)
            result.output_file = str(out)

        return result
