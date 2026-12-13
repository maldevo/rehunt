"""core/doctor.py — preflight checks for a recon run."""

from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

from config.config import (
    ENV_FILE_LOADED,
    PROJECT_ROOT,
    TARGETS_DIR,
    clean_scope,
    logger,
    resolve_httpx_binary,
)
from core.textfmt import strip_ansi

BINARY_CHECKS: dict[str, tuple[str, ...]] = {
    "subfinder": ("subfinder",),
    "assetfinder": ("assetfinder",),
    "findomain": ("findomain",),
    "chaos": ("chaos",),
    "dnsx": ("dnsx",),
    "naabu": ("naabu",),
    "httpx": ("httpx", "httpx-toolkit"),
    "gau": ("gau",),
    "waybackurls": ("waybackurls",),
    "waymore": ("waymore",),
    "katana": ("katana",),
    "hakrawler": ("hakrawler",),
    "gospider": ("gospider",),
    "gowitness": ("gowitness",),
    "gitleaks": ("gitleaks",),
}

REQUIRED = {
    "subfinder",
    "dnsx",
    "httpx",
    "naabu",
    "katana",
    "gau",
    "gowitness",
}


def _clean_version(raw: str) -> str:
    text = strip_ansi(raw or "")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    for line in lines:
        m = re.search(r"current version:\s*(v?\d+(?:\.\d+)*[^\s]*)", line, re.IGNORECASE)
        if m:
            return m.group(1)[:120]
    for line in lines:
        # Skip ASCII art banner lines made mostly of punctuation/slashes/underscores.
        alnum = sum(1 for ch in line if ch.isalnum())
        if alnum >= 3 and "projectdiscovery" not in line.lower() and not line.startswith(("__|", "/ /", "\\_")):
            return line[:120]
    return ""


def _binary_info(candidates: tuple[str, ...]) -> dict:
    ordered = candidates
    if "httpx" in candidates and "httpx-toolkit" in candidates:
        resolved_pd = resolve_httpx_binary()
        if resolved_pd:
            ordered = (resolved_pd, *candidates)

    for name in ordered:
        path = shutil.which(name) or (name if Path(name).is_file() else None)
        if not path:
            continue
        version = ""
        for flag in ("--version", "-version", "-V"):
            try:
                proc = subprocess.run(
                    [path, flag],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                cleaned = _clean_version((proc.stdout or "") + "\n" + (proc.stderr or ""))
                if cleaned:
                    version = cleaned
                    break
            except Exception:
                continue
        return {"found": True, "path": path, "version": version}
    return {"found": False, "path": "", "version": ""}


def _stealth_report(scope: str | None) -> dict:
    """Identity pool + TLS impersonation status for the target-facing client."""
    info: dict = {"tls_impersonation": False, "client": "urllib", "identities": 0, "identity": {}, "profile": ""}
    try:
        from core import http_client

        info["tls_impersonation"] = bool(http_client.available())
        info["client"] = "curl_cffi" if info["tls_impersonation"] else "urllib"
    except Exception:
        pass

    try:
        from core.identity import IDENTITIES, identity_for

        info["identities"] = len(IDENTITIES)
        target = f"https://{scope}/" if scope else "https://example.com/"
        identity = identity_for(target)
        info["identity"] = {
            "name": identity.name,
            "user_agent": identity.user_agent,
            "platform": identity.platform,
            "locale": identity.locale,
            "viewport": f"{identity.viewport[0]}x{identity.viewport[1]}",
        }
        if info["tls_impersonation"]:
            from core.http_client import impersonate_for

            info["profile"] = impersonate_for(identity, target)
    except Exception:
        pass
    return info


def _rotation_report(scope: str | None = None) -> dict:
    """Egress rotation status (no secrets are included)."""
    try:
        from core import rotate

        return rotate.get_manager().info()
    except Exception as exc:
        return {"error": str(exc)}


def run_doctor(scope: str | None = None, json_output: bool = False) -> dict:
    clean = clean_scope(scope) if scope else None
    report: dict = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "project_root": str(PROJECT_ROOT),
        "scope": clean,
        "env_file": str(ENV_FILE_LOADED) if ENV_FILE_LOADED else "",
        "binaries": {},
        "missing_required": [],
        "scope_config": {},
        "apis": [],
        "network": {},
        "stealth": {},
        "rotation": {},
        "disk": {},
    }

    for name, candidates in BINARY_CHECKS.items():
        info = _binary_info(candidates)
        report["binaries"][name] = info
        if not info["found"] and name in REQUIRED:
            report["missing_required"].append(name)

    if clean:
        try:
            from config.scope import describe

            report["scope_config"] = describe(clean)
        except Exception as exc:
            report["scope_config"] = {"error": str(exc)}

        try:
            from config.apis import status

            report["apis"] = status(clean)
        except Exception as exc:
            report["apis"] = [{"error": str(exc)}]

    try:
        from config.network import NetworkConfig

        report["network"] = {
            "proxy": getattr(NetworkConfig, "proxy", None) or "",
            "proxy_ca": getattr(NetworkConfig, "proxy_ca", None) or "",
            "preflight_timeout": getattr(NetworkConfig, "preflight_timeout", None),
            "preflight_attempts": getattr(NetworkConfig, "preflight_attempts", None),
            "timeout": getattr(NetworkConfig, "timeout", None),
            "user_agent": getattr(NetworkConfig, "user_agent", ""),
        }
    except Exception:
        report["network"] = {}

    report["stealth"] = _stealth_report(clean)
    report["rotation"] = _rotation_report(clean)

    try:
        usage = shutil.disk_usage(TARGETS_DIR)
        report["disk"] = {
            "targets_dir": str(TARGETS_DIR),
            "free_gb": round(usage.free / (1024 ** 3), 2),
            "total_gb": round(usage.total / (1024 ** 3), 2),
        }
    except Exception:
        report["disk"] = {}

    if json_output:
        print(json.dumps(report, indent=2))
        return report

    print("\n[Rehunt recon doctor]")
    print("=" * 62)
    print(f"Python   : {report['python']}  ({report['platform']})")
    print(f"Scope    : {clean or '(none)'}")
    print(f"Targets  : {report['disk'].get('targets_dir', str(TARGETS_DIR))} "
          f"({report['disk'].get('free_gb', '?')} GB free)")
    print(f"Env file : {report['env_file'] or '(none)'}")

    proxy = report["network"].get("proxy") or "(direct)"
    print(f"Proxy    : {proxy}")
    if report["network"].get("proxy"):
        ca = report["network"].get("proxy_ca") or "(system trust store)"
        print(f"Proxy CA : {ca}")
        print(
            "Preflight: "
            f"{report['network'].get('preflight_attempts')} attempt(s) × "
            f"{report['network'].get('preflight_timeout')}s CONNECT"
        )
        print("Direct   : DNS resolution and raw TCP port scans bypass the proxy")

    stealth = report.get("stealth", {})
    if stealth:
        client = stealth.get("client", "urllib")
        tls = "JA3/JA4 + HTTP/2" if stealth.get("tls_impersonation") else "no TLS impersonation"
        print(f"HTTP     : {client} ({tls})")
        identity = stealth.get("identity", {})
        if identity:
            profile = stealth.get("profile") or "-"
            print(f"Identity : {identity.get('name')}  [{profile}]")
            print(f"           {identity.get('user_agent')}")
            print(f"           {identity.get('platform')} · {identity.get('locale')} · {identity.get('viewport')}")
        print(f"Pool     : {stealth.get('identities', 0)} browser identities")
    if not stealth.get("tls_impersonation"):
        print("           (install curl_cffi for browser-consistent TLS: pip install 'curl_cffi>=0.7')")

    rotation = report.get("rotation", {})
    if rotation:
        mode = rotation.get("mode", "off")
        if "error" in rotation:
            print(f"Rotation : error ({rotation['error']})")
        elif mode == "off":
            print("Rotation : off (use --rotate [auto|always])")
        else:
            regions = ", ".join(rotation.get("regions", []))
            print(
                f"Rotation : {mode} · boto3={'ok' if rotation.get('boto3') else 'missing'} "
                f"· creds={rotation.get('credentials', '?')}"
            )
            print(
                f"           regions={regions} · pool={rotation.get('pool')} "
                f"· max_deploys={rotation.get('max_deploys')} "
                f"· max_requests={rotation.get('max_requests')}"
            )

    print("\nBinaries:")
    for name, info in report["binaries"].items():
        if info["found"]:
            version = f"  {info['version']}" if info["version"] else ""
            print(f"  [ok]   {name:<12} {info['path']}{version}")
        else:
            flag = "MISSING" if name in REQUIRED else "optional"
            print(f"  [--]   {name:<12} {flag}")

    if clean:
        cfg = report.get("scope_config", {})
        if cfg and "error" not in cfg:
            print("\nScope config:")
            print(f"  in_scope      : {', '.join(cfg.get('in_scope', [])) or '-'}")
            print(f"  out_of_scope  : {', '.join(cfg.get('out_of_scope', [])) or '-'}")
            print(f"  exclude_paths : {', '.join(cfg.get('exclude_paths', [])) or '-'}")
            print(f"  max_rps       : {cfg.get('max_rps') or '-'}")
            print(f"  source        : {cfg.get('source', '-')}")

        apis = report.get("apis", [])
        enabled = [a for a in apis if a.get("enabled")]
        print(f"\nAPI providers: {len(enabled)}/{len(apis)} enabled")
        for row in apis:
            mark = "[ok]" if row.get("enabled") else "[--]"
            source = f" ({row.get('source')})" if row.get("source") else ""
            print(f"  {mark} {row.get('provider', '?'):<14} {row.get('kind', ''):<12} {row.get('note', '')}{source}")

    if report["missing_required"]:
        print("\n[!] Missing required binaries: " + ", ".join(report["missing_required"]))
        print("    Run ./install.sh or install them manually before scanning.")
    else:
        print("\n[+] All required binaries are present.")

    return report
