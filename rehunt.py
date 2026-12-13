#!/usr/bin/env python3
"""
Rehunt — incremental reconnaissance framework (CLI entry point).

This module is a thin, robust dispatcher. It:

  * parses the command line (with global, position-independent proxy flags),
  * configures the framework-wide network layer once, and
  * routes each sub-command to its agent.

Agent modules are imported lazily, inside each command handler, so that a
failure in one agent (e.g. a missing optional dependency) never prevents the
rest of the CLI from working and keeps start-up fast.

Usage:
    rehunt <command> [options]
    rehunt --help
"""

from __future__ import annotations

import argparse
import sys
import urllib.parse

from config.config import SCOPES_DIR, clean_scope
from config.network import NetworkConfig

# ──────────────────────────────────────────────────────────────────────────────
# Globals extracted before argparse so they work in ANY command-line position.
# ──────────────────────────────────────────────────────────────────────────────
PROXY_EPILOG = (
    "Global options (work in any position):\n"
    "  --proxy URL            Route traffic through HTTP/HTTPS/SOCKS proxy\n"
    "                         (e.g. http://127.0.0.1:8080, socks5h://host:1080)\n"
    "  --socks5 HOST:PORT     SOCKS5 proxy (local DNS)\n"
    "  --socks5-hostname HOST:PORT\n"
    "                         SOCKS5 proxy with remote DNS (Tor-friendly)\n"
    "  --tor                  Use Tor at socks5h://127.0.0.1:9050\n"
    "  --proxy-user USER      Proxy username\n"
    "  --proxy-pass PASS      Proxy password\n"
    "  --proxy-ca CERT        CA bundle path for intercepting proxy TLS\n"
    "  --proxy-insecure       Disable SSL verification (Burp/ZAP)\n"
    "  --debug                Show full tracebacks on error\n"
    "  --version              Show the Rehunt version and exit\n"
    "\n"
    "Optional AI enrichment flags (--ai / --no-ai / --ai-provider / --ai-model /\n"
    "--ai-endpoint / --ai-timeout / --ai-max-candidates / --ai-concurrency) are\n"
    "also accepted for opt-in hunt/JS triage; deterministic logic runs by default.\n"
    "\n"
    "Outputs are stored under targets/<scope>/.\n"
    "Exit codes: 0=ok, 1=error/preflight failed, 2=partial/interrupted, 130=SIGINT."
)


# ──────────────────────────────────────────────────────────────────────────────
# Command handlers
# ──────────────────────────────────────────────────────────────────────────────
def cmd_recon(args: argparse.Namespace) -> int:
    import json

    scope = clean_scope(args.scope)

    try:
        from core import rotate

        rotate.configure(getattr(args, "rotate", None), scope)
    except Exception:
        pass

    # Preflight / diagnostics do not start a scan.
    if getattr(args, "doctor", False):
        from core.doctor import run_doctor

        report = run_doctor(scope, json_output=getattr(args, "json", False))
        return 0 if not report.get("missing_required") else 1

    if getattr(args, "diff", False):
        from roles.recon.diff import diff_scope, format_diff

        diff = diff_scope(
            scope,
            from_run=getattr(args, "from_run", None),
            to_run=getattr(args, "to_run", None),
        )
        if getattr(args, "json", False):
            print(json.dumps(diff, indent=2, sort_keys=True))
        else:
            print(format_diff(diff))
        return 0

    scope_path = SCOPES_DIR / scope
    if not scope_path.exists():
        print(f"[*] Scope target not found: {scope_path}. Creating directory automatically...")
        scope_path.mkdir(parents=True, exist_ok=True)

    # A proxy that cannot reach the target would silently blank every HTTP
    # stage. Verify it once, then either continue direct or abort in strict mode.
    if not NetworkConfig.preflight_scope(scope):
        print(
            "[!] Proxy preflight failed; not starting the scan "
            "(see the error above)."
        )
        return 1

    try:
        from core import rotate

        rotation = rotate.get_manager()
        if rotation.mode != "off":
            if rotation.available():
                print(
                    f"[*] Egress rotation: {rotation.mode} "
                    f"({', '.join(rotation.regions)}, pool={rotation.pool_size})"
                )
            else:
                ok, reason = rotation.credentials_status()
                if not ok:
                    print(f"[!] Egress rotation disabled: {reason}")
    except Exception as exc:
        print(f"[!] Egress rotation unavailable: {exc}")

    from agents.recon import ReconAgent

    agent = ReconAgent(
        scope,
        profile=getattr(args, "profile", None),
        force=getattr(args, "force", False),
        resume=getattr(args, "resume", True),
        workers=getattr(args, "workers", None),
        rate=getattr(args, "rate", None),
        notify=not getattr(args, "no_notify", False),
    )
    summary = agent.run()

    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2, sort_keys=True, default=str))

    if summary.get("status") == "ok":
        return 0
    # partial / failed runs are reported with a non-zero exit code.
    return 2 if summary.get("status") == "partial" else 1


def cmd_hunt(args: argparse.Namespace) -> int:
    import json

    scope = clean_scope(args.scope)

    from agents.hunt import HuntAgent

    # This phase must never discover assets: require recon output first.
    if not HuntAgent.has_recon_data(scope):
        print(f"[-] No recon data for {scope}.")
        print(f"    Run the collection phase first: rehunt recon {scope}")
        return 1

    try:
        from core import rotate

        rotate.configure(None, scope)
    except Exception:
        pass

    # Probes are real requests: verify the proxy path before sending any.
    if not NetworkConfig.preflight_scope(scope):
        print(
            "[!] Proxy preflight failed; not starting the hunt phase "
            "(see the error above)."
        )
        return 1

    agent = HuntAgent(
        scope,
        profile=getattr(args, "profile", None),
        force=getattr(args, "force", False),
        resume=getattr(args, "resume", True),
        workers=getattr(args, "workers", None),
        rate=getattr(args, "rate", None),
    )
    summary = agent.run()

    if getattr(args, "json", False):
        print(json.dumps(summary, indent=2, sort_keys=True, default=str))

    status = summary.get("status")
    if status == "ok":
        return 0
    # partial runs are reported with a non-zero exit code.
    return 2 if status == "partial" else 1


def cmd_doctor(args: argparse.Namespace) -> int:
    from core.doctor import run_doctor

    scope = clean_scope(args.scope) if getattr(args, "scope", None) else None
    report = run_doctor(scope, json_output=getattr(args, "json", False))
    return 0 if not report.get("missing_required") else 1


def cmd_diff(args: argparse.Namespace) -> int:
    import json
    from roles.recon.diff import diff_scope, format_diff

    scope = clean_scope(args.scope)
    diff = diff_scope(
        scope,
        from_run=getattr(args, "from_run", None),
        to_run=getattr(args, "to_run", None),
    )
    if getattr(args, "json", False):
        print(json.dumps(diff, indent=2, sort_keys=True))
    else:
        print(format_diff(diff))
    return 0


def _socks_proxy_url(value: str, remote_dns: bool) -> str:
    """Normalise a SOCKS value to a URL (default port 1080)."""
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return raw
    # Bare host, host:port, or [IPv6] / [IPv6]:port.
    if raw.startswith("["):
        if "]:" not in raw:
            raw = f"{raw}:1080"
    elif raw.count(":") == 0:
        raw = f"{raw}:1080"
    scheme = "socks5h" if remote_dns else "socks5"
    return f"{scheme}://{raw}"


def _extract_global_flags(argv: list[str]) -> tuple[dict, list[str]]:
    """
    Pre-process argv to pull global flags out of ANY position before argparse
    sees them.

    This allows:
        rehunt --proxy http://... recon example.com
        rehunt recon example.com --proxy http://...
        rehunt hunt example.com --proxy http://...

    Both ``--flag value`` and ``--flag=value`` forms are supported. A value
    flag given with no following token is left in ``remaining`` so that
    argparse reports it as an error rather than silently swallowing it.

    Returns ``(global_kwargs, remaining_argv)``.
    """
    flags_with_value = {
        "--proxy": "proxy",
        "--socks5": "socks5",
        "--socks5-hostname": "socks5h",
        "--proxy-user": "proxy_user",
        "--proxy-pass": "proxy_pass",
        "--proxy-ca": "proxy_ca",
        "--ai-provider": "ai_provider",
        "--ai-model": "ai_model",
        "--ai-endpoint": "ai_endpoint",
        "--ai-timeout": "ai_timeout",
        "--ai-max-candidates": "ai_max_candidates",
        "--ai-concurrency": "ai_concurrency",
    }
    flags_boolean = {
        "--proxy-insecure": "proxy_insecure",
        "--debug": "debug",
        "--tor": "tor",
        "--ai": "ai",
        "--no-ai": "no_ai",
        "--version": "version",
    }

    result: dict = {"proxy_insecure": False, "debug": False}
    remaining: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        matched = False

        # --flag=value form
        if "=" in arg and arg.split("=", 1)[0] in flags_with_value:
            flag, value = arg.split("=", 1)
            result[flags_with_value[flag]] = value
            i += 1
            continue

        # --flag value form
        if arg in flags_with_value:
            if i + 1 < len(argv):
                result[flags_with_value[arg]] = argv[i + 1]
                i += 2
                matched = True
            # else: fall through and let argparse complain about the lone flag.

        if not matched and arg in flags_boolean:
            result[flags_boolean[arg]] = True
            i += 1
            matched = True

        if not matched:
            remaining.append(arg)
            i += 1

    # Resolve the SOCKS hop requested by --tor / --socks5 / --socks5-hostname.
    socks_url = ""
    if result.get("socks5"):
        socks_url = _socks_proxy_url(result["socks5"], remote_dns=False)
    if result.get("socks5h"):
        socks_url = _socks_proxy_url(result["socks5h"], remote_dns=True)
    if result.get("tor"):
        socks_url = "socks5h://127.0.0.1:9050"

    # An explicit --proxy is the hop Rehunt can actually talk to (Burp, ZAP).
    # It must win: silently replacing it with the SOCKS URL sends every request
    # past the intercepting proxy, so the operator sees nothing.  The SOCKS hop
    # is then configured as the intercepting proxy's upstream instead.
    if socks_url:
        explicit = result.get("proxy")
        if not explicit:
            result["proxy"] = socks_url
        elif not urllib.parse.urlparse(explicit).scheme.lower().startswith("socks"):
            result["chain_socks"] = socks_url

    return result, remaining


# ──────────────────────────────────────────────────────────────────────────────
# Parser construction
# ──────────────────────────────────────────────────────────────────────────────
def _add_execution_flags(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument(
        "--profile",
        choices=["fast", "standard", "deep", "stealth"],
        default=None,
        help="Runtime profile (default: standard, or REHUNT_PROFILE)",
    )
    subparser.add_argument("--workers", type=int, default=None, help="Parallel tool workers")
    subparser.add_argument("--rate", type=float, default=None, help="Global requests/second limit")
    subparser.add_argument(
        "--force",
        action="store_true",
        help="Re-run every stage instead of skipping unchanged inputs",
    )
    subparser.add_argument(
        "--resume",
        dest="resume",
        action="store_true",
        default=True,
        help="Resume unchanged stages (default)",
    )
    subparser.add_argument(
        "--no-resume",
        dest="resume",
        action="store_false",
        help="Do not skip any stage (re-run while still merging results)",
    )
    subparser.add_argument("--json", action="store_true", help="Print a JSON summary")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rehunt",
        description="Incremental reconnaissance framework for authorized security assessments",
        epilog=PROXY_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<command>")

    # recon
    recon = subparsers.add_parser(
        "recon",
        help="Run incremental reconnaissance (results are merged, never wiped)",
        description=(
            "Collect passive and active attack-surface intelligence for a scope. "
            "Outputs are stored incrementally under targets/<scope>/."
        ),
    )
    recon.add_argument("scope", help="Target domain or scope name (e.g. example.com)")
    _add_execution_flags(recon)
    recon.add_argument("--doctor", action="store_true", help="Alias for `rehunt doctor <scope>`")
    recon.add_argument("--diff", action="store_true", help="Alias for `rehunt diff <scope>`")
    recon.add_argument("--from-run", default=None, help="Diff baseline run id (with --diff)")
    recon.add_argument("--to-run", default=None, help="Diff target run id (with --diff)")
    recon.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable webhook notifications (REHUNT_WEBHOOK)",
    )
    recon.add_argument(
        "--rotate",
        nargs="?",
        const="auto",
        choices=["auto", "always"],
        default=None,
        metavar="MODE",
        help=(
            "Rotate HTTP egress through AWS API Gateway ('auto' or 'always'). "
            "Requires AWS credentials."
        ),
    )
    recon.set_defaults(func=cmd_recon)

    # hunt (active testing; consumes recon output)
    hunt = subparsers.add_parser(
        "hunt",
        help="Hunt recon data for vulnerabilities and subdomain takeovers",
        description=(
            "Active-testing phase. Runs vulnerability hunt probes (SSRF, open "
            "redirect, XSS) and subdomain-takeover checks against data collected "
            "by `rehunt recon`. Requires prior recon data for the scope."
        ),
    )
    hunt.add_argument("scope", help="Target domain or scope name (e.g. example.com)")
    _add_execution_flags(hunt)
    hunt.set_defaults(func=cmd_hunt)

    # doctor
    doctor_cmd = subparsers.add_parser(
        "doctor",
        help="Check required binaries, proxy/TLS config, scope rules, and disk space",
    )
    doctor_cmd.add_argument(
        "scope",
        nargs="?",
        default=None,
        help="Optional target scope to inspect scope/API config",
    )
    doctor_cmd.add_argument("--json", action="store_true", help="Print a JSON report")
    doctor_cmd.set_defaults(func=cmd_doctor)

    # diff
    diff_cmd = subparsers.add_parser(
        "diff",
        help="Compare asset discoveries between two recon runs",
    )
    diff_cmd.add_argument("scope", help="Target domain or scope name (e.g. example.com)")
    diff_cmd.add_argument("--from-run", default=None, help="Baseline run id")
    diff_cmd.add_argument("--to-run", default=None, help="Target run id")
    diff_cmd.add_argument("--json", action="store_true", help="Print a JSON diff")
    diff_cmd.set_defaults(func=cmd_diff)

    return parser


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────
def _print_egress_notice(global_flags: dict) -> None:
    """
    Explain how an intercepting proxy and a SOCKS/Tor hop are combined.

    Rehunt can only speak to one proxy directly.  When both are requested the
    HTTP proxy (Burp/ZAP) is used, so traffic stays visible; the SOCKS hop must
    be set as that proxy's upstream.
    """
    socks = global_flags.get("chain_socks")
    if not socks:
        return
    try:
        parsed = urllib.parse.urlsplit(socks)
    except ValueError:
        return
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9050
    print(
        "[!] --proxy and a SOCKS/Tor hop were both given. Using "
        f"{NetworkConfig.proxy} so traffic is visible in your proxy tool."
    )
    print(f"    {socks} is NOT applied directly (that would bypass the proxy).")
    print("    Chain it as the proxy's upstream:")
    print("      Burp: Settings -> Network -> Connections -> SOCKS proxy")
    print(f"            host {host}, port {port}, SOCKS5"
          + (" (enable remote DNS for .onion)" if parsed.scheme == "socks5h" else ""))
    print("    Without an upstream, egress is direct — not Tor.\n")


def _run_normal(clean_argv: list[str], global_flags: dict) -> int:
    """Parse arguments, configure egress, and dispatch to the selected command."""
    parser = build_parser()
    args = parser.parse_args(clean_argv)

    # Configure the framework-wide network layer from the pre-extracted flags.
    NetworkConfig.configure(
        proxy=global_flags.get("proxy"),
        proxy_user=global_flags.get("proxy_user"),
        proxy_pass=global_flags.get("proxy_pass"),
        proxy_ca=global_flags.get("proxy_ca"),
        proxy_insecure=global_flags.get("proxy_insecure", False),
    )
    try:
        from core.ai import configure_from_flags as configure_ai

        configure_ai(global_flags)
    except Exception:
        pass
    _print_egress_notice(global_flags)

    if not hasattr(args, "func"):
        parser.print_help()
        return 0

    try:
        result = args.func(args)
        if isinstance(result, int):
            return result
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        return 130
    except Exception as e:
        if global_flags.get("debug"):
            raise
        print(f"[-] Error: {e}")
        print("    Re-run with --debug for a full traceback.")
        return 1

    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    global_flags, clean_argv = _extract_global_flags(argv)

    if global_flags.get("version"):
        from core.version import __version__

        print(f"Rehunt {__version__}")
        return 0

    return _run_normal(clean_argv, global_flags)


if __name__ == "__main__":
    sys.exit(main())
