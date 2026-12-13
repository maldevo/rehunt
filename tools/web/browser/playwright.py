"""
tools/web/browser/playwright.py
────────────────────────────────
Browser runtime tool.

Uses NetworkConfig for:
  • proxy  → browser.launch(proxy={server, username, password})
  • SSL    → context(ignore_https_errors=True)
  • UA     → context(user_agent=...)

Playwright traffic therefore appears inside Burp/ZAP/mitmproxy
when --proxy is set, with zero code changes in callers.

If Playwright is missing or its browser driver cannot start, the tool
falls back to a plain urllib fetch instead of returning nothing. This
keeps the "Browser Runtime" stage useful even when the Playwright
installation is broken (e.g. the Debian python3-playwright package
without the matching node-playwright driver).
"""

import time
from pathlib import Path
from tools.base import BaseTool, ToolResult
from config.config import logger
from tools.web.browser._fetch import fetch_page, load_hosts, normalize_url


def _is_challenge_page(body: str) -> bool:
    text = (body or "").lower()
    return any(marker in text for marker in PlaywrightTool.CHALLENGE_MARKERS)


class PlaywrightTool(BaseTool):
    name = "playwright"
    url_output = True

    #: Markers of bot walls that answer HTTP 200 but are not the real page.
    CHALLENGE_MARKERS = (
        "/.within.website/",
        "making sure you're not a bot",
        "cf-challenge",
        "just a moment...",
        "_incapsula_resource",
        "datadome",
        "px-captcha",
        "checking your browser",
        "enable javascript and cookies to continue",
    )

    #: How long a challenge page is given to solve itself in the browser.
    CHALLENGE_WAIT_MS = 20_000

    def _normalize(self, host: str) -> str:
        return (
            host
            if host.startswith("http://") or host.startswith("https://")
            else f"https://{host}"
        )

    def _http_fallback(self, hosts: list[str]) -> set[str]:
        """Proxy/TLS/rate-compliant HTTP fetch used when Playwright cannot be started."""
        found: set[str] = set()
        for host in hosts:
            url = normalize_url(host)
            resp = fetch_page(url)
            if resp and 200 <= int(resp.status or 0) < 400:
                if not _is_challenge_page(resp.text[:200_000].lower()):
                    found.add(url)
        return found

    def run(self, input_file: Path | str, output_file: Path | str | None = None) -> ToolResult:
        start = time.time()
        hosts = load_hosts(input_file)

        found: set[str] = set()
        used_playwright = False

        # ── Try Playwright (preferred) ─────────────────────────────────────
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
            from config.network import NetworkConfig

            launch_kwargs = NetworkConfig.get_playwright_launch_args()
            launch_args = list(launch_kwargs.pop("args", []) or [])
            launch_args.append("--disable-blink-features=AutomationControlled")
            launch_kwargs["args"] = launch_args

            try:
                with sync_playwright() as p:
                    browser = p.chromium.launch(**launch_kwargs)
                    try:
                        for host in hosts:
                            url = self._normalize(host)
                            context = None
                            try:
                                # A fresh context per host keeps the browser
                                # identity (UA, locale, viewport) coherent and
                                # isolates challenge cookies between hosts.
                                ctx_kwargs = NetworkConfig.get_playwright_context_args(host)
                                context = browser.new_context(**ctx_kwargs)
                                page = context.new_page()
                                page.goto(url, wait_until="domcontentloaded", timeout=20000)

                                # Give JS challenges (Anubis PoW, Cloudflare,
                                # Imperva, DataDome) time to solve themselves.
                                deadline = time.time() + (self.CHALLENGE_WAIT_MS / 1000.0)
                                while True:
                                    if not _is_challenge_page(page.content()):
                                        break
                                    if time.time() >= deadline:
                                        logger.debug(
                                            f"[-] Challenge not solved for {url}; skipping"
                                        )
                                        break
                                    page.wait_for_timeout(1500)

                                if not _is_challenge_page(page.content()):
                                    found.add(url)
                            except Exception:
                                pass
                            finally:
                                if context is not None:
                                    try:
                                        context.close()
                                    except Exception:
                                        pass
                    finally:
                        browser.close()
                used_playwright = True
            except Exception as e:
                # Import worked but the driver/browser could not start
                # (missing cli.js, missing chromium, sandbox error, …).
                logger.warning(
                    f"[-] Playwright could not start ({e}); "
                    "falling back to urllib fetch"
                )

        except ImportError:
            logger.warning("[-] Playwright not installed; falling back to urllib fetch")
        except Exception as e:
            logger.warning(f"[-] Playwright initialisation failed ({e}); falling back to urllib fetch")

        if not used_playwright:
            found |= self._http_fallback(hosts)

        sorted_data = sorted(found)
        out_str = None
        if output_file:
            merged_path = self.merge_output(output_file, sorted_data)
            out_str = str(merged_path) if merged_path else None

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"browser render check on {len(hosts)} targets",
            runtime=round(time.time() - start, 2),
            stdout="\n".join(sorted_data),
            output_file=out_str,
            data=sorted_data,
        )
