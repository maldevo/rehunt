"""
tools/recon/browser_test.py
───────────────────────────
Real headless-browser checks for the Vulnerability Hunt stage.

The HTTP probes in ``tools/recon/hunt.py`` are fast and cover
server-side behaviour: redirect chains, reflection in the response body and
callback links.  This module adds a real Chromium view for signals that only
a browser can observe:

  * reflected XSS that executes because JavaScript/DOM writes the value,
  * client-side open redirects (``location.href``, meta refresh, SPA routing),
  * Referer-driven XSS that runs when ``document.referrer`` is rendered.

The browser is headless, launched once per stage and bounded by a page-load
budget.  If Playwright or Chromium is not available the stage silently falls
back to the HTTP probes—no error and no extra flag is required.

Callbacks are used exactly as configured (no token suffix).  SSRF checks abort
the request to the callback host after it has been observed, because the target
backend already fetched it.  Open-redirect, HTML-injection and Referer checks
are allowed through to the callback so the operator's listener records a real
hit.
"""

from __future__ import annotations

import secrets
from urllib.parse import urlsplit

from tools.recon.hunt import (
    REDIRECT_PARAMS,
    SSRF_PARAMS,
    _finding,
    html_injection_payload,
    inject_param,
    record_probe,
)


def _challenge(html: str) -> bool:
    """True when *html* is a bot wall rather than the target page."""
    from tools.web.browser.playwright import _is_challenge_page

    return _is_challenge_page(html)


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def xss_payload(param: str, marker: str) -> str:
    """
    Pick a single high-signal payload for the parameter's likely context.

    URL/href-like parameters get a ``javascript:`` payload; everything else
    gets an attribute-breaking ``<svg onload>`` payload.
    """
    name = (param or "").strip().lower()
    if name in REDIRECT_PARAMS or name in SSRF_PARAMS or name in {
        "srcset", "action", "formaction", "poster", "data", "image", "img",
        "logo", "avatar",
    }:
        return f"javascript:alert('{marker}')"
    return f'"><svg/onload=alert("{marker}")>'


class BrowserHuntTester:
    """One headless Chromium instance, reused for the whole stage."""

    def __init__(self, timeout: int = 15, budget: int = 25):
        self.timeout = max(5, int(timeout))
        self.budget = max(0, int(budget))
        self.views = 0
        self.error = ""
        self._pw = None
        self._browser = None
        self._context = None
        self._contexts: dict[str, object] = {}
        self.challenge_wait_ms = 15000

    @property
    def exhausted(self) -> bool:
        return self.budget <= 0 or self.views >= self.budget

    def start(self) -> bool:
        if self.budget <= 0:
            return False
        try:
            from playwright.sync_api import sync_playwright  # type: ignore
            from config.network import NetworkConfig

            self._pw = sync_playwright().start()
            launch_kwargs = NetworkConfig.get_playwright_launch_args()
            launch_args = list(launch_kwargs.pop("args", []) or [])
            launch_args.append("--disable-blink-features=AutomationControlled")
            launch_kwargs["args"] = launch_args
            self._browser = self._pw.chromium.launch(**launch_kwargs)
            return True
        except Exception as exc:
            self.error = str(exc)
            self.close()
            return False

    def _context_for(self, url: str):
        """One browser context per host, so identity and cookies stay coherent."""
        if self._browser is None:
            return None
        from config.network import NetworkConfig

        host = _host(url) or "default"
        context = self._contexts.get(host)
        if context is None:
            context_kwargs = dict(NetworkConfig.get_playwright_context_args(url))
            context = self._browser.new_context(**context_kwargs)
            self._contexts[host] = context
        return context

    def close(self) -> None:
        for context in list(self._contexts.values()):
            try:
                context.close()
            except Exception:
                pass
        self._contexts.clear()
        for attr in ("_context", "_browser", "_pw"):
            obj = getattr(self, attr)
            if obj is None:
                continue
            try:
                if attr == "_pw":
                    obj.stop()
                else:
                    obj.close()
            except Exception:
                pass
            setattr(self, attr, None)

    def _load(
        self,
        url: str,
        referer: str | None = None,
        watch_host: str = "",
        abort_callback: bool = True,
    ) -> dict | None:
        """Open *url* in a fresh page, returning dialogs/navigations/DOM."""
        if self.exhausted:
            return None
        context = self._context_for(url)
        if context is None:
            return None
        self.views += 1

        page = context.new_page()
        dialogs: list[str] = []
        hits: list[str] = []
        navigations: list[str] = []

        def on_dialog(dialog) -> None:
            try:
                dialogs.append(dialog.message or "")
            except Exception:
                dialogs.append("")
            try:
                dialog.dismiss()
            except Exception:
                pass

        def on_navigate(frame) -> None:
            try:
                if frame == page.main_frame:
                    navigations.append(frame.url)
            except Exception:
                pass

        page.on("dialog", on_dialog)
        page.on("framenavigated", on_navigate)

        if watch_host:
            def on_route(route, request) -> None:
                if _host(request.url) == watch_host:
                    hits.append(request.url)
                    if abort_callback:
                        try:
                            route.abort()
                        except Exception:
                            pass
                        return
                try:
                    route.continue_()
                except Exception:
                    pass

            try:
                page.route("**/*", on_route)
            except Exception:
                pass

        final_url = url
        html = ""
        try:
            page.goto(
                url,
                wait_until="domcontentloaded",
                timeout=self.timeout * 1000,
                referer=referer,
            )
            # Let JS bot walls (Anubis proof-of-work, Cloudflare, Imperva,
            # DataDome) solve themselves before looking at the DOM.
            import time as _time

            deadline = _time.time() + (self.challenge_wait_ms / 1000.0)
            while True:
                try:
                    body = page.content()
                except Exception:
                    body = ""
                if not _challenge(body) or _time.time() >= deadline:
                    break
                try:
                    page.wait_for_timeout(1500)
                except Exception:
                    break

            # Give client-side routing / DOM writes a moment to run.
            try:
                page.wait_for_timeout(700)
            except Exception:
                pass
            try:
                final_url = page.url
            except Exception:
                pass
            try:
                html = page.content()
            except Exception:
                pass
        except Exception:
            try:
                final_url = page.url
            except Exception:
                pass
        finally:
            try:
                page.close()
            except Exception:
                pass

        return {
            "dialogs": dialogs,
            "hits": hits,
            "navigations": navigations,
            "final_url": final_url,
            "html": html,
            "challenge": _challenge(html),
        }

    def test_xss(self, url: str, param: str) -> dict | None:
        """Inject a real payload and detect execution or raw DOM reflection."""
        marker = "rhx" + secrets.token_hex(4)
        payload = xss_payload(param, marker)
        request_url = inject_param(url, param, payload)
        data = self._load(request_url)
        if not data or data.get("challenge"):
            record_probe(
                "xss_reflected", url, param, request_url, payload=payload,
                outcome="unreachable" if not data else "challenge", via="browser",
            )
            return None

        if any(marker in message for message in data["dialogs"]):
            record_probe(
                "xss_reflected", url, param, request_url, payload=payload,
                outcome="executed", via="browser",
            )
            finding = _finding(
                "xss_reflected",
                url,
                param,
                "high",
                "headless browser executed the injected payload",
                test_type="dynamic",
            )
            finding["probe"] = {"payload": payload, "request_url": request_url}
            return finding

        html = data.get("html") or ""
        if payload in html:
            record_probe(
                "xss_reflected", url, param, request_url, payload=payload,
                outcome="dom_reflection", via="browser",
            )
            finding = _finding(
                "xss_reflected",
                url,
                param,
                "medium",
                "injected payload present unencoded in the rendered DOM",
                test_type="dynamic",
            )
            finding["probe"] = {"payload": payload, "request_url": request_url}
            return finding

        record_probe(
            "xss_reflected", url, param, request_url, payload=payload,
            outcome="not_reflected", via="browser",
        )
        return None

    def test_html_injection(self, url: str, param: str, callback: str) -> dict | None:
        """
        Inject a meta-refresh payload and watch for a callback navigation.

        This proves HTML injection even when the value is not reflected into an
        executable script context.  From there, PayloadsAllTheThings-style
        escalation (forms, links, DOM clobbering) becomes possible.
        """
        callback_host = _host(callback)
        if not callback_host:
            return None
        payload = html_injection_payload(callback)
        request_url = inject_param(url, param, payload)
        data = self._load(request_url, watch_host=callback_host)
        if not data or data.get("challenge"):
            record_probe(
                "html_injection", url, param, request_url, payload=payload,
                outcome="unreachable" if not data else "challenge", via="browser",
            )
            return None

        reached = ""
        if data["hits"]:
            reached = data["hits"][0]
        else:
            for navigation in data["navigations"]:
                if _host(navigation) == callback_host:
                    reached = navigation
                    break
            if not reached and _host(data["final_url"]) == callback_host:
                reached = data["final_url"]

        if reached:
            record_probe(
                "html_injection", url, param, request_url, payload=payload,
                outcome="callback_reached", via="browser",
            )
            finding = _finding(
                "html_injection",
                url,
                param,
                "high",
                "browser followed the meta-refresh payload to the callback",
                test_type="dynamic",
            )
            finding["probe"] = {
                "callback": callback,
                "browser_url": reached[:500],
                "payload": payload[:500],
                "request_url": request_url,
            }
            return finding

        if payload in (data.get("html") or ""):
            record_probe(
                "html_injection", url, param, request_url, payload=payload,
                outcome="dom_reflection", via="browser",
            )
            finding = _finding(
                "html_injection",
                url,
                param,
                "medium",
                "meta-refresh payload present unencoded in the rendered DOM",
                test_type="dynamic",
            )
            finding["probe"] = {
                "callback": callback,
                "payload": payload[:500],
                "request_url": request_url,
            }
            return finding

        record_probe(
            "html_injection", url, param, request_url, payload=payload,
            outcome="not_reflected", via="browser",
        )
        return None

    def test_open_redirect(self, url: str, param: str, callback: str) -> dict | None:
        """Detect a client-side redirect to the configured callback host."""
        callback_host = _host(callback)
        if not callback_host:
            return None

        request_url = inject_param(url, param, callback)
        # Let the navigation reach the callback so the listener records a hit.
        data = self._load(
            request_url,
            watch_host=callback_host,
            abort_callback=False,
        )
        if not data or data.get("challenge"):
            record_probe(
                "open_redirect", url, param, request_url, payload=callback,
                outcome="unreachable" if not data else "challenge", via="browser",
            )
            return None

        reached = ""
        if data["hits"]:
            reached = data["hits"][0]
        else:
            for navigation in data["navigations"]:
                if _host(navigation) == callback_host:
                    reached = navigation
                    break
            if not reached and _host(data["final_url"]) == callback_host:
                reached = data["final_url"]
        if not reached:
            record_probe(
                "open_redirect", url, param, request_url, payload=callback,
                outcome="no_callback_redirect", via="browser",
            )
            return None

        record_probe(
            "open_redirect", url, param, request_url, payload=callback,
            outcome="callback_reached", via="browser",
        )
        finding = _finding(
            "open_redirect",
            url,
            param,
            "high",
            "headless browser navigated to the callback host",
            test_type="dynamic",
        )
        finding["probe"] = {
            "callback": callback,
            "browser_url": reached[:500],
            "payload": callback,
            "request_url": request_url,
            "redirects": [],
        }
        return finding

    def test_referer(self, url: str, callback: str) -> dict | None:
        """Open *url* with the exact Referer and watch for callback requests."""
        callback_host = _host(callback)
        if not callback_host:
            return None

        data = self._load(
            url,
            referer=callback,
            watch_host=callback_host,
            abort_callback=False,
        )
        hits = bool(data and data.get("hits"))
        record_probe(
            "xss_blind", url, "Referer", url, payload=callback,
            outcome=(
                "unreachable"
                if not data
                else "challenge"
                if data.get("challenge")
                else "callback_requested"
                if hits
                else "no_callback_request"
            ),
            headers={"Referer": callback}, via="browser",
        )
        if not data or data.get("challenge") or not hits:
            return None

        finding = _finding(
            "xss_blind",
            url,
            "Referer",
            "probe_sent",
            "browser page requested the Referer callback",
            test_type="dynamic",
        )
        finding["probe"] = {
            "callback": callback,
            "browser_url": data["hits"][0][:500],
            "request_url": url,
            "headers": {"Referer": callback},
            "redirects": [],
        }
        return finding
