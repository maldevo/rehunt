"""
tools/recon/intel/html.py
─────────────────────────
HTML source intelligence.

Extracts routes from real markup rather than from visible prose:

  * links, scripts, stylesheets, images, iframes, objects,
  * form actions + methods + input names,
  * meta tags that point at URLs (canonical, og:url, refresh),
  * HTML comments that mention routes or API paths,
  * ``data-*`` attributes whose value is a path,
  * inline ``<script>`` bodies (returned for the JavaScript extractor).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from tools.recon.intel.model import (
    Candidate,
    clean_path,
    host_in_scope,
    is_useful_path,
    normalise_path,
)

URL_ATTRS = {
    "a": ("href",),
    "area": ("href",),
    "link": ("href",),
    "script": ("src",),
    "img": ("src",),
    "source": ("src",),
    "iframe": ("src",),
    "embed": ("src",),
    "object": ("data",),
    "video": ("src", "poster"),
    "audio": ("src",),
    "track": ("src",),
    "form": ("action",),
}

COMMENT_ROUTE = re.compile(
    r"(?<![\w.])/(?:[A-Za-z0-9_~{}][A-Za-z0-9._~{}\-/]{1,120})"
)
DATA_URLISH = re.compile(r"^/(?!/)[A-Za-z0-9_~{][^\s\"'<>]{0,150}$")


@dataclass
class HtmlIntel:
    candidates: list[Candidate] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)
    script_urls: set[str] = field(default_factory=set)


class _Parser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.items: list[dict] = []
        self.comments: list[str] = []
        self.scripts: list[str] = []
        self._script_depth = 0
        self._script_buffer: list[str] = []
        self._form: dict | None = None
        self._pending_forms: list[dict] = []

    # ── tags ────────────────────────────────────────────────────────────
    def handle_starttag(self, tag, attrs):
        attributes = {name.lower(): (value or "") for name, value in attrs}
        tag = tag.lower()

        if tag == "script":
            src = attributes.get("src", "").strip()
            if src:
                self.items.append({"url": src, "tag": "script", "attrs": attributes})
            else:
                self._script_depth = 1
                self._script_buffer = []

        for name in URL_ATTRS.get(tag, ()):
            value = attributes.get(name, "").strip()
            if value:
                entry = {"url": value, "tag": tag, "attrs": attributes}
                if tag == "form":
                    entry["method"] = (attributes.get("method") or "GET").upper()
                self.items.append(entry)

        if tag in {"input", "select", "textarea"}:
            name = attributes.get("name", "").strip()
            if name:
                if self._form is None:
                    self._form = {"params": set()}
                self._form["params"].add(name)

        if tag == "form":
            self._form = {
                "params": set(),
                "method": (attributes.get("method") or "GET").upper(),
                "action": attributes.get("action", "").strip(),
            }

        if tag == "meta":
            content = attributes.get("content", "").strip()
            if content and (
                content.startswith("/")
                or content.startswith(("http://", "https://"))
            ):
                self.items.append({"url": content, "tag": "meta", "attrs": attributes})

        for name, value in attributes.items():
            if name.startswith("data-") and DATA_URLISH.match(value.strip()):
                self.items.append({"url": value.strip(), "tag": f"data:{name}", "attrs": attributes})

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag == "script" and self._script_depth:
            body = "".join(self._script_buffer).strip()
            if body:
                self.scripts.append(body)
            self._script_depth = 0
            self._script_buffer = []
        elif tag == "form" and self._form is not None:
            self._pending_forms.append(self._form)
            self._form = None

    def handle_data(self, data):
        if self._script_depth:
            self._script_buffer.append(data)

    def handle_comment(self, data):
        if data:
            self.comments.append(data)


def _candidate_for(url: str, source: str, scope: str, hosts: set[str]) -> Candidate | None:
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"}:
        return None
    if not host_in_scope(parts.hostname or "", scope, hosts):
        return None
    raw_path = parts.path or "/"
    path = clean_path(raw_path)
    if not path or not is_useful_path(path):
        return None
    normalised, changed = normalise_path(path)
    candidate = Candidate(
        path=normalised if changed else path,
        kind="parameterized" if changed else "observed",
        sources={source},
        dynamic=changed,
        hosts={parts.hostname or ""},
    )
    candidate.evidence.add(url[:180])
    return candidate


def extract_html(
    text: str,
    base_url: str,
    scope: str,
    hosts: set[str] | None = None,
) -> HtmlIntel:
    """Parse one HTML document into candidates, inline scripts and URLs."""
    intel = HtmlIntel()
    if not text:
        return intel
    parser = _Parser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        pass
    hosts = hosts or set()

    for item in parser.items:
        value = item["url"]
        if value.startswith(("#", "mailto:", "tel:", "javascript:", "data:", "blob:")):
            continue
        absolute = urljoin(base_url, value)
        candidate = _candidate_for(absolute, "html", scope, hosts)
        if candidate is None:
            continue
        if item["tag"] == "form":
            candidate.kind = "api" if item.get("method") != "GET" else "observed"
            candidate.methods.add(item.get("method") or "GET")
            candidate.sources.add("form")
            action_params = {
                key
                for key in item.get("attrs", {})
                if key.startswith("data-") and key not in {"data-url"}
            }
            candidate.parameters |= action_params
        intel.candidates.append(candidate)
        intel.urls.add(absolute)
        if item["tag"] == "script":
            intel.script_urls.add(absolute)

    for form in parser._pending_forms:
        action = (form.get("action") or "").strip()
        if not action:
            continue
        candidate = _candidate_for(urljoin(base_url, action), "form", scope, hosts)
        if candidate is None:
            continue
        candidate.kind = "api" if form.get("method") not in {None, "GET"} else "observed"
        candidate.methods.add(form.get("method") or "GET")
        candidate.parameters |= {p for p in form.get("params", set()) if p}
        intel.candidates.append(candidate)

    for comment in parser.comments:
        for match in COMMENT_ROUTE.finditer(comment):
            path = clean_path(match.group(0))
            if not path or not is_useful_path(path):
                continue
            normalised, changed = normalise_path(path)
            intel.candidates.append(
                Candidate(
                    path=normalised if changed else path,
                    kind="route",
                    sources={"html:comment"},
                    evidence={f"<!-- {comment.strip()[:120]} -->"},
                    dynamic=changed,
                )
            )

    intel.inline_scripts.extend(parser.scripts)
    return intel
