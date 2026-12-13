"""
roles/recon/wordlists.py
────────────────────────
Target-Specific Endpoint Intelligence.

Builds a ranked, provenance-tracked candidate set from the target's *own*
artifacts instead of inventing compounds from a vocabulary list:

  * URL corpus from every earlier phase (history, passive, crawl, browser, API),
  * HTML of every live origin (links, forms, comments, data-*, meta),
  * JavaScript: downloaded bundles, inline scripts, referenced chunks,
  * structured artifacts: robots, sitemaps, manifests, OpenAPI/Swagger,
    GraphQL schemas, Postman collections, source maps,
  * technology fingerprints (only for technologies actually detected).

Outputs:

    targets/<scope>/wordlists/target.txt        ranked paths, one per line
    targets/<scope>/wordlists/priority.txt      highest-confidence slice
    targets/<scope>/wordlists/intel.json        candidates + provenance + stats
    targets/<scope>/wordlists/paths.txt         absolute in-scope URLs observed
    targets/<scope>/wordlists/words.json        summary counters
"""

from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from config.config import get_scope_cache_dir, logger
from core.normalize import normalize_url
from roles.recon.base import BaseReconRole
from tools.recon.intel import IntelInput, build
from tools.recon.wordlist import _fetch

# URL-bearing files produced by earlier phases, with their provenance label.
URL_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("live", "live.txt", "live"),
    ("history", "waybackurls.txt", "wayback"),
    ("history", "gau.txt", "gau"),
    ("history", "waymore.txt", "waymore"),
    ("history", "urls.txt", "history"),
    ("passive", "urls.txt", "passive"),
    ("active", "katana.txt", "katana"),
    ("active", "hakrawler.txt", "hakrawler"),
    ("active", "gospider.txt", "gospider"),
    ("active", "urls.txt", "active"),
    ("browser", "playwright.txt", "browser"),
    ("browser", "network.txt", "browser"),
    ("browser", "browser.txt", "browser"),
    ("api", "endpoints.txt", "api"),
    ("api", "graphql.txt", "graphql"),
    ("javascript", "javascript.txt", "js"),
)

URL_IN_LINE = re.compile(r"https?://[^\s\"'<>]+")

# Extra documents worth one request per origin when present.
ORIGIN_DOCUMENTS = (
    ("/", "html"),
    ("/robots.txt", "artifact"),
    ("/sitemap.xml", "artifact"),
)

# Documents linked from a page that are worth following once.
SPEC_HINTS = (
    "swagger", "openapi", "api-docs", "graphql", "manifest.json",
    "site.webmanifest", ".map", "postman",
)


class TargetWordlistRole(BaseReconRole):
    name = "Target Wordlist"
    cache_subdir = "wordlists"
    memory_key = "wordlist"
    store_collection = ""  # derived data, not an asset collection
    scope_filter_strict = False
    input_paths = [
        "live/live.txt",
        "javascript/javascript.txt",
        "javascript/files",
        "history/urls.txt",
        "passive/urls.txt",
        "active/urls.txt",
        "browser/network.txt",
        "browser/browser.txt",
        "api/endpoints.txt",
    ]
    resume_skip = True

    # ── helpers ──────────────────────────────────────────────────────────
    def _read_lines(self, path: Path) -> list[str]:
        if not self.has_input(path):
            return []
        try:
            return [
                line.strip()
                for line in path.read_text(encoding="utf-8", errors="ignore").splitlines()
                if line.strip()
            ]
        except OSError:
            return []

    @staticmethod
    def _looks_like_page(url: str) -> bool:
        """A URL likely to return HTML, used for bounded page sampling."""
        if not url.startswith(("http://", "https://")):
            return False
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        path = (parts.path or "/").lower()
        if path.endswith((
            ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif",
            ".svg", ".ico", ".woff", ".woff2", ".pdf", ".zip", ".gz", ".mp4",
            ".mp3", ".webp", ".avif", ".json", ".xml",
        )):
            return False
        return True

    @staticmethod
    def _urls_from_line(line: str) -> list[str]:
        """Browser files use ``url -> status=200``; take the URL part."""
        head = line.split(" -> ", 1)[0].strip()
        if head.startswith(("http://", "https://")):
            return [head]
        return URL_IN_LINE.findall(line)

    def _collect_urls(self, scope: str) -> tuple[list[tuple[str, str]], dict]:
        found: list[tuple[str, str]] = []
        seen: set[str] = set()
        per_source: dict[str, int] = {}
        for subdir, filename, source in URL_SOURCES:
            path = get_scope_cache_dir(scope, subdir) / filename
            for line in self._read_lines(path):
                for url in self._urls_from_line(line):
                    url = url.rstrip(").,;\"'")
                    if url in seen:
                        continue
                    seen.add(url)
                    found.append((url, source))
                    per_source[source] = per_source.get(source, 0) + 1
        return found, per_source

    def _local_js(self, scope: str, hosts: set[str]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
        """Read downloaded JS and source maps, recovering their origin."""
        base_dir = get_scope_cache_dir(scope, "javascript") / "files"
        if not base_dir.exists():
            return [], []

        file_to_url: dict[str, str] = {}
        manifest_file = base_dir.parent / "manifest.json"
        if manifest_file.exists():
            manifest = self.load_json(manifest_file, default=[]) or []
            for entry in manifest if isinstance(manifest, list) else []:
                if isinstance(entry, dict) and entry.get("file") and entry.get("url"):
                    file_to_url[Path(str(entry["file"])).name] = str(entry["url"])

        js_docs: list[tuple[str, str]] = []
        map_docs: list[tuple[str, str]] = []
        budget = 12_000_000  # characters across all local scripts
        for path in sorted(base_dir.glob("*")):
            if budget <= 0:
                break
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            if not text:
                continue
            budget -= len(text)
            origin = file_to_url.get(path.name) or self._origin_from_filename(
                path.name, scope, hosts
            )
            if path.suffix == ".map":
                map_docs.append((origin, text[:4_000_000]))
            else:
                js_docs.append((origin, text[:2_000_000]))
        return js_docs, map_docs

    @staticmethod
    def _origin_from_filename(filename: str, scope: str, hosts: set[str]) -> str:
        """Recover ``https://host/`` from ``<hash>_<host>_<name>.js``."""
        match = re.match(r"^[0-9a-f]{6,8}_(.+)$", filename)
        rest = match.group(1) if match else filename
        for host in sorted(hosts | {scope}, key=len, reverse=True):
            safe = (host or "").replace(":", "_")
            if safe and (rest == safe or rest.startswith(safe + "_") or rest.startswith(safe + ".")):
                return f"https://{host}/"
        head = rest.split("_", 1)[0]
        if "." in head:
            return f"https://{head}/"
        return f"https://{scope}/"

    def _tech_tokens(self, scope: str) -> tuple[set[str], list[str]]:
        """Collect fingerprint tokens and short bodies for signature matching."""
        tokens: set[str] = set()
        texts: list[str] = []

        for line in self._read_lines(get_scope_cache_dir(scope, "live") / "httpx.json"):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            for key in ("technologies", "tech", "cdn_name", "webserver"):
                value = entry.get(key)
                if isinstance(value, list):
                    tokens.update(str(item) for item in value)
                elif value:
                    tokens.add(str(value))
            title = entry.get("title")
            if title:
                texts.append(str(title))

        for line in self._read_lines(get_scope_cache_dir(scope, "tech") / "technologies.txt"):
            tokens.add(line.split(" -> ", 1)[-1])

        # Cookies and page bodies carry framework signatures even when the
        # technology probe ran after this stage in a previous run.
        for subdir, name in (("browser", "cookies.txt"), ("browser", "forms.txt")):
            texts.extend(self._read_lines(get_scope_cache_dir(scope, subdir) / name)[:200])

        return tokens, texts

    def _write_compact_json(self, path: Path, payload) -> None:
        """Write JSON without indentation: 50k candidates must stay small."""
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.tmp")
        try:
            tmp.write_text(
                json.dumps(payload, separators=(",", ":"), default=str),
                encoding="utf-8",
            )
            os.replace(tmp, path)
        except OSError as exc:
            logger.warning(f"[-] Could not write {path}: {exc}")
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

    # ── main ─────────────────────────────────────────────────────────────
    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        wordlist_file = out_dir / "target.txt"
        priority_file = out_dir / "priority.txt"
        paths_file = out_dir / "paths.txt"
        intel_file = out_dir / "intel.json"
        words_json = out_dir / "words.json"

        limit = int(self.limit("wordlist_intel_limit", self.limit("wordlist_limit", 50_000)))
        origin_limit = max(1, int(self.limit("wordlist_fetch", 50)))
        timeout = int(self.limit("wordlist_timeout", 15))
        js_budget = max(0, int(self.limit("wordlist_js_fetch", 60)))
        request_budget = max(20, int(self.limit("wordlist_request_budget", 1500)))

        live_urls = self._read_lines(get_scope_cache_dir(scope, "live") / "live.txt")
        if not live_urls:
            self.mark_skipped("no live hosts to build a wordlist from")
            self.print_summary(0, wordlist_file)
            return []

        hosts = {urlsplit(url).hostname or "" for url in live_urls if "//" in url}
        hosts.discard("")

        urls, per_source = self._collect_urls(scope)
        js_docs, map_docs = self._local_js(scope, hosts)

        # ── fetch the corpus we do not have on disk ──────────────────────
        requests_used = 0
        html_docs: list[tuple[str, str]] = []
        artifacts: list[tuple[str, str]] = list(map_docs)
        fetched: set[str] = set()

        def _fetch_capped(url: str) -> str:
            nonlocal requests_used
            if url in fetched or requests_used >= request_budget:
                return ""
            fetched.add(url)
            requests_used += 1
            return _fetch(url, timeout=timeout)

        origins: list[str] = []
        for url in live_urls:
            try:
                parts = urlsplit(url)
            except ValueError:
                continue
            if parts.scheme not in {"http", "https"} or not parts.netloc:
                continue
            origin = f"{parts.scheme}://{parts.netloc}"
            if origin not in origins:
                origins.append(origin)
            if len(origins) >= origin_limit:
                break

        fetched_urls: list[tuple[str, str]] = []
        for origin in origins:
            for path, kind in ORIGIN_DOCUMENTS:
                target = urljoin(origin + "/", path.lstrip("/"))
                body = _fetch_capped(target)
                if not body:
                    continue
                if kind == "html":
                    html_docs.append((target, body))
                else:
                    artifacts.append((target, body))

        # ── bounded sample of discovered pages ───────────────────────────
        # The corpus already contains real application URLs; analysing a slice
        # of their HTML yields far more routes than the home page alone.
        page_budget = max(0, min(80, request_budget // 6))
        sampled = 0
        for url, _source in urls:
            if sampled >= page_budget:
                break
            if not self._looks_like_page(url):
                continue
            try:
                if (urlsplit(url).hostname or "") not in hosts:
                    # Archived URLs often point at retired hosts; fetching
                    # them only produces DNS retry noise.
                    continue
            except ValueError:
                continue
            if any(url == existing for existing, _ in html_docs):
                continue
            body = _fetch_capped(url)
            if not body:
                continue
            html_docs.append((url, body))
            sampled += 1

        # ── scripts referenced by fetched pages ──────────────────────────
        script_candidates: list[str] = []
        for page_url, body in html_docs:
            for src in re.findall(r"<script[^>]+src=[\"']([^\"']+)[\"']", body, re.I):
                absolute = urljoin(page_url, src)
                if not absolute.startswith(("http://", "https://")):
                    continue
                try:
                    host = urlsplit(absolute).hostname or ""
                except ValueError:
                    continue
                if host not in hosts and not host.endswith("." + scope):
                    continue
                if absolute not in script_candidates:
                    script_candidates.append(absolute)

        for script in script_candidates[:js_budget]:
            body = _fetch_capped(script)
            if body:
                js_docs.append((script, body))

        # ── specs, manifests and source maps referenced anywhere ─────────
        spec_urls: list[str] = []
        quoted = re.compile(r"[\"']([^\"'\s<>]{2,260})[\"']")
        for base_url, body in html_docs + js_docs:
            sample = body[:400_000]
            lowered = sample.lower()
            if not any(hint in lowered for hint in SPEC_HINTS):
                continue
            for match in quoted.finditer(sample):
                value = match.group(1).strip()
                if value.startswith(("data:", "blob:")):
                    continue
                low = value.lower()
                if not any(hint in low for hint in SPEC_HINTS):
                    continue
                absolute = urljoin(base_url, value)
                if absolute.startswith(("http://", "https://")) and absolute not in spec_urls:
                    spec_urls.append(absolute)

        for spec in spec_urls[:40]:
            body = _fetch_capped(spec)
            if not body:
                continue
            if spec.lower().endswith((".js", ".mjs")) and "<html" not in body[:200].lower():
                js_docs.append((spec, body))
            else:
                artifacts.append((spec, body))

        # ── technology fingerprints ──────────────────────────────────────
        tech_tokens, tech_texts = self._tech_tokens(scope)
        tech_texts.extend(body[:200_000] for _url, body in html_docs[:20])

        # ── build the intelligence set ───────────────────────────────────
        result = build(
            IntelInput(
                scope=scope,
                hosts=hosts,
                urls=urls,
                html_docs=html_docs,
                js_docs=js_docs,
                artifacts=artifacts,
                tech_tokens=tech_tokens,
                tech_texts=tech_texts,
                limit=limit,
            )
        )

        candidates = result.candidates
        paths = [candidate.path for candidate in candidates]
        priority = [candidate.path for candidate in result.priority]

        if not paths:
            self.mark_status("partial", "no endpoint candidates could be extracted")
            self.print_summary(0, wordlist_file)
            return []

        if result.stats.get("capped"):
            self.mark_status(
                "partial",
                f"candidate set capped at {limit} of {result.stats.get('candidates')}",
            )

        # ── absolute URLs seen in pages/scripts (legacy paths.txt) ───────
        in_scope_paths: list[str] = []
        for url in sorted(result.urls):
            normalised = normalize_url(url)
            if normalised and normalised not in in_scope_paths:
                in_scope_paths.append(normalised)

        self._atomic_write(wordlist_file, paths)
        self._atomic_write(priority_file, priority)
        self.save_results(paths_file, in_scope_paths)
        self.new_values = set(paths)
        self.saved_count = len(paths)
        self.last_output = wordlist_file

        payload = {
            "scope": scope,
            "paths": len(paths),
            "priority": len(priority),
            "limit": limit,
            "requests": requests_used,
            "origins": len(origins),
            "html_pages": len(html_docs),
            "javascript_files": len(js_docs),
            "artifacts": len(artifacts),
            "urls": len(urls),
            "per_source": per_source,
            "tech": sorted(tech_tokens),
            **result.stats,
        }
        self.save_json(words_json, payload)
        self._write_compact_json(
            intel_file,
            {
                "scope": scope,
                "stats": result.stats,
                "tech": result.tech,
                "candidates": [candidate.to_dict() for candidate in candidates],
            },
        )

        logger.info(
            f"    ├── {len(html_docs)} page(s) / {len(js_docs)} script(s) / "
            f"{len(artifacts)} artifact(s) from {len(origins)} origin(s), "
            f"{requests_used} request(s)"
        )
        logger.info(
            f"    ├── {len(paths)} candidate(s): "
            f"{result.stats.get('observed', 0)} observed, "
            f"{result.stats.get('by_kind', {}).get('tech', 0)} tech, "
            f"{result.stats.get('by_kind', {}).get('compound', 0)} compound"
        )

        # Memory stays bounded: the full list lives on disk.
        self.update_recon_memory(memory, priority[:5000])
        self.print_summary(len(paths), wordlist_file)
        return paths
