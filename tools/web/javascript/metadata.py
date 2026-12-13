"""
tools/web/javascript/metadata.py
────────────────────────────────
Framework, bundler and runtime-configuration intelligence.

The original detector answered "which framework is this?" by scanning for a
handful of markers.  Version 2 keeps that answer and adds the details that make
a bundle actionable:

* framework **and** bundler identification with evidence and per-file hits,
* declared API base URLs,
* environment-variable names and public runtime configuration
  (``NEXT_PUBLIC_*``, ``VITE_*``, ``REACT_APP_*``, ``window.__CONFIG__``),
* build identifiers (build id, commit, version),
* authentication configuration (authority, client id, redirect URI, provider),
* feature flags and exposed module names.

Output is written to both ``metadata.json`` (per-file view, backward
compatible) and ``frameworks.json`` (aggregated intelligence).
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from config.config import get_scope_cache_dir, logger
from tools.base import BaseTool, ToolResult
from tools.web.javascript.sources import (
    build_source_index,
    iter_sources,
    load_manifest,
    read_text,
    source_url,
)

FRAMEWORK_PATTERNS: dict[str, list[str]] = {
    "React": [r"react-dom", r"__REACT_DEVTOOLS", r"React\.version"],
    "Next.js": [r"__NEXT_DATA__", r"_next/static", r"next/router", r"__next", r"next/dist"],
    "Vue": [r"Vue\.", r"_vue", r"__VUE__", r"createApp", r"vue-router", r"__VUE_DEVTOOLS"],
    "Nuxt": [r"__NUXT__", r"_nuxt/", r"useNuxtApp", r"window\.\$nuxt"],
    "Angular": [r"ng-version", r"@angular/core", r"ngCore", r"platformBrowserDynamic", r"angular\."],
    "Svelte": [r"__svelte", r"svelte/internal", r"SvelteComponent", r"svelte-"],
    "SvelteKit": [r"__sveltekit", r"_app/immutable", r"@sveltejs/kit"],
    "Astro": [r"astro-island", r"data-astro", r"astro/"],
    "Remix": [r"__remixContext", r"@remix-run", r"remix-run"],
    "Gatsby": [r"___gatsby", r"gatsby-", r"gatsby-link"],
    "Ember": [r"\bEmber\.", r"ember-cli", r"ember-source"],
    "Backbone": [r"\bBackbone\.", r"backbone\.js"],
    "jQuery": [r"jQuery\.fn", r"\$\.ajax", r"jquery\.min"],
    "Alpine.js": [r"Alpine\.", r"x-data=", r"x-on:"],
    "Preact": [r"__PREACT", r"preact/compat", r"preact/hooks"],
    "Solid": [r"solid-js"],
    "Lit": [r"LitElement", r"lit-element", r"lit-html"],
    "Qwik": [r"qwik", r"q:container"],
    "Stencil": [r"@stencil/core", r"stencil-"],
    "htmx": [r"hx-get", r"hx-post", r"htmx\.org"],
    "Phoenix LiveView": [r"live_socket", r"phx-click", r"phoenix_live_view"],
    "Hotwire Turbo": [r"Turbo\.", r"turbo-stream", r"@hotwired/turbo"],
    "Create React App": [r"react-scripts"],
    "Apollo Client": [r"@apollo/client", r"ApolloClient", r"useMutation\("],
    "Relay": [r"relay-runtime", r"@relay/"],
    "urql": [r"@urql/"],
    "Socket.IO": [r"socket\.io", r"io\.connect", r"socketjs"],
    "SignalR": [r"@microsoft/signalr", r"HubConnectionBuilder"],
    "STOMP": [r"@stomp/stompjs", r"Stomp\.client"],
}

BUNDLER_PATTERNS: dict[str, list[str]] = {
    "Webpack": [r"webpackChunk", r"__webpack_require__", r"webpackJsonp", r"__webpack_modules__"],
    "Vite": [r"__vite__", r"@vite/client", r"vite/modulepreload", r"/@vite/"],
    "Rollup": [r"__rollup", r"rollupPlugin"],
    "Parcel": [r"parcelRequire", r"__parcel__"],
    "esbuild": [r"__esbuild", r"esbuild-runtime"],
    "Turbopack": [r"turbopack", r"__turbopack"],
    "Snowpack": [r"__snowpack__", r"snowpack/client"],
    "Browserify": [r"browserify", r"__browserify"],
    "RequireJS": [r"requirejs", r"require\.config\("],
    "SystemJS": [r"System\.register", r"systemjs"],
    "Babel": [r"@babel/runtime", r"_babel_runtime"],
    "TypeScript": [r"__extends", r"__decorate", r"__param", r"__metadata", r"__awaiter"],
}

_BASE_URL = re.compile(
    r"\b(?:baseURL|baseUrl|base_url|apiBase|apiBaseUrl|api_base|"
    r"API_URL|API_BASE|API_BASE_URL|SERVER_URL|BACKEND_URL|GRAPHQL_URL|"
    r"REACT_APP_API_URL|VITE_API_URL|NEXT_PUBLIC_API_URL|PUBLIC_API_URL)\b"
    r"\s*[:=]\s*([\"'`])([^\"'`\r\n]{1,220})\1",
    re.IGNORECASE,
)
_ENV_KEY = re.compile(
    r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]{2,60})\b"
)
_PUBLIC_ENV = re.compile(
    r"""(?<![\w$])["']?((?:NEXT_PUBLIC|VITE|REACT_APP|PUBLIC|NUXT_PUBLIC|GATSBY|ASTRO_PUBLIC)_"""
    r"""[A-Z0-9_]{2,60})["']?"""
)
_RUNTIME_CONFIG = re.compile(
    r"(?:window\.)?(?:__CONFIG__|__ENV__|__APP_CONFIG__|runtimeConfig|appConfig)"
    r"\s*=\s*\{([^{}]{0,1200})\}"
)
_RUNTIME_KEY = re.compile(r"([A-Za-z_$][\w$]{1,40})\s*:")
_BUILD_ID = re.compile(
    r"[\"']?(?:buildId|build_id|BUILD_ID|__BUILD__|ASSET_VERSION|appVersion|"
    r"GIT_SHA|COMMIT_SHA|VERSION)[\"']?\s*[:=]\s*[\"']([^\"'\r\n]{4,120})[\"']",
    re.IGNORECASE,
)
_FEATURE_FLAG = re.compile(
    r"(?:FEATURE_[A-Z0-9_]{2,60}|featureFlag[s]?\s*[:=]\s*[\"']([^\"']{2,60})|"
    r"enable[A-Z][A-Za-z0-9]{2,30}\s*[:=]\s*(?:true|false))"
)
_AUTH_KEYS = re.compile(
    r"[\"']?(authority|clientId|client_id|redirectUri|redirect_uri|issuer|"
    r"audience|cognitoUserPoolId|userPoolId|identityPoolId|apiKey|"
    r"authDomain|projectId|storageBucket|messagingSenderId|appId|"
    r"supabaseUrl|supabaseKey|region)[\"']?\s*[:=]\s*[\"']([^\"'\r\n]{1,180})[\"']",
    re.IGNORECASE,
)
_NEXT_PAGE = re.compile(r"[\"']page[\"']\s*:\s*[\"']([^\"']{1,200})[\"']")
_NEXT_DATA = re.compile(
    r"(?:__NEXT_DATA__\s*=\s*|__NEXT_DATA__[^>]{0,200}>\s*)"
    r"(\{.{0,200000}?\})\s*;?\s*(?:</script>)?",
    re.DOTALL,
)
_MODULE = re.compile(r"node_modules/(@[a-z0-9._-]+/[a-z0-9._-]+|[a-z0-9._-]+)")

_CHUNK = re.compile(r"(?:chunk[-_]?|id\s*:\s*[\"'])([0-9a-zA-Z_-]{1,32})[\"']?")
_SOURCEMAP = re.compile(r"sourceMappingURL\s*=\s*([^\s*]+)")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _unique(values: list[str], limit: int = 200) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if not value or value in seen:
            continue
        seen.add(value)
        out.append(value)
        if len(out) >= limit:
            break
    return out


def _scan_frameworks(
    content: str,
    patterns: dict[str, list[str]],
    evidence: dict[str, list[str]],
) -> list[str]:
    found: list[str] = []
    for name, regexes in patterns.items():
        for pattern in regexes:
            match = re.search(pattern, content)
            if not match:
                continue
            found.append(name)
            snippet = " ".join(match.group(0).split())[:120]
            bucket = evidence.setdefault(name, [])
            if snippet and snippet not in bucket and len(bucket) < 5:
                bucket.append(snippet)
            break
    return found


class JavascriptMetadata(BaseTool):
    """
    Detect frameworks, bundlers, runtime configuration and build identifiers in
    downloaded JavaScript.
    """

    name = "js_metadata"
    network = False

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        sources = iter_sources(base_dir, files, include_maps=False)
        index = build_source_index(base_dir)

        detected_frameworks: set[str] = set()
        detected_bundlers: set[str] = set()
        framework_evidence: dict[str, list[str]] = {}
        bundler_evidence: dict[str, list[str]] = {}
        framework_files: dict[str, list[str]] = {}
        bundler_files: dict[str, list[str]] = {}

        file_metadata: dict[str, dict] = {}
        all_chunks: set[str] = set()
        all_sourcemaps: set[str] = set()
        base_urls: list[str] = []
        env_keys: list[str] = []
        public_env: list[str] = []
        runtime_keys: list[str] = []
        build_ids: list[str] = []
        feature_flags: list[str] = []
        auth_config: dict[str, str] = {}
        next_pages: list[str] = []
        modules: list[str] = []
        next_build_id: str | None = None

        for file_path in sources:
            text = read_text(file_path)
            if text is None:
                continue
            label = source_url(file_path, index)
            file_name = file_path.name

            fw = _scan_frameworks(text, FRAMEWORK_PATTERNS, framework_evidence)
            bundlers = _scan_frameworks(text, BUNDLER_PATTERNS, bundler_evidence)
            detected_frameworks.update(fw)
            detected_bundlers.update(bundlers)
            for name in fw:
                framework_files.setdefault(name, [])
                if file_name not in framework_files[name]:
                    framework_files[name].append(file_name)
            for name in bundlers:
                bundler_files.setdefault(name, [])
                if file_name not in bundler_files[name]:
                    bundler_files[name].append(file_name)

            chunks = {
                c for c in _CHUNK.findall(text) if len(c) >= 2
            }
            all_chunks.update(chunks)
            sourcemap_match = _SOURCEMAP.search(text)
            sourcemap = sourcemap_match.group(1) if sourcemap_match else None
            if sourcemap:
                if sourcemap.startswith("data:"):
                    # Inline maps can be hundreds of KB of base64; keep a
                    # marker instead of copying the payload into metadata.json.
                    all_sourcemaps.add(
                        f"data:… (inline, {len(sourcemap)} chars)"
                    )
                else:
                    all_sourcemaps.add(sourcemap)

            file_base_urls = [m.group(2) for m in _BASE_URL.finditer(text)]
            base_urls.extend(file_base_urls)
            env_keys.extend(_ENV_KEY.findall(text))
            public_env.extend(_PUBLIC_ENV.findall(text))
            for config in _RUNTIME_CONFIG.finditer(text):
                runtime_keys.extend(_RUNTIME_KEY.findall(config.group(1)))
            build_ids.extend(_BUILD_ID.findall(text))
            feature_flags.extend(_FEATURE_FLAG.findall(text))
            next_pages.extend(_NEXT_PAGE.findall(text))
            modules.extend(_MODULE.findall(text))

            for match in _AUTH_KEYS.finditer(text):
                key = match.group(1)
                value = match.group(2)
                if key.lower() in {"apikey", "supabasekey", "clientsecret"}:
                    # Never persist a value that is credential-shaped.
                    continue
                auth_config.setdefault(key, value)

            if "__NEXT_DATA__" in text:
                next_match = _NEXT_DATA.search(text)
                if next_match:
                    try:
                        data = json.loads(next_match.group(1))
                    except Exception:
                        data = None
                    if isinstance(data, dict):
                        candidate = data.get("buildId")
                        if isinstance(candidate, str) and candidate:
                            next_build_id = candidate
                        page = data.get("page")
                        if isinstance(page, str) and page:
                            next_pages.append(page)

            file_metadata[file_name] = {
                "url": label,
                "size": len(text),
                "frameworks": sorted(fw),
                "bundlers": sorted(bundlers),
                "chunks": sorted(chunks)[:50],
                "sourcemap": sourcemap,
                "base_urls": _unique(file_base_urls, 20),
            }

        if next_build_id:
            build_ids.append(next_build_id)

        frameworks_payload = {
            "scope": scope,
            "generated_at": _now(),
            "detected_frameworks": sorted(detected_frameworks),
            "frameworks": [
                {
                    "name": name,
                    "kind": "framework",
                    "confidence": "high",
                    "files": framework_files.get(name, [])[:50],
                    "evidence": framework_evidence.get(name, []),
                }
                for name in sorted(detected_frameworks)
            ],
            "bundlers": [
                {
                    "name": name,
                    "kind": "bundler",
                    "confidence": "high",
                    "files": bundler_files.get(name, [])[:50],
                    "evidence": bundler_evidence.get(name, []),
                }
                for name in sorted(detected_bundlers)
            ],
            "base_urls": _unique(base_urls, 100),
            "env": {
                "keys": _unique(env_keys),
                "public_keys": _unique(public_env),
            },
            "runtime_config_keys": _unique(runtime_keys),
            "build": {
                "identifiers": _unique(build_ids),
                "next_build_id": next_build_id,
            },
            "auth": dict(sorted(auth_config.items())),
            "feature_flags": _unique(feature_flags),
            "next_pages": _unique(next_pages),
            "modules": _unique(modules, 300),
            "total_files": len(file_metadata),
        }

        metadata_payload = {
            "scope": scope,
            "generated_at": frameworks_payload["generated_at"],
            "detected_frameworks": sorted(detected_frameworks),
            "detected_bundlers": sorted(detected_bundlers),
            "total_files": len(file_metadata),
            "total_chunks_detected": len(all_chunks),
            "sourcemaps_found": sorted(all_sourcemaps),
            "base_urls": frameworks_payload["base_urls"],
            "build": frameworks_payload["build"],
            "files": file_metadata,
        }

        def _write(name: str, payload) -> None:
            path = base_dir / name
            tmp = path.with_name(f".{path.name}.tmp")
            try:
                tmp.write_text(json.dumps(payload, indent=4), encoding="utf-8")
                import os

                os.replace(tmp, path)
            finally:
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass

        _write("metadata.json", metadata_payload)
        _write("frameworks.json", frameworks_payload)

        runtime = round(time.time() - start_time, 2)
        logger.info(
            f"[+] JS Metadata finished in {runtime}s: frameworks="
            f"{sorted(detected_frameworks)} bundlers={sorted(detected_bundlers)}."
        )

        return ToolResult(
            tool=self.name,
            success=True,
            command="metadata_analysis",
            runtime=runtime,
            output_file=str(base_dir / "metadata.json"),
            data=metadata_payload,
        )
