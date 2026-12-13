"""
tools/recon/intel/artifacts.py
───────────────────────────────
Structured-artifact intelligence.

Parses the documents that commonly disclose an application's own routes:

  * robots.txt / sitemap.xml / security.txt,
  * web app manifests,
  * OpenAPI / Swagger (JSON and YAML),
  * GraphQL schemas and endpoint hints,
  * JavaScript source maps (``sources`` + ``sourcesContent``),
  * Postman collections,
  * Next.js route trees exposed through source paths.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from tools.recon.intel.javascript import extract_javascript
from tools.recon.intel.model import (
    Candidate,
    clean_path,
    host_in_scope,
    is_useful_path,
    normalise_path,
)

ROBOTS_LINE = re.compile(r"^(?:Allow|Disallow|Sitemap)\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)
SOURCE_MAP_REF = re.compile(r"[#@]\s*sourceMappingURL=(\S+)")
NEXT_ROUTE_SOURCE = re.compile(r"(?:^|/)(?:pages|app)/(.+?)\.(?:js|jsx|ts|tsx|mjs)$")


@dataclass
class ArtifactIntel:
    candidates: list[Candidate] = field(default_factory=list)
    urls: set[str] = field(default_factory=set)
    tech: set[str] = field(default_factory=set)
    source_maps: set[str] = field(default_factory=set)
    documents: dict[str, str] = field(default_factory=dict)


def _path_candidate(
    raw_path: str,
    scope: str,
    hosts: set[str],
    *,
    kind: str,
    source: str,
    evidence: str,
    methods: set[str] | None = None,
    parameters: set[str] | None = None,
    host: str = "",
) -> Candidate | None:
    path = clean_path(raw_path)
    if not path:
        return None
    normalised, changed = normalise_path(path)
    if not is_useful_path(normalised):
        return None
    candidate = Candidate(
        path=normalised,
        kind="parameterized" if changed else kind,
        sources={source},
        methods=set(methods or set()),
        parameters=set(parameters or set()),
        dynamic=changed,
        hosts={host} if host else set(),
    )
    candidate.evidence.add(evidence[:180])
    return candidate


def _url_candidate(
    url: str,
    base_url: str,
    scope: str,
    hosts: set[str],
    *,
    kind: str,
    source: str,
    evidence: str,
) -> Candidate | None:
    absolute = urljoin(base_url, url)
    try:
        parts = urlsplit(absolute)
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"}:
        return None
    if not host_in_scope(parts.hostname or "", scope, hosts):
        return None
    return _path_candidate(
        parts.path or "/", scope, hosts,
        kind=kind, source=source, evidence=absolute,
        host=parts.hostname or "",
    )


def _parse_robots(body: str, base_url: str, scope: str, hosts: set[str]) -> ArtifactIntel:
    intel = ArtifactIntel()
    for match in ROBOTS_LINE.finditer(body or ""):
        value = match.group(1).strip()
        if value.endswith((".xml", ".txt")) and "sitemap" in value.lower():
            intel.urls.add(urljoin(base_url, value))
            continue
        candidate = _url_candidate(
            value, base_url, scope, hosts,
            kind="artifact", source="robots", evidence=match.group(0)[:160],
        )
        if candidate:
            intel.candidates.append(candidate)
    return intel


def _parse_sitemap(body: str, base_url: str, scope: str, hosts: set[str]) -> ArtifactIntel:
    intel = ArtifactIntel()
    for match in SITEMAP_LOC.finditer(body or ""):
        raw = match.group(1).strip()
        absolute = urljoin(base_url, raw)
        try:
            parts = urlsplit(absolute)
        except ValueError:
            parts = None
        if parts is not None and parts.scheme in {"http", "https"} and host_in_scope(
            parts.hostname or "", scope, hosts
        ):
            intel.urls.add(absolute)
        candidate = _url_candidate(
            raw, base_url, scope, hosts,
            kind="artifact", source="sitemap", evidence=raw,
        )
        if candidate:
            intel.candidates.append(candidate)
        if raw.endswith(".xml"):
            intel.urls.add(absolute)
    return intel


def _parse_manifest(body: str, base_url: str, scope: str, hosts: set[str]) -> ArtifactIntel:
    intel = ArtifactIntel()
    try:
        data = json.loads(body)
    except ValueError:
        return intel
    if not isinstance(data, dict):
        return intel
    values: list[str] = []
    for key in ("start_url", "scope"):
        if isinstance(data.get(key), str):
            values.append(data[key])
    for shortcut in data.get("shortcuts") or []:
        if isinstance(shortcut, dict) and isinstance(shortcut.get("url"), str):
            values.append(shortcut["url"])
    for value in values:
        candidate = _url_candidate(
            value, base_url, scope, hosts,
            kind="artifact", source="manifest", evidence=value,
        )
        if candidate:
            intel.candidates.append(candidate)
    return intel


def _openapi_paths(data: dict) -> tuple[list[str], str]:
    """Return (paths, methods-ish tags, base prefix) from an OpenAPI document."""
    prefixes: list[str] = []
    servers = data.get("servers")
    if isinstance(servers, list):
        for server in servers:
            if isinstance(server, dict) and isinstance(server.get("url"), str):
                try:
                    prefixes.append(urlsplit(server["url"]).path)
                except ValueError:
                    continue
    if isinstance(data.get("basePath"), str):
        prefixes.append(data["basePath"])

    paths = data.get("paths")
    found: list[str] = []
    if isinstance(paths, dict):
        for path, operations in paths.items():
            if not isinstance(path, str):
                continue
            found.append(path)
            if isinstance(operations, dict):
                for method, spec in operations.items():
                    if not isinstance(method, str) or method.lower() not in {
                        "get", "post", "put", "patch", "delete", "head", "options",
                    }:
                        continue
                    params = set()
                    if isinstance(spec, dict):
                        for param in spec.get("parameters") or []:
                            if isinstance(param, dict) and param.get("name"):
                                params.add(str(param["name"]))
                        schema = spec.get("requestBody")
                        if isinstance(schema, dict):
                            content = schema.get("content")
                            if isinstance(content, dict):
                                for body_spec in content.values():
                                    if not isinstance(body_spec, dict):
                                        continue
                                    props = (
                                        (body_spec.get("schema") or {}).get("properties")
                                        if isinstance(body_spec.get("schema"), dict)
                                        else None
                                    )
                                    if isinstance(props, dict):
                                        params.update(str(k) for k in props)
                    found.append(f"{method}::{path}::{'|'.join(sorted(params))}")
    return found, prefixes[0] if prefixes else ""


def _parse_openapi(
    body: str, base_url: str, scope: str, hosts: set[str]
) -> ArtifactIntel:
    intel = ArtifactIntel()
    data = None
    try:
        data = json.loads(body)
    except ValueError:
        try:
            import yaml  # type: ignore

            data = yaml.safe_load(body)
        except Exception:
            data = None
    if not isinstance(data, dict):
        return intel

    entries, prefix = _openapi_paths(data)
    for entry in entries:
        if "::" in entry:
            method, path, params = entry.split("::", 2)
            parameter_names = {p for p in params.split("|") if p}
            candidate = _path_candidate(
                prefix.rstrip("/") + "/" + path.lstrip("/") if prefix else path,
                scope, hosts,
                kind="schema", source="openapi", evidence=f"{method.upper()} {path}",
                methods={method.upper()}, parameters=parameter_names,
            )
        else:
            candidate = _path_candidate(
                prefix.rstrip("/") + "/" + entry.lstrip("/") if prefix else entry,
                scope, hosts,
                kind="schema", source="openapi", evidence=entry,
            )
        if candidate:
            intel.candidates.append(candidate)
    intel.tech.add("openapi")
    return intel


def _parse_postman(body: str, base_url: str, scope: str, hosts: set[str]) -> ArtifactIntel:
    intel = ArtifactIntel()
    try:
        data = json.loads(body)
    except ValueError:
        return intel
    if not isinstance(data, dict) or "item" not in data:
        return intel

    def walk(node) -> None:
        if isinstance(node, dict):
            request = node.get("request")
            if isinstance(request, dict):
                url = request.get("url")
                raw = url if isinstance(url, str) else (
                    url.get("raw") if isinstance(url, dict) else None
                )
                method = str(request.get("method", "GET")).upper()
                if isinstance(raw, str) and raw:
                    candidate = _url_candidate(
                        raw, base_url, scope, hosts,
                        kind="schema", source="postman", evidence=f"{method} {raw}",
                    )
                    if candidate:
                        candidate.methods.add(method)
                        intel.candidates.append(candidate)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data.get("item"))
    return intel


def _parse_graphql(body: str, base_url: str, scope: str, hosts: set[str]) -> ArtifactIntel:
    """A GraphQL schema confirms the endpoint and operation vocabulary."""
    intel = ArtifactIntel()
    if not body or not re.search(r"\b(?:type\s+Query|type\s+Mutation|schema\s*\{)", body):
        return intel
    intel.tech.add("graphql")
    for path in ("graphql", "api/graphql", "gql", "api/gql", "v1/graphql"):
        candidate = _path_candidate(
            path, scope, hosts, kind="api", source="graphql",
            evidence="GraphQL schema", methods={"POST"},
        )
        if candidate:
            intel.candidates.append(candidate)
    return intel


def _next_routes_from_source(name: str) -> str | None:
    match = NEXT_ROUTE_SOURCE.search(name.replace("\\", "/"))
    if not match:
        return None
    route = match.group(1)
    segments = [
        segment
        for segment in route.split("/")
        if segment and not (segment.startswith("(") and segment.endswith(")"))
    ]
    if not segments:
        return None
    if segments[0] in {"_app", "_document", "_error", "404", "500"}:
        return None
    if segments[-1] == "index":
        segments = segments[:-1]
    if segments and segments[-1].startswith("[") and segments[-1].endswith("]"):
        segments[-1] = "{id}"
    return "/".join(segments) or None


def _parse_source_map(
    body: str,
    base_url: str,
    scope: str,
    hosts: set[str],
) -> ArtifactIntel:
    intel = ArtifactIntel()
    try:
        data = json.loads(body)
    except ValueError:
        return intel
    if not isinstance(data, dict):
        return intel

    sources = [str(item) for item in data.get("sources") or [] if isinstance(item, str)]
    for name in sources:
        route = _next_routes_from_source(name)
        if route:
            candidate = _path_candidate(
                route, scope, hosts,
                kind="route", source="sourcemap", evidence=name[:160],
            )
            if candidate:
                intel.candidates.append(candidate)

    contents = data.get("sourcesContent") or []
    if isinstance(contents, list):
        for content in contents[:40]:
            if not isinstance(content, str) or len(content) < 20:
                continue
            js = extract_javascript(
                content[:200_000], base_url, scope, hosts, source="sourcemap"
            )
            intel.candidates.extend(js.candidates)
            intel.urls |= js.urls
    return intel


def parse_artifact(
    url: str,
    body: str,
    scope: str,
    hosts: set[str] | None = None,
) -> ArtifactIntel:
    """Dispatch one fetched document to the right parser."""
    hosts = hosts or set()
    if not body:
        return ArtifactIntel()
    try:
        parts = urlsplit(url)
    except ValueError:
        return ArtifactIntel()
    path = (parts.path or "").lower()
    name = path.rsplit("/", 1)[-1]

    if name.startswith("robots") or name.endswith("robots.txt"):
        return _parse_robots(body, url, scope, hosts)
    if name.endswith((".xml", ".xml.gz")) and "<urlset" in body[:2000].lower():
        return _parse_sitemap(body, url, scope, hosts)
    if name.endswith("sitemap.xml") or "<sitemapindex" in body[:2000].lower():
        return _parse_sitemap(body, url, scope, hosts)
    if name.endswith(".webmanifest") or name == "manifest.json":
        parsed = _parse_manifest(body, url, scope, hosts)
        if parsed.candidates:
            return parsed
        return ArtifactIntel()
    if name.endswith(".map") or '"mappings"' in body[:2000]:
        return _parse_source_map(body, url, scope, hosts)
    if name.endswith((".json", ".yaml", ".yml")) and (
        '"openapi"' in body[:3000] or '"swagger"' in body[:3000] or "openapi:" in body[:3000]
    ):
        return _parse_openapi(body, url, scope, hosts)
    if name.endswith(".json") and '"item"' in body[:2000] and '"request"' in body:
        return _parse_postman(body, url, scope, hosts)
    if name.endswith((".graphql", ".gql", ".graphqls")):
        return _parse_graphql(body, url, scope, hosts)

    # Swagger UI HTML pages often embed the spec URL.
    if "<html" in body[:500].lower() and ("swagger" in body.lower() or "openapi" in body.lower()):
        intel = ArtifactIntel()
        for match in re.finditer(r"url\s*:\s*[\"']([^\"']*(?:swagger|openapi)[^\"']*)[\"']", body, re.I):
            intel.urls.add(urljoin(url, match.group(1)))
        for match in re.finditer(r"[\"'](/[^\"']*(?:swagger|openapi)[^\"']*\.(?:json|yaml|yml))[\"']", body, re.I):
            intel.urls.add(urljoin(url, match.group(1)))
        return intel

    return ArtifactIntel()
