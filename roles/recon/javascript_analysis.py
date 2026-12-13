import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from roles.recon.base import BaseReconRole
from tools.web.javascript import (
    JavascriptBeautifier,
    JavascriptMetadata,
    JavascriptParser,
    JavascriptExtractor,
    JavascriptEndpoints,
    JavascriptRoutes,
    JavascriptSourceMaps,
    JavascriptIndicators,
    JavascriptParameters,
    JavascriptImports,
    JavascriptGraphQL,
    JavascriptWebSocket,
    JavascriptTechnologies,
    JavascriptStrings,
    JavascriptSecrets,
    JavascriptAI,
)
from config.config import env_get, logger


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _count(value) -> int:
    """Best-effort item count for heterogeneous tool payloads."""
    if value is None:
        return 0
    if isinstance(value, (list, tuple, set)):
        return len(value)
    if isinstance(value, dict):
        for key in ("endpoints", "routes", "indicators", "parameters", "imports",
                    "detected_frameworks", "technologies", "strings"):
            item = value.get(key)
            if isinstance(item, (list, tuple, set, dict)):
                return len(item)
        for key in ("total", "count"):
            item = value.get(key)
            if isinstance(item, int):
                return item
        return len(value)
    return 1


def _llm_ready(timeout: float = 2.0) -> tuple[bool, str]:
    """
    Cheap check that the configured optional Ollama backend is actually ready.

    A short ``/api/tags`` request answers the question without touching the model runtime.
    """
    configured = (
        env_get("LLM_MODELS") or env_get("LLM_MODEL") or ""
    ).strip()
    names = {
        item.strip()
        for item in configured.split(",")
        if item.strip() and item.strip().lower() != "auto"
    }
    try:
        import httpx

        host = (env_get("OLLAMA_HOST") or "http://127.0.0.1:11434").rstrip("/")
        if "://" not in host:
            host = "http://" + host
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            payload = client.get(host + "/api/tags").json()
        installed = {
            str(item.get("name") or item.get("model") or "")
            for item in payload.get("models", [])
            if isinstance(item, dict)
        }
    except Exception as exc:
        return False, f"Ollama unreachable ({str(exc)[:60]})"

    if not names:
        return (bool(installed), "no installed model" if not installed else "")
    if any(name in installed or name.endswith(":cloud") for name in names):
        return True, ""
    missing = ", ".join(sorted(names))
    return False, f"model not installed ({missing})"


class JavascriptAnalysisRole(BaseReconRole):
    """
    Offline analysis of downloaded JS files, usable standalone and as a recon
    stage.

    Pipeline order matters:

    1. beautify the top-level bundles (line-preserving view for humans),
    2. recover source-map originals (adds files under ``files/sourcemaps``),
    3. refresh the file inventory so every later stage sees the recovered
       sources,
    4. extract metadata, endpoints, routes, secrets and security indicators,
    5. condense everything into ``js_summary.json`` and memory for the AI stage.
    """

    name = "JavaScript Analysis"
    cache_subdir = "javascript"
    memory_key = "javascript"
    store_collection = ""          # derived intelligence, not an asset list
    scope_filter_strict = False
    requires_network = False       # source-map recovery is best-effort
    resume_skip = True
    input_paths = ["javascript/javascript.txt", "javascript/files"]

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> dict:
        self.start_timing()
        base_dir = self.create_directory(scope, self.cache_subdir)
        files_dir = base_dir / "files"

        if not files_dir.exists() or not any(files_dir.iterdir()):
            msg = f"[-] No downloaded JS files found in {files_dir}. Run './rehunt recon {scope}' first."
            logger.warning(msg)
            print(msg)
            self.items = 0
            self.saved_count = 0
            self.new_values = set()
            self.last_output = None
            self.mark_skipped("no downloaded JavaScript files")
            return {}

        top_level = [p for p in files_dir.iterdir() if p.is_file()]
        logger.info(f"[+] Found {len(top_level)} JS files in {files_dir} for offline analysis.")

        # 1. Beautify the downloaded bundles only.  Recovered source-map
        #    sources are already readable and must not be duplicated.
        beautifier = JavascriptBeautifier()
        logger.info(f"    ├── {beautifier.name}")
        beautifier.run(scope, top_level)

        # 2. Source-map recovery.  Fetching is opt-in by environment
        #    (REHUNT_JS_FETCH_SOURCEMAPS, default on) and in-scope only.
        sourcemap_tool = JavascriptSourceMaps()
        logger.info(f"    ├── {sourcemap_tool.name}")
        sourcemap_res = sourcemap_tool.run(scope)

        # 3. Refresh recursively: recovered sources are first-class input.
        files = sorted(
            path for path in files_dir.rglob("*")
            if path.is_file()
        )
        recovered_dir = files_dir / "sourcemaps"
        if recovered_dir.exists():
            logger.info(
                f"[+] Source maps recovered "
                f"{sum(1 for p in recovered_dir.rglob('*') if p.is_file())} "
                f"original source file(s); they are included in this analysis."
            )

        # 4. Metadata (frameworks, bundlers, runtime config, build IDs).
        meta_tool = JavascriptMetadata()
        logger.info(f"    ├── {meta_tool.name}")
        meta_res = meta_tool.run(scope, files)

        # 5. AST parsing and DOM-sink extraction.
        parser_tool = JavascriptParser()
        logger.info(f"    ├── {parser_tool.name}")
        parser_tool.run(scope, files)

        extractor_tool = JavascriptExtractor()
        logger.info(f"    ├── {extractor_tool.name}")
        extractor_tool.run(scope, files)

        # 6. Method-aware endpoints and front-end routes.
        ep_tool = JavascriptEndpoints()
        logger.info(f"    ├── {ep_tool.name}")
        ep_res = ep_tool.run(scope, files)

        routes_tool = JavascriptRoutes()
        logger.info(f"    ├── {routes_tool.name}")
        routes_res = routes_tool.run(scope, files)

        # 7. Parameters, imports, GraphQL, WebSocket, technologies, strings.
        params_tool = JavascriptParameters()
        logger.info(f"    ├── {params_tool.name}")
        params_res = params_tool.run(scope, files)

        imports_tool = JavascriptImports()
        logger.info(f"    ├── {imports_tool.name}")
        imports_res = imports_tool.run(scope, files)

        gql_tool = JavascriptGraphQL()
        logger.info(f"    ├── {gql_tool.name}")
        gql_res = gql_tool.run(scope, files)

        ws_tool = JavascriptWebSocket()
        logger.info(f"    ├── {ws_tool.name}")
        ws_res = ws_tool.run(scope, files)

        tech_tool = JavascriptTechnologies()
        logger.info(f"    ├── {tech_tool.name}")
        tech_res = tech_tool.run(scope, files)

        strings_tool = JavascriptStrings()
        logger.info(f"    ├── {strings_tool.name}")
        strings_res = strings_tool.run(scope, files)

        # 8. Secrets (reuses the recon artifact set when sources are unchanged).
        secrets_tool = JavascriptSecrets()
        logger.info(f"    ├── {secrets_tool.name}")
        secrets_res = secrets_tool.run(scope, files)

        # 9. Security indicators, derived from text *and* the endpoint/route
        #    artifacts written above.
        indicators_tool = JavascriptIndicators()
        logger.info(f"    ├── {indicators_tool.name}")
        indicators_res = indicators_tool.run(scope, files)

        structured_intel = {
            "metadata": meta_res.data if meta_res.success else {},
            "sourcemaps": sourcemap_res.data if sourcemap_res.success else {},
            "endpoints": ep_res.data if ep_res.success else [],
            "routes": routes_res.data if routes_res.success else [],
            "parameters": params_res.data if params_res.success else {},
            "imports": imports_res.data if imports_res.success else [],
            "graphql": gql_res.data if gql_res.success else {},
            "websocket": ws_res.data if ws_res.success else {},
            "technologies": tech_res.data if tech_res.success else {},
            "strings": strings_res.data if strings_res.success else [],
            "secrets": secrets_res.data if secrets_res.success else {},
            "indicators": indicators_res.data if indicators_res.success else {},
        }

        # 10. AI analysis (optional). A model call must never stall the recon
        # pipeline, so it only runs when a model is explicitly configured.
        # Opt-in: a model call must never stall the recon pipeline.
        ai_enabled = (
            (env_get("JS_AI", "0") or "0").strip().lower()
            in {"1", "true", "yes", "on"}
        )
        ai_data: dict = {}
        if not ai_enabled:
            logger.info(
                "    ├── js_ai_analysis (skipped: opt in with REHUNT_JS_AI=1)"
            )
        else:
            ready, why = _llm_ready()
            if not ready:
                logger.info(f"    ├── js_ai_analysis (skipped: {why})")
            else:
                ai_tool = JavascriptAI()
                logger.info(f"    ├── {ai_tool.name}")
                holder: dict = {}

                def _run_ai() -> None:
                    try:
                        holder["result"] = ai_tool.run(scope, structured_intel)
                    except Exception as exc:  # never propagate into the stage
                        holder["error"] = exc

                try:
                    deadline = max(5.0, float(env_get("JS_AI_TIMEOUT", "60") or 60))
                except (TypeError, ValueError):
                    deadline = 60.0
                worker = threading.Thread(target=_run_ai, daemon=True)
                worker.start()
                worker.join(deadline)
                if worker.is_alive():
                    logger.warning(
                        f"    │   └── js_ai_analysis timed out after {int(deadline)}s; "
                        "continuing without it"
                    )
                elif holder.get("error") is not None:
                    logger.warning(f"    │   └── js_ai_analysis failed: {holder['error']}")
                else:
                    result = holder.get("result")
                    ai_data = result.data if result and result.success else {}

        meta_dict = structured_intel["metadata"] if isinstance(structured_intel["metadata"], dict) else {}
        frameworks = meta_dict.get("detected_frameworks", [])

        param_dict = structured_intel["parameters"] if isinstance(structured_intel["parameters"], dict) else {}
        param_keys = list(param_dict.get("parameters", {}).keys()) if "parameters" in param_dict else list(param_dict.keys())

        tech_dict = structured_intel["technologies"] if isinstance(structured_intel["technologies"], dict) else {}
        tech_list = tech_dict.get("technologies", []) if "technologies" in tech_dict else []

        # Compact, shareable summary of everything this phase produced.
        summary = self._write_summary(
            base_dir,
            scope,
            structured_intel,
            files_scanned=len(files),
            ai_result=ai_data,
        )

        memory_payload = {
            "metadata": meta_dict,
            "frameworks": frameworks,
            "endpoints": structured_intel["endpoints"],
            "routes": structured_intel["routes"],
            "parameters": param_keys,
            "imports": structured_intel["imports"],
            "graphql": structured_intel["graphql"],
            "websocket": structured_intel["websocket"],
            "technologies": tech_list,
            "strings": structured_intel["strings"],
            "secrets": structured_intel["secrets"],
            "indicators": structured_intel["indicators"],
            "summary": summary,
            "analysis": ai_data,
        }

        try:
            memory.set("analysis", "javascript", memory_payload)
            logger.debug("[+] Updated memory [analysis][javascript] with offline intelligence results.")
        except Exception as e:
            logger.error(f"[-] Error updating analysis memory for JS role: {e}")

        total_items = (
            _count(structured_intel["endpoints"])
            + _count(structured_intel["routes"])
            + _count(structured_intel["secrets"])
            + _count(structured_intel["indicators"])
        )
        self.items = int(total_items)
        self.saved_count = self.items
        self.new_values = set()
        self.last_output = base_dir / "js_summary.json"
        self.mark_status("ok" if self.items else "empty")

        self.log_summary(self.items, base_dir / "summary.md")
        print(f"[+] {self.name}: Offline analysis complete. See {base_dir / 'summary.md'}")

        return memory_payload

    # ── summary artifact ─────────────────────────────────────────────────
    def _write_summary(
        self,
        base_dir: Path,
        scope: str,
        intel: dict,
        *,
        files_scanned: int,
        ai_result: dict,
    ) -> dict:
        """Write ``js_summary.json`` and return the payload."""
        metadata = intel.get("metadata") if isinstance(intel.get("metadata"), dict) else {}
        secrets = intel.get("secrets") if isinstance(intel.get("secrets"), dict) else {}
        indicators = intel.get("indicators") if isinstance(intel.get("indicators"), dict) else {}
        sourcemaps = intel.get("sourcemaps") if isinstance(intel.get("sourcemaps"), dict) else {}

        secret_findings = secrets.get("findings") or []
        indicator_items = indicators.get("indicators") or []

        # Artifact-derived counts keep the summary honest when a tool returns a
        # compatibility list (endpoints.txt / routes.txt) instead of rich data.
        hidden_routes = 0
        routes_json = base_dir / "routes.json"
        if routes_json.exists():
            try:
                data = json.loads(routes_json.read_text(encoding="utf-8"))
                hidden_routes = int((data.get("summary") or {}).get("hidden", 0))
            except Exception:
                hidden_routes = 0
        graphql_count = _count(intel.get("graphql"))
        websocket_count = _count(intel.get("websocket"))
        endpoints_json = base_dir / "endpoints.json"
        if endpoints_json.exists():
            try:
                data = json.loads(endpoints_json.read_text(encoding="utf-8"))
                summary = data.get("summary") or {}
                graphql_count = int(summary.get("graphql", graphql_count))
                websocket_count = int(summary.get("websocket", websocket_count))
            except Exception:
                pass

        by_severity: dict[str, int] = {}
        for item in secret_findings:
            if not isinstance(item, dict):
                continue
            severity = str(item.get("severity") or "info")
            by_severity[severity] = by_severity.get(severity, 0) + 1

        severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        top_secrets = sorted(
            (item for item in secret_findings if isinstance(item, dict)),
            key=lambda item: -severity_rank.get(str(item.get("severity")), 0),
        )[:10]

        ws_payload = intel.get("websocket") if isinstance(intel.get("websocket"), dict) else {}
        ws_detected = bool(
            ws_payload.get("websocket_detected") or ws_payload.get("detected")
        )
        payload = {
            "scope": scope,
            "generated_at": _now(),
            "files_scanned": files_scanned,
            "frameworks": metadata.get("detected_frameworks", []),
            "bundlers": metadata.get("detected_bundlers", []),
            "endpoints": _count(intel.get("endpoints")),
            "routes": _count(intel.get("routes")),
            "hidden_routes": hidden_routes,
            "graphql": graphql_count,
            "websocket": websocket_count,
            "websocket_detected": ws_detected,
            "parameters": _count(intel.get("parameters")),
            "secrets": {
                "total": len(secret_findings),
                "by_severity": dict(sorted(by_severity.items())),
                "top": [
                    {
                        "provider": item.get("provider"),
                        "type": item.get("type"),
                        "severity": item.get("severity"),
                        "confidence": item.get("confidence"),
                        "masked_value": item.get("masked_value"),
                        "file": item.get("file"),
                        "line": item.get("line"),
                    }
                    for item in top_secrets
                ],
            },
            "indicators": {
                "total": len(indicator_items),
                "by_category": (indicators.get("summary") or {}).get("by_category", {}),
                "by_severity": (indicators.get("summary") or {}).get("by_severity", {}),
            },
            "sourcemaps": {
                "maps": sourcemaps.get("total_maps", 0),
                "downloaded": sourcemaps.get("maps_downloaded", 0),
                "sources_recovered": sourcemaps.get("sources_recovered", 0),
            },
            "risk": ai_result.get("risk_score") if isinstance(ai_result, dict) else None,
        }

        path = base_dir / "js_summary.json"
        try:
            tmp = path.with_name(f".{path.name}.tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            tmp.replace(path)
        except OSError as exc:
            logger.warning(f"[-] Could not write js_summary.json: {exc}")

        # A short human-readable companion next to the existing summary.md.
        lines = [
            f"# JavaScript intelligence summary — {scope}",
            "",
            f"- Files scanned: {files_scanned}",
            f"- Frameworks: {', '.join(payload['frameworks']) or 'none detected'}",
            f"- Bundlers: {', '.join(payload['bundlers']) or 'none detected'}",
            f"- Endpoints: {payload['endpoints']}",
            f"- Routes: {payload['routes']} ({payload['hidden_routes']} hidden candidates)",
            f"- GraphQL endpoints: {payload['graphql']}",
            f"- WebSockets: {payload['websocket']}"
            + (" (usage detected)" if payload["websocket_detected"] and not payload["websocket"] else ""),
            f"- Secrets: {payload['secrets']['total']} {payload['secrets']['by_severity']}",
            f"- Security indicators: {payload['indicators']['total']}",
            f"- Source maps: {payload['sourcemaps']['maps']} "
            f"({payload['sourcemaps']['sources_recovered']} sources recovered)",
            "",
            "## Top secrets (masked)",
            "",
        ]
        for item in top_secrets:
            lines.append(
                f"- [{item.get('severity')}] {item.get('provider')} "
                f"{item.get('type')} — {item.get('masked_value')} "
                f"({item.get('file')}:{item.get('line')})"
            )
        if not top_secrets:
            lines.append("- none")

        try:
            (base_dir / "js_summary.md").write_text(
                "\n".join(lines) + "\n", encoding="utf-8"
            )
        except OSError as exc:
            logger.debug(f"[-] Could not write js_summary.md: {exc}")

        return payload
