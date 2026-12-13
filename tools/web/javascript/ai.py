import json
import time
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import env_get, get_scope_cache_dir, logger


class JavascriptAI(BaseTool):
    """
    Tool responsible for AI analysis of structured JS intelligence to identify offensive attack surface and risk scores.
    """
    name = "js_ai_analysis"

    def run(self, scope: str, structured_intel: dict) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        analysis_file = base_dir / "analysis.json"
        summary_file = base_dir / "summary.md"
        risk_file = base_dir / "risk_score.json"

        model_hint = (env_get("AI_MODEL") or env_get("LLM_MODEL") or "configured-ai").strip()
        logger.info(f"[+] Starting AI intelligence analysis on {scope} using model {model_hint}...")

        # Prepare a condensed JSON representation of structured intel to avoid context overflow
        condensed_intel = {
            "scope": scope,
            "metadata": structured_intel.get("metadata", {}).get("detected_frameworks", []),
            "total_files": structured_intel.get("metadata", {}).get("total_files", 0),
            "endpoints": structured_intel.get("endpoints", [])[:150],  # top 150 endpoints
            "routes": structured_intel.get("routes", [])[:100],        # top 100 routes
            "parameters": list(structured_intel.get("parameters", {}).keys())[:50],
            "graphql": structured_intel.get("graphql", {}).get("graphql_detected", False),
            "graphql_details": structured_intel.get("graphql", {}).get("details", {}),
            "websocket": structured_intel.get("websocket", {}).get("websocket_detected", False),
            "technologies": structured_intel.get("technologies", {}).get("technologies", []),
            "interesting_strings": structured_intel.get("strings", [])[:100],
            "secrets": structured_intel.get("secrets", {}).get("secrets", {}),
        }

        prompt = f"""You are a Senior Bug Bounty Hunter and Expert JavaScript Application Security Architect.

Use structured static JavaScript intelligence only and return the JSON shape required below.

We have performed an automated offline static analysis of all discovered JavaScript files for target scope: {scope}.
DO NOT analyze raw code. Reason strictly over this structured reconnaissance intelligence:

{json.dumps(condensed_intel, indent=2)}

Your objective is to identify critical attack surface opportunities, security weaknesses, and actionable bug bounty vectors.
Specifically evaluate:
- Hidden admin functionality & routes
- Authentication & Authorization bypass opportunities
- Business logic abuse & feature flags
- Open Redirect, SSRF, & File upload candidates
- Internal APIs, Deprecated endpoints, & GraphQL/WebSocket attack surface
- Cloud storage exposure (S3, GCS, Azure blobs) & Hardcoded credentials/tokens
- Risky client-side logic & Sensitive information disclosure

You MUST respond ONLY with a valid JSON object in EXACTLY the following structure (do not include markdown code blocks around the JSON if possible, just the raw JSON object):
{{
    "risk_score": 85,
    "priority": "High|Critical|Medium|Low",
    "framework": "Primary Framework detected",
    "hidden_admin_routes": 2,
    "graphql": true,
    "websocket": false,
    "hardcoded_secrets": 1,
    "interesting_endpoints": 15,
    "key_findings": [
        {{
            "title": "Finding Title",
            "category": "Authentication|SSRF|Admin Bypass|etc",
            "severity": "High|Critical|Medium|Low",
            "description": "Why this is interesting based on the intel...",
            "affected_targets": ["/endpoint1", "param_name"],
            "affected_files": ["file1.js", "file2.js"]
        }}
    ],
    "attack_chains": [
        "Step 1: Use X endpoint -> Step 2: Exploit Y parameter -> Step 3: Gain admin access"
    ],
    "recommended_next_steps": [
        "Actionable next offensive step 1",
        "Actionable next offensive step 2"
    ]
}}
"""

        raw_response = ""
        try:
            from core.ai import AIConfig, current
            from core.ai.client import build_provider

            ai_cfg = current()
            if not ai_cfg.active:
                model_override = (env_get("LLM_MODEL") or "").strip()
                if model_override and model_override.lower() != "auto":
                    ai_cfg = AIConfig(enabled=True, provider="ollama", model=model_override)
            provider = build_provider(ai_cfg)
            result = provider.complete_json(
                "You are a Senior Application Security Architect. Reply with valid JSON only.",
                prompt,
            )
            raw_response = json.dumps(result.data) if isinstance(result.data, dict) else result.raw
        except Exception as exc:
            logger.warning(f"[-] Optional JS AI analysis unavailable: {exc}")
            raw_response = ""
        
        # Parse AI JSON response
        ai_data = {}
        try:
            # Clean possible markdown formatting ```json ... ```
            clean_resp = raw_response.strip()
            if clean_resp.startswith("```json"):
                clean_resp = clean_resp[7:]
            if clean_resp.startswith("```"):
                clean_resp = clean_resp[3:]
            if clean_resp.endswith("```"):
                clean_resp = clean_resp[:-3]
            ai_data = json.loads(clean_resp.strip())
        except Exception as e:
            logger.warning(f"[-] AI returned non-JSON or malformed response: {e}. Generating fallback structure.")
            # Create robust dynamic findings from static intelligence when LLM fails
            fallback_findings = [
                {
                    "title": "Automated Intel Summary (LLM JSON Parse Fallback)",
                    "category": "Recon Summary",
                    "severity": "Info",
                    "description": f"AI model chat call failed or timed out: {raw_response[:200]}...",
                    "affected_targets": [],
                    "affected_files": []
                }
            ]
            fallback_steps = ["Run active vulnerability scanner on discovered endpoints."]
            fallback_chains = ["Review extracted endpoints and secrets manually."]

            # 1. Add Secrets Finding if present
            sec_dict = condensed_intel.get("secrets", {})
            if sec_dict:
                secret_files = list(sec_dict.keys())
                secret_count = sum(len(items) for items in sec_dict.values())
                previews = []
                for items in sec_dict.values():
                    for item in items:
                        previews.append(f"{item.get('type')}: {item.get('preview')}")
                fallback_findings.append({
                    "title": "Hardcoded API Keys & Credentials",
                    "category": "Secrets Exposure",
                    "severity": "Critical",
                    "description": f"Static analysis discovered {secret_count} hardcoded secret/API key candidates in clientside JavaScript files.",
                    "affected_targets": previews[:20],
                    "affected_files": secret_files
                })
                fallback_steps.append("Validate hardcoded API keys and credentials scope.")
                fallback_chains.append("Extract hardcoded API keys -> Verify validity -> Access cloud resources.")

            # 2. Add GraphQL Finding if present
            if condensed_intel.get("graphql"):
                fallback_findings.append({
                    "title": "GraphQL Endpoint Detected",
                    "category": "GraphQL Surface",
                    "severity": "High",
                    "description": "GraphQL query/mutation patterns or client code detected in JS files.",
                    "affected_targets": [str(condensed_intel.get("graphql_details", {}))],
                    "affected_files": []
                })
                fallback_steps.append("Enumerate GraphQL queries/mutations for IDOR and access bypasses.")
                fallback_chains.append("Access GraphQL endpoint -> Enumerate operations -> Abuse IDOR/query logic.")

            # 3. Add WebSocket Finding if present
            if condensed_intel.get("websocket"):
                fallback_findings.append({
                    "title": "WebSocket Usage Detected",
                    "category": "WebSocket Surface",
                    "severity": "Medium",
                    "description": "WebSocket endpoint/connection logic detected in source code.",
                    "affected_targets": ["WebSocket connection initialization"],
                    "affected_files": []
                })
                fallback_steps.append("Test WebSocket connections for injection and origin validation issues.")

            # 4. Add Parameters Finding if present
            params = condensed_intel.get("parameters", [])
            if params:
                fallback_findings.append({
                    "title": "Sensitive Request Parameters Detected",
                    "category": "Parameter Exposure",
                    "severity": "Medium",
                    "description": f"Identified sensitive parameters that might be vulnerable to Open Redirect, SSRF, or IDOR: {', '.join(params[:10])}",
                    "affected_targets": params,
                    "affected_files": []
                })
                fallback_steps.append("Test sensitive parameters (redirect, url, id, token) for manipulation.")
                fallback_chains.append("Identify open redirect/SSRF candidate parameters -> Inject payload -> Exploit client/server redirect.")

            # Calculate risk score based on findings
            calculated_score = 50
            if sec_dict:
                calculated_score = max(calculated_score, 85)
            elif condensed_intel.get("graphql"):
                calculated_score = max(calculated_score, 70)

            ai_data = {
                "risk_score": calculated_score,
                "priority": "High" if calculated_score >= 75 else "Medium",
                "framework": ", ".join(condensed_intel["metadata"]) or "Unknown",
                "hidden_admin_routes": len([r for r in condensed_intel["routes"] if "admin" in r.lower()]),
                "graphql": condensed_intel["graphql"],
                "websocket": condensed_intel["websocket"],
                "hardcoded_secrets": len(condensed_intel["secrets"]),
                "interesting_endpoints": len(condensed_intel["endpoints"]),
                "key_findings": fallback_findings,
                "attack_chains": fallback_chains,
                "recommended_next_steps": fallback_steps,
                "raw_ai_response": raw_response
            }

        # Post-process to resolve/verify affected_files
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
            
        file_contents = {}
        if files_dir.exists():
            for p in files_dir.glob("*"):
                if p.is_file() and not p.name.endswith(".json") and not p.name.endswith(".txt"):
                    try:
                        file_contents[p.name] = p.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        pass

        secrets = structured_intel.get("secrets", {})
        parameters = structured_intel.get("parameters", {})
        strings_list = structured_intel.get("strings", [])

        findings = ai_data.get("key_findings", [])
        if not isinstance(findings, list):
            findings = []
            
        resolved_findings = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            targets = finding.get("affected_targets", [])
            if not isinstance(targets, list):
                targets = []
            
            # Start with files suggested by the LLM (if any)
            affected_files = set(finding.get("affected_files", []))
            
            # 1. Check if target string exists as substring in file contents
            for target in targets:
                target_str = str(target).strip()
                if len(target_str) > 2:
                    for fname, content in file_contents.items():
                        if target_str in content:
                            affected_files.add(fname)
                            
                # 2. Check if target is a known parameter name
                target_lower = target_str.lower()
                if target_lower in parameters.get("parameters", {}):
                    affected_files.update(parameters["parameters"][target_lower])
            
            # 3. Check secrets mapping if category/title suggests secrets/keys
            category = finding.get("category", "").lower()
            title = finding.get("title", "").lower()
            desc = finding.get("description", "").lower()
            if any(k in category or k in title or k in desc for k in ["secret", "key", "token", "auth", "cred"]):
                for fname, f_secrets in secrets.get("secrets", {}).items():
                    if isinstance(f_secrets, list):
                        for s in f_secrets:
                            s_type = str(s.get("type", "")).lower()
                            s_preview = str(s.get("preview", "")).lower()
                            if any(s_preview in str(t).lower() or s_type in str(t).lower() for t in targets):
                                affected_files.add(fname)
                            elif s_type in title or s_type in desc:
                                affected_files.add(fname)

            # 4. Check strings mapping (format: "string (in file.js)")
            for target in targets:
                target_str = str(target).strip()
                if len(target_str) > 2:
                    for s_item in strings_list:
                        if target_str in s_item and " (in " in s_item:
                            parts = s_item.rsplit(" (in ", 1)
                            if len(parts) == 2:
                                fname = parts[1].rstrip(")")
                                affected_files.add(fname)

            # 5. Check GraphQL mapping if category/title suggests GraphQL
            if any(k in category or k in title or k in desc for k in ["graphql", "gql"]):
                gql_data = structured_intel.get("graphql", {})
                gql_files = gql_data.get("details", {}).get("files", {})
                if isinstance(gql_files, dict):
                    affected_files.update(gql_files.keys())

            # 6. Check WebSocket mapping if category/title suggests WebSockets
            if any(k in category or k in title or k in desc for k in ["websocket", "ws://", "wss://", "socket.io"]):
                ws_data = structured_intel.get("websocket", {})
                ws_files = ws_data.get("details", {}).get("files", {})
                if isinstance(ws_files, dict):
                    affected_files.update(ws_files.keys())

            finding["affected_files"] = sorted(list(affected_files))
            resolved_findings.append(finding)
            
        ai_data["key_findings"] = resolved_findings

        # Save analysis.json
        try:
            analysis_file.write_text(json.dumps(ai_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving analysis.json: {e}")

        # Save risk_score.json
        risk_score_data = {
            "risk_score": ai_data.get("risk_score", 0),
            "priority": ai_data.get("priority", "Low"),
            "framework": ai_data.get("framework", "Unknown"),
            "hidden_admin_routes": ai_data.get("hidden_admin_routes", 0),
            "graphql": ai_data.get("graphql", False),
            "websocket": ai_data.get("websocket", False),
            "hardcoded_secrets": ai_data.get("hardcoded_secrets", 0),
            "interesting_endpoints": ai_data.get("interesting_endpoints", 0),
            "recommended_next_steps": ai_data.get("recommended_next_steps", []),
        }
        try:
            risk_file.write_text(json.dumps(risk_score_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving risk_score.json: {e}")

        # Generate human-readable summary.md
        md_lines = [
            f"# JavaScript Intelligence Summary - {scope}",
            "",
            f"**Risk Score**: `{risk_score_data['risk_score']}/100` ({risk_score_data['priority']} Priority)  ",
            f"**Primary Framework**: `{risk_score_data['framework']}`  ",
            f"**GraphQL Detected**: `{risk_score_data['graphql']}` | **WebSocket Detected**: `{risk_score_data['websocket']}`  ",
            f"**Hardcoded Secrets Found**: `{risk_score_data['hardcoded_secrets']}` | **Interesting Endpoints**: `{risk_score_data['interesting_endpoints']}`",
            "",
            "---",
            "",
            "## Key Offensive Findings",
            ""
        ]
        for f in ai_data.get("key_findings", []):
            md_lines.extend([
                f"### [{f.get('severity', 'Info')}] {f.get('title', 'Finding')}",
                f"- **Category**: {f.get('category', 'General')}",
                f"- **Description**: {f.get('description', '')}",
                f"- **Affected Targets**: `{', '.join(f.get('affected_targets', []))}`",
                f"- **Affected Files**: `{', '.join(f.get('affected_files', []))}`",
                ""
            ])
        md_lines.extend([
            "---",
            "",
            "## Potential Attack Chains",
            ""
        ])
        for chain in ai_data.get("attack_chains", []):
            md_lines.append(f"- {chain}")
        md_lines.extend([
            "",
            "---",
            "",
            "## Recommended Next Steps",
            ""
        ])
        for step in risk_score_data["recommended_next_steps"]:
            md_lines.append(f"- [ ] {step}")

        try:
            summary_file.write_text("\n".join(md_lines), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving summary.md: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS AI Analysis finished in {runtime}s. Risk Score: {risk_score_data['risk_score']} ({risk_score_data['priority']}).")

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"llm_analysis({MODEL})",
            runtime=runtime,
            output_file=str(analysis_file),
            data=ai_data,
        )
