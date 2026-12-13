import json
from pathlib import Path

from config.config import get_scope_cache_dir
from roles.recon.base import BaseReconRole

NON_STANDARD_WEB_PORTS = {":8080", ":8443", ":8000", ":8888", ":9000", ":10000", ":3000", ":5000", ":7070"}
INTERESTING_HOST_KEYWORDS = (
    "admin", "api", "dev", "staging", "test", "internal", "portal",
    "dashboard", "login", "sso", "vpn", "git", "jenkins", "grafana",
)
SENSITIVE_ENDPOINTS = (
    "admin", "internal", "debug", "graphql", "swagger", "openapi",
    "actuator", "config", "backup", "upload", "export", "token", "auth",
)


def _redact_secret(value: str, keep: int = 8) -> str:
    value = str(value or "")
    if len(value) <= keep:
        return value
    return value[:keep] + "…"


class PrioritizeRole(BaseReconRole):
    requires_network = False
    name = "Attack Surface Prioritization"
    cache_subdir = "priority"
    memory_key = "priority"
    store_collection = "priority"
    scope_filter_strict = False
    input_paths = [
        "javascript/secrets.json",
        "api/endpoints.txt",
        "ports/ports.txt",
        "live/live.txt",
        "origin/origins.txt",
        "cloud/cloud.txt",
        "takeover/takeover.txt",
        "hunt/findings.json",
        "store/assets.json",
    ]

    def run(self, scope: str, memory, cache_dir: Path | None = None) -> list[str]:
        self.start_timing()
        out_dir = self.create_directory(scope, self.cache_subdir)
        output_file = out_dir / "priority.txt"

        recon = memory.section("recon")
        live_hosts = list(recon.get("live_hosts", []) or [])
        api_endpoints = list(recon.get("api", []) or [])
        graphql_endpoints = list(recon.get("graphql", []) or [])
        ports = list(recon.get("ports", []) or [])

        # Secrets live in their own file; older memory may have a dict or list.
        secrets = self._load_secrets(scope, recon)

        # Fall back to cache files / store for anything memory has not seen.
        if not api_endpoints:
            api_endpoints = self._read_lines(get_scope_cache_dir(scope, "api") / "endpoints.txt")
        if not graphql_endpoints:
            graphql_endpoints = self._read_lines(get_scope_cache_dir(scope, "api") / "graphql.txt")
        if not ports:
            ports = self._read_lines(get_scope_cache_dir(scope, "ports") / "ports.txt")
        if not live_hosts:
            live_hosts = self._read_lines(get_scope_cache_dir(scope, "live") / "live.txt")

        prioritized: set[str] = set()

        for secret in secrets:
            if isinstance(secret, dict):
                rule = secret.get("provider") or secret.get("rule", "secret")
                label = secret.get("type")
                if label and label != "Secret":
                    rule = f"{rule} {label}"
                match = secret.get("masked_value") or _redact_secret(
                    secret.get("match", "")
                )
                location = secret.get("file", "")
                if secret.get("line"):
                    location = f"{location}:{secret['line']}"
                severity = str(secret.get("severity") or "critical").upper()
                prioritized.add(f"{severity} :: Secret ({rule}) :: {match} :: {location}")
            else:
                prioritized.add(f"CRITICAL :: Secret :: {_redact_secret(str(secret), 12)}")

        for endpoint in graphql_endpoints:
            prioritized.add(f"HIGH :: GraphQL Endpoint :: {endpoint}")

        for endpoint in api_endpoints:
            lower = str(endpoint).lower()
            severity = "HIGH" if any(word in lower for word in SENSITIVE_ENDPOINTS) else "MEDIUM"
            prioritized.add(f"{severity} :: API Endpoint :: {endpoint}")

        for port in ports:
            if any(token in str(port) for token in NON_STANDARD_WEB_PORTS):
                prioritized.add(f"HIGH :: Non-Standard Web Port :: {port}")

        for origin_line in self._read_lines(get_scope_cache_dir(scope, "origin") / "origins-evidence.txt"):
            if any(lvl in origin_line for lvl in ("CORRELATED", "VALIDATED", "BYPASS")):
                prioritized.add(f"HIGH :: Origin IP Exposure :: {origin_line}")

        for takeover_line in self._read_lines(get_scope_cache_dir(scope, "takeover") / "takeover.txt"):
            if takeover_line.startswith("VULNERABLE ::"):
                prioritized.add(f"CRITICAL :: Subdomain Takeover :: {takeover_line}")

        for cloud_line in self._read_lines(get_scope_cache_dir(scope, "cloud") / "cloud.txt"):
            if cloud_line.startswith("PUBLIC ::"):
                prioritized.add(f"CRITICAL :: Public Cloud Storage :: {cloud_line}")
            elif cloud_line.startswith("REFERENCED ::"):
                prioritized.add(f"MEDIUM :: Referenced Cloud Storage :: {cloud_line}")

        hunt_dir = get_scope_cache_dir(scope, "hunt")
        findings_path = hunt_dir / "findings.json"
        if not findings_path.exists():
            legacy_findings = hunt_dir.parent / "potential" / "findings.json"
            if legacy_findings.exists():
                findings_path = legacy_findings
        if findings_path.exists():
            try:
                items = json.loads(findings_path.read_text(encoding="utf-8"))
                if isinstance(items, list):
                    for item in items:
                        if not isinstance(item, dict):
                            continue
                        status = str(item.get("status") or "").upper()
                        if status in {"CONFIRMED", "POTENTIAL"}:
                            sev = "CRITICAL" if status == "CONFIRMED" else "HIGH"
                            prioritized.add(
                                f"{sev} :: Hunt ({status}) :: {item.get('type', 'vuln')} :: "
                                f"{item.get('url', '')} (param={item.get('param', '-')})"
                            )
            except Exception:
                pass

        low_limit = int(self.limit("priority_low_limit", 100))
        low_count = 0
        for host in live_hosts:
            lower = str(host).lower()
            if any(keyword in lower for keyword in INTERESTING_HOST_KEYWORDS):
                prioritized.add(f"MEDIUM :: Interesting Hostname :: {host}")
            elif low_count < low_limit:
                prioritized.add(f"LOW :: Standard Host :: {host}")
                low_count += 1

        sorted_priority = sorted(prioritized)
        self.save_results(output_file, sorted_priority)
        self.update_recon_memory(memory, sorted_priority)
        self.print_summary(len(sorted_priority), output_file)

        return sorted_priority

    def _load_secrets(self, scope: str, recon: dict) -> list:
        candidates = []
        value = recon.get("secrets")
        if isinstance(value, list):
            candidates.extend(value)

        js = recon.get("javascript")
        if isinstance(js, dict):
            candidates.extend(js.get("secrets", []) or [])
        elif isinstance(js, list):
            # Very old schema: javascript was a list of URLs, not secrets.
            pass

        secrets_json = get_scope_cache_dir(scope, "javascript") / "secrets.json"
        if secrets_json.exists():
            try:
                data = json.loads(secrets_json.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    candidates.extend(data)
                elif isinstance(data, dict):
                    # Canonical format: a flat, masked ``findings`` list.
                    candidates.extend(
                        data.get("findings") or data.get("secrets") or []
                    )
            except Exception:
                pass

        if not candidates:
            secrets_txt = get_scope_cache_dir(scope, "javascript") / "secrets.txt"
            candidates.extend(self._read_lines(secrets_txt))

        return candidates

    def _read_lines(self, path: Path) -> list[str]:
        if not self.has_input(path):
            return []
        try:
            return [line.strip() for line in path.read_text(errors="ignore").splitlines() if line.strip()]
        except Exception:
            return []
