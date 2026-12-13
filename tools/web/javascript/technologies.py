import json
import re
import time
import hashlib
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger

# Maximum file size to process (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024


class JavascriptTechnologies(BaseTool):
    """
    Tool responsible for identifying cloud services, analytics, payment SDKs, and third-party libraries in JS files.
    """
    name = "js_technologies"

    TECH_PATTERNS = {
        "Firebase": [r"firebase\.initializeApp", r"firebaseio\.com", r"firebaseapp\.com", r"@[0-9]+/firebase/"],
        "Supabase": [r"supabase\.co", r"createClient.*supabase", r"@supabase/supabase-js"],
        "Stripe": [r"js\.stripe\.com", r"Stripe\(\s*[\"']pk_", r"stripe\.elements"],
        "Auth0": [r"auth0\.com", r"createAuth0Client", r"@auth0/auth0-spa-js"],
        "Okta": [r"okta\.com", r"OktaAuth", r"@okta/okta-auth-js"],
        "AWS SDK": [r"amazonaws\.com", r"AWS\.S3", r"@aws-sdk/client-", r"CognitoIdentityServiceProvider"],
        "Azure SDK": [r"azureedge\.net", r"blob\.core\.windows\.net", r"@azure/storage-blob", r"msal\.js"],
        "Google Maps": [r"maps\.googleapis\.com", r"google\.maps\.Map", r"@googlemaps/js-api-loader"],
        "Sentry": [r"sentry\.io", r"Sentry\.init", r"@sentry/browser", r"@sentry/react"],
        "Segment": [r"cdn\.segment\.com", r"analytics\.identify", r"analytics\.track"],
        "Amplitude": [r"cdn\.amplitude\.com", r"amplitude\.getInstance", r"@amplitude/analytics-browser"],
        "Mixpanel": [r"cdn\.mxpnl\.com", r"mixpanel\.init", r"mixpanel\.track"],
        "LaunchDarkly": [r"app\.launchdarkly\.com", r"LDClient\.initialize", r"launchdarkly-js-client-sdk"],
        "Cloudinary": [r"res\.cloudinary\.com", r"cloudinary\.Cloudinary", r"@cloudinary/url-gen"],
    }

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "technologies.json"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        detected_techs = set()
        file_tech_map = {}
        seen_hashes: set[str] = set()

        for file_path in files:
            if not file_path.is_file() or file_path.name.endswith(".json") or file_path.name.endswith(".txt"):
                continue

            try:
                file_size = file_path.stat().st_size
                if file_size > MAX_FILE_SIZE:
                    continue

                content = file_path.read_text(encoding="utf-8", errors="ignore")

                content_hash = hashlib.md5(content[:8192].encode()).hexdigest()
                if content_hash in seen_hashes:
                    continue
                seen_hashes.add(content_hash)

                file_techs = []

                for tech_name, patterns in self.TECH_PATTERNS.items():
                    for pat in patterns:
                        if re.search(pat, content, re.I):
                            file_techs.append(tech_name)
                            detected_techs.add(tech_name)
                            break

                if file_techs:
                    file_tech_map[file_path.name] = sorted(file_techs)
            except Exception as e:
                logger.debug(f"[-] Error detecting technologies in {file_path.name}: {e}")

        result_data = {
            "scope": scope,
            "total_technologies_detected": len(detected_techs),
            "technologies": sorted(detected_techs),
            "files": file_tech_map,
        }

        try:
            output_file.write_text(json.dumps(result_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving technologies.json: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Technologies finished in {runtime}s: Detected = {sorted(detected_techs)}.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="technology_detection",
            runtime=runtime,
            output_file=str(output_file),
            data=result_data,
        )
