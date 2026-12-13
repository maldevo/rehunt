import json
import re
import time
import hashlib
from pathlib import Path

from tools.base import BaseTool, ToolResult
from config.config import get_scope_cache_dir, logger

# Maximum file size to process (5 MB)
MAX_FILE_SIZE = 5 * 1024 * 1024


class JavascriptGraphQL(BaseTool):
    """
    Tool responsible for detecting Apollo client, GraphQL queries, mutations, subscriptions, and schemas in JS files.
    """
    name = "js_graphql"

    GQL_PATTERNS = {
        "queries": r"(?:query|gql`query|\s+query\s+[a-zA-Z0-9_-]+)\s*(?:\([^\)]*\))?\s*\{[^\}]+\}",
        "mutations": r"(?:mutation|gql`mutation|\s+mutation\s+[a-zA-Z0-9_-]+)\s*(?:\([^\)]*\))?\s*\{[^\}]+\}",
        "subscriptions": r"(?:subscription|gql`subscription|\s+subscription\s+[a-zA-Z0-9_-]+)\s*(?:\([^\)]*\))?\s*\{[^\}]+\}",
        "apollo_client": r"(?:ApolloClient|useQuery|useMutation|useSubscription|@apollo/client|gql`|graphql-tag)",
        "endpoints": r"[\"'](/graphql|/gql|/v1/graphql|/v2/graphql|https?://[^\"'<>]+/graphql)[\"']",
    }

    def run(self, scope: str, files: list[Path] | None = None) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        files_dir = base_dir / "beautified"
        if not files_dir.exists():
            files_dir = base_dir / "files"
        output_file = base_dir / "graphql.json"

        if not files:
            if files_dir.exists():
                files = list(files_dir.glob("*"))
            else:
                files = []

        gql_findings = {
            "detected": False,
            "apollo_detected": False,
            "endpoints": [],
            "queries": [],
            "mutations": [],
            "subscriptions": [],
            "files": {}
        }

        all_endpoints = set()
        all_queries = set()
        all_mutations = set()
        all_subscriptions = set()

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
                file_has = {}

                if re.search(self.GQL_PATTERNS["apollo_client"], content, re.I):
                    gql_findings["apollo_detected"] = True
                    gql_findings["detected"] = True
                    file_has["apollo_client"] = True

                eps = re.findall(self.GQL_PATTERNS["endpoints"], content, re.I)
                if eps:
                    gql_findings["detected"] = True
                    file_has["endpoints"] = sorted(set(eps))
                    all_endpoints.update(eps)

                queries = re.findall(self.GQL_PATTERNS["queries"], content, re.DOTALL)
                if queries:
                    gql_findings["detected"] = True
                    clean_queries = [q.strip()[:150] + "..." if len(q) > 150 else q.strip() for q in set(queries)]
                    file_has["queries"] = sorted(clean_queries)
                    all_queries.update(clean_queries)

                mutations = re.findall(self.GQL_PATTERNS["mutations"], content, re.DOTALL)
                if mutations:
                    gql_findings["detected"] = True
                    clean_mutations = [m.strip()[:150] + "..." if len(m) > 150 else m.strip() for m in set(mutations)]
                    file_has["mutations"] = sorted(clean_mutations)
                    all_mutations.update(clean_mutations)

                subscriptions = re.findall(self.GQL_PATTERNS["subscriptions"], content, re.DOTALL)
                if subscriptions:
                    gql_findings["detected"] = True
                    clean_subs = [s.strip()[:150] + "..." if len(s) > 150 else s.strip() for s in set(subscriptions)]
                    file_has["subscriptions"] = sorted(clean_subs)
                    all_subscriptions.update(clean_subs)

                if file_has:
                    gql_findings["files"][file_path.name] = file_has
            except Exception as e:
                logger.debug(f"[-] Error detecting GraphQL in {file_path.name}: {e}")

        gql_findings["endpoints"] = sorted(all_endpoints)
        gql_findings["queries"] = sorted(all_queries)
        gql_findings["mutations"] = sorted(all_mutations)
        gql_findings["subscriptions"] = sorted(all_subscriptions)

        result_data = {
            "scope": scope,
            "graphql_detected": gql_findings["detected"],
            "details": gql_findings,
        }

        try:
            output_file.write_text(json.dumps(result_data, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error saving graphql.json: {e}")

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS GraphQL finished in {runtime}s: Detected = {gql_findings['detected']}.")

        return ToolResult(
            tool=self.name,
            success=True,
            command="graphql_detection",
            runtime=runtime,
            output_file=str(output_file),
            data=result_data,
        )
