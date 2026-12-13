"""
tools/recon/intel/tech.py
──────────────────────────
Fingerprint-gated technology paths.

A framework's default paths are only worth fuzzing when the target actually
runs that framework.  Every path here is emitted with the fingerprint that
justified it, and nothing is emitted for technologies that were not detected.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from tools.recon.intel.model import Candidate, is_useful_path

# canonical -> (aliases, paths)
# ``paths`` entries are (path, weight).  Weight nudges the score; the kind is
# always ``tech`` so these never outrank an observed route.
TECH_PATHS: dict[str, tuple[tuple[str, ...], tuple[tuple[str, float], ...]]] = {
    "wordpress": (
        ("wordpress", "wp-content", "woocommerce"),
        (
            ("wp-admin", 1.0), ("wp-login.php", 1.0), ("wp-json/wp/v2/users", 1.0),
            ("wp-json/wp/v2/posts", 0.6), ("xmlrpc.php", 0.8), ("wp-cron.php", 0.4),
            ("wp-content/uploads", 0.7), ("wp-includes", 0.4),
            ("wp-admin/admin-ajax.php", 0.8), ("?rest_route=/wp/v2/users", 0.9),
        ),
    ),
    "joomla": (
        ("joomla",),
        (
            ("administrator", 1.0), ("administrator/index.php", 0.9),
            ("index.php?option=com_users", 0.6), ("api/index.php/v1/users", 0.8),
            ("configuration.php-dist", 0.5),
        ),
    ),
    "drupal": (
        ("drupal",),
        (
            ("user/login", 0.9), ("admin/config", 0.8), ("core/install.php", 0.5),
            ("jsonapi", 0.9), ("rest/session/token", 0.6), ("sites/default/files", 0.5),
        ),
    ),
    "magento": (
        ("magento",),
        (
            ("admin", 0.8), ("rest/V1/customers", 0.9), ("graphql", 0.9),
            ("catalogsearch/result", 0.5), ("customer/account/login", 0.7),
        ),
    ),
    "shopware": (
        ("shopware",),
        (("admin", 0.9), ("store-api/context", 0.8), ("api/oauth/token", 0.8)),
    ),
    "prestashop": (
        ("prestashop",),
        (("admin", 0.8), ("index.php?controller=admin", 0.6), ("api", 0.7)),
    ),
    "laravel": (
        ("laravel", "laravel_session", "xsrf-token"),
        (
            ("api/user", 0.9), ("sanctum/csrf-cookie", 0.9), ("storage/logs/laravel.log", 0.8),
            ("_ignition/health-check", 0.8), ("telescope", 0.8), ("horizon", 0.7),
            ("api/v1", 0.5),
        ),
    ),
    "symfony": (
        ("symfony",),
        (("_profiler", 0.9), ("app_dev.php", 0.7), ("api", 0.6)),
    ),
    "django": (
        ("django", "csrfmiddlewaretoken", "django_language"),
        (
            ("admin", 0.9), ("admin/login", 0.8), ("api", 0.5),
            ("__debug__", 0.6), ("static/admin", 0.5),
        ),
    ),
    "rails": (
        ("rails", "ruby on rails", "_rails"),
        (("rails/info/properties", 0.9), ("rails/info/routes", 0.9), ("admin", 0.6), ("api/v1", 0.6)),
    ),
    "spring": (
        ("spring", "spring boot", "spring-boot"),
        (
            ("actuator", 1.0), ("actuator/env", 1.0), ("actuator/health", 0.9),
            ("actuator/mappings", 0.9), ("swagger-ui", 0.8), ("v3/api-docs", 0.9),
            ("api", 0.5), ("error", 0.4),
        ),
    ),
    "nextjs": (
        ("next.js", "nextjs", "__next_data__"),
        (
            ("_next/static", 0.8), ("_next/data", 0.9), ("api", 0.6),
            ("_next/image", 0.5),
        ),
    ),
    "nuxt": (
        ("nuxt",),
        (("_nuxt", 0.8), ("api", 0.6), ("__nuxt", 0.3)),
    ),
    "angular": (
        ("angular", "ng-version"),
        (("api", 0.6), ("assets", 0.4), ("main.js", 0.2)),
    ),
    "react": (
        ("react", "data-reactroot"),
        (("api", 0.6), ("static/js", 0.4)),
    ),
    "vue": (
        ("vue.js", "vue", "data-v-"),
        (("api", 0.6), ("js", 0.3)),
    ),
    "aspnet": (
        ("asp.net", "aspnet", "iis", "microsoft-iis", "x-aspnet-version", ".aspx"),
        (
            ("trace.axd", 1.0), ("elmah.axd", 1.0), ("WebResource.axd", 0.7),
            ("ScriptResource.axd", 0.6), ("api", 0.6), ("login.aspx", 0.3),
            ("web.config", 0.8), ("account/login", 0.4),
        ),
    ),
    "tomcat": (
        ("tomcat", "catalina"),
        (("manager/html", 1.0), ("host-manager/html", 0.9), ("examples", 0.6), ("docs", 0.4)),
    ),
    "jboss": (
        ("jboss", "wildfly"),
        (("jmx-console", 1.0), ("web-console", 0.9), ("management", 0.8)),
    ),
    "jenkins": (
        ("jenkins",),
        (
            ("script", 1.0), ("manage", 0.9), ("api/json", 0.9), ("asynchPeople", 0.6),
            ("securityRealm", 0.6), ("view/all", 0.5),
        ),
    ),
    "jira": (
        ("jira", "atlassian"),
        (
            ("secure/Dashboard.jspa", 0.8), ("rest/api/2/myself", 1.0),
            ("plugins/servlet", 0.8), ("secure/QueryComponent!Default.jspa", 0.6),
            ("rest/api/latest", 0.7),
        ),
    ),
    "confluence": (
        ("confluence",),
        (("rest/api/user/current", 0.9), ("dashboard.action", 0.7), ("login.action", 0.6)),
    ),
    "gitlab": (
        ("gitlab",),
        (("-/health", 0.9), ("api/v4/projects", 0.9), ("users/sign_in", 0.8), ("admin", 0.7)),
    ),
    "grafana": (
        ("grafana",),
        (("api/health", 1.0), ("api/dashboards/home", 0.9), ("login", 0.7), ("api/admin/settings", 0.8)),
    ),
    "kibana": (
        ("kibana",),
        (("api/status", 1.0), ("app/kibana", 0.8), ("app/management", 0.7), ("api/saved_objects", 0.7)),
    ),
    "elasticsearch": (
        ("elasticsearch",),
        (("_cluster/health", 1.0), ("_cat/indices", 1.0), ("_nodes", 0.9), ("_search", 0.6)),
    ),
    "prometheus": (
        ("prometheus",),
        (("api/v1/targets", 1.0), ("api/v1/query", 0.9), ("graph", 0.7), ("-/healthy", 0.8)),
    ),
    "swagger": (
        ("swagger", "swagger-ui"),
        (
            ("swagger-ui.html", 1.0), ("swagger-ui", 1.0), ("v2/api-docs", 1.0),
            ("v3/api-docs", 1.0), ("swagger.json", 0.9), ("openapi.json", 0.9),
            ("api-docs", 0.8),
        ),
    ),
    "graphql": (
        ("graphql",),
        (("graphql", 1.0), ("graphiql", 0.9), ("api/graphql", 0.9), ("gql", 0.8)),
    ),
    "firebase": (
        ("firebase",),
        ((".well-known/assetlinks.json", 0.6), ("__/firebase/init.json", 0.8)),
    ),
    "supabase": (
        ("supabase",),
        (("rest/v1", 0.9), ("auth/v1", 0.9), ("storage/v1", 0.8)),
    ),
    "keycloak": (
        ("keycloak",),
        (
            ("realms/master", 0.9), ("realms/master/.well-known/openid-configuration", 1.0),
            ("admin/master/console", 0.8), ("auth/realms", 0.7),
        ),
    ),
    "plesk": (
        ("plesk",),
        (("login_up.php", 0.8), ("admin", 0.6), ("smb/app", 0.5), ("modules/notifier", 0.4)),
    ),
    "cpanel": (
        ("cpanel", "whm"),
        (("cpanel", 0.9), ("whm", 0.8), ("webmail", 0.7)),
    ),
    "phpmyadmin": (
        ("phpmyadmin",),
        (("phpmyadmin", 1.0), ("phpMyAdmin", 0.9), ("sql.php", 0.6)),
    ),
    "sharepoint": (
        ("sharepoint",),
        (("_layouts/15/start.aspx", 0.9), ("_api/web", 0.8), ("_vti_bin", 0.7)),
    ),
    "typo3": (
        ("typo3",),
        (("typo3", 0.9), ("typo3/install.php", 0.8), ("fileadmin", 0.5)),
    ),
    "strapi": (
        ("strapi",),
        (("admin", 0.9), ("api", 0.7), ("uploads", 0.6), ("graphql", 0.7)),
    ),
    "directus": (
        ("directus",),
        (("admin", 0.8), ("items", 0.7), ("auth/login", 0.8), ("server/health", 0.8)),
    ),
    "ghost": (
        ("ghost",),
        (("ghost", 0.9), ("ghost/api/content", 0.8), ("members/api", 0.7)),
    ),
    "moodle": (
        ("moodle",),
        (("login/index.php", 0.8), ("admin", 0.7), ("webservice/rest/server.php", 0.7)),
    ),
    "nextcloud": (
        ("nextcloud", "owncloud"),
        (("status.php", 0.9), ("ocs/v2.php/cloud/capabilities", 0.9), ("remote.php/dav", 0.7)),
    ),
}

# Body/header signatures used when the technology list is thin.
BODY_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("wordpress", r"wp-content|wp-includes|/wp-json/|generator[^>]{0,80}wordpress"),
    ("drupal", r"Drupal\.settings|drupalSettings|/sites/default/files/"),
    ("joomla", r"/media/system/js/|option=com_"),
    ("laravel", r"laravel_session|XSRF-TOKEN"),
    ("django", r"csrfmiddlewaretoken|django_language"),
    ("rails", r"csrf-token\" content=|_rails"),
    ("spring", r"Whitelabel Error Page|/actuator"),
    ("nextjs", r"__NEXT_DATA__|/_next/static/"),
    ("nuxt", r"__NUXT__|/_nuxt/"),
    ("angular", r"ng-version=|ng-app"),
    ("react", r"data-reactroot|__REACT_DEVTOOLS"),
    ("vue", r"data-v-[0-9a-f]{6,}|vue\.js"),
    ("aspnet", r"__VIEWSTATE|ASP\.NET_SessionId|X-AspNet-Version"),
    ("tomcat", r"Apache Tomcat|JSESSIONID"),
    ("jenkins", r"Jenkins-Crumb|X-Jenkins"),
    ("jira", r"ajs-version-number|com\.atlassian\.jira"),
    ("grafana", r"grafana-app|Grafana"),
    ("kibana", r"kbn-injected-metadata|kibana"),
    ("gitlab", r"gon\.gitlab_url|GitLab"),
    ("swagger", r"swagger-ui|Swagger UI"),
    ("graphql", r"GraphiQL|graphql"),
    ("phpmyadmin", r"phpMyAdmin"),
    ("plesk", r"Plesk|login_up\.php"),
)


@dataclass
class TechIntel:
    candidates: list[Candidate] = field(default_factory=list)
    detected: set[str] = field(default_factory=set)
    evidence: dict[str, str] = field(default_factory=dict)


def detect_from_tokens(tokens: set[str]) -> dict[str, str]:
    """Map free-form technology tokens to canonical names + the matched token."""
    found: dict[str, str] = {}
    lowered = {str(token).strip().lower() for token in tokens if token}
    for canonical, (aliases, _paths) in TECH_PATHS.items():
        for alias in aliases:
            if any(alias in token for token in lowered):
                found.setdefault(canonical, alias)
                break
    return found


def detect_from_text(text: str) -> dict[str, str]:
    """Detect technologies from response bodies/headers."""
    found: dict[str, str] = {}
    if not text:
        return found
    sample = text[:400_000]
    for canonical, pattern in BODY_SIGNATURES:
        match = re.search(pattern, sample, re.IGNORECASE)
        if match:
            found.setdefault(canonical, match.group(0)[:60])
    return found


def candidates_from_tech(detected: dict[str, str]) -> TechIntel:
    """Emit only the default paths of technologies that were detected."""
    intel = TechIntel()
    for canonical, evidence in detected.items():
        intel.detected.add(canonical)
        intel.evidence[canonical] = evidence
        _aliases, paths = TECH_PATHS.get(canonical, ((), ()))
        for path, weight in paths:
            if not is_useful_path(path, allow_dynamic=True):
                continue
            candidate = Candidate(
                path=path.lstrip("/"),
                kind="tech",
                sources={f"tech:{canonical}"},
                evidence={f"{canonical} fingerprint: {evidence}"},
            )
            candidate.score = float(weight)
            intel.candidates.append(candidate)
    return intel
