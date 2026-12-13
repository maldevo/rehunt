"""core/profile.py — runtime profiles for recon (fast / standard / deep / stealth)."""

from __future__ import annotations

from config.config import env_get

PROFILES: dict[str, dict] = {
    "fast": {
        "workers": 8,
        "rate": 25.0,
        "browser_host_limit": 25,
        "screenshot_limit": 50,
        "wordlist_limit": 500,
        "wordlist_intel_limit": 5000,
        "wordlist_request_budget": 400,
        "wordlist_fetch": 25,
        "wordlist_js_fetch": 25,
        "wordlist_timeout": 10,
        "hunt_targets": 40,
        "hunt_timeout": 20,
        "hunt_browser_targets": 10,
        "hunt_browser_timeout": 12,
        "takeover_hosts": 25,
        "cloud_limit": 250,
        "cluster_limit": 100,
        "run_browser": False,
        "run_js_download": True,
        "run_js_analysis": True,
        "run_secret_scan": True,
        "run_wordlist": True,
        "run_hunt": True,
        "hunt_probe": True,
        "run_takeover": True,
        "run_asn": True,
        "run_cloud": True,
        "run_tech": True,
        "run_clustering": False,
        "run_origin": True,
        "origin_limit": 300,
        "origin_hostnames": 100,
        "origin_cache_ttl": 3600,
        "tool_timeout": 600,
    },
    "standard": {
        "workers": 4,
        "rate": 10.0,
        "browser_host_limit": 100,
        "screenshot_limit": 200,
        "wordlist_limit": 1000,
        "wordlist_intel_limit": 25000,
        "wordlist_request_budget": 900,
        "wordlist_fetch": 50,
        "wordlist_js_fetch": 60,
        "wordlist_timeout": 15,
        "hunt_targets": 80,
        "hunt_timeout": 20,
        "hunt_browser_targets": 25,
        "hunt_browser_timeout": 15,
        "takeover_hosts": 100,
        "cloud_limit": 500,
        "cluster_limit": 300,
        "run_browser": True,
        "run_js_download": True,
        "run_js_analysis": True,
        "run_secret_scan": True,
        "run_wordlist": True,
        "run_hunt": True,
        "hunt_probe": True,
        "run_takeover": True,
        "run_asn": True,
        "run_cloud": True,
        "run_tech": True,
        "run_clustering": True,
        "run_origin": True,
        "origin_limit": 500,
        "origin_hostnames": 200,
        "origin_cache_ttl": 3600,
        "tool_timeout": 1800,
    },
    "deep": {
        "workers": 8,
        "rate": 25.0,
        "browser_host_limit": 500,
        "screenshot_limit": 1000,
        "wordlist_limit": 2000,
        "wordlist_intel_limit": 50000,
        "wordlist_request_budget": 2000,
        "wordlist_fetch": 150,
        "wordlist_js_fetch": 150,
        "wordlist_timeout": 20,
        "hunt_targets": 200,
        "hunt_timeout": 30,
        "hunt_browser_targets": 60,
        "hunt_browser_timeout": 20,
        "takeover_hosts": 500,
        "cloud_limit": 1500,
        "cluster_limit": 1000,
        "run_browser": True,
        "run_js_download": True,
        "run_js_analysis": True,
        "run_secret_scan": True,
        "run_wordlist": True,
        "run_hunt": True,
        "hunt_probe": True,
        "run_takeover": True,
        "run_asn": True,
        "run_cloud": True,
        "run_tech": True,
        "run_clustering": True,
        "run_origin": True,
        "origin_limit": 1000,
        "origin_hostnames": 400,
        "origin_cache_ttl": 3600,
        "tool_timeout": 3600,
    },
    "stealth": {
        "workers": 1,
        "rate": 2.0,
        "browser_host_limit": 20,
        "screenshot_limit": 50,
        "wordlist_limit": 200,
        "wordlist_intel_limit": 500,
        "wordlist_request_budget": 60,
        "wordlist_fetch": 8,
        "wordlist_js_fetch": 8,
        "wordlist_timeout": 15,
        "hunt_targets": 0,
        "hunt_timeout": 10,
        "hunt_browser_targets": 0,
        "hunt_browser_timeout": 10,
        "takeover_hosts": 20,
        "cloud_limit": 20,
        "cluster_limit": 50,
        "run_browser": False,
        "run_js_download": False,
        "run_js_analysis": False,
        "run_secret_scan": False,
        "run_wordlist": False,
        "run_hunt": False,
        "hunt_probe": False,
        "run_takeover": True,
        "run_asn": True,
        "run_cloud": False,
        "run_tech": True,
        "run_clustering": False,
        "run_origin": True,
        "origin_limit": 100,
        "origin_hostnames": 50,
        "origin_cache_ttl": 7200,
        "tool_timeout": 900,
    },
}

DEFAULT_PROFILE = "standard"

_INT_KEYS = {
    "workers",
    "browser_host_limit",
    "screenshot_limit",
    "wordlist_limit",
    "wordlist_intel_limit",
    "wordlist_request_budget",
    "wordlist_fetch",
    "wordlist_js_fetch",
    "wordlist_timeout",
    "hunt_targets",
    "hunt_timeout",
    "hunt_browser_targets",
    "hunt_browser_timeout",
    "takeover_hosts",
    "cloud_limit",
    "cluster_limit",
    "origin_limit",
    "origin_hostnames",
    "origin_cache_ttl",
    "tool_timeout",
}


_LEGACY_ENV_ALIASES = {
    "hunt_targets": "POTENTIAL_TARGETS",
    "hunt_timeout": "POTENTIAL_TIMEOUT",
    "hunt_browser_targets": "POTENTIAL_BROWSER_TARGETS",
    "hunt_browser_timeout": "POTENTIAL_BROWSER_TIMEOUT",
    "run_hunt": "RUN_POTENTIAL",
    "hunt_probe": "POTENTIAL_PROBE",
}


def get_profile(name: str | None = None) -> dict:
    """
    Return a profile dict.  ``REHUNT_<KEY>`` environment variables override
    individual values, which makes tuning possible without editing code.
    """
    key = (name or env_get("PROFILE") or DEFAULT_PROFILE).lower()
    if key not in PROFILES:
        key = DEFAULT_PROFILE

    profile = dict(PROFILES[key])
    profile["name"] = key

    for name_key, default in profile.items():
        if name_key == "name":
            continue
        env_name = name_key.upper()
        raw = env_get(env_name)
        if raw is None and name_key in _LEGACY_ENV_ALIASES:
            raw = env_get(_LEGACY_ENV_ALIASES[name_key])
        if raw is None:
            continue
        try:
            if isinstance(default, bool):
                profile[name_key] = raw.strip().lower() in {"1", "true", "yes", "on"}
            elif name_key in _INT_KEYS:
                profile[name_key] = int(raw)
            else:
                profile[name_key] = float(raw)
        except ValueError:
            pass

    return profile


def available_profiles() -> list[str]:
    return sorted(PROFILES)
