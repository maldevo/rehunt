import logging
import os
import shutil
import sys
from pathlib import Path

# Anchor project root dynamically based on this file's location
_FILE_ROOT = Path(__file__).resolve().parent.parent
_INSTALLED_PACKAGE = (
    "site-packages" in _FILE_ROOT.parts
    or "dist-packages" in _FILE_ROOT.parts
)
PROJECT_ROOT = _FILE_ROOT
_STATE_ROOT = (
    Path(os.environ.get("XDG_DATA_HOME") or "~/.local/share").expanduser() / "rehunt"
    if _INSTALLED_PACKAGE
    else PROJECT_ROOT
)

# Ensure project root is in sys.path for clean importing across all modules
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# ──────────────────────────────────────────────────────────────────────────────
# .env loading
# ──────────────────────────────────────────────────────────────────────────────
def parse_env_file(path: Path | str) -> dict[str, str]:
    """
    Parse a simple ``KEY=VALUE`` file.  Comments, blank lines and an optional
    ``export`` prefix are supported; quoted values are unquoted.
    Empty values are ignored (they mean "unset").
    """
    values: dict[str, str] = {}
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8-sig", errors="ignore")
    except OSError:
        return values

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key or not value:
            continue
        if value[0] in {"'", '"'}:
            quote = value[0]
            end = value.find(quote, 1)
            value = value[1:end] if end != -1 else value[1:]
        else:
            # Remove a trailing comment only when it is clearly separated.
            if " #" in value:
                value = value.split(" #", 1)[0].rstrip()
        if value:
            values[key] = value
    return values


def load_env_file(path: Path | str | None = None) -> Path | None:
    """
    Load the project ``.env`` into ``os.environ`` without overriding variables
    that are already exported in the shell.

    Order:
      1. explicit *path*
      2. $REHUNT_ENV_FILE
      3. <project>/.env
      4. ~/.config/rehunt/.env
      5. ~/.config/huntergpt/.env   (legacy)
    """
    if path is not None:
        candidates = [Path(path).expanduser()]
    else:
        explicit = (os.environ.get("REHUNT_ENV_FILE") or "").strip()
        if explicit:
            candidates = [Path(explicit).expanduser()]
        else:
            candidates = [
                *([] if _INSTALLED_PACKAGE else [PROJECT_ROOT / ".env"]),
                Path.cwd() / ".env",
                Path.home() / ".config" / "rehunt" / ".env",
                Path.home() / ".config" / "huntergpt" / ".env",
            ]

    for candidate in candidates:
        if not candidate.is_file():
            continue
        for key, value in parse_env_file(candidate).items():
            os.environ.setdefault(key, value)
        return candidate
    return None


ENV_FILE_LOADED = load_env_file()

# Per-target workspace. ``CACHE_DIR`` remains a compatibility alias used by
# the rest of the codebase; new paths use ``targets/<scope>/``.
TARGETS_DIR = _STATE_ROOT / "targets"
CACHE_DIR = TARGETS_DIR
LEGACY_CACHE_DIR = _STATE_ROOT / "cache"
MEMORY_DIR = _STATE_ROOT / "memory"
# Scope configuration (scope.yaml, apis.conf, vulns.conf) lives beside the
# collected artifacts so the agent can read both with the same path.
LEGACY_SCOPES_DIR = _STATE_ROOT / "scopes"
SCOPES_DIR = TARGETS_DIR
LOGS_DIR = _STATE_ROOT / "logs"

def _migrate_legacy_cache() -> None:
    """
    Move an existing ``cache/<scope>`` workspace to ``targets/<scope>``.

    The two roots are on the same filesystem, so this is a rename rather than a
    copy. If both roots already contain a scope, the legacy copy is left in
    place rather than merged destructively.
    """
    if not LEGACY_CACHE_DIR.is_dir():
        return
    if not TARGETS_DIR.exists():
        try:
            os.replace(LEGACY_CACHE_DIR, TARGETS_DIR)
            return
        except OSError:
            pass
    try:
        for child in list(LEGACY_CACHE_DIR.iterdir()):
            destination = TARGETS_DIR / child.name
            if not destination.exists():
                try:
                    os.replace(child, destination)
                except OSError:
                    pass
        try:
            LEGACY_CACHE_DIR.rmdir()
        except OSError:
            pass
    except OSError:
        pass


def _migrate_legacy_scopes() -> None:
    """Move old scopes/<scope>/ config files into targets/<scope>/."""
    legacy = LEGACY_SCOPES_DIR
    if not legacy.is_dir():
        return
    try:
        for scope_dir in legacy.iterdir():
            if not scope_dir.is_dir():
                continue
            destination = TARGETS_DIR / scope_dir.name
            destination.mkdir(parents=True, exist_ok=True)
            for item in scope_dir.iterdir():
                target = destination / item.name
                if target.exists():
                    continue
                try:
                    os.replace(item, target)
                except OSError:
                    pass
            try:
                scope_dir.rmdir()
            except OSError:
                pass
        legacy.rmdir()
    except OSError:
        pass


if not _INSTALLED_PACKAGE:
    _migrate_legacy_cache()
    _migrate_legacy_scopes()

    # Ensure core directories exist in repo checkouts
    for _dir in [TARGETS_DIR, MEMORY_DIR, LOGS_DIR]:
        _dir.mkdir(parents=True, exist_ok=True)

# Standard Cache Schema Subdirectories
CACHE_SCHEMA_DIRS = [
    "assets",
    "dns",
    "ports",
    "live",
    "history",
    "passive",
    "active",
    "browser",
    "javascript",
    "api",
    "screenshots",
    "priority",
    "wordlists",
    "hunt",
    "takeover",
    "asn",
    "origin",
    "cloud",
    "tech",
    "clusters",
]

def env_get(name: str, default: str | None = None) -> str | None:
    """
    Read ``REHUNT_<name>``, falling back to the legacy ``HUNTERGPT_<name>``.

    Values from the environment win over defaults.  The legacy prefix keeps
    existing shells, CI jobs and scopes working after the rename.
    """
    value = os.environ.get(f"REHUNT_{name}")
    if value is not None:
        return value
    return os.environ.get(f"HUNTERGPT_{name}", default)


# Runtime limits (overridable by environment; profiles can override per run)
TOOL_WORKERS = int(env_get("WORKERS", "4"))
BROWSER_HOST_LIMIT = int(env_get("BROWSER_HOSTS", "100"))
SCREENSHOT_LIMIT = int(env_get("SCREENSHOTS", "200"))
# Content discovery uses targets/<scope>/wordlists/target.txt, built from the
# target's own HTML/JS/robots/sitemap.  No generic dictionary is used.
DEFAULT_TOOL_TIMEOUT = int(env_get("TOOL_TIMEOUT", "1800"))
# Directories never included in scope/target discovery
IGNORED_SCOPE_DIRS = {"store", "logs", "__pycache__"}


def clean_scope(raw_scope: str) -> str:
    """
    Sanity check and clean scope string so paths like 'scopes/domain.com/',
    'targets/domain.com/' or '/path/targets/domain.com' resolve to 'domain.com'.
    """
    s = str(raw_scope).strip().rstrip("/")
    for prefix in ("scopes/", "targets/"):
        if s.startswith(prefix):
            s = s[len(prefix):]
            break
        if f"/{prefix}" in s:
            s = s.split(f"/{prefix}")[-1]
            break
    return Path(s).name


def get_scope_cache_dir(scope: str, subdir: str | None = None) -> Path:
    """
    Returns the authoritative cache directory for a given scope and optional schema subdir.
    """
    clean = clean_scope(scope)
    base = CACHE_DIR / clean
    if subdir:
        if subdir not in CACHE_SCHEMA_DIRS:
            raise ValueError(f"Invalid cache subdirectory '{subdir}'. Must be one of: {CACHE_SCHEMA_DIRS}")
        target = base / subdir
    else:
        target = base
    target.mkdir(parents=True, exist_ok=True)
    return target

def get_binary_path(*candidates: str) -> str | None:
    """
    Checks candidates in order and returns the first executable binary found in PATH.
    """
    for candidate in candidates:
        path = shutil.which(candidate)
        if path:
            return candidate
    return candidates[0] if candidates else None


def resolve_httpx_binary() -> str:
    """Resolve the newest ProjectDiscovery ``httpx`` binary (skipping Python's httpx CLI)."""
    import re
    import subprocess

    seen: set[str] = set()
    candidates: list[str] = []
    search_dirs = os.get_exec_path()
    for name in ("httpx", "httpx-toolkit"):
        which_path = shutil.which(name)
        if which_path:
            real = os.path.realpath(which_path)
            if real not in seen:
                seen.add(real)
                candidates.append(which_path)
        for directory in search_dirs:
            full = os.path.join(directory, name)
            if os.path.isfile(full) and os.access(full, os.X_OK):
                real = os.path.realpath(full)
                if real not in seen:
                    seen.add(real)
                    candidates.append(full)

    best_path = ""
    best_ver: tuple[int, ...] = ()
    for cand in candidates:
        try:
            proc = subprocess.run(
                [cand, "-version"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        except Exception:
            continue
        low = out.lower()
        if "projectdiscovery" not in low and "current version" not in low:
            continue
        match = re.search(r"current version:\s*v?(\d+(?:\.\d+)*)", low) or re.search(
            r"\bv(\d+\.\d+\.\d+)\b", low
        )
        ver = tuple(int(p) for p in match.group(1).split(".")) if match else (0,)
        if not best_path or ver > best_ver:
            best_path = cand
            best_ver = ver

    if best_path:
        return best_path
    return get_binary_path("httpx", "httpx-toolkit") or "httpx"

def setup_logger(name: str = "Rehunt", level: int = logging.INFO) -> logging.Logger:
    """
    Configures and returns a centralized logger with console and file handlers.
    """
    logger = logging.getLogger(name)
    if not logger.handlers:
        logger.setLevel(level)
        formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] [%(name)s] %(message)s", datefmt="%H:%M:%S")
        
        # File Handler
        log_file = LOGS_DIR / "rehunt.log"
        try:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(log_file, encoding="utf-8")
            file_handler.setFormatter(formatter)
            logger.addHandler(file_handler)
        except OSError:
            pass
        
        # Console Handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_formatter = logging.Formatter("%(message)s")
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)
        
    return logger

logger = setup_logger()
