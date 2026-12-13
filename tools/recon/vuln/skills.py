"""
tools/recon/vuln/skills.py
──────────────────────────
Selective loader for the per-category vulnerability methodology files in
``tools/recon/vuln/skill_data/``.

Only the documents relevant to one category and one phase are loaded, so the
analyzer never receives unnecessary methodology text.  Files are cached by
content hash, and the hash is part of cache keys and finding provenance.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from pathlib import Path

from config.config import PROJECT_ROOT, logger

_BUNDLED_SKILLS_DIR = Path(__file__).resolve().parent / "skill_data"
SKILLS_DIR = (
    _BUNDLED_SKILLS_DIR
    if _BUNDLED_SKILLS_DIR.is_dir()
    else PROJECT_ROOT / "skills"
)

CATEGORIES = ("open_redirect", "ssrf", "xss")

CATEGORY_PATHS = {
    "open_redirect": "web-vulnerabilities/open-redirect",
    "ssrf": "web-vulnerabilities/ssrf",
    "xss": "web-vulnerabilities/xss",
}

#: Documents loaded for each phase. Missing files are skipped.
PHASE_FILES: dict[str, tuple[str, ...]] = {
    "analysis": (
        "SKILL.md",
        "detection.md",
        "contexts.md",
        "false_positives.md",
        "common/confidence.md",
        "common/evidence.md",
    ),
    "validation": (
        "SKILL.md",
        "validation.md",
        "false_positives.md",
        "common/evidence.md",
        "common/confidence.md",
    ),
}


def _files_for(category: str, phase: str) -> list[Path]:
    if category not in CATEGORIES:
        raise ValueError(f"unknown vulnerability category: {category}")
    names = PHASE_FILES.get(phase, PHASE_FILES["analysis"])
    paths: list[Path] = []
    bases = (SKILLS_DIR / CATEGORY_PATHS.get(category, category),
             SKILLS_DIR / category)
    for name in names:
        if name.startswith("common/"):
            path = SKILLS_DIR / name
            if path.is_file():
                paths.append(path)
            continue
        for base in bases:
            candidate = base / name
            if candidate.is_file():
                paths.append(candidate)
                break
    return paths


@lru_cache(maxsize=64)
def _read_cached(path_str: str, mtime: int, size: int) -> str:
    try:
        return Path(path_str).read_text(encoding="utf-8", errors="ignore").strip()
    except OSError:
        return ""


def load_skill(category: str, phase: str = "analysis", max_chars: int | None = None) -> str:
    """Return the concatenated skill text for one category/phase."""
    parts: list[str] = []
    for path in _files_for(category, phase):
        try:
            stat = path.stat()
        except OSError:
            continue
        text = _read_cached(str(path), int(stat.st_mtime), stat.st_size)
        if text:
            parts.append(text)
    combined = "\n\n---\n\n".join(parts)
    if max_chars and len(combined) > max_chars:
        combined = combined[:max_chars].rsplit("\n", 1)[0]
        logger.debug(
            f"[-] Skill {category}/{phase} truncated to {max_chars} characters"
        )
    return combined


def skill_version(category: str) -> str:
    """Short content hash used in cache keys and finding provenance."""
    digest = hashlib.sha256()
    for path in _files_for(category, "analysis") + _files_for(category, "validation"):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        digest.update(path.name.encode())
        digest.update(data)
    return digest.hexdigest()[:12]


def available() -> dict[str, bool]:
    """Which skills are installed (used by doctor/CLI diagnostics)."""
    return {
        category: ((SKILLS_DIR / CATEGORY_PATHS[category] / "SKILL.md").is_file()
                   or (SKILLS_DIR / category / "SKILL.md").is_file())
        for category in CATEGORIES
    }
