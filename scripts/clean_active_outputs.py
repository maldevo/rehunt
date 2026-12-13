#!/usr/bin/env python3
"""
Clean already-saved recon text outputs.

Three problems are fixed in place:

1. URL-list files (active crawling, history, urls.txt, …) may contain crawler
   decorations such as ``[href] - https://…`` or ``[form] - …``.  They are
   rewritten as pure, sorted, deduplicated URLs.

2. Semantic text files (priority, cloud, secrets, takeover, clusters) used a
   ``[LABEL] payload`` prefix.  The bracket prefix is converted to
   ``LABEL :: payload``.

3. ANSI colour codes are removed from every text file.  Trailing decorations
   such as ``https://host/ [rendered]`` are stripped, legacy ASN country codes
   ``Org [CH] ->`` become ``Org · CH ->``, and raw dnsx lines become plain
   ``host TYPE value`` (``[CNAME]``/``[target]`` brackets removed).

Usage::

    python3 scripts/clean_active_outputs.py                # ./targets
    python3 scripts/clean_active_outputs.py /root/rehunt/targets
    python3 scripts/clean_active_outputs.py --dry-run
    python3 scripts/clean_active_outputs.py --store        # also assets.json
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.textfmt import normalize_dns_line, strip_ansi  # noqa: E402
from core.urlfmt import clean_urls, extract_url  # noqa: E402

# Files whose entire content is a URL list.
URL_FILE_NAMES = {
    "urls.txt",
    "gospider.txt",
    "hakrawler.txt",
    "katana.txt",
    "robots.txt",
    "sitemap.txt",
    "playwright.txt",
    "gau.txt",
    "waybackurls.txt",
    "waymore.txt",
    "alienvault.txt",
    "commoncrawl.txt",
    "github.txt",
}

# Files that used a ``[LABEL] payload`` semantic prefix.
SEMANTIC_FILES = {
    "priority.txt",
    "cloud.txt",
    "secrets.txt",
    "takeover.txt",
    "clusters.txt",
}

_BRACKET_PREFIX = re.compile(r"^\s*\[([^\]\r\n]{1,64})\]\s*(.*)$")
# Only these decorations are removed; data such as ``[A]``/``[CNAME]`` stays.
_TRAILING_MARKER = re.compile(
    r"\s+\[(?:rendered|fetched|href|form|js|url|script|link)\]$",
    re.IGNORECASE,
)
# ASN country codes used to be printed as ``Org [CH] -> ip``.
_COUNTRY_MID = re.compile(r"\s\[([A-Z]{2})\]\s")


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(strip_ansi(text), encoding="utf-8")
    tmp.replace(path)


def clean_url_file(path: Path, dry_run: bool) -> tuple[int, int]:
    """Rewrite a URL-list file. Returns (before, after) line counts."""
    raw = strip_ansi(path.read_text(encoding="utf-8", errors="ignore")).splitlines()
    before = sum(1 for line in raw if line.strip())
    urls = clean_urls(raw)
    if not urls:
        return before, before
    if before != len(urls) or any("[" in line for line in raw):
        if not dry_run:
            _atomic_write(path, "\n".join(urls) + "\n")
    return before, len(urls)


def clean_marker_file(path: Path, dry_run: bool) -> int:
    """Remove known decorations and split legacy semantic prefixes."""
    raw = strip_ansi(path.read_text(encoding="utf-8", errors="ignore")).splitlines()
    changed = 0
    out: list[str] = []
    seen: set[str] = set()
    is_browser = path.name == "browser.txt"
    for line in raw:
        if path.name in SEMANTIC_FILES:
            match = _BRACKET_PREFIX.match(line)
            if match:
                label, payload = match.group(1).strip(), match.group(2).strip()
                line = f"{label} :: {payload}" if payload else label
                changed += 1
        stripped = _TRAILING_MARKER.sub("", line)
        if stripped != line:
            line = stripped
            changed += 1
        if is_browser and line in seen and line:
            # ``url`` and ``url [rendered]`` become the same line.
            changed += 1
            continue
        seen.add(line)
        out.append(line)
    if changed and not dry_run:
        _atomic_write(path, "\n".join(out) + ("\n" if out else ""))
    return changed


def clean_dns_file(path: Path, dry_run: bool) -> int:
    """Normalise dnsx lines to plain ``host TYPE value`` text."""
    raw = strip_ansi(path.read_text(encoding="utf-8", errors="ignore")).splitlines()
    out: list[str] = []
    changed = 0
    for line in raw:
        new = normalize_dns_line(line)
        if new != line:
            changed += 1
        if new:
            out.append(new)
    if changed and not dry_run:
        _atomic_write(path, "\n".join(out) + ("\n" if out else ""))
    return changed


def clean_asn_file(path: Path, dry_run: bool) -> int:
    """Replace legacy ``Org [CH] ->`` country markers with ``Org · CH ->``."""
    raw = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    out: list[str] = []
    changed = 0
    for line in raw:
        new = _COUNTRY_MID.sub(r" · \1 ", line)
        if new != line:
            changed += 1
        out.append(new)
    if changed and not dry_run:
        _atomic_write(path, "\n".join(out) + ("\n" if out else ""))
    return changed


def clean_hunt_text(path: Path, dry_run: bool) -> int:
    """Sanitise the URL field of ``category :: url :: param :: …`` lines."""
    raw = strip_ansi(path.read_text(encoding="utf-8", errors="ignore")).splitlines()
    out: list[str] = []
    seen: set[str] = set()
    changed = 0
    for line in raw:
        head, sep, rest = line.partition(" :: ")
        if sep:
            url_part, sep2, tail = rest.partition(" :: ")
            clean = extract_url(url_part)
            if not clean:
                changed += 1
                continue
            if clean != url_part:
                changed += 1
            line = f"{head} :: {clean}{sep2}{tail}"
        elif "|" in line:
            parts = line.split("|")
            if len(parts) >= 3:
                clean = extract_url(parts[1])
                if not clean:
                    changed += 1
                    continue
                if clean != parts[1]:
                    parts[1] = clean
                    changed += 1
                line = "|".join(parts)
        if line in seen:
            changed += 1
            continue
        seen.add(line)
        out.append(line)
    if changed and not dry_run:
        _atomic_write(path, "\n".join(out) + ("\n" if out else ""))
    return changed


def clean_hunt_json(path: Path, dry_run: bool) -> int:
    """Drop/repair finding records whose URL field is not a pure URL."""
    import json

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if not isinstance(payload, list):
        return 0

    out: list[dict] = []
    seen: set[tuple] = set()
    changed = 0
    for record in payload:
        if not isinstance(record, dict):
            changed += 1
            continue
        url = record.get("url")
        if url:
            clean = extract_url(url)
            if not clean:
                changed += 1
                continue
            if clean != url:
                record = dict(record, url=clean)
                changed += 1
        key = (
            str(record.get("category") or ""),
            str(record.get("url") or ""),
            str(record.get("param") or ""),
        )
        if key in seen:
            changed += 1
            continue
        seen.add(key)
        out.append(record)
    if changed and not dry_run:
        _atomic_write(path, json.dumps(out, indent=2) + "\n")
    return changed


URL_COLLECTIONS = ("urls", "js_files", "endpoints", "screenshots")


def _merge_stores(old: dict, new: dict) -> dict:
    merged = dict(old)
    for field in ("sources", "tags"):
        values = list(old.get(field) or []) + list(new.get(field) or [])
        if values:
            merged[field] = sorted(set(str(v) for v in values))
    for field, pick in (("first_seen", min), ("last_seen", max)):
        values = [v for v in (old.get(field), new.get(field)) if v]
        if values:
            merged[field] = pick(values)
    return merged


def clean_asset_store(path: Path, dry_run: bool) -> int:
    """Rewrite marker-bearing keys in a target's ``assets.json`` store."""
    import json

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    if not isinstance(data, dict):
        return 0

    changed = 0
    for collection in URL_COLLECTIONS:
        records = data.get(collection)
        if not isinstance(records, dict):
            continue
        cleaned: dict = {}
        for key, record in records.items():
            url = extract_url(key)
            if not url:
                changed += 1
                continue
            if url != key:
                changed += 1
            if url in cleaned and isinstance(cleaned[url], dict) and isinstance(record, dict):
                cleaned[url] = _merge_stores(cleaned[url], record)
                changed += 1
                continue
            cleaned[url] = record
        data[collection] = cleaned

    for col_name in ("hunt_vulns", "potential_vulns"):
        findings = data.get(col_name)
        if isinstance(findings, dict):
            cleaned_findings: dict = {}
            for key, record in findings.items():
                category, _, rest = str(key).partition("|")
                url_part, _, param = rest.rpartition("|")
                url = extract_url(url_part)
                if not url:
                    changed += 1
                    continue
                new_key = f"{category}|{url}|{param}"
                if new_key != key:
                    changed += 1
                    if isinstance(record, dict):
                        record = dict(record, url=url)
                if new_key not in cleaned_findings:
                    cleaned_findings[new_key] = record
            data[col_name] = cleaned_findings

    if changed and not dry_run:
        _atomic_write(path, json.dumps(data, indent=2) + "\n")
    return changed


def iter_text_files(root: Path):
    for path in root.rglob("*.txt"):
        if not path.is_file():
            continue
        # Never touch tool caches/binaries named *.txt in odd locations.
        if any(part in {"files", "screenshots", "__pycache__"} for part in path.parts):
            continue
        yield path


def main() -> int:
    parser = argparse.ArgumentParser(description="Remove crawler markers from saved outputs")
    parser.add_argument("root", nargs="?", default=str(ROOT / "targets"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--store",
        action="store_true",
        help="Also clean marker-bearing keys in targets/*/store/assets.json",
    )
    args = parser.parse_args()

    root = Path(args.root).expanduser().resolve()
    if not root.is_dir():
        print(f"[-] Not a directory: {root}", file=sys.stderr)
        return 2

    url_files = 0
    bracket_files = 0
    bracket_lines = 0

    for path in iter_text_files(root):
        if path.name in URL_FILE_NAMES:
            before, after = clean_url_file(path, args.dry_run)
            if before != after:
                url_files += 1
                print(f"[url ] {path.relative_to(root)}: {before} -> {after} line(s)")
            continue

        if path.name == "asn.txt":
            changed = clean_asn_file(path, args.dry_run)
            if changed:
                bracket_files += 1
                bracket_lines += changed
                print(f"[asn ] {path.relative_to(root)}: {changed} line(s)")
            continue

        if path.name == "dnsx.txt" or path.name.endswith(".cname.txt"):
            changed = clean_dns_file(path, args.dry_run)
            if changed:
                bracket_files += 1
                bracket_lines += changed
                print(f"[dns ] {path.relative_to(root)}: {changed} line(s)")
            continue

        if (path.name.startswith("hunt") or path.name.startswith("potential")) and path.suffix == ".txt":
            changed = clean_hunt_text(path, args.dry_run)
            if changed:
                bracket_files += 1
                bracket_lines += changed
                print(f"[hunt] {path.relative_to(root)}: {changed} line(s)")
            continue

        changed = clean_marker_file(path, args.dry_run)
        if changed:
            bracket_files += 1
            bracket_lines += changed
            print(f"[mark] {path.relative_to(root)}: {changed} line(s)")

    json_files = 0
    for pattern in ("hunt*.json", "potential*.json"):
        for path in root.rglob(pattern):
            if not path.is_file():
                continue
            changed = clean_hunt_json(path, args.dry_run)
            if changed:
                json_files += 1
                print(f"[json] {path.relative_to(root)}: {changed} record(s)")

    store_files = 0
    if args.store:
        for path in root.rglob("store/assets.json"):
            if not path.is_file():
                continue
            changed = clean_asset_store(path, args.dry_run)
            if changed:
                store_files += 1
                print(f"[store] {path.relative_to(root)}: {changed} key(s)")

    verb = "would clean" if args.dry_run else "cleaned"
    print(
        f"[+] {verb} {url_files} URL file(s), {bracket_files} marker file(s) "
        f"({bracket_lines} line(s)), {json_files} JSON file(s) and "
        f"{store_files} store file(s) under {root}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
