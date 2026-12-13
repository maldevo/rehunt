import hashlib
import json
import logging
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urljoin, urlparse, urlsplit
import requests

from tools.base import BaseTool, ToolResult
from tools.web.javascript.encoding import (
    DecodeError,
    available_codecs,
    decode_body,
    looks_like_binary,
    sniff_compression,
)
from config.config import get_scope_cache_dir, env_get, logger
from config.scope import is_in_scope
from core import http_client

#: References worth a second download pass (depth 1 only).
_SOURCEMAP_REF = re.compile(
    r"(?://[#@]\s*)?sourceMappingURL\s*=\s*([^\s*]+)", re.IGNORECASE
)
_DYNAMIC_IMPORT = re.compile(
    r"(?:\bimport\s*\(\s*|\brequire\s*\(\s*|"
    r"\bimportScripts\s*\(\s*|new\s+Worker\s*\(\s*)"
    r"[\"']([^\"'<>\r\n]{2,240})[\"']",
    re.IGNORECASE,
)


def _env_int(name: str, default: int) -> int:
    try:
        return int(env_get(name, str(default)) or default)
    except (TypeError, ValueError):
        return default



def _short_error(exc: Exception) -> str:
    return " ".join(str(exc).split())[:180]


class JavascriptDownloader(BaseTool):
    """
    Tool responsible for concurrently downloading, verifying, and caching discovered JavaScript files.
    """
    name = "js_downloader"

    DEFAULT_USER_AGENT = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36"
    )

    def run(
        self,
        scope: str,
        thread_count: int = 10,
        timeout: int = 15,
        retries: int = 2,
        force: bool = False,
    ) -> ToolResult:
        start_time = time.time()
        base_dir = get_scope_cache_dir(scope, "javascript")
        url_file = base_dir / "javascript.txt"
        files_dir = base_dir / "files"
        manifest_file = base_dir / "manifest.json"
        log_file = base_dir / "download.log"

        files_dir.mkdir(parents=True, exist_ok=True)

        # Setup file logger
        file_logger = logging.getLogger(f"js_downloader_{scope}")
        file_logger.setLevel(logging.INFO)
        if not file_logger.handlers:
            fh = logging.FileHandler(log_file, mode="a", encoding="utf-8")
            fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            file_logger.addHandler(fh)

        if not url_file.exists():
            msg = f"[-] No javascript.txt found for scope {scope} at {url_file}"
            logger.warning(msg)
            file_logger.warning(msg)
            return ToolResult(tool=self.name, success=False, command="download", runtime=0, stderr=msg)

        urls = [u.strip() for u in url_file.read_text(errors="ignore").splitlines() if u.strip()]
        if not urls:
            msg = f"[-] javascript.txt is empty for scope {scope}"
            logger.warning(msg)
            file_logger.warning(msg)
            return ToolResult(tool=self.name, success=True, command="download", runtime=0, data=[])

        # Load existing manifest for resuming and deduplication
        manifest: list[dict] = []
        seen_hashes = set()
        seen_urls = set()

        if manifest_file.exists():
            try:
                manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
                for entry in manifest:
                    seen_urls.add(entry.get("url"))
                    if entry.get("sha256"):
                        seen_hashes.add(entry["sha256"])
            except Exception as e:
                logger.warning(f"[-] Could not parse existing manifest.json: {e}")
                manifest = []

        file_logger.info(f"Starting download of {len(urls)} URLs with {thread_count} threads.")
        if force:
            file_logger.info("Force mode: ignoring manifest entries and re-downloading.")

        # Only advertise codings we can actually decode. A server answering with a
        # coding we cannot handle would otherwise hand us a compressed stream that
        # gets cached as an unreadable .js file.
        codecs = available_codecs()
        accepted = [name for name in ("gzip", "deflate", "br", "zstd") if codecs.get(name)]
        missing = [name for name, ok in codecs.items() if not ok]
        if missing:
            logger.warning(
                f"[-] Content codecs unavailable in this interpreter: {', '.join(missing)}. "
                f"Advertising: {', '.join(accepted) or 'identity'}"
            )

        headers = {
            "User-Agent": self.DEFAULT_USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": ", ".join(accepted) if accepted else "identity",
        }

        # A dead host usually serves many URLs. Remember it once and skip the
        # rest instead of retrying every path and flooding the log.
        failed_hosts: set[str] = set()
        host_lock = threading.Lock()

        # Failed downloads are evidence: a 404/403 JS asset is a potentially
        # deprecated or orphaned reference worth reporting.
        download_errors: list[dict] = []
        errors_lock = threading.Lock()

        def note_error(url: str, status, message: str) -> None:
            with errors_lock:
                download_errors.append({
                    "url": url,
                    "status": status,
                    "error": " ".join(str(message).split())[:180],
                })

        def download_url(url: str) -> dict | None:
            if not force and url in seen_urls:
                file_logger.info(f"Skipping already downloaded URL: {url}")
                return None

            parsed = urlparse(url)
            host = (parsed.netloc or "").lower()
            with host_lock:
                if host and host in failed_hosts:
                    file_logger.debug(f"Skipping {url}: host {host} already failed")
                    return None

            # Extract domain and sanitise for use in a filename
            domain = (parsed.netloc or "unknown").lstrip("www.").replace(":", "_")
            safe_domain = re.sub(r"[^\w.\-]", "_", domain)

            clean_name = Path(parsed.path).name
            if not clean_name or len(clean_name) > 100 or not re.search(r"\.(js|mjs|map)$", clean_name, re.I):
                url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
                clean_name = f"{url_hash}_{safe_domain}.js"
            else:
                url_hash = hashlib.md5(url.encode()).hexdigest()[:6]
                clean_name = f"{url_hash}_{safe_domain}_{clean_name}"

            dest_path = files_dir / clean_name
            rel_path = f"files/{clean_name}"

            for attempt in range(retries + 1):
                try:
                    from core import connectivity

                    request_headers = dict(headers)
                    try:
                        from config.network import NetworkConfig as _NC

                        request_headers.update(_NC.identity_headers(url, accept="script"))
                        request_headers["Accept-Encoding"] = headers["Accept-Encoding"]
                    except Exception:
                        pass

                    def request():
                        # TLS-impersonating client: browser JA3/JA4 + HTTP/2.
                        # libcurl decompresses the body, so Accept-Encoding is
                        # left to the impersonated profile.
                        return http_client.request(
                            url,
                            headers={
                                key: value
                                for key, value in request_headers.items()
                                if key.lower() != "accept-encoding"
                            },
                            timeout=timeout,
                            allow_redirects=True,
                        )

                    try:
                        resp = request()
                    except Exception as exc:
                        if connectivity.is_transient_error(exc) and connectivity.probe():
                            # The network is up but this host is not reachable.
                            # Do not retry it for every path in the inventory.
                            with host_lock:
                                first_failure = host not in failed_hosts
                                failed_hosts.add(host)
                            if first_failure:
                                file_logger.warning(
                                    f"Host unreachable: {host or url} ({_short_error(exc)})"
                                )
                                note_error(url, None, f"host unreachable: {_short_error(exc)}")
                            return None

                        # Network-level outage: wait for connectivity and try
                        # once more rather than failing the whole phase.
                        try:
                            resp = connectivity.retry_call(
                                request,
                                description="JavaScript download",
                                max_wait_seconds=connectivity.max_wait(),
                            )
                        except Exception as retry_exc:
                            with host_lock:
                                first_failure = host not in failed_hosts
                                failed_hosts.add(host)
                            if first_failure:
                                file_logger.warning(
                                    f"Host unreachable: {host or url} "
                                    f"({_short_error(retry_exc)})"
                                )
                                note_error(url, None, f"host unreachable: {_short_error(retry_exc)}")
                            return None

                    status_code = getattr(resp, "status_code", None)
                    if status_code is None:
                        status_code = int(getattr(resp, "status", 0) or 0)
                    response_headers = getattr(resp, "headers", {}) or {}
                    content = getattr(resp, "content", None)
                    if content is None:
                        content = getattr(resp, "body", b"") or b""
                    content = bytes(content)

                    if status_code != 200:
                        file_logger.warning(f"Failed {url} -> HTTP {status_code}")
                        # 4xx answers are final except for the explicit
                        # retryable ones; retrying a deleted hashed bundle or a
                        # dead WordPress path three times only wastes the run.
                        retryable = status_code in (408, 425, 429) or status_code >= 500
                        if attempt == retries or not retryable:
                            note_error(url, status_code, f"HTTP {status_code}")
                            return None
                        time.sleep(1)
                        continue

                    content_encoding = response_headers.get("Content-Encoding")
                    raw_size = len(content)

                    # requests only unwraps a coding when urllib3 has that codec
                    # available, so decode explicitly rather than trusting that the
                    # body came back readable. A compressed stream cached as .js is
                    # indistinguishable from a broken binary file downstream.
                    if looks_like_binary(content):
                        try:
                            content, decoding = decode_body(content, content_encoding)
                        except DecodeError as e:
                            file_logger.warning(
                                f"Skipped undecodable body from {url} -> {e} "
                                f"(Content-Encoding={content_encoding!r}, {raw_size} bytes)"
                            )
                            return None
                    else:
                        decoding = "already-decoded" if content_encoding else "identity"

                    # Byte statistics alone must not reject a body: emscripten
                    # bundles such as opencv.js legitimately carry raw bytes. A
                    # compression magic number surviving decode is real evidence.
                    leftover = sniff_compression(content)
                    if leftover is not None and looks_like_binary(content):
                        file_logger.warning(
                            f"Skipped still-compressed response from {url} "
                            f"(looks like {leftover}, Content-Encoding={content_encoding!r}, "
                            f"{raw_size} bytes, decoded as {decoding})"
                        )
                        return None

                    content_type = response_headers.get("Content-Type", "").lower()

                    # Ignore non-JS HTML/XML responses
                    text_start = content[:200].strip().lower()
                    if text_start.startswith(b"<!doctype html") or text_start.startswith(b"<html") or text_start.startswith(b"<?xml"):
                        file_logger.warning(f"Ignored HTML/XML response from URL: {url}")
                        return None

                    sha256_hash = hashlib.sha256(content).hexdigest()
                    if sha256_hash in seen_hashes:
                        file_logger.info(f"Skipping duplicate content SHA256 {sha256_hash} for URL: {url}")
                        return None

                    dest_path.write_bytes(content)
                    size = len(content)

                    file_logger.info(
                        f"Downloaded {url} -> {rel_path} ({size} bytes, encoding={decoding})"
                    )
                    return {
                        "url": url,
                        "file": rel_path,
                        "status": status_code,
                        "size": size,
                        "sha256": sha256_hash,
                        "content_type": content_type or "application/javascript",
                        "content_encoding": content_encoding or "identity",
                        "decoding": decoding,
                        "raw_size": raw_size,
                    }

                except Exception as e:
                    from core.connectivity import is_transient_error

                    if isinstance(e, requests.RequestException) or (
                        not isinstance(e, (DecodeError,)) and is_transient_error(e)
                    ):
                        with host_lock:
                            failed_hosts.add(host)
                        file_logger.warning(
                            f"Host unreachable: {host or url} ({_short_error(e)})"
                        )
                        return None
                    file_logger.warning(
                        f"Error downloading {url} "
                        f"(attempt {attempt+1}/{retries+1}): {_short_error(e)}"
                    )
                    if attempt == retries:
                        note_error(url, None, _short_error(e))
                        return None
                    time.sleep(1)

            return None

        new_count = 0
        with ThreadPoolExecutor(max_workers=thread_count) as executor:
            future_to_url = {executor.submit(download_url, u): u for u in urls}
            for future in as_completed(future_to_url):
                res = future.result()
                if res:
                    manifest.append(res)
                    seen_urls.add(res["url"])
                    seen_hashes.add(res["sha256"])
                    new_count += 1

        # ── second wave: source maps and lazy chunks ─────────────────────
        second_wave: list[str] = []
        if _env_int("JS_FOLLOW_IMPORTS", 1):
            limit = max(0, _env_int("JS_SECOND_WAVE_LIMIT", 100))
            read_limit = max(1, _env_int("JS_SECOND_WAVE_READ_MB", 8)) * 1024 * 1024

            def resolve_reference(value: str, base: str) -> str | None:
                text = (value or "").strip().strip("\"'")
                if not text or text.startswith("data:"):
                    return None
                if text.startswith("//"):
                    return "https:" + text
                if text.startswith(("http://", "https://")):
                    return text
                if text.startswith(("./", "../", "/")):
                    return urljoin(base, text)
                return None

            seen_candidates = set(seen_urls)
            for entry in list(manifest):
                if len(second_wave) >= limit:
                    break
                rel = str(entry.get("file") or "")
                source_url = str(entry.get("url") or "")
                if not rel or not source_url:
                    continue
                try:
                    path = base_dir / rel
                    if path.stat().st_size > read_limit:
                        continue
                    text = path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue

                for match in _SOURCEMAP_REF.finditer(text):
                    resolved = resolve_reference(match.group(1), source_url)
                    if not resolved or not resolved.lower().endswith(".map"):
                        continue
                    if resolved in seen_candidates or not is_in_scope(resolved, scope):
                        continue
                    seen_candidates.add(resolved)
                    second_wave.append(resolved)
                    if len(second_wave) >= limit:
                        break

                for match in _DYNAMIC_IMPORT.finditer(text):
                    reference = match.group(1).strip()
                    lowered = reference.lower()
                    if not (
                        lowered.endswith((".js", ".mjs"))
                        or ".js?" in lowered
                        or "chunk" in lowered
                    ):
                        continue
                    resolved = resolve_reference(reference, source_url)
                    if not resolved:
                        continue
                    if resolved in seen_candidates or not is_in_scope(resolved, scope):
                        continue
                    seen_candidates.add(resolved)
                    second_wave.append(resolved)
                    if len(second_wave) >= limit:
                        break

            if second_wave:
                file_logger.info(
                    f"Second wave: following {len(second_wave)} lazy chunk / "
                    f"source-map reference(s)."
                )
                wave_count = 0
                with ThreadPoolExecutor(max_workers=thread_count) as executor:
                    futures = {
                        executor.submit(download_url, url): url
                        for url in second_wave
                    }
                    for future in as_completed(futures):
                        res = future.result()
                        if res:
                            manifest.append(res)
                            seen_urls.add(res["url"])
                            seen_hashes.add(res["sha256"])
                            new_count += 1
                            wave_count += 1
                file_logger.info(
                    f"Second wave completed: {wave_count} additional file(s)."
                )

                # Keep the inventory complete for the next run and for the
                # source-map / endpoint stages.
                try:
                    existing = {
                        line.strip()
                        for line in url_file.read_text(errors="ignore").splitlines()
                        if line.strip()
                    }
                    merged_urls = sorted(existing | set(second_wave))
                    if merged_urls != sorted(existing):
                        tmp = url_file.with_name(f".{url_file.name}.tmp")
                        tmp.write_text(
                            "\n".join(merged_urls) + "\n", encoding="utf-8"
                        )
                        tmp.replace(url_file)
                except OSError as exc:
                    file_logger.warning(f"Could not update javascript.txt: {exc}")

        # A re-download replaces its previous entry, so collapse duplicate URLs.
        deduped = {entry.get("url"): entry for entry in manifest if entry.get("url")}
        if len(deduped) != len(manifest):
            file_logger.info(f"Collapsed {len(manifest) - len(deduped)} duplicate manifest entries.")
        manifest = sorted(deduped.values(), key=lambda x: x.get("url", ""))

        try:
            manifest_file.write_text(json.dumps(manifest, indent=4), encoding="utf-8")
        except Exception as e:
            logger.error(f"[-] Error writing manifest.json: {e}")

        # ── failure and orphan evidence ──────────────────────────────────
        # A JS URL that 404s/403s is still useful: it points at a renamed,
        # deprecated or access-controlled asset.  An orphan is a file on disk
        # that no current manifest entry claims (renamed chunk, interrupted
        # run, manually dropped file), which would otherwise be analysed while
        # being attributed to the wrong URL.
        try:
            errors_payload = {
                "scope": scope,
                "total": len(download_errors),
                "errors": sorted(
                    download_errors, key=lambda item: (item.get("url") or "")
                ),
            }
            tmp = (base_dir / "download-errors.json").with_name(
                ".download-errors.json.tmp"
            )
            tmp.write_text(json.dumps(errors_payload, indent=2), encoding="utf-8")
            tmp.replace(base_dir / "download-errors.json")
        except OSError as exc:
            file_logger.warning(f"Could not write download-errors.json: {exc}")

        try:
            claimed = {
                (base_dir / str(entry.get("file") or "")).resolve()
                for entry in manifest
                if entry.get("file")
            }
            orphans = sorted(
                str(path.relative_to(base_dir))
                for path in files_dir.rglob("*")
                if path.is_file() and path.resolve() not in claimed
            )
            tmp = (base_dir / "orphaned_files.txt").with_name(
                ".orphaned_files.txt.tmp"
            )
            tmp.write_text(
                "\n".join(orphans) + ("\n" if orphans else ""), encoding="utf-8"
            )
            tmp.replace(base_dir / "orphaned_files.txt")
            if orphans:
                file_logger.info(
                    f"{len(orphans)} local file(s) are not referenced by the manifest."
                )
        except OSError as exc:
            file_logger.warning(f"Could not write orphaned_files.txt: {exc}")

        file_logger.info(
            f"Download completed. Total files in manifest: {len(manifest)} "
            f"({new_count} new, {len(failed_hosts)} unreachable host(s))."
        )
        for handler in list(file_logger.handlers):
            handler.close()
            file_logger.removeHandler(handler)

        runtime = round(time.time() - start_time, 2)
        logger.info(f"[+] JS Downloader finished in {runtime}s: {len(manifest)} total files indexed.")

        return ToolResult(
            tool=self.name,
            success=True,
            command=f"download -t {thread_count} {url_file}",
            runtime=runtime,
            output_file=str(manifest_file),
            data=manifest,
        )
