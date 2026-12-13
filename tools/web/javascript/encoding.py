"""
Content-Encoding handling for downloaded JavaScript bodies.

Servers answer JS requests with `Content-Encoding: br` (or gzip/zstd) whenever the
client advertises support. Whether `requests` hands that body back decoded depends
on urllib3's *optional* codec support at import time -- brotli is not a hard
dependency. When it is missing, urllib3 leaves the body untouched and the raw
compressed stream gets written to a `.js` file, which then looks like an
unreadable binary blob and poisons every downstream parser.

Rather than trusting implicit decoding, callers decode explicitly with the helpers
here and can then refuse to store anything that is not actually text.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import zlib

# Optional codecs -- mirrors urllib3's own view of them.
try:
    import brotli
except ImportError:  # pragma: no cover - depends on environment
    brotli = None

try:
    import zstandard as _zstandard
except ImportError:  # pragma: no cover - depends on environment
    _zstandard = None

try:  # CPython 3.14+ ships zstd in the standard library (PEP 784)
    from compression import zstd as _zstd_stdlib
except ImportError:  # pragma: no cover - depends on interpreter version
    _zstd_stdlib = None


class DecodeError(Exception):
    """Raised when a body cannot be decoded by the codec the server declared."""


class UnsupportedEncoding(DecodeError):
    """Raised when the declared codec is not available in this interpreter."""


# Content codings that carry no transform.
IDENTITY_ENCODINGS = {"", "identity", "none"}

# Magic numbers for a residual sniff, used when the header is absent or wrong
# (proxies and some CDNs strip Content-Encoding while leaving the body compressed).
_MAGIC = (
    (b"\x1f\x8b", "gzip"),
    (b"\x28\xb5\x2f\xfd", "zstd"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bzip2"),
)


def available_codecs() -> dict[str, bool]:
    """Report which content codings this interpreter can actually decode."""
    return {
        "gzip": True,
        "deflate": True,
        "xz": True,
        "bzip2": True,
        "br": brotli is not None,
        "zstd": _zstandard is not None or _zstd_stdlib is not None,
    }


def _zstd_decompress(data: bytes) -> bytes:
    if _zstandard is not None:
        dctx = _zstandard.ZstdDecompressor()
        try:
            return dctx.decompress(data)
        except Exception:
            # Frames written without a content-size header need streaming.
            with dctx.stream_reader(io.BytesIO(data)) as reader:
                return reader.read()
    if _zstd_stdlib is not None:
        return _zstd_stdlib.decompress(data)
    raise UnsupportedEncoding("zstd (install `zstandard`)")

def _inflate(data: bytes) -> bytes:
    """zlib, falling back to a raw deflate stream (servers send both as 'deflate')."""
    try:
        return zlib.decompress(data)
    except zlib.error:
        return zlib.decompress(data, -zlib.MAX_WBITS)


def _decoder_for(encoding: str):
    """Return a callable for a single content coding, or None if unsupported."""
    if encoding in ("gzip", "x-gzip"):
        return gzip.decompress
    if encoding == "deflate":
        return _inflate
    if encoding == "br":
        return brotli.decompress if brotli is not None else None
    if encoding == "zstd":
        if _zstandard is None and _zstd_stdlib is None:
            return None
        return _zstd_decompress
    if encoding == "xz":
        return lzma.decompress
    if encoding == "bzip2":
        return bz2.decompress
    return None


def parse_content_encoding(header: str | None) -> list[str]:
    """Split a Content-Encoding header into its codings, in the order applied."""
    if not header:
        return []
    codings = [c.strip().lower() for c in header.split(",")]
    return [c for c in codings if c and c not in IDENTITY_ENCODINGS]


def looks_like_text(data: bytes, sample_size: int = 8192) -> bool:
    """
    Is this body free of the control bytes that a compressed stream always has?

    Use this ONLY to decide whether a speculative decode is worth attempting --
    it must never gate acceptance, since emscripten bundles such as opencv.js
    embed a WebAssembly blob as a raw byte string and are valid JavaScript despite
    carrying megabyte counts of NUL bytes. A false "not text" here costs one
    failed decode attempt; it never discards data.
    """
    if not data:
        return True
    sample = data[:sample_size]
    return not any(b < 0x20 and b not in (0x09, 0x0A, 0x0D) for b in sample)


def looks_like_binary(data: bytes) -> bool:
    return not looks_like_text(data)


def starts_like_text(data: bytes, prefix_size: int = 64) -> bool:
    """
    Do the opening bytes read as source code?

    Used when a declared coding fails to decode, because a proxy or CDN may have
    already unwrapped the body while leaving the header in place. Whole-body
    statistics cannot answer this -- an emscripten bundle contains raw bytes and
    still begins with ordinary code -- but 64 consecutive printable bytes at
    offset zero are something a compressed stream practically never produces.
    """
    if not data:
        return True
    prefix = data[:prefix_size]
    return all(
        b in (0x09, 0x0A, 0x0D) or 0x20 <= b <= 0x7E or b >= 0x80 for b in prefix
    )


def sniff_compression(data: bytes) -> str | None:
    """Identify a compressed body by magic number when the header is missing."""
    for magic, name in _MAGIC:
        if data.startswith(magic):
            return name
    return None


def sniff_and_decode(data: bytes) -> tuple[bytes, str] | None:
    """
    Speculative decode for a body whose Content-Encoding was missing or wrong.

    Returns (decoded, codec) or None when nothing plausible matched. Only returns
    a result when a decode actually succeeded and produced text, so a None answer
    is not evidence that the body is invalid.
    """
    codec = sniff_compression(data)
    if codec is not None:
        decoder = _decoder_for(codec)
        if decoder is not None:
            try:
                decoded = decoder(data)
            except Exception:
                decoded = None
            if decoded and looks_like_text(decoded):
                return decoded, codec
        return None

    # Brotli has no magic number, so it can only be tried blind -- and only when
    # the statistics suggest the body is not already text.
    if brotli is not None and looks_like_binary(data):
        try:
            decoded = brotli.decompress(data)
        except Exception:
            return None
        if looks_like_text(decoded):
            return decoded, "br"
    return None


def is_compressed_stream(data: bytes) -> str | None:
    """
    Name the codec if `data` really is a compressed stream we can decode.

    Evidence-based: a codec is returned only when decompression succeeds and
    yields text, so ordinary (even binary-carrying) JavaScript is never flagged.
    """
    if not data or looks_like_text(data):
        return None
    sniffed = sniff_and_decode(data)
    return sniffed[1] if sniffed else None


def decode_body(raw: bytes, content_encoding: str | None = None) -> tuple[bytes, str]:
    """
    Decode a raw response body according to its Content-Encoding header.

    Returns (body, note). Raises UnsupportedEncoding/DecodeError only on positive
    evidence that the declared coding could not be undone -- a body that merely
    looks binary is passed through untouched, because valid JavaScript can contain
    raw bytes.
    """
    if not raw:
        return raw, "empty"

    codings = parse_content_encoding(content_encoding)
    working = raw
    applied: list[str] = []

    # Codings are listed in the order applied, so unwind them in reverse.
    for coding in reversed(codings):
        decoder = _decoder_for(coding)
        if decoder is None:
            # A proxy may have already decoded the body while leaving the header.
            if starts_like_text(raw):
                return raw, "already-decoded"
            raise UnsupportedEncoding(f"codec {coding} unavailable in this interpreter")
        try:
            working = decoder(working)
        except Exception as exc:
            if starts_like_text(raw):
                return raw, "already-decoded"
            raise DecodeError(f"failed to decode {coding}: {exc}") from exc
        applied.append(coding)

    note = ", ".join(applied) if applied else "identity"

    # Residual pass: header absent, stale, or naming a codec we do not have.
    if looks_like_binary(working):
        sniffed = sniff_and_decode(working)
        if sniffed is not None:
            working, codec = sniffed
            note = f"{note}+{codec}" if applied else codec
        else:
            leftover = sniff_compression(working)
            if leftover is not None and _decoder_for(leftover) is None:
                raise UnsupportedEncoding(
                    f"codec {leftover} unavailable in this interpreter"
                )

    return working, note
