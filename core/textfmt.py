"""
core/textfmt.py
───────────────
Text clean-up helpers for saved tool output.

Command-line tools detect a TTY and may emit ANSI colour codes even when their
output is redirected.  Saved recon files must stay plain text, so every write
path passes through :func:`strip_ansi`.
"""

from __future__ import annotations

import re

# CSI / SGR escape sequences (colours, cursor movement, erase-line, …).
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# DNS record types printed by dnsx: ``host [CNAME] [target]``.
_DNS_TYPE = re.compile(r"\[(A|AAAA|CNAME|MX|TXT|NS|SOA|SRV|CAA|PTR)\]")


def strip_ansi(text: str) -> str:
    """Return *text* without ANSI escape sequences."""
    if not text or "\x1b" not in text:
        return text
    return _ANSI.sub("", text)


def normalize_dns_line(line: str) -> str:
    """
    Turn raw dnsx output into plain ``host TYPE value`` text.

    * ANSI colour is removed,
    * ``[A]``/``[CNAME]`` become bare record types,
    * the response value ``[1.2.3.4]`` loses its brackets.
    """
    text = strip_ansi(str(line)).strip()
    if not text:
        return ""
    text = _DNS_TYPE.sub(r"\1", text)
    text = re.sub(r"\s+\[([^\]\s]+)\]$", r" \1", text)
    return text

