"""
tools/recon/intel
─────────────────
Target-specific endpoint-intelligence engine.

Public API::

    from tools.recon.intel import IntelInput, build

    result = build(IntelInput(scope=..., urls=[...], html_docs=[...]))
    result.candidates   # ranked list[Candidate]
    result.stats        # provenance counters
"""

from tools.recon.intel.engine import IntelInput, IntelResult, build
from tools.recon.intel.model import Candidate

__all__ = ["Candidate", "IntelInput", "IntelResult", "build"]
