# OriginIP engine (vendored)

This directory is the upstream **OriginIP 2.0** package, vendored so the Rehunt
recon phase can run origin-exposure discovery in-process.

- Upstream: <https://github.com/maldevo/originip>
- Version: 2.0.0
- License: MIT (see the repository root `LICENSE`; upstream copyright Mahmoud Abdalkarim)
- Vendored from: `originip/originip/` with `__pycache__` and bytecode removed.

Only the discovery engine is used by Rehunt. Validation and CDN/WAF bypass
claims are intentionally not part of the Rehunt recon phase: the
`tools/recon/originip.py` wrapper always runs in **passive** mode, so it never
connects to a discovered candidate address.

Local changes are intentionally avoided to keep future upstream re-syncs simple.
The Rehunt-facing integration lives in `tools/recon/originip.py` and
`roles/recon/origin.py`.
