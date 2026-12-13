# Open redirect — detection

## Triage order

1. **Confirmed already?** If prior evidence shows the callback was reached,
   the decision is `assessment: likely`, no further probes needed.
2. **Was it tested and failed?** If a probe was sent and no hop reached the
   callback, `assessment: unlikely` unless the response was blocked.
3. **Never tested?** Classify the signal strength.

## Signal strength

**Strong**

- Parameter value is already an absolute URL or scheme-relative URL.
- Endpoint is a login/SSO/return-to flow.
- Response is a 3xx with a `Location` that echoes part of the parameter.
- JavaScript assigns the value to `location`.

**Medium**

- Redirect-shaped name with a path-like value (`/account/settings`).
- Redirect-shaped name with an opaque token value.
- Endpoint named `redirect`, `out`, `link`, `go`.

**Weak (do not over-weight)**

- Parameter name only.
- Value is a plain slug or number.
- Endpoint is a search page with `url`, `u`, `r` used for analytics.

## Disqualifiers

- The parameter is an internal path allowlisted by the server (only relative
  paths accepted) **and** the probe confirms it.
- The value is used as a fragment/anchor.
- The redirect target is derived from a server-side map, not the parameter.

## Decision guidance

- Strong signal + no probe yet → `assessment: likely`, request
  `validate_redirect_candidate`.
- Name only, plain value → `assessment: unlikely`, status `DISCOVERED`.
- Sent probe, no callback, no redirect → `assessment: unlikely`, status
  `FALSE_POSITIVE`.
