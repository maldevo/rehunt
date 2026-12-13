# SSRF — false positives

## Verified false-positive patterns

1. **Client-side fetch.** The browser loads the URL (`<img>`, page JS); the
   server never does. Confirmed by the browser network log showing the
   request originated from the page.
2. **Display-only URL.** The value is rendered as text or stored and shown
   later, without any fetch.
3. **Allowlist rejection.** The probe is normalised, rejected, or replaced
   with a fixed default.
4. **Redirect proxy without fetch.** An open redirect is not SSRF; no
   server-side request is made.
5. **Out-of-band noise.** The callback host receives traffic from scanners or
   the operator's own browser, not the target.
6. **DNS-only prefetch.** A DNS lookup happened but no HTTP request did
   (common in link validation). This is weak SSRF evidence; mark
   `NEEDS_REVIEW`, not `CONFIRMED`.
7. **Egress proxy rewrites.** A corporate proxy fetches previews on its own,
   not the target application.

## Verification

- Correlate timing with the target's response, not the callback's.
- Use a unique path per probe so callback hits cannot be confused.
- Repeat with a second unique path; a real SSRF produces two distinct hits.
- If the target is behind a shared egress, document it and keep `POTENTIAL`.
