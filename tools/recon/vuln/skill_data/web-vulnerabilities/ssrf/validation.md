# SSRF — validation

## Allowed validation actions

- `inspect_ssrf_candidate` — send the configured callback as the parameter
  value and record the target response. No internal destinations.
- `inspect_http_response` — read-only baseline request.
- `validate_ssrf_candidate` — same as inspect, but records the callback
  correlation and is allowed to produce a finding.

## Confirmation criteria

SSRF is **CONFIRMED** only when:

1. The callback listener observed a request from the target's infrastructure,
   **and**
2. The request can be tied to the tested endpoint/parameter (timing, unique
   token in the URL path, or a matching server-side error), **and**
3. Repeating produces another hit.

## What is not confirmation

- The callback value is reflected in the page.
- The browser (not the server) loads the callback.
- A generic 200 response with no observable server-side request.
- An error message that mentions the callback host because the parameter was
  echoed.

## Safety rules

- Only the configured callback host is ever targeted.
- Do not attempt cloud metadata, internal ranges, localhost or `file://`.
- Do not escalate a confirmed SSRF by reading data; stop at proof of request.
- Treat 403/429 as a stop signal, not as a bypass challenge.
