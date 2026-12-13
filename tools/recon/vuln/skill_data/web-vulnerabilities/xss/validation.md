# XSS — validation

## Allowed validation actions

- `analyze_xss_context` — inject a harmless canary and classify the reflection
  context. Read-only, one request.
- `validate_xss_candidate` — browser execution check when available;
  otherwise reflection in an executable context.
- `collect_browser_evidence` — explicit browser confirmation (opt-in).
- `inspect_http_response` — baseline.

## Confirmation criteria by class

**Reflected** — CONFIRMED when the browser executed the marker (dialog or
marker-side effect) and the value came from the tested parameter. Without a
browser, cap at `POTENTIAL` unless the reflection is unencoded in an
unambiguously executable context **and** the payload is intact.

**DOM-based** — CONFIRMED when the browser reaches a sink with the canary and
execution is observed. A static source→sink pair is `POTENTIAL` at most.

**HTML injection** — CONFIRMED when the injected markup actually changes the
DOM (element created, meta refresh navigated). Reflection alone is `POTENTIAL`.

**Stored** — CONFIRMED only in an isolated test account/environment where the
payload is written and re-read. The engine does not perform writes, so the
maximum automatic status is `POTENTIAL`; a human must confirm.

**Blind** — `POTENTIAL` / `NEEDS_REVIEW`. Confirmation requires the operator to
observe the callback with the payload's identifier. The engine never claims it.

**CSTI** — CONFIRMED when the framework evaluated `{{7*7}}` → `49` in the DOM.

## What is not confirmation

- The payload appears in the response body.
- A `<script>` tag appears but the browser does not execute it (CSP, wrong
  context).
- An alert fires from a different input, extension or page script.
- The model says "this would execute".

## CSP

If CSP blocks inline script and eval, do not claim reflected XSS merely from
an unencoded `<script>` reflection; report HTML injection / CSP bypass
candidate and keep `POTENTIAL`.
