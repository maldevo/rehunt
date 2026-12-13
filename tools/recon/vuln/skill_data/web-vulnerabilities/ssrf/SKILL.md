---
name: ssrf
description: Test web endpoints and source code for SSRF, and prove server-side requests with out-of-band evidence.
domain: web-vulnerabilities
---
# SSRF — skill

## Role

Decide whether the server (not the browser, not the page) can be made to issue
a request to a destination chosen by the attacker, using only the configured
out-of-band callback.

## Required input

- Endpoint, method, parameter name and observed value.
- Parameter semantics and value shape (URL, host, path, image URL…).
- Prior probe evidence (callback hop/fetch, status, body length).
- Response differences between a harmless value and the probe value.
- JavaScript/API references that show who consumes the value.

## Detection signals

- Parameter semantics: `url`, `uri`, `link`, `src`, `dest`, `redirect`,
  `callback`, `webhook`, `feed`, `image`, `avatar`, `import`, `fetch`,
  `preview`, `pdf`, `render`, `proxy`, `open`.
- Features that inherently fetch: URL preview, image import, RSS/feed
  importers, webhook testers, PDF/screenshot generators, document converters,
  "import from URL".
- Server-side behaviour: response time differences, error text mentioning
  DNS/connect/timeouts, different bodies for external vs internal-looking
  values.
- API references in JavaScript that send a user-supplied URL to a backend.

## Method

1. First classify the consumer: browser (`<img src>`, `fetch` in page JS) or
   server (backend import/render/webhook). Only server-side is SSRF.
2. Use only the configured callback link. Never use localhost, RFC1918,
   `169.254.169.254`, `fd00::/8` or cloud metadata.
3. Compare the baseline response with the probe response.
4. Prefer blind detection: a callback hit proves server-side fetching.
5. Stop on 429/503 or when the host starts blocking.

## Expected evidence

- Callback observed by the listener, **and** the endpoint demonstrably issued
  the request (timing/body correlation), **or**
- A reproducible server-side behaviour change tied to the parameter.

## Boundaries

- No internal network scanning, no metadata access, no port probing via the
  target.
- No file writes, no `file://`, `gopher://`, `dict://`.
- Do not treat a client-side fetch as SSRF.

## Output

Return the JSON decision object defined in `SKILL.md` → *Output schema*.

## Output schema

Return **only** this JSON object:

```json
{
  "category": "ssrf",
  "subtype": "url_import|webhook|preview|render|unknown",
  "assessment": "likely|unlikely|unknown",
  "reasoning": "<=400 characters, evidence-based",
  "signals_used": ["param_semantics", "server_side_error"],
  "next_actions": [
    {"tool": "validate_ssrf_candidate", "args": {"url": "...", "param": "..."}}
  ],
  "false_positive_notes": "what was ruled out, or empty",
  "suggested_confidence": 0
}
```

Allowed tools: `inspect_ssrf_candidate`, `validate_ssrf_candidate`,
`inspect_http_response`. Maximum three actions.
