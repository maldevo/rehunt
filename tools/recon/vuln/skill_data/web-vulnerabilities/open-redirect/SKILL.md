---
name: open-redirect
description: Determine whether a parameter can redirect users or clients to an attacker-controlled destination, and produce reviewable evidence.
domain: web-vulnerabilities
---
# Open redirect — skill

## Role

Decide whether a parameter can make the application send a user (or a client)
to an attacker-controlled destination, and produce evidence that survives
review.

## Required input

- Endpoint URL and HTTP method.
- Parameter name(s), observed value(s) and value shape.
- Prior probe evidence (redirect chain, `Location` values, callback hit).
- Response status and `Location` header when available.
- JavaScript references to the parameter, if any.

## Detection signals

- Parameter semantics: `redirect`, `return`, `next`, `url`, `target`, `dest`,
  `continue`, `callback`, `goto`, `out`, `r`, `u`.
- Values that are absolute URLs, scheme-relative (`//host`), or encoded.
- Endpoint behaviour: 3xx on a benign value, login/SSO flows, short links,
  logout/return-to flows.
- Client-side redirect code: `location.href =`, `location.assign`,
  `window.open`, meta refresh built from the parameter.
- Allowlist behaviour: rejects external hosts, only prefixes paths, validates
  with a regex.

## Method

1. Establish the baseline: request with the original value, record status and
   `Location`.
2. Use only the configured callback link as the destination.
3. Vary encoding only when the plain value is rejected: `//`, `\/`, `%2f%2f`,
   `%252f%252f`, `target@callback`, userinfo tricks, parameter pollution.
4. Follow the chain and record every hop.
5. Stop when the target returns 429/503 (rate limit) or after the payload
   budget is spent.

## Expected evidence

- A redirect chain whose `Location` points at the callback host, **or**
- Browser navigation to the callback, **or**
- A reproducible status/`Location` change with a clearly attacker-influenced
  destination.

## Boundaries

- Do not test logout, password-reset or payment destinations.
- Do not chain into internal services or cloud metadata.
- One host, one parameter family per pass; respect rate limits.

## Output

Return the JSON decision object defined in `SKILL.md` → *Output schema*.

## Output schema

Return **only** this JSON object:

```json
{
  "category": "open_redirect",
  "subtype": "parameter|login_flow|js_redirect|meta_refresh",
  "assessment": "likely|unlikely|unknown",
  "reasoning": "<=400 characters, evidence-based",
  "signals_used": ["param_semantics", "prior_redirect_chain"],
  "next_actions": [
    {"tool": "validate_redirect_candidate", "args": {"url": "...", "param": "..."}}
  ],
  "false_positive_notes": "what was ruled out, or empty",
  "suggested_confidence": 0
}
```

Allowed tools: `inspect_redirect_behavior`, `validate_redirect_candidate`,
`inspect_http_response`. Maximum three actions.
