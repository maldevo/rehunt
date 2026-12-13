---
name: xss
description: Determine whether user input reaches an executable browser context, classify the XSS type, and prove script execution or DOM impact.
domain: web-vulnerabilities
---
# XSS — skill

## Role

Separate real script execution from reflection noise. Decide which XSS class a
candidate belongs to, whether the output context is executable, and what
evidence would prove it.

## Classes

| Class | Proof required |
|---|---|
| Reflected | Payload reflected unencoded in an executable context, or browser executed it |
| HTML injection | Injected markup changes the DOM (meta refresh, element, attribute) |
| Attribute | Reflection breaks out of an attribute or lands in an event handler |
| JavaScript context | Reflection lands inside a `<script>` block and can terminate the string/statement |
| URL context | Reflection lands in `href`/`src`/`formaction` with a dangerous scheme or JS URL |
| DOM-based | A source (`location.*`, `document.URL`, `referrer`) flows into a sink (`innerHTML`, `eval`, …) |
| Stored | Payload persisted and served to another request/user |
| Blind | Payload delivered out-of-band to an operator listener; no in-band echo |
| CSTI | Client-side template expression evaluated by the framework |

## Required input

- Endpoint, method, parameter and observed value.
- Reflection evidence: exact context, raw vs encoded, response status.
- Browser evidence: dialog, executed marker, DOM mutation.
- JavaScript evidence: source/sink pairs, file and line when available.
- CSP and framework hints.

## Method

1. Determine the **reflection context** first (see `contexts.md`).
2. Decide whether the context is executable without escaping out.
3. Check encoding/sanitisation before calling anything exploitable.
4. If a browser is available, confirm execution with a harmless marker.
5. For DOM XSS, require a source → sink path in the application's own JS.

## Expected evidence

- Browser dialog or marker execution, **or**
- Unencoded reflection in an executable context with the payload intact, **or**
- A concrete source → sink path reachable from user-controlled input.

## Boundaries

- Reflected/DOM: single harmless request per parameter.
- Stored: only with an isolated test account and explicit authorisation; no
  public or shared data.
- Blind: passive Referer-style signals only; never mass-inject payloads.
- No payloads that persist, self-propagate, or affect other users.

## Output

Return the JSON decision object defined below → *Output schema*.

## Output schema

Return **only** this JSON object:

```json
{
  "category": "xss",
  "subtype": "reflected|html_injection|attribute|javascript|url|dom|stored|blind|csti",
  "assessment": "likely|unlikely|unknown",
  "reasoning": "<=400 characters, evidence-based",
  "signals_used": ["raw_reflection", "script_context"],
  "next_actions": [
    {"tool": "analyze_xss_context", "args": {"url": "...", "param": "..."}}
  ],
  "false_positive_notes": "encoding/CSP/sink notes, or empty",
  "suggested_confidence": 0
}
```

Allowed tools: `analyze_xss_context`, `validate_xss_candidate`,
`collect_browser_evidence`, `inspect_http_response`. Maximum three actions.
