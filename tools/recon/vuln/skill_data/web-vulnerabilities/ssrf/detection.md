# SSRF — detection

## First question: who fetches?

| Evidence | Consumer | SSRF relevance |
|---|---|---|
| `<img src>`, `<iframe src>` with the parameter | Browser | No (client-side) |
| Page JS `fetch(param)` or `new Image().src = param` | Browser | No |
| Backend import/preview/render/webhook flow | Server | Yes |
| Error text "could not resolve", "connection refused" | Server | Yes |
| Parameter echoed into a server-side template that fetches | Server | Yes |

If the only evidence is client-side, classify `assessment: unlikely` and
`false_positive_notes: client-side consumer`.

## Signal strength

**Strong**

- URL-shaped parameter on an import/preview/webhook/render feature.
- Prior callback hit.
- Response time/body differs between a reachable and an unreachable host.

**Medium**

- URL-shaped parameter on an authenticated endpoint with no visible consumer.
- API endpoint in JavaScript that forwards the value to a backend route.

**Weak**

- Parameter name only.
- Value is a path, an ID or a slug.
- Endpoint is a normal page with analytics parameters.

## Disqualifiers

- Parameter value must match an allowlist and the probe confirms rejection.
- The value is only used for display.
- The request is made by the browser, not the server.

## Decision guidance

- Strong signal, no probe → `assessment: likely`, request
  `validate_ssrf_candidate`.
- Medium → `assessment: unknown`, request `inspect_ssrf_candidate`.
- Weak → `assessment: unlikely`, status `DISCOVERED`.
- Probe sent, no callback, no behavioural difference → `FALSE_POSITIVE`.
