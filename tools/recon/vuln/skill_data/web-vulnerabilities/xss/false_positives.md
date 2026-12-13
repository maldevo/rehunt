# XSS — false positives

## Verified false-positive patterns

1. **Encoded reflection.** `&lt;script&gt;`, `\u003c`, HTML entities, or
   percent-encoding that the application never decodes back into markup.
2. **Wrong context.** Reflection inside `<textarea>`, `<title>`, a comment or a
   JSON value that no client renders as HTML.
3. **`textContent` / `value` sinks.** Safe DOM APIs do not execute markup.
4. **CSP enforced.** Inline and eval blocked, no bypass available; report the
   injection, not XSS.
5. **Framework escaping.** React/Vue/Angular escape by default; only
   `dangerouslySetInnerHTML`/`v-html`/`bypassSecurityTrust*` are interesting.
6. **`Content-Type: text/plain`.** Browsers do not render it as HTML.
7. **Reflection of a different parameter.** The marker appears because it is
   part of the URL path, referrer or a shared layout, not because the tested
   parameter is reflected.
8. **Browser alert from the test harness.** A dialog opened by an extension,
   the page's own code, or a previous payload.
9. **Self-XSS.** Payload only executes when the victim pastes it themselves;
   not a finding without a delivery vector.
10. **Stored payload sanitised on render.** Sanitisation on output is the
    protection working, not a bug.

## Verification

- Re-request with a second, different canary.
- Compare raw response bytes at the reflection point.
- Use the browser DOM, not the HTTP body, to decide execution.
- If the only difference is encoding, it is not XSS.
