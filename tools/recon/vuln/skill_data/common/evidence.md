# Evidence standard

Every claim the analysis makes must point at one of these evidence classes.
If none applies, the correct answer is `unknown`, not a guess.

## Evidence classes (strongest first)

1. **Out-of-band callback hit** — the configured listener observed the request
   (redirect chain reached the callback host, or the callback was fetched).
2. **Browser execution** — headless Chromium executed the payload: dialog
   opened, navigation to the callback happened, or the injected marker became
   executable DOM.
3. **Behavioural difference** — the same request with a harmless value and with
   the probe value produced a different status, header, body length or
   redirect target, and the difference is reproducible.
4. **Decoded reflection in an executable context** — the probe value appears
   unencoded inside HTML text, an attribute, or a script block.
5. **Static signal** — parameter name/semantics, JavaScript sink, historical
   URL shape. This is a *lead*, never a vulnerability.

## Rules

- A finding's `evidence_refs` must name the class and the artifact.
- Never describe an action as "tested" if no request was sent.
- Never claim a callback hit that the engine did not observe.
- Response snippets are evidence only when they are quoted verbatim and short.
- Somebody else's screenshot, blog post or guess is not evidence.
