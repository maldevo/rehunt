# XSS — detection

## Order of operations

1. **Was it reflected?** No reflection → DOM or blind or nothing.
2. **Where?** Classify the context before thinking about payloads.
3. **Is it encoded?** Encoded output is not XSS.
4. **Is it executable?** Text inside `<title>`, `<textarea>`, a comment, or a
   JSON string is usually not executable without a breakout.
5. **Can the browser prove it?** Prefer browser evidence over string matching.

## Signals

**Strong**

- Raw payload reflected inside HTML text or an attribute value.
- Payload reflected inside a `<script>` block without escaping.
- DOM source → sink in the same file, reachable from the URL.
- Browser dialog / marker execution.

**Medium**

- Reflected but encoded — check for double-decoding or client-side re-render.
- Reflected into a `data-*` attribute consumed by JS.
- Reflected into an `href`/`src` with a scheme you control.

**Weak**

- Parameter name only (`q`, `search`, `name`).
- Reflection in a JSON response with `Content-Type: application/json` and no
  client-side renderer.
- Reflection in an error page that escapes correctly.

## Disqualifiers

- Output encoded (`&lt;`, `\u003c`, `%3C` decoded only once by the server and
  re-encoded on output).
- `Content-Type: text/plain` with no HTML rendering.
- CSP with `script-src` that blocks inline and eval, **and** no injection
  point that bypasses it.
- The value is only used in a non-executable sink (`textContent`, `value`).

## Decision guidance

- Executable context + raw reflection → `assessment: likely`, `POTENTIAL`,
  request `validate_xss_candidate`.
- Encoded reflection → `assessment: unlikely`, `FALSE_POSITIVE`, note the
  encoding.
- No reflection + DOM source/sink → `POTENTIAL` with subtype `dom`.
- Referer-only signal → `POTENTIAL` subtype `blind`, `NEEDS_REVIEW`.
