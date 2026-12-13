# XSS — contexts

Each context needs a different proof. Classify precisely; do not merge them.

## 1. HTML text

```
<p>VALUE</p>
```

Executable when `<`, `>`, `&` are not encoded. Proof: injected element appears
in the DOM, or the browser runs the handler.

## 2. Attribute value

```
<input value="VALUE">
<div class="VALUE">
```

- Quoted attribute: needs a quote breakout (or an event handler if the
  attribute is unquoted).
- Unquoted attribute: whitespace ends the value.
- Event-handler attributes (`onclick="VALUE"`) are executable directly.
- `href`/`src`/`formaction`: a `javascript:` or `data:` URL is executable on
  interaction; scheme allowlists matter.

## 3. Script block

```
<script>var q = "VALUE";</script>
```

Executable when the value can close the string literal and the statement, or
when it lands in code position. JSON-in-script needs `</script>` handling.

## 4. Comment / CDATA

```
<!-- VALUE -->
```

Not executable without a breakout; low value.

## 5. CSS / style

Reflection inside `<style>` or `style=""` is not script execution. Treat as
HTML injection at most.

## 6. URL / redirect context

```
<a href="VALUE">
<meta http-equiv="refresh" content="0;url=VALUE">
```

`javascript:` is executable; a meta refresh to a callback proves HTML
injection, not XSS.

## 7. DOM sources and sinks

Sources: `location.search`, `location.hash`, `location.pathname`,
`document.URL`, `document.referrer`, `window.name`, `postMessage`.

Sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`,
`eval`, `Function`, `setTimeout(string)`, `setInterval(string)`, jQuery
`.html()`, framework `dangerouslySetInnerHTML`, `v-html`.

A source→sink pair is a **candidate**, not a finding: sanitizers, encoders and
framework escaping may neutralise it. Require reachability and execution.

## 8. CSTI

`{{7*7}}` → `49` in client-side templates means the expression was evaluated.
Prove with a harmless arithmetic payload only; no code execution payloads.
