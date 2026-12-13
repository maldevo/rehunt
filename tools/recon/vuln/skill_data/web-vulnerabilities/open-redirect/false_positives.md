# Open redirect — false positives

Classify as `FALSE_POSITIVE` only when one of these is verified.

## Common false positives

1. **Fixed redirect after an action.** Login/success pages redirect to a
   constant destination regardless of the parameter.
2. **Relative-only validation.** The server accepts paths but not hosts; the
   probe with `https://callback` is normalised to `/…`.
3. **Parameter used for display.** The value appears in the page or in a
   `Refresh` header that the server does not act on.
4. **Client-side router.** JavaScript navigates only when the value matches a
   route the application knows.
5. **Analytics parameter.** `url`, `u`, `r` on marketing pages often carry the
   page the user came from, not a destination.
6. **Intermediary normalisation.** A WAF rewrites the value before the app
   sees it, and the rewritten value is not attacker-controlled.
7. **Redirect to the same origin.** `Location: /login?next=…` where `next` is
   never consumed.

## How to verify

- Repeat with a harmless external URL and inspect `Location`.
- Compare with a value that is definitely invalid.
- Check whether the final destination changes when the parameter changes.

If the behaviour does not change, it is not an open redirect, regardless of
the parameter name.
