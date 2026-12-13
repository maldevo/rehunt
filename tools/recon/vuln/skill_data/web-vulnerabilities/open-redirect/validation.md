# Open redirect — validation

## Allowed validation actions

- `inspect_redirect_behavior` — request the endpoint with its original value,
  record status and `Location`. Read-only.
- `validate_redirect_candidate` — inject the configured callback, follow the
  chain, report every hop. This is the only action that can confirm.

## Confirmation criteria

A redirect is **CONFIRMED** only when all of the following hold:

1. The target itself issued a redirect (3xx with `Location`, or a browser
   navigation) whose destination is the callback host.
2. The redirect is driven by the tested parameter, not by a fixed server
   configuration.
3. Repeating the request reproduces the same destination.

A callback *response* is a bonus. A `Location` pointing at the callback is
already conclusive.

## What is not confirmation

- The parameter value appears in the body (that is reflection).
- The server redirects to a fixed path after login.
- The callback host appears in a relative URL, a comment, or an error page.
- The model believes it should work.

## Failure handling

| Result | Meaning | Next step |
|---|---|---|
| 429 / 503 | Rate limited | Stop the host, status `NEEDS_REVIEW` |
| 403 / 406 / 451 | Validator rejected payload | Try a different encoding once |
| 200, no `Location` | Not a redirect sink | Status `FALSE_POSITIVE` |
| Timeout | Unreachable | `NEEDS_REVIEW`, no retry storm |
