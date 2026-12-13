# Confidence scoring

Confidence answers: *how sure are we that the observed behaviour is real and
reproducible?* It is independent of severity.

## Scale (0–100)

| Band | Meaning |
|---:|---|
| 90–100 | Reproduced with out-of-band or browser evidence, stable across repeats |
| 70–89 | Strong behavioural evidence, but one dimension unverified (e.g. no OOB) |
| 50–69 | Credible candidate: reflection/context evidence without execution proof |
| 25–49 | Static signal only (name, JS sink, history) or incomplete evidence |
| 0–24 | Not supported, or explicitly disproved |

## Hard caps

- Name-only signal: **≤ 30**
- Model opinion with no technical evidence: **≤ 45**
- Reflection without executable-context proof: **≤ 60**
- Confirmation requires technical evidence: **≥ 80**
- A confirmed finding is never re-scored below 80 by a later static pass.

## Do not

- Do not raise confidence because a parameter name "looks dangerous".
- Do not lower confidence because a target is old, small or unmaintained.
- Do not encode severity in confidence.

Severity is estimated separately from impact and preconditions.
