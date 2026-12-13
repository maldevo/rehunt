# Security policy

## Authorized use only

Rehunt is intended for authorized security assessments, bug bounty programs
and lab environments. Do not use it against systems you do not own or have
explicit written permission to test.

## Reporting a vulnerability in Rehunt

Please do not open a public issue containing:

- live API keys, callback tokens or session data,
- target responses containing personal or confidential information,
- exact reproduction steps against a third-party system.

Use GitHub's private vulnerability reporting for this repository, or contact
the maintainers privately. Include the affected version/commit, a minimal
reproduction and the impact.

## Data handling

Recon output (`cache/`, `logs/`, `memory/`, `scopes/`, `reports/`) is excluded
from version control by default. Review your local `.gitignore` and staging
area before publishing a fork that contains real target data.
