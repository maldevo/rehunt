# VPS batch runbook

Operational checklist for long, unattended Rehunt batches (for example a
program with a large multi-apex scope). Everything here is incremental: re-running a target
reuses its cache and only refreshes changed stages.

## 1. Prepare

```bash
cd /root/rehunt
source .venv/bin/activate
pip install -r requirements.txt                 # add curl_cffi>=0.7 for JA3/JA4 TLS
python -m playwright install chromium           # browser stages
rehunt doctor example.com                       # binaries + identity/TLS status
```

`--doctor` must show `HTTP : curl_cffi (JA3/JA4 + HTTP/2)` and a browser
identity. If it says `urllib`, install `curl_cffi>=0.7` inside the venv.

Put one apex per line in `targets.txt` (comments with `#` are ignored).
Callbacks come from `config/vulns.conf` or `.env`; the sequential runner
exports them to every target automatically.

## 2. Start

```bash
nohup .venv/bin/python scripts/run_targets.py \
  --targets-file targets.txt \
  --profile standard \
  --json-summary logs/batch.json \
  > logs/batch.log 2>&1 &
echo $! > logs/batch.pid
```

For each target the runner executes `recon` (which includes the JavaScript
download, analysis and secret-scanning stages). Targets run one at a time.

### Optional: rotate egress for blocked hosts

```bash
# auto: escalate only hosts that actually block us (403/429/503/bot wall)
nohup .venv/bin/python scripts/run_targets.py \
  --targets-file targets.txt --profile standard --rotate \
  --json-summary logs/batch.json > logs/batch.log 2>&1 &
```

Requires AWS credentials (boto3 chain or `.env`) and `apigateway:*` on
`arn:aws:apigateway:*::/restapis*`. Check with:

```bash
rehunt doctor example.com | grep -A2 Rotation
```

Cost/safety limits live in `.env` (`REHUNT_ROTATE_MAX_DEPLOYS`,
`REHUNT_ROTATE_MAX_REQUESTS`, `REHUNT_ROTATE_TTL`, …). Gateways are tagged and
deleted when the target process exits; `REHUNT_ROTATE_KEEP=1` keeps them for
debugging. Only Rehunt's HTTP layer is routed; `httpx`/`katana`/`naabu` remain
direct by design.

## 3. Monitor

```bash
tail -f logs/batch.log
ps -eo pid,etime,cmd | grep -E "[r]un_targets.py|[r]ehunt.py"
grep -n "^\[[0-9]*/21\]" logs/batch.log | tail
```

`logs/batch.json` is rewritten after every target. A target marked `ok` is
complete; `partial` means one step failed (usually the JS analyze step) and it
will be retried on the next run.

## 4. Resume after a stop, reboot or crash

```bash
nohup .venv/bin/python scripts/run_targets.py \
  --targets-file targets.txt \
  --profile standard \
  --json-summary logs/batch.json \
  --resume \
  > logs/batch-resume.log 2>&1 &
```

`--resume` skips targets whose stored status is `ok`, keeps earlier results in
the summary, and retries `partial`/`failed` ones.

## 5. Post-run hygiene

Saved outputs must contain results only — no `[href]`, `[form]`, `[rendered]`
or status decorations:

```bash
.venv/bin/python scripts/clean_active_outputs.py targets --store

# verification: both commands must print nothing
grep -rnE "\[(href|form|rendered|fetched)\]" --include='*.txt' targets
LC_ALL=C grep -rl $'\x1b' --include='*.txt' targets
```

The cleaner rewrites URL lists, removes ANSI colour, heals legacy
`browser.txt`/`hunt*.txt`/`potential*.txt` markers, converts old semantic prefixes to
`LABEL :: value`, normalises raw dnsx lines to `host TYPE value`, repairs
`hunt*.json`, and (with `--store`) reconciles marker-bearing keys in the
SQLite/JSON asset store.

## 6. Notes

- A WAF/datacenter block is not a code failure. `403`/`429` from an apex is
  reported as `blocked` and that host is skipped for the rest of the stage.
  Retry later from another IP; the cache is incremental.
- Keep `.env` secret. Rotate any Shodan/Chaos/GitHub tokens that were shared in
  a chat window.
- `REHUNT_IDENTITY_SALT` changes which browser identity each host sees between
  runs; leaving it unset keeps one identity per host across stages.
- Profiles: `fast` for triage, `standard` for normal runs, `deep` for the
  strongest browser coverage, `stealth` to disable active probes.
