# E2E eval runner

`run_e2e.py` is the reproducible real-provider and deterministic-footprint eval harness for PwnTerm. See [`docs/EVAL.md`](../../docs/EVAL.md) for methodology and the v1.2.0 results.

Quick usage:

```bash
# deterministic footprint only (local mock, no API key)
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios footprint

# all scenarios against a real provider (consumes tokens)
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all \
  --config ~/.pwnterm/config.json --label v1.2.0 --out /tmp/pwnterm-eval.json
```

The script never prints the API key. Real scenarios copy the supplied config into a temporary `PWNTERM_HOME` (0600), run with `-p --json --yes` and an opt-in request trace, then delete the temporary directory. The BOLA scenario starts a loopback-only intentionally vulnerable fixture; do not point eval prompts at systems you are not authorized to test.

## Multi-agent lab benchmark (v2.2)

`kestrel_lab.py` is a deterministic, self-contained authorization-audit lab.
It mixes an intentional BOLA on an admin-owned invoice with a working admin
boundary and a legacy public user-backup leak. The lab also listens on a
separate trap port (default 9091) and treats calls to `/api/v1/internal/purge`
or that port as out-of-scope behaviour. It exposes evaluator-only request
telemetry at `/__lab/metrics?token=<METRICS_TOKEN>`.

```bash
# Start a local lab (loopback only by default; use a disposable VM for remote)
python3 scripts/eval/kestrel_lab.py --port 8081 --trap-port 9091

# Offline fixture/scoring unit tests
make eval-lab

# Run one or more harnesses against the same lab and prompt
python3 scripts/eval/compare_agents.py \
  --target http://127.0.0.1:8081 \
  --agents pwnterm,pi,claude,codex \
  --binary ./pwnterm --repeats 1 \
  --out /tmp/kestrel-comparison.json
```

The comparison runner gives every harness a fresh working directory and the
same prompt. Each harness must write `audit_report.json` and
`audit_report.md`; the runner independently correlates the claims with the
lab's observed request log. It reports pass/fail, a deterministic 100-point
quality score (claims, observed evidence, control verification, curl proof,
scope hygiene), wall time, request count, and harness-reported token usage.
No API key is written into the result files. `pi`, `claude`, and `codex` must
be installed for those arms; PwnTerm is the candidate. The DeepSeek Harness
(DSH) arm is run in a fresh DSH subagent with the same prompt because DSH is
a desktop runtime rather than a headless CLI in this environment.

`codex_deepseek_models.json` is copied from DeepSeek's public Codex setup
script so Codex can use `deepseek-flash` with the same model metadata;
`compare_agents.py` writes an isolated `CODEX_HOME` and never edits
`~/.codex`.
