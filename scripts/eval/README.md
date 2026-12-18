# E2E eval runner

`run_e2e.py` is the reproducible real-provider and deterministic-footprint eval harness for PwnTerm. See [`docs/EVAL.md`](../../docs/EVAL.md) for methodology and the v1.1.6 results.

Quick usage:

```bash
# deterministic footprint only (local mock, no API key)
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios footprint

# all scenarios against a real provider (consumes tokens)
python3 scripts/eval/run_e2e.py --binary ./pwnterm --scenarios all \
  --config ~/.pwnterm/config.json --label v1.1.6 --out /tmp/pwnterm-eval.json
```

The script never prints the API key. Real scenarios copy the supplied config into a temporary `PWNTERM_HOME` (0600), run with `-p --json --yes` and an opt-in request trace, then delete the temporary directory. The BOLA scenario starts a loopback-only intentionally vulnerable fixture; do not point eval prompts at systems you are not authorized to test.
