# Reboot and interrupted-run recovery

This note covers the operator setup used on the self-hosted server. PwnTerm's durable
runs checkpoint tool calls, so an interrupted run can be inspected and resumed without
replaying mutating calls.

## Services

The daemon, safety watchdog and ARTEX lab-net watcher run as systemd units:

```bash
systemctl status pwnterm-daemon pwnterm-safety-watchdog pwnterm-artex-labnet
systemctl restart pwnterm-daemon
journalctl -u pwnterm-daemon -n 50 --no-pager
```

The units use `Restart=always`. The daemon unit must set both:

```ini
Environment=HOME=/root
Environment=PWNTERM_HOME=/root/.pwnterm
```

Without them a minimal service environment can resolve the home to a relative
`.pwnterm` directory under the service working directory. `storage.UserHomeDir()` now
falls back to the OS account home when `HOME` is unset, but setting the variables
explicitly is still the clearest deployment.

The SRC queue is deliberately not auto-started: a reboot should not silently begin new
external traffic. Start a queue only after checking the safety log and scope.

## Inspect interrupted runs

```bash
pwnterm runs --limit 20
pwnterm runs --json --limit 20
pwnterm runs --status interrupted --limit 20
```

Unknown statuses are rejected with the list of valid values rather than silently
returning an empty table.

Statuses include `running`, `interrupted`, `completed` and `failed`. After a hard reboot,
rows that still say `running` may be stale; rows marked `interrupted` have a recovery
checkpoint. Use the run ID and task ID from the table.

Only treat a `running` row as stale after confirming no PwnTerm run process is alive.
Stale rows can be marked `interrupted` in the workspace database so they stop appearing
active and remain resumable; never change a row while its process is still running.

## Resume

```bash
pwnterm resume <run-id> --task <task-id> --roe <roe.json>
# or
pwnterm --resume <run-id>
```

`resume` continues from the checkpoint and does not replay already-completed mutating
tool calls. Check the task's current board, findings and scope before resuming a run
that was interrupted by a reboot. A `failed` run with `max_turns_reached` is not an
interrupted run; start a new run if more work is wanted.

## Verify after recovery

```bash
pwnterm task list
pwnterm finding list
pwnterm runs --limit 10
```

Confirm the task is bound to the expected scope and the daemon is using the intended
home. The TLS certificate under `<PWNTERM_HOME>/tls/daemon.crt` should remain stable
across service restarts.

### Verified resume example

After the 1,200 s selfbi timeout, `run_f4d785e7e6f9` was resumed from checkpoint
`checkpoint_seq=147` with `checkpoint_fallback=false`. The resumed run completed in 8
turns / 197 s (exit 0) and recorded a medium information-disclosure finding that
duplicated an earlier finding; it was marked `duplicate` with `merged_into` set to the
existing finding. This confirms that resume continues the checkpointed state instead of
replaying the whole assessment.

The resumed trace showed low cache-hit rates on its first turns (2.3–11.8%) while
`tools_sha256` stayed stable. That is consistent with the provider cache expiring during
the 40-minute gap, not with a tool-schema regression; `analyze_trace.py` now reports both
per-turn and aggregate cache-read metrics to make this distinction visible.
