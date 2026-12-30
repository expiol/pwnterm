# Trace-Driven Improvements in v3.11.0

This release was driven by the real SRC/lab trace corpus and the recent PWN-43
lab run, not only by feature ideas. The trace sample covers 14 PwnTerm run
segments, 244 LLM calls and 377 tool calls; PWN-43 is the most recent end-to-end
WAF-bypass run.

## What the traces showed

1. **Candidate findings were never promoted.** All five traced findings were
   candidates; `run_oracle`/`record_retest` were never called. In PWN-43 the
   model tried `run_oracle boolean-diff` but the encoded finding URL `/%66lag`
   and literal control `/flag` were treated as different normalized paths.
2. **Oracle success and GoalGate were disconnected.** Even if the oracle had
   passed, its new evidence was linked only to the finding, not to the criteria
   that referenced the finding's supporting evidence. GoalGate would have
   remained blocked.
3. **Zero criteria bypassed GoalGate.** `goal_met` and run finalization only
   checked the gate when `TotalRequired > 0`. With no criteria, a run could be
   marked `verified` without any trusted-verified evidence; 20/20 `verified`
   runs in the database had zero criteria.
4. **`manage_criteria set_objective` was not atomic.** A rejected second
   criterion left the objective and first criterion saved.
5. **Closing UX was ambiguous.** A `milestone=completed` comment said a
   deliverable was posted but did not generate a report or move the board.
6. **Candidate output lacked a concrete next step.** The model saw the reason
   and traffic hints, but not an explicit "bind real evidence, then run an
   oracle" instruction.
7. **Live re-run found two more gaps.** The agent called `run_oracle
   unauth-exposure` with `flag` as the sensitive marker and was rejected by the
   marker pattern; it then set `board_status=done` directly through
   `configure_engagement`, producing a done task with a partial run and a
   candidate finding.

## What v3.11.0 changes

- **Oracle path matching:** percent-encoded RFC 3986 unreserved characters are
  decoded for URL binding, so `/%66lag` and `/flag` can be the two sides of a
  WAF-bypass boolean diff. Reserved escapes such as `%2F` stay distinct.
- **Candidate next step:** `report_finding` tells the model to bind real traffic
  first and then run a deterministic oracle or operator verification; it also
  names missing quote/control evidence for high/critical authz/authn claims.
- **Oracle → criteria sync:** a positive oracle links its new evidence to
  criteria already bound to the finding's supporting evidence and promotes
  non-falsified partial/unmet criteria to verified.
- **GoalGate enforcement:** `goal_met` and run finalization now use
  `gate.Allowed` directly, including the zero-criteria case.
- **Atomic criteria writes:** `set_objective` preflights every criterion before
  writing the objective or any criterion.
- **Closure warning:** a completed/in_review milestone comment warns when the
  board did not move and no report was generated, and points to
  `configure_engagement action=report`.
- **Flag marker + board-done gate:** `unauth-exposure` accepts `flag` as a
  literal sensitive marker, and agent-facing `board_status=done` is refused
  while GoalGate is blocked.

## Remaining follow-ups

- Structured `observation_scope` for negative results.
- Coverage frontier/waiver UX beyond the top untested assets.
- A default-agent wrap-up handoff (no specialized reporter/retester role).
- Optional operator-confirmed report generation from a completed milestone.

## Live validation

After the fixes, a fresh isolated lab run (PWN-45, `run_157cfb3e7962`) completed
the full loop:

- `run_oracle unauth-exposure` on `http://lab-target:8080/%66lag` with the
  literal `flag` marker returned `vulnerable` and recorded
  `deterministic_rule` evidence `evd_or_b6d2fa0d96697b0b090f5026`.
- The finding became `confirmed` (`fnd_144d9159a0bd`).
- The run finished `completed/verified`, the task finished `done`, and the
  `configure_engagement board_status=done` call was allowed only after the
  trusted oracle evidence existed.

The earlier PWN-44 run showed the failure mode before the final fixes: the agent
was rejected on the `flag` marker, then set `board_status=done` directly and
left a done task with a partial run and a candidate finding.
