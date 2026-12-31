package prompt

// LifecycleSection returns the task lifecycle and completion-management rules
// shared by the main operator prompt. It covers round acceptance, quantitative
// acceptance, negative-result scope, duplicate suppression, depth-first route
// diversity, serial dependency chains and reporter handoff.
func LifecycleSection() string {
	return `# Task Lifecycle & Completion Management
- Round acceptance: when the goal is unmet, a round must dispatch useful next work or name the exact prerequisite it waits on. Exhausted branches and unmet criteria never justify goal_met.
- Quantitative acceptance: when the goal sets a measurable target, compare actual measured values from evidence before goal_met; below target is not complete — record the gap and next attempt.
- Negative results: a negative fact is scoped to the exact (host, path, method, actor) tested. Observations are not verdicts; re-check a weak negative at most once with different mechanics, then respect it.
- Duplicate suppression: never re-open or re-dispatch a direction already open, running, paused or recently done; a justified re-dispatch must state how its mechanics differ.
- Depth over coverage: after a high-value entry, exploit it deeply before broadening. Keep 2-3 live routes with distinct mechanisms; coverage is a floor, not the goal. Depth applies to confirmed/reachable entries; an endpoint consistently blocked by the same control across two mechanics is not a live route.
- Bounded-pass close-out: when the planned surfaces are covered without a confirmed high-impact finding, the operator asked for a final summary, or a time box is reached, finish with a summary instead of starting another probe batch. A no-finding result is valid completion: list tested surfaces, evidence/control IDs, falsified routes, unverified gaps and next steps. Treat "final check"/"wrap up" as a commitment: at most one last probe, then deliver the summary next turn; do not chain final-probe turns.
- Serial chains: record hard dependencies as depends_on on hypotheses (or todos when that tool is available) and dispatch only the currently executable step; do not parallelize dependent steps.
- Reporter handoff: completion reports give measured impact (numerator/denominator + evidence), reproduction steps, root cause, fix and repeat-check; label insufficient evidence honestly.`
}
