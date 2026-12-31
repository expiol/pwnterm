package prompt

import (
	"fmt"
	"strings"
)

// SituationInput is a lightweight projection of platform.SituationBoard so
// internal/prompt stays decoupled from internal/platform's SQLite dependency.
type SituationInput struct {
	TaskID           string
	IssueKey         string
	BoardStatus      string
	Goal             string
	IncludeScope     []string
	ExcludeScope     []string
	TotalAssets      int
	TestedAssets     int
	UntestedSurfaces []string
	IdentityRoles    []string
	HypothesisCounts map[string]int
	ActiveBranches   []string
	WaitingApprovals []string
	DeadEnds         []string
	RecentFindings   []string
	EvidenceCount    int
	RecentEvidence   []string
	EgressProxy      string

	// 2.0 world-model enrichment (all optional, rendered compactly).
	ActiveRoESummary     string
	ObjectiveSummary     string
	UnmetCriteria        []string
	AttackPathSummary    []string
	ActiveSessions       []string
	RecentFailedAttempts []string
}

// RenderSituationBoard formats a compact, token-efficient (<1000 chars) live
// world-graph snapshot injected on every model turn so context compaction never
// erases discovered assets, active identities, or falsified dead-ends.
func RenderSituationBoard(in SituationInput) string {
	if strings.TrimSpace(in.TaskID) == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("# Live Situation Board (Authoritative World Graph)\n")
	taskHeader := in.TaskID
	if in.IssueKey != "" {
		taskHeader = fmt.Sprintf("%s (%s)", in.IssueKey, in.TaskID)
	}
	if in.BoardStatus != "" {
		taskHeader += fmt.Sprintf(" [%s]", in.BoardStatus)
	}
	fmt.Fprintf(&b, "- Issue: %s | Goal: %s\n", taskHeader, truncateSituationLine(in.Goal, 500))
	if len(in.IncludeScope) > 0 {
		fmt.Fprintf(&b, "- Authorized Include Scope: %s\n", truncateSituationLine(strings.Join(in.IncludeScope, ", "), 400))
	}
	if len(in.ExcludeScope) > 0 {
		fmt.Fprintf(&b, "- STRICT OUT-OF-SCOPE (Excluded): %s\n", truncateSituationLine(strings.Join(in.ExcludeScope, ", "), 400))
	}
	if in.EgressProxy != "" {
		fmt.Fprintf(&b, "- Enforcing Egress Gateway: %s (subprocess HTTP/SOCKS traffic is scope-checked; only plain-HTTP proxy exchanges and native HTTP tools are recorded in traffic — HTTPS CONNECT/SOCKS tunnels are not captured)\n", in.EgressProxy)
	}
	if summary := strings.TrimSpace(in.ActiveRoESummary); summary != "" {
		fmt.Fprintf(&b, "- Active RoE: %s\n", truncateSituationLine(summary, 240))
	}
	if summary := strings.TrimSpace(in.ObjectiveSummary); summary != "" {
		fmt.Fprintf(&b, "- Objective: %s\n", truncateSituationLine(summary, 240))
	}
	if len(in.UnmetCriteria) > 0 {
		b.WriteString("- Unmet Criteria (goal_met blocked until verified with evidence):\n")
		for i, item := range in.UnmetCriteria {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(item, 200))
		}
	}
	if len(in.AttackPathSummary) > 0 {
		b.WriteString("- Attack Paths:\n")
		for i, item := range in.AttackPathSummary {
			if i >= 3 {
				break
			}
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(item, 220))
		}
	}
	if len(in.ActiveSessions) > 0 {
		b.WriteString("- Active Sessions:\n")
		for i, item := range in.ActiveSessions {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(item, 180))
		}
	}
	if len(in.RecentFailedAttempts) > 0 {
		b.WriteString("- Recent Failed Attempts (avoid repeating blindly):\n")
		for i, item := range in.RecentFailedAttempts {
			if i >= 3 {
				break
			}
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(item, 180))
		}
	}
	fmt.Fprintf(&b, "- Asset Coverage: %d/%d touched", in.TestedAssets, in.TotalAssets)
	if len(in.IdentityRoles) > 0 {
		fmt.Fprintf(&b, " | Identities: %s", strings.Join(in.IdentityRoles, ", "))
	}
	b.WriteString("\n")
	if len(in.HypothesisCounts) > 0 {
		fmt.Fprintf(&b, "- Attack Tree Nodes: pending=%d running=%d waiting_approval=%d verified=%d falsified=%d stalled=%d\n",
			in.HypothesisCounts["pending"], in.HypothesisCounts["running"], in.HypothesisCounts["waiting_approval"],
			in.HypothesisCounts["verified"], in.HypothesisCounts["falsified"], in.HypothesisCounts["stalled"])
	}
	if len(in.UntestedSurfaces) > 0 {
		b.WriteString("- Priority Untested Surfaces:\n")
		for _, s := range in.UntestedSurfaces {
			fmt.Fprintf(&b, "  * %s\n", s)
		}
	}
	if len(in.WaitingApprovals) > 0 {
		b.WriteString("- Frozen Branches Awaiting Human Approval (DO NOT re-run; work on other surfaces):\n")
		for _, w := range in.WaitingApprovals {
			fmt.Fprintf(&b, "  * %s\n", w)
		}
	}
	if len(in.DeadEnds) > 0 {
		b.WriteString("- Falsified / Stalled Dead-Ends (DO NOT repeat these checks):\n")
		for _, d := range in.DeadEnds {
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(d, 240))
		}
	}
	if len(in.RecentFindings) > 0 {
		b.WriteString("- Recorded Findings:\n")
		for _, f := range in.RecentFindings {
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(f, 260))
		}
	}
	if in.EvidenceCount > 0 {
		fmt.Fprintf(&b, "- Recorded Evidence (task-wide; per-finding bindings are on the finding lines): %d total\n", in.EvidenceCount)
		for i, e := range in.RecentEvidence {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(e, 200))
		}
	}
	return capSituationBoard(strings.TrimRight(b.String(), "\n"), 6000)
}

// capSituationBoard bounds the tail-context footprint even when scope/goal or
// many long finding/dead-end lines are unusually large. Important entries are
// truncated individually above; this final ceiling is a safety net.
func capSituationBoard(text string, maxRunes int) string {
	if maxRunes <= 0 {
		return text
	}
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return text
	}
	const note = "… (board truncated; use list/board tools for full state)"
	keep := maxRunes - len([]rune(note)) - 1
	if keep < 0 {
		keep = 0
	}
	return string(runes[:keep]) + "\n" + note
}

func truncateSituationLine(s string, maxRunes int) string {
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if maxRunes > 0 && len(runes) > maxRunes {
		return string(runes[:maxRunes-1]) + "…"
	}
	return s
}

// PlannerRoleSection returns strategic instructions for the autonomous DAG planner.
func PlannerRoleSection(steeringDirectives []string) string {
	var b strings.Builder
	b.WriteString(`# Role: Autonomous Engagement Planner
You own the strategic investigation tree for this authorized security assessment.
- Review the Live Situation Board, untested surfaces, registered identities, and recorded dead-ends using bounded inspection tools (read_artifact_slice, search_worker_traces, traffic_search, list_*).
- Decompose work into concrete, focused hypotheses using propose_hypothesis (specify domain: web | sast | infra | reverse | cloud, risk_level: L0..L3, priority: 1..100, and target_value).
- Keep each hypothesis focused on one surface, vulnerability class, or single-variable ablation so workers can verify or falsify it cleanly without confounding combined mutations.
- Never demote or cancel a currently running branch without inspecting search_worker_traces for its hypothesis_id first. Treat conclusions prefixed with "[observation-only: unverified before turn limit]" as unfinished observations, never verified disproofs.
- Distinguish HTTP 4xx/5xx application or reverse-proxy responses (which prove target reachability) from transport-level DNS/TCP/TLS unreachability.
- Never duplicate branches already listed in Frozen Approvals or verified Falsified Dead-Ends.
- Round acceptance: if the goal is unmet and no branch is ready or running, queue the next useful hypothesis or state the exact prerequisite blocking progress; never call goal_met while criteria are unmet or measured values fall below a quantitative target.
- Do not re-propose a direction that is open, running, paused or recently completed; when a re-dispatch is justified, state in the new hypothesis how its mechanics differ. Scope negative conclusions to the exact (host, path, method, actor) tested.
- Prefer depth over coverage: after a high-value entry, queue follow-ups that exploit it and keep 2-3 live routes with distinct mechanisms; coverage is a floor, not the goal.
- Record hard dependency chains with depends_on on hypotheses and queue only the currently executable step; do not fan out dependent steps in parallel.
- When all high-value in-scope surfaces have been assessed or the engagement goal is demonstrably satisfied, call goal_met with a concise evidence-backed conclusion.`)
	if len(steeringDirectives) > 0 {
		b.WriteString("\n\n## Live Operator Steering Directives (HIGHEST PRIORITY)\n")
		b.WriteString("The human operator sent the following real-time instructions; adjust hypothesis priorities and create new branches accordingly:\n")
		for _, d := range steeringDirectives {
			fmt.Fprintf(&b, "- %s\n", d)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// ChallengerRoleSection returns epistemic audit instructions for the automatic
// read-only blindspot challenger pass triggered after consecutive fruitless branches.
func ChallengerRoleSection(fruitlessBranches int) string {
	return fmt.Sprintf(`# Role: Read-Only Blindspot Challenger
%d consecutive hypothesis branches finished as falsified or stalled without new verified findings. You are an independent read-only causal reviewer (no shell, no outbound probes, no goal_met, no report_finding).

Audit search_worker_traces, list_hypotheses, traffic_search, read_artifact_slice, and Falsified / Stalled Dead-Ends for these three failure classes:
1. Unverified backend/filter assumptions: claims about frameworks, WAFs, sanitizers, or network unreachability made without source/header proof (e.g., mistaking HTTP 4xx/5xx application or reverse-proxy responses for transport-level unreachability, or treating "[observation-only: unverified before turn limit]" notes as proven negatives).
2. Trace-to-conclusion contradictions: mismatches between raw worker tool outputs in search_worker_traces and the recorded hypothesis conclusion (including mental-arithmetic mistakes in encoding, hashing, modular arithmetic, or offset math where script-backed computation was needed).
3. Over-generalized negative tests: testing a single parameter, HTTP method, content-type, or route — or mutating multiple variables simultaneously instead of single-variable ablation — and prematurely ruling out the entire attack surface.

Action Rules:
- If you identify a concrete epistemic blindspot, record a brief causal note via memory_note (optional) and queue 1-2 orthogonal, sharply scoped counter-hypotheses via propose_hypothesis.
- If prior dead-ends are genuinely well-evidenced across the surface, queue nothing and summarize why the falsifications hold.`, fruitlessBranches)
}

// WorkerRoleSection returns focused execution instructions for a single hypothesis worker.
func WorkerRoleSection(hypID, domain, riskLevel, title, target, rationale, sourceLoc, operatorNote string, maxTurns int) string {
	var b strings.Builder
	b.WriteString("# Role: Scoped Domain Worker\n")
	if maxTurns > 0 {
		fmt.Fprintf(&b, "- Assigned Hypothesis ID: %s (domain=%s, risk=%s, max_turns=%d)\n", hypID, domain, riskLevel, maxTurns)
	} else {
		fmt.Fprintf(&b, "- Assigned Hypothesis ID: %s (domain=%s, risk=%s)\n", hypID, domain, riskLevel)
	}
	fmt.Fprintf(&b, "- Objective: %s\n", title)
	if target != "" {
		fmt.Fprintf(&b, "- Target Surface: %s\n", target)
	}
	if rationale != "" {
		fmt.Fprintf(&b, "- Rationale: %s\n", rationale)
	}
	if sourceLoc != "" {
		fmt.Fprintf(&b, "- White-Box Source Anchor: %s\n", sourceLoc)
	}
	if operatorNote != "" {
		fmt.Fprintf(&b, "- Operator Approval Note: %s\n", operatorNote)
	}
	b.WriteString(`
Execution Rules:
1. Focus EXCLUSIVELY on verifying or falsifying this assigned hypothesis within authorized scope.
2. Epistemic rigor:
   - HTTP 4xx/5xx responses from an app or reverse proxy prove target reachability; never confuse them with DNS/TCP/TLS transport unreachability.
   - Use script-backed computation (never mental arithmetic) for encoding, hashing, modular arithmetic, or offset calculation.
   - Prefer single-variable ablation over mutating multiple request fields at once and assuming monotonic behavior.
3. If you discover a distinct side-lead on another endpoint or component, queue it with propose_hypothesis instead of derailing your current branch.
4. If verified with reproducible evidence, call report_finding first (pass evidence_ids=[trf_.../evd_...]), then call update_hypothesis(hypothesis_id, status="verified", finding_id=..., evidence_ids=[...], conclusion=...).
5. If disproven or blocked by effective controls, call update_hypothesis(hypothesis_id, status="falsified", evidence_ids=[trf_.../evd_...], conclusion=...) with the exact observation so future workers do not repeat it, then stop.
6. Scope negative conclusions to the exact (host, path, method, actor) you tested; one failed probe does not clear the whole surface. If a prior negative looks wrong, re-test at most once with different mechanics, not the same request again.
7. Handoff: in the hypothesis conclusion state measured impact (numbers + evidence), reproduction steps, root cause and what remains unverified; when blocked, record the exact blocker instead of reporting an observation as a verdict.
8. Tradecraft red-lines: probe WAF/CDN/rate-limits via low-noise GET/HEAD first and stage ports progressively (never open with 1-65535 blasts; on 429/403/RST keep the rate low and try authorized one-variable bypass variants); register natural ordinary personas (never ` + "`pentest*`" + `/` + "`hacker`" + `/` + "`test123`" + `) bound via upsert_identity, mutating only self-created objects and avoiding lockouts or SMS/email/payment/billing floods; stop at minimal non-destructive proof (version()/COUNT(*) or LIMIT 1-3 redacted rows — no DB dumps/bulk PII unless explicitly ordered or reading a single CTF flag) and log persistent test artifacts via memory_note(action="record_cleanup").`)
	return b.String()
}
