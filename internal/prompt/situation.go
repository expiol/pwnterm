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
	fmt.Fprintf(&b, "- Issue: %s | Goal: %s\n", taskHeader, in.Goal)
	if len(in.IncludeScope) > 0 {
		fmt.Fprintf(&b, "- Authorized Include Scope: %s\n", strings.Join(in.IncludeScope, ", "))
	}
	if len(in.ExcludeScope) > 0 {
		fmt.Fprintf(&b, "- STRICT OUT-OF-SCOPE (Excluded): %s\n", strings.Join(in.ExcludeScope, ", "))
	}
	if in.EgressProxy != "" {
		fmt.Fprintf(&b, "- Enforcing Egress Gateway: %s (all subprocess HTTP/SOCKS traffic is scope-checked & recorded)\n", in.EgressProxy)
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
			fmt.Fprintf(&b, "  * %s\n", d)
		}
	}
	if len(in.RecentFindings) > 0 {
		b.WriteString("- Recorded Findings:\n")
		for _, f := range in.RecentFindings {
			fmt.Fprintf(&b, "  * %s\n", f)
		}
	}
	if in.EvidenceCount > 0 {
		fmt.Fprintf(&b, "- Recorded Proofs (%d):\n", in.EvidenceCount)
		for i, e := range in.RecentEvidence {
			if i >= 4 {
				break
			}
			fmt.Fprintf(&b, "  * %s\n", truncateSituationLine(e, 200))
		}
	}
	return strings.TrimRight(b.String(), "\n")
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
- Review the Live Situation Board, untested surfaces, registered identities, and recorded dead-ends.
- Decompose work into concrete, focused hypotheses using propose_hypothesis (specify domain: web | sast | infra | reverse | cloud, risk_level: L0..L3, priority: 1..100, and target_value).
- Keep each hypothesis focused on one surface, vulnerability class, or trust boundary so workers can verify or falsify it cleanly.
- Never duplicate branches already listed in Frozen Approvals or Falsified Dead-Ends.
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
2. If you discover a distinct side-lead on another endpoint or component, queue it with propose_hypothesis instead of derailing your current branch.
3. If verified with reproducible evidence, call report_finding first (pass evidence_ids=[trf_.../evd_...]), then call update_hypothesis(hypothesis_id, status="verified", finding_id=..., evidence_ids=[...], conclusion=...).
4. If disproven or blocked by effective controls, call update_hypothesis(hypothesis_id, status="falsified", evidence_ids=[trf_.../evd_...], conclusion=...) with the exact observation so future workers do not repeat it, then stop.`)
	return b.String()
}
