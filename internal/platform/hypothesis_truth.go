package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// =============================================================================
// Hypothesis prerequisites + evidence truth (P1-A/C)
//
// Attack-chain prerequisites live on Hypothesis.DependsOn (depends_on_json);
// there is no separate attack_chain table. A prerequisite is satisfied only
// when the dependency hypothesis is BOTH:
//
//   - workflow status = "verified" (a model-set status), AND
//   - evidence-backed by the shared server-side verification authority: at
//     least one evidence item linked with target_kind='hypothesis' and
//     relation supports/reproduces is trusted-verified by deterministic_rule or
//     operator (verifier_agent does not count), and there is no trusted
//     contradiction.
//
// A checkpoint flag such as operator_approved, or merely being frozen, never
// satisfies a prerequisite. HypothesisTruth is read-time derived (no persisted
// column) and also carries the evidence grade: evidence_backed when the above
// holds, otherwise possible.
// =============================================================================

// MaxHypothesisDependencies bounds the depends_on list of one hypothesis.
const MaxHypothesisDependencies = 16

// ErrHypothesisDependency marks invalid depends_on input: self references,
// cycles, missing/cross-task dependencies and too many prerequisites.
var ErrHypothesisDependency = errors.New("invalid hypothesis dependency")

// Evidence grades used by hypotheses and attack paths. The grade is derived at
// read time from the shared evidence/verification ledger; it is not stored.
const (
	EvidenceGradeBacked   = "evidence_backed"
	EvidenceGradePossible = "possible"
)

func evidenceGrade(verified bool) string {
	if verified {
		return EvidenceGradeBacked
	}
	return EvidenceGradePossible
}

// HypothesisTruth is the read-time evidence authority of one hypothesis. It is
// never persisted. Verified is true only when the hypothesis status is
// "verified" AND trusted evidence backs it AND there is no trusted
// contradiction. EvidenceGrade is evidence_backed exactly when Verified.
type HypothesisTruth struct {
	HypothesisID   string `json:"hypothesisId"`
	Status         string `json:"status,omitempty"`
	Verified       bool   `json:"verified"`
	EvidenceGrade  string `json:"evidenceGrade"`
	Reason         string `json:"reason,omitempty"`
	EvidenceBacked bool   `json:"evidenceBacked"`

	SupportingEvidenceIDs   []string `json:"supportingEvidenceIds,omitempty"`
	VerifiedEvidenceIDs     []string `json:"verifiedEvidenceIds,omitempty"`
	UnverifiedEvidenceIDs   []string `json:"unverifiedEvidenceIds,omitempty"`
	ContradictedEvidenceIDs []string `json:"contradictedEvidenceIds,omitempty"`
	TrustedContradictionIDs []string `json:"trustedContradictionIds,omitempty"`
	MissingEvidenceIDs      []string `json:"missingEvidenceIds,omitempty"`
	VerifiedBy              []string `json:"verifiedBy,omitempty"`
}

// HypothesisView is the list_hypotheses projection: the stored hypothesis plus
// derived readiness, evidence grade and blockers. Ready means every dependency
// requirement is satisfied AND the target gate does not block the target; a
// pending hypothesis with Ready=true is claimable. Blockers explain why not.
type HypothesisView struct {
	Hypothesis
	Ready             bool            `json:"ready"`
	Claimable         bool            `json:"claimable"`
	EvidenceGrade     string          `json:"evidenceGrade"`
	Truth             HypothesisTruth `json:"truth"`
	Blockers          []string        `json:"blockers,omitempty"`
	UnmetDependencies []string        `json:"unmetDependencies,omitempty"`
	TargetGateState   string          `json:"targetGateState,omitempty"`
}

// hypothesisEvidenceLinks groups same-task hypothesis evidence links.
type hypothesisEvidenceLinks struct {
	supporting    map[string][]string // hypothesis id -> evidence ids (supports|reproduces)
	contradicting map[string][]string // hypothesis id -> evidence ids (contradicts)
}

// loadHypothesisEvidenceLinks loads evidence_links rows targeting hypotheses,
// joined to evidence so foreign-task evidence can never count.
func (s *Store) loadHypothesisEvidenceLinks(ctx context.Context, taskID string) (*hypothesisEvidenceLinks, error) {
	out := &hypothesisEvidenceLinks{
		supporting:    map[string][]string{},
		contradicting: map[string][]string{},
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return out, nil
	}
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT l.target_id, l.evidence_id, l.relation
		FROM evidence_links l JOIN evidence e ON e.id = l.evidence_id
		WHERE e.task_id = ? AND l.target_kind = 'hypothesis'`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var targetID, evidenceID, relation string
		if err := rows.Scan(&targetID, &evidenceID, &relation); err != nil {
			return nil, err
		}
		targetID, evidenceID = strings.TrimSpace(targetID), strings.TrimSpace(evidenceID)
		relation = strings.ToLower(strings.TrimSpace(relation))
		if targetID == "" || evidenceID == "" {
			continue
		}
		switch relation {
		case "supports", "reproduces":
			out.supporting[targetID] = appendUniqueString(out.supporting[targetID], evidenceID)
		case "contradicts":
			out.contradicting[targetID] = appendUniqueString(out.contradicting[targetID], evidenceID)
		}
	}
	return out, rows.Err()
}

// hypothesisTruth derives the truth state of one hypothesis from the shared
// verification ledger and the same-task hypothesis evidence links.
func hypothesisTruth(ledger *verificationLedger, links *hypothesisEvidenceLinks, h Hypothesis) HypothesisTruth {
	truth := HypothesisTruth{
		HypothesisID:  h.ID,
		Status:        h.Status,
		EvidenceGrade: EvidenceGradePossible,
	}
	statusVerified := strings.EqualFold(strings.TrimSpace(h.Status), HypothesisVerified)

	var supporting, contradicting []string
	if links != nil {
		supporting = append(supporting, links.supporting[h.ID]...)
		contradicting = append(contradicting, links.contradicting[h.ID]...)
	}
	sort.Strings(supporting)
	sort.Strings(contradicting)

	verifiedBy := map[string]bool{}
	for _, id := range supporting {
		if ledger == nil {
			truth.MissingEvidenceIDs = append(truth.MissingEvidenceIDs, id)
			continue
		}
		if _, ok := ledger.evidence[id]; !ok {
			truth.MissingEvidenceIDs = append(truth.MissingEvidenceIDs, id)
			continue
		}
		truth.SupportingEvidenceIDs = append(truth.SupportingEvidenceIDs, id)
		st := ledger.evidenceTruth(id)
		switch {
		case st.Verified:
			truth.VerifiedEvidenceIDs = append(truth.VerifiedEvidenceIDs, id)
			if st.VerifiedBy != "" {
				verifiedBy[st.VerifiedBy] = true
			}
		case st.Contradicted:
			truth.ContradictedEvidenceIDs = append(truth.ContradictedEvidenceIDs, id)
		default:
			truth.UnverifiedEvidenceIDs = append(truth.UnverifiedEvidenceIDs, id)
		}
	}
	// A contradicts-relation evidence item only carries authority when it is
	// itself trusted-verified (mirrors the attack-path edge contradiction rule).
	for _, id := range contradicting {
		if ledger == nil {
			continue
		}
		if _, ok := ledger.evidence[id]; !ok {
			continue
		}
		if ledger.evidenceTruth(id).Verified {
			truth.TrustedContradictionIDs = appendUniqueString(truth.TrustedContradictionIDs, id)
		}
	}
	truth.VerifiedBy = make([]string, 0, len(verifiedBy))
	for by := range verifiedBy {
		truth.VerifiedBy = append(truth.VerifiedBy, by)
	}
	sort.Strings(truth.VerifiedBy)

	trustedContradiction := len(truth.TrustedContradictionIDs) > 0 || len(truth.ContradictedEvidenceIDs) > 0
	trustedEvidence := len(truth.VerifiedEvidenceIDs) > 0

	var notes []string
	switch {
	case !statusVerified:
		notes = append(notes, fmt.Sprintf("status=%q; a prerequisite needs status=verified", strings.TrimSpace(h.Status)))
	case !trustedEvidence:
		notes = append(notes, "no hypothesis-linked evidence is trusted-verified by deterministic_rule or operator")
	case trustedContradiction:
		notes = append(notes, "trusted evidence contradicts this hypothesis")
	}
	if len(truth.VerifiedEvidenceIDs) > 0 && statusVerified && !trustedContradiction {
		truth.Verified = true
		truth.EvidenceGrade = EvidenceGradeBacked
		truth.EvidenceBacked = true
	}
	if len(truth.UnverifiedEvidenceIDs) > 0 {
		notes = append(notes, "linked evidence not trusted-verified by deterministic_rule or operator: "+strings.Join(truth.UnverifiedEvidenceIDs, ", "))
	}
	if len(truth.MissingEvidenceIDs) > 0 {
		notes = append(notes, "linked evidence missing from this task: "+strings.Join(truth.MissingEvidenceIDs, ", "))
	}
	if len(truth.TrustedContradictionIDs) > 0 {
		notes = append(notes, "trusted contradiction evidence: "+strings.Join(truth.TrustedContradictionIDs, ", "))
	}
	if len(truth.ContradictedEvidenceIDs) > 0 {
		notes = append(notes, "supporting evidence contradicted by trusted verification: "+strings.Join(truth.ContradictedEvidenceIDs, ", "))
	}
	if len(truth.SupportingEvidenceIDs) == 0 && len(truth.MissingEvidenceIDs) == 0 {
		notes = append(notes, "no hypothesis-linked evidence (supports/reproduces); model claims and checkpoint flags are not verification")
	}
	if statusVerified && len(notes) == 0 {
		notes = append(notes, "verified by trusted evidence")
	}
	truth.Reason = strings.Join(notes, "; ")
	return truth
}

// hypothesisAuthority is a snapshot of one task's hypothesis evidence truth.
type hypothesisAuthority struct {
	ledger *verificationLedger
	links  *hypothesisEvidenceLinks
	truths map[string]HypothesisTruth
}

func (s *Store) loadHypothesisAuthority(ctx context.Context, taskID string, hyps []Hypothesis) (*hypothesisAuthority, error) {
	ledger, err := s.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return nil, err
	}
	links, err := s.loadHypothesisEvidenceLinks(ctx, taskID)
	if err != nil {
		return nil, err
	}
	auth := &hypothesisAuthority{ledger: ledger, links: links, truths: map[string]HypothesisTruth{}}
	for _, h := range hyps {
		auth.truths[h.ID] = hypothesisTruth(ledger, links, h)
	}
	return auth, nil
}

// EvaluateHypothesisTruth computes the read-time evidence truth/grade of one
// hypothesis.
func (s *Store) EvaluateHypothesisTruth(ctx context.Context, h Hypothesis) (HypothesisTruth, error) {
	ledger, err := s.loadVerificationLedger(ctx, h.TaskID)
	if err != nil {
		return HypothesisTruth{}, err
	}
	links, err := s.loadHypothesisEvidenceLinks(ctx, h.TaskID)
	if err != nil {
		return HypothesisTruth{}, err
	}
	return hypothesisTruth(ledger, links, h), nil
}

// dependencyBlockersFor lists the unmet prerequisites of h. Each unmet
// prerequisite becomes both a machine-friendly id (UnmetDependencies) and a
// human-readable blocker string.
func dependencyBlockersFor(h Hypothesis, byID map[string]Hypothesis, truths map[string]HypothesisTruth) (blockers, unmet []string) {
	for _, depID := range h.DependsOn {
		depID = strings.TrimSpace(depID)
		if depID == "" {
			continue
		}
		dep, ok := byID[depID]
		if !ok {
			unmet = append(unmet, depID)
			blockers = append(blockers, fmt.Sprintf("dependency %s does not exist in this task", depID))
			continue
		}
		if strings.EqualFold(dep.Status, HypothesisVerified) {
			truth, hasTruth := truths[depID]
			if hasTruth && truth.Verified {
				continue
			}
			unmet = append(unmet, depID)
			switch {
			case hasTruth && (len(truth.TrustedContradictionIDs) > 0 || len(truth.ContradictedEvidenceIDs) > 0):
				blockers = append(blockers, fmt.Sprintf("dependency %s is verified but contradicted by trusted verification", depID))
			default:
				blockers = append(blockers, fmt.Sprintf("dependency %s is verified but has no trusted evidence (grade=%s)", depID, EvidenceGradePossible))
			}
			continue
		}
		unmet = append(unmet, depID)
		if strings.EqualFold(dep.Status, HypothesisFalsified) || strings.EqualFold(dep.Status, HypothesisStalled) {
			blockers = append(blockers, fmt.Sprintf("dependency %s is terminal (%s)", depID, dep.Status))
			continue
		}
		blockers = append(blockers, fmt.Sprintf("dependency %s is %s", depID, dep.Status))
	}
	return blockers, unmet
}

// buildHypothesisView derives readiness/grade/blockers for one hypothesis.
func (s *Store) buildHypothesisView(ctx context.Context, taskID string, h Hypothesis, byID map[string]Hypothesis, auth *hypothesisAuthority) (HypothesisView, error) {
	view := HypothesisView{Hypothesis: h, EvidenceGrade: EvidenceGradePossible}
	truths := map[string]HypothesisTruth{}
	if auth != nil {
		truths = auth.truths
		if truth, ok := truths[h.ID]; ok {
			view.Truth = truth
			view.EvidenceGrade = truth.EvidenceGrade
		}
	}
	blockers, unmet := dependencyBlockersFor(h, byID, truths)
	view.Blockers = append(view.Blockers, blockers...)
	view.UnmetDependencies = append(view.UnmetDependencies, unmet...)

	gate, err := s.CheckTargetGate(ctx, taskID, h.TargetValue)
	if err != nil {
		return HypothesisView{}, err
	}
	view.TargetGateState = gate.State
	if !gate.Allowed {
		view.Blockers = append(view.Blockers, "target gate: "+gate.Reason)
	}
	view.Ready = len(view.Blockers) == 0
	view.Claimable = view.Ready && strings.EqualFold(h.Status, HypothesisPending)
	return view, nil
}

// ListHypothesisViews returns the list_hypotheses projection with derived
// depends_on/ready/evidence grade/blockers for the requested status filter.
func (s *Store) ListHypothesisViews(ctx context.Context, taskID, status string, limit int) ([]HypothesisView, error) {
	taskID = strings.TrimSpace(taskID)
	limit = clampLimit(limit, 500)
	all, err := s.ListHypotheses(ctx, taskID, "all", 500)
	if err != nil {
		return nil, err
	}
	auth, err := s.loadHypothesisAuthority(ctx, taskID, all)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]Hypothesis, len(all))
	for _, h := range all {
		byID[h.ID] = h
	}
	status = strings.TrimSpace(status)
	views := make([]HypothesisView, 0, len(all))
	for _, h := range all {
		if status != "" && status != "all" && h.Status != status {
			continue
		}
		view, verr := s.buildHypothesisView(ctx, taskID, h, byID, auth)
		if verr != nil {
			return nil, verr
		}
		views = append(views, view)
		if len(views) >= limit {
			break
		}
	}
	return views, nil
}

// HypothesisViewFor returns the derived view of one hypothesis (used by tools
// and tests that already hold the stored hypothesis).
func (s *Store) HypothesisViewFor(ctx context.Context, h Hypothesis) (HypothesisView, error) {
	all, err := s.ListHypotheses(ctx, h.TaskID, "all", 500)
	if err != nil {
		return HypothesisView{}, err
	}
	auth, err := s.loadHypothesisAuthority(ctx, h.TaskID, all)
	if err != nil {
		return HypothesisView{}, err
	}
	byID := make(map[string]Hypothesis, len(all))
	for _, item := range all {
		byID[item.ID] = item
	}
	if _, ok := byID[h.ID]; !ok {
		byID[h.ID] = h
	}
	return s.buildHypothesisView(ctx, h.TaskID, h, byID, auth)
}

// normalizeHypothesisDependencyList trims, drops empties and dedupes while
// preserving first-seen order.
func normalizeHypothesisDependencyList(deps []string) []string {
	out := make([]string, 0, len(deps))
	seen := map[string]bool{}
	for _, raw := range deps {
		dep := strings.TrimSpace(raw)
		if dep == "" || seen[dep] {
			continue
		}
		seen[dep] = true
		out = append(out, dep)
	}
	return out
}

// parseHypothesisDependencies decodes depends_on_json defensively.
func parseHypothesisDependencies(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "[]" || raw == "null" {
		return nil
	}
	var deps []string
	if err := json.Unmarshal([]byte(raw), &deps); err != nil {
		return nil
	}
	return normalizeHypothesisDependencyList(deps)
}

// validateHypothesisDependencies normalizes h.DependsOn and validates it in the
// create transaction: dedupe, no self, max 16, every dep is a same-task existing
// hypothesis, and adding the edges must not create a dependency cycle.
func validateHypothesisDependencies(ctx context.Context, tx *sql.Tx, h *Hypothesis) error {
	deps := normalizeHypothesisDependencyList(h.DependsOn)
	h.DependsOn = deps
	if len(deps) == 0 {
		return nil
	}
	if len(deps) > MaxHypothesisDependencies {
		return fmt.Errorf("%w: at most %d dependencies allowed, got %d", ErrHypothesisDependency, MaxHypothesisDependencies, len(deps))
	}
	for _, dep := range deps {
		if dep == h.ID {
			return fmt.Errorf("%w: hypothesis %s cannot depend on itself", ErrHypothesisDependency, h.ID)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, depends_on_json FROM hypotheses WHERE task_id = ?`, h.TaskID)
	if err != nil {
		return err
	}
	graph := map[string][]string{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			_ = rows.Close()
			return err
		}
		graph[strings.TrimSpace(id)] = parseHypothesisDependencies(raw)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	for _, dep := range deps {
		if _, ok := graph[dep]; !ok {
			return fmt.Errorf("%w: dependency %s does not exist in task %s", ErrHypothesisDependency, dep, h.TaskID)
		}
	}
	// Existing hypotheses are always created through this validation, so the
	// stored graph is acyclic. Adding h only creates a cycle when a dependency
	// can already reach h through its own depends_on chain (h does not exist in
	// the stored graph yet, so it can only be reached at the end of a chain that
	// returns to h via the new edges). DFS from every dependency; if it can
	// reach h, report the concrete cycle path.
	graph[h.ID] = deps
	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := map[string]int{}
	var stack []string
	findCycle := func() []string {
		var cycle []string
		var dfs func(id string) bool
		dfs = func(id string) bool {
			state[id] = visiting
			stack = append(stack, id)
			for _, next := range graph[id] {
				if state[next] == visiting {
					start := 0
					for i, v := range stack {
						if v == next {
							start = i
							break
						}
					}
					cycle = append(append([]string(nil), stack[start:]...), next)
					return true
				}
				if state[next] == unvisited {
					if dfs(next) {
						return true
					}
				}
			}
			stack = stack[:len(stack)-1]
			state[id] = visited
			return false
		}
		for _, dep := range deps {
			if state[dep] == unvisited {
				if dfs(dep) {
					return cycle
				}
			}
		}
		return nil
	}
	if cycle := findCycle(); len(cycle) > 0 {
		return fmt.Errorf("%w: dependency cycle detected: %s", ErrHypothesisDependency, strings.Join(cycle, " -> "))
	}
	return nil
}

// isTerminalHypothesisStatus reports whether a prerequisite in this status can
// never become satisfied (and therefore falsifies its dependents).
func isTerminalHypothesisStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case HypothesisFalsified, HypothesisStalled:
		return true
	}
	return false
}

// CascadeTerminalDependents falsifies pending hypotheses whose prerequisite is
// terminal (falsified or stalled) and records why in Conclusion. It repeats
// until no more changes so a falsified dependent terminal-falsifies its own
// dependents too. It returns every hypothesis it changed.
func (s *Store) CascadeTerminalDependents(ctx context.Context, taskID string) ([]Hypothesis, error) {
	taskID = strings.TrimSpace(taskID)
	var cascaded []Hypothesis
	for pass := 0; pass < 64; pass++ {
		hyps, err := s.ListHypotheses(ctx, taskID, "all", 500)
		if err != nil {
			return cascaded, err
		}
		byID := make(map[string]Hypothesis, len(hyps))
		for _, h := range hyps {
			byID[h.ID] = h
		}
		changed := false
		for _, h := range hyps {
			// Pending dependents plus frozen (waiting_approval) ones: a frozen
			// branch can never become runnable once its prerequisite is terminal.
			if (!strings.EqualFold(h.Status, HypothesisPending) && !strings.EqualFold(h.Status, HypothesisWaitingApproval)) || len(h.DependsOn) == 0 {
				continue
			}
			var reasons []string
			for _, depID := range h.DependsOn {
				dep, ok := byID[strings.TrimSpace(depID)]
				if !ok || !isTerminalHypothesisStatus(dep.Status) {
					continue
				}
				reason := fmt.Sprintf("prerequisite hypothesis %s is %s", dep.ID, dep.Status)
				if c := strings.TrimSpace(dep.Conclusion); c != "" {
					reason += ": " + c
				}
				reasons = append(reasons, reason)
			}
			if len(reasons) == 0 {
				continue
			}
			h.Status = HypothesisFalsified
			h.Conclusion = "Prerequisite failed — " + strings.Join(reasons, "; ")
			updated, uerr := s.UpdateHypothesis(ctx, h)
			if uerr != nil {
				return cascaded, uerr
			}
			byID[h.ID] = updated
			cascaded = append(cascaded, updated)
			changed = true
		}
		if !changed {
			break
		}
	}
	return cascaded, nil
}

// RequeueRunningHypotheses resets leftover "running" hypotheses back to
// "pending" so a restarted task can re-dispatch them (no old worker survives a
// restart). The normal StopTask path already returns workers to pending.
func (s *Store) RequeueRunningHypotheses(ctx context.Context, taskID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE hypotheses SET status = ?, updated_at = ?
		WHERE task_id = ? AND status = ?`,
		HypothesisPending, ms(time.Now()), strings.TrimSpace(taskID), HypothesisRunning)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// snapshotVerifiedHypotheses records which hypotheses in taskID currently hold
// server-verified authority before an evidence verification write.
func (s *Store) snapshotVerifiedHypotheses(ctx context.Context, taskID string) map[string]bool {
	out := map[string]bool{}
	hyps, err := s.ListHypotheses(ctx, taskID, "all", 500)
	if err != nil || len(hyps) == 0 {
		return out
	}
	auth, err := s.loadHypothesisAuthority(ctx, taskID, hyps)
	if err != nil || auth == nil {
		return out
	}
	for _, h := range hyps {
		if auth.truths[h.ID].Verified {
			out[h.ID] = true
		}
	}
	return out
}

// cascadeContradictedHypothesisDependents appends a re-review note onto every
// downstream hypothesis (via DependsOn or ParentID, transitively) whose parent
// or prerequisite hypothesis lost verified authority when a trusted
// contradicted verification was recorded.
func (s *Store) cascadeContradictedHypothesisDependents(ctx context.Context, v EvidenceVerification, preVerified map[string]bool) error {
	if len(preVerified) == 0 {
		return nil
	}
	hyps, err := s.ListHypotheses(ctx, v.TaskID, "all", 500)
	if err != nil || len(hyps) == 0 {
		return err
	}
	postAuth, err := s.loadHypothesisAuthority(ctx, v.TaskID, hyps)
	if err != nil || postAuth == nil {
		return err
	}

	lostVerified := map[string]bool{}
	for id := range preVerified {
		if !postAuth.truths[id].Verified {
			lostVerified[id] = true
		}
	}
	if len(lostVerified) == 0 {
		return nil
	}

	// Build downstream adjacency (parent/prerequisite -> direct dependents).
	children := map[string][]string{}
	byID := make(map[string]Hypothesis, len(hyps))
	for _, h := range hyps {
		byID[h.ID] = h
		if pid := strings.TrimSpace(h.ParentID); pid != "" {
			children[pid] = appendUniqueString(children[pid], h.ID)
		}
		for _, depID := range h.DependsOn {
			depID = strings.TrimSpace(depID)
			if depID != "" {
				children[depID] = appendUniqueString(children[depID], h.ID)
			}
		}
	}

	// Collect affected downstream hypotheses and the lost ancestor IDs that
	// triggered re-review for each one.
	affectedAncestors := map[string][]string{}
	roots := make([]string, 0, len(lostVerified))
	for rootID := range lostVerified {
		roots = append(roots, rootID)
	}
	sort.Strings(roots)

	for _, rootID := range roots {
		visited := map[string]bool{rootID: true}
		queue := append([]string(nil), children[rootID]...)
		for len(queue) > 0 {
			curr := queue[0]
			queue = queue[1:]
			if visited[curr] {
				continue
			}
			visited[curr] = true
			affectedAncestors[curr] = appendUniqueString(affectedAncestors[curr], rootID)
			queue = append(queue, children[curr]...)
		}
	}

	affectedIDs := make([]string, 0, len(affectedAncestors))
	for id := range affectedAncestors {
		affectedIDs = append(affectedIDs, id)
	}
	sort.Strings(affectedIDs)

	for _, id := range affectedIDs {
		h, ok := byID[id]
		if !ok {
			continue
		}
		ancestors := affectedAncestors[id]
		sort.Strings(ancestors)
		note := fmt.Sprintf("[Re-review required] parent hypothesis %s lost verified status after contradicted evidence %s (%s)",
			strings.Join(ancestors, ", "), v.EvidenceID, v.VerifiedBy)
		if !strings.Contains(h.Conclusion, note) {
			if strings.TrimSpace(h.Conclusion) == "" {
				h.Conclusion = note
			} else {
				h.Conclusion = strings.TrimSpace(h.Conclusion) + "; " + note
			}
		}
		if h.Checkpoint == nil {
			h.Checkpoint = map[string]any{}
		}
		h.Checkpoint["needs_rereview"] = true
		h.Checkpoint["rereview_note"] = note
		_, _ = s.UpdateHypothesis(ctx, h)
	}
	return nil
}
