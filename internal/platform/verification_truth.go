package platform

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// =============================================================================
// Server-side verification truth (P0-0)
//
// The authority model is deliberately additive (no schema/types change):
//
//   - A Finding's `status` remains the workflow lifecycle. `candidate` is the
//     default state for an agent-reported finding that does not yet have
//     server-verified evidence; `open`/`confirmed`/`retest`/`fixed`/
//     `false_positive`/`duplicate` keep their previous workflow meanings.
//   - `verification` is NOT a persisted column. It is derived at read time from
//     the task's own evidence and evidence_verifications rows by
//     EvaluateFindingVerification / SplitFindingsByVerification.
//   - A finding is "verified" when at least one supporting evidence row exists
//     in the same task (linked through evidence.finding_id, evidence_links
//     supports/reproduces, or the legacy Finding.EvidenceIDs list) and that
//     evidence item is verified by a trusted authority.
//   - Trusted authorities are only `deterministic_rule` (a non-LLM built-in
//     oracle) and `operator` (explicit human verification recorded through
//     RecordEvidenceVerification). `verifier_agent` (LLM) rows are stored as
//     advisory records only: they never promote and never block. Model-authored
//     inline finding text and the denormalized evidence.verification_status
//     column alone never promote anything either.
//   - Contradiction rule (per evidence item): only trusted verification rows
//     participate. The latest trusted row for an evidence item wins:
//       result "verified"      -> evidence verified
//       result "contradicted"  -> evidence contradicted (blocks that item)
//       partial / insufficient -> evidence unverified
//     A later trusted row may supersede an earlier trusted contradiction (an
//     operator can correct a mistaken oracle); no untrusted row can override a
//     trusted row or clear a trusted contradiction.
//   - Contradiction rule (per finding): a contradiction on one evidence item
//     never vetoes another independently verified supporting evidence item. Any
//     verified supporting evidence makes the finding verified; other
//     contradicted/unverified items are still reported in the truth object.
//   - The denormalized evidence.verification_status column mirrors the latest
//     trusted row when written by a trusted authority, but the ledger never
//     treats the column alone as authority (legacy untrusted writes are
//     ignored). Only verification rows that name the evidence_id participate;
//     criterion-only rows (evidence_id empty) are not evidence authority.
//   - AttackPath hops use the same ledger at query time: QueryAttackPaths
//     ignores the static graph_edges.verified flag. A hop is verified only when
//     its evidence item is trusted-verified and no evidence that is itself
//     trusted-verified is linked with relation "contradicts" to that edge.
//   - GoalGate: a criterion marked verified counts only when the ledger shows at
//     least one of its linked evidence items is trusted-verified. With no
//     criteria, at least one trusted-verified evidence item or verified finding
//     is required before a task may be reported as verified.
// =============================================================================

const (
	// FindingCandidate is the workflow status of a finding recorded without
	// server-verified supporting evidence. Candidates are rendered only in the
	// report appendix and are never presented as confirmed findings.
	FindingCandidate = "candidate"

	// Verification levels derived from the evidence ledger.
	VerificationVerified  = "verified"
	VerificationCandidate = "candidate"
)

// TrustAgent marks evidence whose payload is model-authored narrative (a text
// slice, claim or reproduction written by the agent) rather than a captured
// target response, recorded traffic or raw artifact. It is never authoritative
// verification evidence; only a trusted operator/deterministic_rule row can
// promote it. It complements the existing TrustSystem/TrustOperator/
// TrustTarget/TrustUntrusted constants in runs_store.go.
const TrustAgent = "agent"

// Trusted verification authorities. Only a built-in deterministic oracle or an
// explicit operator check can promote evidence (and therefore a finding or an
// attack-path hop) to verified.
const (
	VerifierDeterministicRule = "deterministic_rule"
	VerifierOperator          = "operator"
)

// TrustedVerificationAuthority reports whether verifiedBy may promote evidence
// to verified. LLM verifiers (for example "verifier_agent") and blank/unknown
// authorities never count.
func TrustedVerificationAuthority(verifiedBy string) bool {
	switch strings.ToLower(strings.TrimSpace(verifiedBy)) {
	case VerifierDeterministicRule, VerifierOperator:
		return true
	}
	return false
}

// EvidenceTruth is the read-time authority state of one evidence record.
type EvidenceTruth struct {
	EvidenceID   string `json:"evidenceId,omitempty"`
	Exists       bool   `json:"exists"`
	Verified     bool   `json:"verified"`
	Contradicted bool   `json:"contradicted,omitempty"`
	// AdvisoryContradiction records an untrusted (verifier_agent) contradiction
	// row. It is surfaced for transparency but never changes authority state.
	AdvisoryContradiction bool   `json:"advisoryContradiction,omitempty"`
	VerifiedBy            string `json:"verifiedBy,omitempty"`
	LastResult            string `json:"lastResult,omitempty"`
	Reason                string `json:"reason,omitempty"`
}

// FindingVerification is the read-time, evidence-derived authority state of a
// finding. It is returned by EvaluateFindingVerification and embedded in report
// artifacts; it is not stored in the findings table.
type FindingVerification struct {
	FindingID               string   `json:"findingId"`
	Level                   string   `json:"level"` // verified | candidate
	Verified                bool     `json:"verified"`
	Reason                  string   `json:"reason,omitempty"`
	SupportingEvidenceIDs   []string `json:"supportingEvidenceIds,omitempty"`
	VerifiedEvidenceIDs     []string `json:"verifiedEvidenceIds,omitempty"`
	UnverifiedEvidenceIDs   []string `json:"unverifiedEvidenceIds,omitempty"`
	ContradictedEvidenceIDs []string `json:"contradictedEvidenceIds,omitempty"`
	// AdvisoryContradictedEvidenceIDs are evidence items with untrusted
	// verifier_agent contradiction rows only; they are advisory and do not
	// block verification.
	AdvisoryContradictedEvidenceIDs []string `json:"advisoryContradictedEvidenceIds,omitempty"`
	MissingEvidenceIDs              []string `json:"missingEvidenceIds,omitempty"`
	VerifiedBy                      []string `json:"verifiedBy,omitempty"`
	// Evidence-sufficiency read model. These are derived from trusted
	// verification and bound evidence, never from model narrative.
	QuoteVerified   bool   `json:"quoteVerified,omitempty"`
	ControlVerified bool   `json:"controlVerified,omitempty"`
	ProofLevel      string `json:"proofLevel,omitempty"`
	// ContradictionOverride records an operator override of a trusted
	// contradiction on a high/critical finding.
	ContradictionOverride       bool   `json:"contradictionOverride,omitempty"`
	ContradictionOverrideBy     string `json:"contradictionOverrideBy,omitempty"`
	ContradictionOverrideReason string `json:"contradictionOverrideReason,omitempty"`
}

// ReportFindings is the evidence-derived split of a task's non-duplicate
// findings used by the Markdown/HTML reports and the evidence bundle.
//
// The persisted Report.FindingCount counts only Verified formal findings.
// Candidates are listed separately (CandidateCount) and only ever rendered in
// the report appendix. FalsePositives are excluded from both.
type ReportFindings struct {
	Verified       []Finding
	Candidates     []Finding
	FalsePositives []Finding
	Truths         map[string]FindingVerification
}

// VerifiedCount returns the number of formal verified findings.
func (r ReportFindings) VerifiedCount() int { return len(r.Verified) }

// CandidateCount returns the number of unverified candidates (appendix only).
func (r ReportFindings) CandidateCount() int { return len(r.Candidates) }

// Total returns the number of findings listed in the report (verified +
// unverified candidates), excluding false positives and merged duplicates.
func (r ReportFindings) Total() int { return len(r.Verified) + len(r.Candidates) }

// Count is kept as an alias for Total (everything listed in the report). It is
// NOT the formal finding count; use VerifiedCount for that.
func (r ReportFindings) Count() int { return r.Total() }

// VerifiedFinding is the additive API projection of a Finding plus its
// read-time verification truth. Embedding Finding preserves every existing JSON
// field; consumers gain `verified` and `verification` without a schema change.
type VerifiedFinding struct {
	Finding
	Verification FindingVerification `json:"verification"`
	Verified     bool                `json:"verified"`
}

// FindingVerificationSummary counts read-time verification states.
type FindingVerificationSummary struct {
	Verified   int `json:"verified"`
	Candidates int `json:"candidates"`
	Total      int `json:"total"`
}

// ListEvidenceVerifications returns all evidence verification records for a
// task in insertion order (oldest first). It complements
// RecordEvidenceVerification for read-time authority checks and export.
func (s *Store) ListEvidenceVerifications(ctx context.Context, taskID string) ([]EvidenceVerification, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, evidence_id, criterion_id, verifier_run_id,
		verified_by, method, result, details, created_at
		FROM evidence_verifications WHERE task_id = ?
		ORDER BY created_at ASC, rowid ASC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceVerification
	for rows.Next() {
		var v EvidenceVerification
		var created int64
		if err := rows.Scan(&v.ID, &v.TaskID, &v.EvidenceID, &v.CriterionID, &v.VerifierRunID,
			&v.VerifiedBy, &v.Method, &v.Result, &v.Details, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = fromMS(created)
		out = append(out, v)
	}
	return out, rows.Err()
}

type evidenceRecord struct {
	findingID          string
	verificationStatus string
	trust              string
}

// verificationLedger is a snapshot of one task's evidence authority: evidence
// rows, finding support links and verification records. It never loads
// evidence from another task, so foreign evidence can never count.
type verificationLedger struct {
	taskID                  string
	store                   *Store
	ctx                     context.Context
	evidence                map[string]evidenceRecord
	linksByFinding          map[string]map[string]bool
	edgeContradictions      map[string][]string
	verificationsByEvidence map[string][]EvidenceVerification
	states                  map[string]EvidenceTruth
}

func (s *Store) loadVerificationLedger(ctx context.Context, taskID string) (*verificationLedger, error) {
	taskID = strings.TrimSpace(taskID)
	ledger := &verificationLedger{
		taskID:                  taskID,
		store:                   s,
		ctx:                     ctx,
		evidence:                map[string]evidenceRecord{},
		linksByFinding:          map[string]map[string]bool{},
		edgeContradictions:      map[string][]string{},
		verificationsByEvidence: map[string][]EvidenceVerification{},
		states:                  map[string]EvidenceTruth{},
	}
	if taskID == "" {
		return ledger, nil
	}
	evRows, err := s.ReadDB().QueryContext(ctx, `SELECT id, finding_id, verification_status, trust FROM evidence WHERE task_id = ?`, taskID)
	if err != nil {
		return nil, err
	}
	for evRows.Next() {
		var id, findingID, status, trust string
		if err := evRows.Scan(&id, &findingID, &status, &trust); err != nil {
			_ = evRows.Close()
			return nil, err
		}
		ledger.evidence[strings.TrimSpace(id)] = evidenceRecord{
			findingID:          strings.TrimSpace(findingID),
			verificationStatus: strings.TrimSpace(status),
			trust:              strings.TrimSpace(trust),
		}
	}
	if err := evRows.Err(); err != nil {
		_ = evRows.Close()
		return nil, err
	}
	_ = evRows.Close()

	linkRows, err := s.ReadDB().QueryContext(ctx, `SELECT l.target_id, l.evidence_id
		FROM evidence_links l JOIN evidence e ON e.id = l.evidence_id
		WHERE e.task_id = ? AND l.target_kind = 'finding'
		  AND l.relation IN ('supports', 'reproduces')`, taskID)
	if err != nil {
		return nil, err
	}
	for linkRows.Next() {
		var findingID, evidenceID string
		if err := linkRows.Scan(&findingID, &evidenceID); err != nil {
			_ = linkRows.Close()
			return nil, err
		}
		findingID, evidenceID = strings.TrimSpace(findingID), strings.TrimSpace(evidenceID)
		if findingID == "" || evidenceID == "" {
			continue
		}
		if _, ok := ledger.evidence[evidenceID]; !ok {
			continue
		}
		if ledger.linksByFinding[findingID] == nil {
			ledger.linksByFinding[findingID] = map[string]bool{}
		}
		ledger.linksByFinding[findingID][evidenceID] = true
	}
	if err := linkRows.Err(); err != nil {
		_ = linkRows.Close()
		return nil, err
	}
	_ = linkRows.Close()

	// Edge-level contradiction links (`evidence_links.target_kind='edge'`,
	// relation='contradicts'). They only carry authority when the contradicting
	// evidence item is itself trusted-verified; QueryAttackPaths applies that
	// rule when computing hop verdicts.
	edgeRows, err := s.ReadDB().QueryContext(ctx, `SELECT l.target_id, l.evidence_id
		FROM evidence_links l JOIN evidence e ON e.id = l.evidence_id
		WHERE e.task_id = ? AND l.target_kind = 'edge' AND l.relation = 'contradicts'`, taskID)
	if err != nil {
		return nil, err
	}
	for edgeRows.Next() {
		var edgeID, evidenceID string
		if err := edgeRows.Scan(&edgeID, &evidenceID); err != nil {
			_ = edgeRows.Close()
			return nil, err
		}
		edgeID, evidenceID = strings.TrimSpace(edgeID), strings.TrimSpace(evidenceID)
		if edgeID == "" || evidenceID == "" {
			continue
		}
		if _, ok := ledger.evidence[evidenceID]; !ok {
			continue
		}
		ledger.edgeContradictions[edgeID] = append(ledger.edgeContradictions[edgeID], evidenceID)
	}
	if err := edgeRows.Err(); err != nil {
		_ = edgeRows.Close()
		return nil, err
	}
	_ = edgeRows.Close()

	verifications, err := s.ListEvidenceVerifications(ctx, taskID)
	if err != nil {
		return nil, err
	}
	for _, v := range verifications {
		evID := strings.TrimSpace(v.EvidenceID)
		if evID == "" {
			continue
		}
		ledger.verificationsByEvidence[evID] = append(ledger.verificationsByEvidence[evID], v)
	}
	return ledger, nil
}

// evidenceTruth computes (and caches) the authority state of one evidence id in
// this task. Missing/foreign evidence is never verified.
func (l *verificationLedger) evidenceTruth(evidenceID string) EvidenceTruth {
	evidenceID = strings.TrimSpace(evidenceID)
	if state, ok := l.states[evidenceID]; ok {
		return state
	}
	state := EvidenceTruth{EvidenceID: evidenceID}
	if evidenceID == "" {
		state.Reason = "hop has no evidence_id"
		l.states[evidenceID] = state
		return state
	}
	_, ok := l.evidence[evidenceID]
	if !ok {
		state.Reason = fmt.Sprintf("evidence %s does not exist in this task", evidenceID)
		l.states[evidenceID] = state
		return state
	}
	state.Exists = true
	var lastTrusted *EvidenceVerification
	rows := l.verificationsByEvidence[evidenceID]
	for i := range rows {
		v := rows[i]
		if TrustedVerificationRow(v) {
			lastTrusted = &rows[i]
			continue
		}
		// verifier_agent (and any other untrusted authority) is advisory only.
		if strings.EqualFold(strings.TrimSpace(v.Result), "contradicted") {
			state.AdvisoryContradiction = true
		}
	}
	var notes []string
	if lastTrusted != nil {
		state.VerifiedBy = strings.TrimSpace(lastTrusted.VerifiedBy)
		state.LastResult = strings.TrimSpace(lastTrusted.Result)
		switch strings.ToLower(strings.TrimSpace(lastTrusted.Result)) {
		case "verified":
			state.Verified = true
		case "contradicted":
			state.Contradicted = true
			notes = append(notes, fmt.Sprintf("evidence %s is contradicted by trusted verification (%s)", evidenceID, state.VerifiedBy))
		default:
			notes = append(notes, fmt.Sprintf("evidence %s latest trusted verification result is %q", evidenceID, state.LastResult))
		}
	} else {
		notes = append(notes, fmt.Sprintf("evidence %s has no trusted verification (needs deterministic_rule or operator)", evidenceID))
	}
	if state.AdvisoryContradiction {
		// Recorded for transparency; never changes Verified/Contradicted.
		notes = append(notes, "an untrusted verifier contradiction is advisory only")
	}
	state.Reason = strings.Join(notes, "; ")
	l.states[evidenceID] = state
	return state
}

// findingTruth derives the verification state of one finding from the ledger.
// It never mutates the finding and never trusts status, model-authored text or
// bare evidence existence.
func (l *verificationLedger) findingTruth(f Finding) FindingVerification {
	truth := FindingVerification{FindingID: f.ID, Level: VerificationCandidate}

	switch strings.ToLower(strings.TrimSpace(f.Status)) {
	case FindingFalsePos:
		truth.Reason = "finding is marked false_positive"
		return truth
	case FindingDuplicate:
		truth.Reason = "finding is marked duplicate"
		return truth
	}

	ids := map[string]bool{}
	for _, id := range f.EvidenceIDs {
		if s := strings.TrimSpace(id); s != "" {
			ids[s] = true
		}
	}
	for id := range l.linksByFinding[f.ID] {
		ids[id] = true
	}
	for id, rec := range l.evidence {
		if rec.findingID != "" && rec.findingID == f.ID {
			ids[id] = true
		}
	}
	ordered := make([]string, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Strings(ordered)

	verifiedBy := map[string]bool{}
	for _, id := range ordered {
		if _, ok := l.evidence[id]; !ok {
			truth.MissingEvidenceIDs = append(truth.MissingEvidenceIDs, id)
			continue
		}
		truth.SupportingEvidenceIDs = append(truth.SupportingEvidenceIDs, id)
		st := l.evidenceTruth(id)
		if st.AdvisoryContradiction {
			truth.AdvisoryContradictedEvidenceIDs = append(truth.AdvisoryContradictedEvidenceIDs, id)
		}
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
	truth.VerifiedBy = make([]string, 0, len(verifiedBy))
	for by := range verifiedBy {
		truth.VerifiedBy = append(truth.VerifiedBy, by)
	}
	sort.Strings(truth.VerifiedBy)

	// Evidence sufficiency: quote and control checks are derived from bound
	// evidence, not from the model's narrative fields.
	truth.QuoteVerified = false
	truth.ControlVerified = false
	truth.ProofLevel = ProofLevelNone
	if quote := strings.TrimSpace(f.Quote); quote != "" && l.store != nil {
		for _, id := range truth.SupportingEvidenceIDs {
			if _, _, _, qerr := l.store.VerifyFactProvenance(l.ctx, f.TaskID, id, quote); qerr == nil {
				truth.QuoteVerified = true
				break
			}
		}
	}
	if IsAuthzClaim(f.ClaimType) {
		for _, id := range f.ControlEvidenceIDs {
			if rec, ok := l.evidence[strings.TrimSpace(id)]; ok && rec.trust == TrustTarget {
				truth.ControlVerified = true
				break
			}
		}
	}

	// Per-evidence semantics plus sufficiency gates. Legacy findings without a
	// claim_type keep the historical per-evidence behavior; new findings from
	// report_finding always carry a claim type.
	if len(truth.VerifiedEvidenceIDs) > 0 {
		var gaps []string
		if strings.TrimSpace(f.ClaimType) != "" && (f.Severity == SeverityHigh || f.Severity == SeverityCritical) && len(truth.ContradictedEvidenceIDs) > 0 {
			if f.ContradictionOverride && strings.TrimSpace(f.ContradictionOverrideReason) != "" {
				truth.ContradictionOverride = true
				truth.ContradictionOverrideBy = f.ContradictionOverrideBy
				truth.ContradictionOverrideReason = f.ContradictionOverrideReason
			} else {
				gaps = append(gaps, "high/critical finding has trusted contradictory evidence: "+strings.Join(truth.ContradictedEvidenceIDs, ", "))
			}
		}
		if FindingRequiresQuote(f) && strings.TrimSpace(f.Quote) == "" {
			oracleVerified := false
			for _, by := range truth.VerifiedBy {
				if by == VerifierDeterministicRule {
					oracleVerified = true
					break
				}
			}
			if !oracleVerified {
				gaps = append(gaps, "high/critical finding requires a verbatim quote from bound evidence")
			}
		}
		if strings.TrimSpace(f.Quote) != "" && !truth.QuoteVerified {
			gaps = append(gaps, "quote not found verbatim in supporting evidence")
		}
		if FindingRequiresControlEvidence(f) && !truth.ControlVerified {
			gaps = append(gaps, "high/critical auth/authz claim requires bound control evidence")
		} else if IsAuthzClaim(f.ClaimType) && !truth.ControlVerified && strings.TrimSpace(f.ControlRequest) == "" {
			gaps = append(gaps, "auth/authz claim lacks a control request or bound control evidence")
		}
		if len(gaps) > 0 {
			truth.Verified = false
			truth.Level = VerificationCandidate
			truth.ProofLevel = ProofLevelNone
			if truth.Reason != "" {
				truth.Reason += "; "
			}
			truth.Reason += strings.Join(gaps, "; ")
			return truth
		}
		truth.Verified = true
		truth.Level = VerificationVerified
		switch {
		case truth.QuoteVerified && truth.ControlVerified:
			truth.ProofLevel = ProofLevelQuoteAndControl
		case truth.QuoteVerified:
			truth.ProofLevel = ProofLevelQuoteBound
		case truth.ControlVerified:
			truth.ProofLevel = ProofLevelControlBound
		default:
			truth.ProofLevel = ProofLevelSingleEvidence
		}
		var notes []string
		if truth.ContradictionOverride {
			notes = append(notes, "operator contradiction override by "+truth.ContradictionOverrideBy+": "+truth.ContradictionOverrideReason)
		}
		if len(truth.ContradictedEvidenceIDs) > 0 {
			notes = append(notes, "other supporting evidence is contradicted by trusted verification: "+strings.Join(truth.ContradictedEvidenceIDs, ", "))
		}
		if len(truth.AdvisoryContradictedEvidenceIDs) > 0 {
			notes = append(notes, "untrusted verifier contradiction is advisory only: "+strings.Join(truth.AdvisoryContradictedEvidenceIDs, ", "))
		}
		truth.Reason = strings.Join(notes, "; ")
		return truth
	}

	var parts []string
	if len(truth.ContradictedEvidenceIDs) > 0 {
		parts = append(parts, "supporting evidence is contradicted by trusted verification: "+strings.Join(truth.ContradictedEvidenceIDs, ", "))
	}
	if len(truth.UnverifiedEvidenceIDs) > 0 {
		parts = append(parts, "supporting evidence not verified by deterministic_rule or operator: "+strings.Join(truth.UnverifiedEvidenceIDs, ", "))
	}
	if len(truth.AdvisoryContradictedEvidenceIDs) > 0 {
		parts = append(parts, "untrusted verifier contradiction is advisory only: "+strings.Join(truth.AdvisoryContradictedEvidenceIDs, ", "))
	}
	if len(truth.MissingEvidenceIDs) > 0 {
		parts = append(parts, "linked evidence missing from this task: "+strings.Join(truth.MissingEvidenceIDs, ", "))
	}
	if len(parts) == 0 {
		parts = append(parts, "no task-owned evidence supports this finding (inline finding fields and model claims are unverified)")
	}
	if strings.EqualFold(strings.TrimSpace(f.Status), FindingConfirmed) {
		parts = append(parts, "status=confirmed alone is not server verification")
	}
	truth.Reason = strings.Join(parts, "; ")
	return truth
}

// VerifyFindings attaches read-time verification truth to findings for API
// consumers (/api/v1/findings, task board). It never mutates findings. Findings
// without a task id are reported as unverified candidates.
func (s *Store) VerifyFindings(ctx context.Context, findings []Finding) ([]VerifiedFinding, error) {
	out := make([]VerifiedFinding, 0, len(findings))
	ledgers := map[string]*verificationLedger{}
	for _, f := range findings {
		taskID := strings.TrimSpace(f.TaskID)
		ledger, ok := ledgers[taskID]
		if !ok {
			loaded, err := s.loadVerificationLedger(ctx, taskID)
			if err != nil {
				return nil, err
			}
			ledgers[taskID] = loaded
			ledger = loaded
		}
		truth := ledger.findingTruth(f)
		out = append(out, VerifiedFinding{Finding: f, Verification: truth, Verified: truth.Verified})
	}
	return out, nil
}

// SummarizeFindingVerifications counts verified/candidate states for a set of
// projected findings.
func SummarizeFindingVerifications(views []VerifiedFinding) FindingVerificationSummary {
	summary := FindingVerificationSummary{Total: len(views)}
	for _, v := range views {
		if v.Verified {
			summary.Verified++
		} else {
			summary.Candidates++
		}
	}
	return summary
}

// EvaluateFindingVerification computes the read-time authority state of one
// finding: "verified" only when task-owned supporting evidence carries a
// trusted deterministic_rule/operator verification and is not contradicted.
func (s *Store) EvaluateFindingVerification(ctx context.Context, finding Finding) (FindingVerification, error) {
	ledger, err := s.loadVerificationLedger(ctx, finding.TaskID)
	if err != nil {
		return FindingVerification{}, err
	}
	return ledger.findingTruth(finding), nil
}

// SplitFindingsByVerification partitions non-duplicate findings into formal
// verified findings, unverified candidates (report appendix) and excluded false
// positives. Merged duplicates are dropped. Truths is keyed by finding id.
func (s *Store) SplitFindingsByVerification(ctx context.Context, taskID string, findings []Finding) (ReportFindings, error) {
	taskID = strings.TrimSpace(taskID)
	out := ReportFindings{
		Verified:       []Finding{},
		Candidates:     []Finding{},
		FalsePositives: []Finding{},
		Truths:         map[string]FindingVerification{},
	}
	ledger, err := s.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return out, err
	}
	for _, f := range FilterDuplicates(findings) {
		fTask := strings.TrimSpace(f.TaskID)
		if fTask != "" && taskID != "" && fTask != taskID {
			continue
		}
		truth := ledger.findingTruth(f)
		out.Truths[f.ID] = truth
		switch {
		case strings.EqualFold(strings.TrimSpace(f.Status), FindingFalsePos):
			out.FalsePositives = append(out.FalsePositives, f)
		case truth.Verified:
			out.Verified = append(out.Verified, f)
		default:
			out.Candidates = append(out.Candidates, f)
		}
	}
	return out, nil
}
