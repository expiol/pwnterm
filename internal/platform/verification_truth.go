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
//   - A finding is "verified" only when at least one supporting evidence row
//     exists in the same task (linked through evidence.finding_id,
//     evidence_links supports/reproduces, or the legacy Finding.EvidenceIDs
//     list) AND that evidence is verified by a trusted authority whose latest
//     trusted verification result is "verified" AND no verification record
//     contradicts it.
//   - Trusted authorities are only `deterministic_rule` (a non-LLM built-in
//     oracle) and `operator` (explicit human verification recorded through
//     RecordEvidenceVerification). `verifier_agent` (LLM) results, inline
//     model-authored finding text, and the denormalized
//     evidence.verification_status column alone never promote anything.
//   - Any verification record with result "contradicted" (from any verifier)
//     blocks promotion; a later "verified" record does not silently clear it.
//   - Only verification rows that name the evidence_id participate. Criterion-
//     only verification rows (evidence_id empty) and criterion status are not
//     evidence authority, so future oracles must call
//     RecordEvidenceVerification with EvidenceID set.
//   - AttackPath hops are evaluated with the same ledger at query time:
//     QueryAttackPaths ignores the static graph_edges.verified flag and
//     recomputes hop verification from the evidence referenced by the hop.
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
	VerifiedBy   string `json:"verifiedBy,omitempty"`
	LastResult   string `json:"lastResult,omitempty"`
	Reason       string `json:"reason,omitempty"`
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
	MissingEvidenceIDs      []string `json:"missingEvidenceIds,omitempty"`
	VerifiedBy              []string `json:"verifiedBy,omitempty"`
}

// ReportFindings is the evidence-derived split of a task's non-duplicate
// findings used by the Markdown/HTML reports and the evidence bundle.
//
// FindingCount (the persisted Report field) counts Verified + Candidates: every
// finding listed in the report. FalsePositives are excluded from the count.
// Candidates are only ever rendered in the report appendix.
type ReportFindings struct {
	Verified       []Finding
	Candidates     []Finding
	FalsePositives []Finding
	Truths         map[string]FindingVerification
}

// Count returns the number of findings listed in the report (verified +
// unverified candidates), excluding false positives and merged duplicates.
func (r ReportFindings) Count() int { return len(r.Verified) + len(r.Candidates) }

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
}

// verificationLedger is a snapshot of one task's evidence authority: evidence
// rows, finding support links and verification records. It never loads
// evidence from another task, so foreign evidence can never count.
type verificationLedger struct {
	taskID                  string
	evidence                map[string]evidenceRecord
	linksByFinding          map[string]map[string]bool
	verificationsByEvidence map[string][]EvidenceVerification
	states                  map[string]EvidenceTruth
}

func (s *Store) loadVerificationLedger(ctx context.Context, taskID string) (*verificationLedger, error) {
	taskID = strings.TrimSpace(taskID)
	ledger := &verificationLedger{
		taskID:                  taskID,
		evidence:                map[string]evidenceRecord{},
		linksByFinding:          map[string]map[string]bool{},
		verificationsByEvidence: map[string][]EvidenceVerification{},
		states:                  map[string]EvidenceTruth{},
	}
	if taskID == "" {
		return ledger, nil
	}
	evRows, err := s.ReadDB().QueryContext(ctx, `SELECT id, finding_id, verification_status FROM evidence WHERE task_id = ?`, taskID)
	if err != nil {
		return nil, err
	}
	for evRows.Next() {
		var id, findingID, status string
		if err := evRows.Scan(&id, &findingID, &status); err != nil {
			_ = evRows.Close()
			return nil, err
		}
		ledger.evidence[strings.TrimSpace(id)] = evidenceRecord{
			findingID:          strings.TrimSpace(findingID),
			verificationStatus: strings.TrimSpace(status),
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
	rec, ok := l.evidence[evidenceID]
	if !ok {
		state.Reason = fmt.Sprintf("evidence %s does not exist in this task", evidenceID)
		l.states[evidenceID] = state
		return state
	}
	state.Exists = true
	contradicted := strings.EqualFold(strings.TrimSpace(rec.verificationStatus), "contradicted")
	var lastTrusted *EvidenceVerification
	rows := l.verificationsByEvidence[evidenceID]
	for i := range rows {
		v := rows[i]
		if strings.EqualFold(strings.TrimSpace(v.Result), "contradicted") {
			contradicted = true
		}
		if TrustedVerificationAuthority(v.VerifiedBy) {
			lastTrusted = &rows[i]
		}
	}
	if lastTrusted != nil {
		state.VerifiedBy = strings.TrimSpace(lastTrusted.VerifiedBy)
		state.LastResult = strings.TrimSpace(lastTrusted.Result)
	}
	state.Contradicted = contradicted
	switch {
	case contradicted:
		state.Reason = fmt.Sprintf("evidence %s is contradicted by a verification record", evidenceID)
	case lastTrusted == nil:
		state.Reason = fmt.Sprintf("evidence %s has no trusted verification (needs deterministic_rule or operator)", evidenceID)
	case !strings.EqualFold(strings.TrimSpace(lastTrusted.Result), "verified"):
		state.Reason = fmt.Sprintf("evidence %s latest trusted verification result is %q", evidenceID, strings.TrimSpace(lastTrusted.Result))
	default:
		state.Verified = true
	}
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

	if len(truth.ContradictedEvidenceIDs) > 0 {
		parts := []string{"contradicted supporting evidence: " + strings.Join(truth.ContradictedEvidenceIDs, ", ")}
		if len(truth.VerifiedEvidenceIDs) > 0 {
			parts = append(parts, "verified evidence cannot override a contradiction: "+strings.Join(truth.VerifiedEvidenceIDs, ", "))
		}
		truth.Reason = strings.Join(parts, "; ")
		return truth
	}
	if len(truth.VerifiedEvidenceIDs) > 0 {
		truth.Verified = true
		truth.Level = VerificationVerified
		return truth
	}

	var parts []string
	if len(truth.UnverifiedEvidenceIDs) > 0 {
		parts = append(parts, "supporting evidence not verified by deterministic_rule or operator: "+strings.Join(truth.UnverifiedEvidenceIDs, ", "))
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
