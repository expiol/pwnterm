package platform

import (
	"context"
	"fmt"
	"strings"
)

// FindingStatusTransition describes a workflow-status change caused by a
// trusted evidence verification. Status is a workflow field; verification truth
// remains the read-time evidence ledger, and the two are kept coherent here.
type FindingStatusTransition struct {
	FindingID      string `json:"findingId"`
	Title          string `json:"title"`
	PreviousStatus string `json:"previousStatus"`
	Status         string `json:"status"`
	Verification   string `json:"verification"`
	Verified       bool   `json:"verified"`
	Reason         string `json:"reason,omitempty"`
}

// CriterionStatusTransition describes a criterion workflow-status change caused
// by a trusted evidence verification (for example a trusted contradiction
// demoting a verified criterion to partial).
type CriterionStatusTransition struct {
	CriterionID    string `json:"criterionId"`
	Statement      string `json:"statement,omitempty"`
	PreviousStatus string `json:"previousStatus"`
	Status         string `json:"status"`
	Reason         string `json:"reason,omitempty"`
}

// EvidenceVerificationOutcome is returned by the operator/trusted verification
// service entry points: the recorded verification row plus any finding workflow
// status changes it caused.
type EvidenceVerificationOutcome struct {
	Verification EvidenceVerification        `json:"verification"`
	Findings     []FindingStatusTransition   `json:"findings,omitempty"`
	Criteria     []CriterionStatusTransition `json:"criteria,omitempty"`
}

// VerifyEvidenceAsOperator is the operator-only manual verification surface
// (exposed as `pwnterm evidence verify`). It records a verification row with
// VerifiedBy="operator" and reconciles linked finding statuses:
//
//   - result=verified promotes linked candidate/open findings to confirmed when
//     the read-time ledger says the finding is verified (at least one supporting
//     evidence item verified by a trusted authority);
//   - result=contradicted/partial/insufficient demotes linked confirmed findings
//     to candidate unless another independently verified evidence item still
//     supports them.
//
// It is intentionally NOT registered as an agent tool: the model cannot call
// this path or self-verify its own evidence. Only local operator CLI code (or a
// built-in deterministic oracle via RecordTrustedEvidenceVerification) may call
// it.
func (s *Service) VerifyEvidenceAsOperator(ctx context.Context, taskID, evidenceID, result, note string) (EvidenceVerificationOutcome, error) {
	return s.RecordTrustedEvidenceVerification(ctx, EvidenceVerification{
		TaskID:     taskID,
		EvidenceID: evidenceID,
		VerifiedBy: VerifierOperator,
		Method:     "operator_cli",
		Result:     result,
		Details:    strings.TrimSpace(note),
	})
}

// RecordTrustedEvidenceVerification records a verification row from a trusted
// authority (operator or deterministic_rule) and reconciles the workflow status
// of findings linked to that evidence. Untrusted authorities (verifier_agent or
// unknown) are rejected here: they may only be stored as advisory rows through
// Store.RecordEvidenceVerification and never change authoritative state.
//
// Future deterministic oracles should call this method (with
// VerifiedBy=VerifierDeterministicRule, Method=<oracle name>) so findings and
// their status stay in sync.
func (s *Service) RecordTrustedEvidenceVerification(ctx context.Context, v EvidenceVerification) (EvidenceVerificationOutcome, error) {
	if s == nil || s.store == nil {
		return EvidenceVerificationOutcome{}, fmt.Errorf("platform store unavailable")
	}
	v.TaskID = strings.TrimSpace(v.TaskID)
	v.EvidenceID = strings.TrimSpace(v.EvidenceID)
	v.VerifiedBy = strings.TrimSpace(v.VerifiedBy)
	v.Result = strings.ToLower(strings.TrimSpace(v.Result))
	if v.TaskID == "" || v.EvidenceID == "" {
		return EvidenceVerificationOutcome{}, fmt.Errorf("task_id and evidence_id are required")
	}
	if !TrustedVerificationAuthority(v.VerifiedBy) {
		return EvidenceVerificationOutcome{}, fmt.Errorf("verified_by %q is not a trusted authority (want operator or deterministic_rule)", v.VerifiedBy)
	}
	switch v.Result {
	case "verified", "contradicted", "partial", "insufficient":
	default:
		return EvidenceVerificationOutcome{}, fmt.Errorf("unsupported verification result %q (want verified|contradicted|partial|insufficient)", v.Result)
	}
	// Only the three built-in oracle methods may carry deterministic_rule
	// authority; their Details must be a matching oracle receipt. Anything else
	// (for example a model-defined oracle:custom-http:v1) is rejected before any
	// verification row is written.
	if strings.EqualFold(v.VerifiedBy, VerifierDeterministicRule) {
		if verr := ValidateOracleVerification(v); verr != nil {
			return EvidenceVerificationOutcome{}, verr
		}
	}
	task, err := s.store.GetTask(ctx, v.TaskID)
	if err != nil {
		return EvidenceVerificationOutcome{}, err
	}
	v.TaskID = task.ID
	ledger, err := s.store.loadVerificationLedger(ctx, task.ID)
	if err != nil {
		return EvidenceVerificationOutcome{}, err
	}
	if _, ok := ledger.evidence[v.EvidenceID]; !ok {
		return EvidenceVerificationOutcome{}, fmt.Errorf("evidence %s does not belong to task %s", v.EvidenceID, task.ID)
	}
	if strings.TrimSpace(v.Method) == "" {
		if v.VerifiedBy == VerifierOperator {
			v.Method = "operator_cli"
		} else {
			v.Method = "deterministic_rule"
		}
	}
	recorded, err := s.store.RecordEvidenceVerification(ctx, v)
	if err != nil {
		return EvidenceVerificationOutcome{}, err
	}
	outcome := EvidenceVerificationOutcome{Verification: recorded}
	transitions, err := s.reconcileFindingStatusesForEvidence(ctx, task.ID, v.EvidenceID)
	if err != nil {
		return outcome, fmt.Errorf("verification recorded, but finding status reconciliation failed: %w", err)
	}
	outcome.Findings = transitions
	criterionTransitions, err := s.reconcileCriterionStatusesForEvidence(ctx, task.ID, v.EvidenceID)
	if err != nil {
		return outcome, fmt.Errorf("verification recorded, but criterion status reconciliation failed: %w", err)
	}
	outcome.Criteria = criterionTransitions
	_, _ = s.RecordActivity(ctx, Activity{
		TaskID: task.ID,
		Kind:   ActivityFinding,
		Title:  fmt.Sprintf("Evidence verification (%s): %s", v.VerifiedBy, v.Result),
		Detail: fmt.Sprintf("evidence=%s findings_changed=%d criteria_changed=%d", v.EvidenceID, len(transitions), len(criterionTransitions)),
		Payload: map[string]any{
			"evidenceId": v.EvidenceID, "result": v.Result, "verifiedBy": v.VerifiedBy,
			"verificationId": recorded.ID, "findingTransitions": len(transitions),
			"criterionTransitions": len(criterionTransitions),
		},
	})
	return outcome, nil
}

// reconcileCriterionStatusesForEvidence keeps a criterion's workflow status
// coherent when a trusted verification removes the last trusted-verified
// supporting evidence. It only demotes (verified -> partial) criteria that are
// linked to evidenceID and have no remaining trusted-verified linked evidence;
// it never auto-promotes a criterion.
func (s *Service) reconcileCriterionStatusesForEvidence(ctx context.Context, taskID, evidenceID string) ([]CriterionStatusTransition, error) {
	criteria, err := s.store.ListCriteria(ctx, taskID)
	if err != nil {
		return nil, err
	}
	ledger, err := s.store.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return nil, err
	}
	var transitions []CriterionStatusTransition
	for _, c := range criteria {
		if !strings.EqualFold(strings.TrimSpace(c.Status), CriterionVerified) {
			continue
		}
		linked := false
		trusted := false
		for _, id := range c.EvidenceIDs {
			if id == evidenceID {
				linked = true
			}
			if ledger.evidenceTruth(id).Verified {
				trusted = true
			}
		}
		if !linked || trusted {
			continue
		}
		updated := c
		updated.Status = CriterionPartial
		note := "verification changed: no linked evidence item is verified by deterministic_rule or operator"
		if strings.TrimSpace(c.Blocker) != "" {
			note = c.Blocker + "; " + note
		}
		updated.Blocker = note
		saved, uerr := s.store.UpsertCriterion(ctx, updated, "operator_verification_reconcile")
		if uerr != nil {
			return transitions, uerr
		}
		transitions = append(transitions, CriterionStatusTransition{
			CriterionID: saved.ID, Statement: saved.Statement,
			PreviousStatus: c.Status, Status: saved.Status, Reason: note,
		})
	}
	return transitions, nil
}

// reconcileFindingStatusesForEvidence keeps the workflow status coherent with
// the read-time verification ledger for findings supported by evidenceID. It is
// deliberately narrow: only findings whose supporting set includes evidenceID
// are touched, and manual/terminal workflow states (false_positive, duplicate,
// fixed, retest) are never overwritten.
func (s *Service) reconcileFindingStatusesForEvidence(ctx context.Context, taskID, evidenceID string) ([]FindingStatusTransition, error) {
	ledger, err := s.store.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return nil, err
	}
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 1000})
	if err != nil {
		return nil, err
	}
	var transitions []FindingStatusTransition
	for _, f := range findings {
		truth := ledger.findingTruth(f)
		supported := false
		for _, id := range truth.SupportingEvidenceIDs {
			if id == evidenceID {
				supported = true
				break
			}
		}
		if !supported {
			continue
		}
		current := strings.ToLower(strings.TrimSpace(f.Status))
		next := current
		if truth.Verified {
			switch current {
			case FindingFalsePos, FindingDuplicate, FindingFixed, FindingRetest:
				// Manual/terminal workflow state: leave unchanged.
			default:
				next = FindingConfirmed
			}
		} else if current == FindingConfirmed {
			next = FindingCandidate
		}
		if next == current {
			continue
		}
		updated := f
		updated.Status = next
		saved, uerr := s.store.UpdateFinding(ctx, updated)
		if uerr != nil {
			return transitions, uerr
		}
		transitions = append(transitions, FindingStatusTransition{
			FindingID:      saved.ID,
			Title:          saved.Title,
			PreviousStatus: current,
			Status:         saved.Status,
			Verification:   truth.Level,
			Verified:       truth.Verified,
			Reason:         truth.Reason,
		})
	}
	return transitions, nil
}
