package platform

import (
	"context"
	"fmt"
	"strings"
)

// EvidenceSufficiencySummary is a read-only snapshot of proof quality for one
// task. It is intentionally descriptive: it reports derived proof levels and
// quote/control coverage, not a human-adjudicated precision score.
type EvidenceSufficiencySummary struct {
	TaskID                   string            `json:"taskId"`
	TotalFindings            int               `json:"totalFindings"`
	Verified                 int               `json:"verified"`
	Candidates               int               `json:"candidates"`
	QuoteVerified            int               `json:"quoteVerified"`
	ControlVerified          int               `json:"controlVerified"`
	VerifiedWithoutQuote     int               `json:"verifiedWithoutQuote"`
	VerifiedWithoutControl   int               `json:"verifiedWithoutControl"`
	AuthzFindings            int               `json:"authzFindings"`
	AuthzVerified            int               `json:"authzVerified"`
	AuthzVerifiedWithControl int               `json:"authzVerifiedWithControl"`
	ContradictionOverrides   int               `json:"contradictionOverrides"`
	ProofLevels              map[string]int    `json:"proofLevels"`
	Rows                     []FindingAuditRow `json:"rows,omitempty"`
}

// FindingAuditRow is the per-finding projection used by `pwnterm finding audit`.
type FindingAuditRow struct {
	FindingID             string `json:"findingId"`
	Title                 string `json:"title"`
	Severity              string `json:"severity"`
	Status                string `json:"status"`
	Verification          string `json:"verification"`
	ProofLevel            string `json:"proofLevel"`
	QuoteVerified         bool   `json:"quoteVerified"`
	ControlVerified       bool   `json:"controlVerified"`
	ContradictionOverride bool   `json:"contradictionOverride,omitempty"`
	ClaimType             string `json:"claimType,omitempty"`
	Reason                string `json:"reason,omitempty"`
}

// EvidenceSufficiencySummary evaluates every finding in a task and aggregates
// its derived proof level and quote/control coverage.
func (s *Store) EvidenceSufficiencySummary(ctx context.Context, taskID string) (EvidenceSufficiencySummary, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return EvidenceSufficiencySummary{}, fmt.Errorf("task id is required")
	}
	findings, err := s.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 1000})
	if err != nil {
		return EvidenceSufficiencySummary{}, err
	}
	out := EvidenceSufficiencySummary{
		TaskID: taskID,
		ProofLevels: map[string]int{
			ProofLevelNone:            0,
			ProofLevelSingleEvidence:  0,
			ProofLevelQuoteBound:      0,
			ProofLevelControlBound:    0,
			ProofLevelQuoteAndControl: 0,
		},
	}
	for _, f := range findings {
		truth, terr := s.EvaluateFindingVerification(ctx, f)
		if terr != nil {
			truth = FindingVerification{FindingID: f.ID, Level: VerificationCandidate, ProofLevel: ProofLevelNone, Reason: terr.Error()}
		}
		out.TotalFindings++
		if truth.Verified {
			out.Verified++
		} else {
			out.Candidates++
		}
		if truth.QuoteVerified {
			out.QuoteVerified++
		}
		if truth.ControlVerified {
			out.ControlVerified++
		}
		if truth.ContradictionOverride {
			out.ContradictionOverrides++
		}
		if truth.Verified && !truth.QuoteVerified {
			out.VerifiedWithoutQuote++
		}
		if truth.Verified && !truth.ControlVerified {
			out.VerifiedWithoutControl++
		}
		if IsAuthzClaim(f.ClaimType) {
			out.AuthzFindings++
			if truth.Verified {
				out.AuthzVerified++
				if truth.ControlVerified {
					out.AuthzVerifiedWithControl++
				}
			}
		}
		if truth.ProofLevel == "" {
			truth.ProofLevel = ProofLevelNone
		}
		out.ProofLevels[truth.ProofLevel]++
		out.Rows = append(out.Rows, FindingAuditRow{
			FindingID: f.ID, Title: f.Title, Severity: f.Severity, Status: f.Status,
			Verification: truth.Level, ProofLevel: truth.ProofLevel,
			QuoteVerified: truth.QuoteVerified, ControlVerified: truth.ControlVerified,
			ContradictionOverride: truth.ContradictionOverride,
			ClaimType:             f.ClaimType, Reason: truth.Reason,
		})
	}
	return out, nil
}
