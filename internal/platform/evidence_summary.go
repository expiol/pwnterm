package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// EvidenceSufficiencySummary is a read-only snapshot of proof quality for one
// task. It is intentionally descriptive: it reports derived proof levels and
// quote/control coverage, not a human-adjudicated precision score.
type EvidenceSufficiencySummary struct {
	TaskID                   string         `json:"taskId"`
	TotalFindings            int            `json:"totalFindings"`
	Verified                 int            `json:"verified"`
	Candidates               int            `json:"candidates"`
	QuoteVerified            int            `json:"quoteVerified"`
	ControlVerified          int            `json:"controlVerified"`
	VerifiedWithoutQuote     int            `json:"verifiedWithoutQuote"`
	VerifiedWithoutControl   int            `json:"verifiedWithoutControl"`
	AuthzFindings            int            `json:"authzFindings"`
	AuthzVerified            int            `json:"authzVerified"`
	AuthzVerifiedWithControl int            `json:"authzVerifiedWithControl"`
	ContradictionOverrides   int            `json:"contradictionOverrides"`
	Adjudicated              int            `json:"adjudicated"`
	Adjudications            map[string]int `json:"adjudications"`
	SupportedFindings        int            `json:"supportedFindings"`
	UnsupportedWithQuote     int            `json:"unsupportedWithQuote"`
	// ESR is supportedFindings / adjudicated findings (percent). UBQ is
	// unsupported-with-quote / adjudicated findings (percent). Both are 0 when
	// no findings have been adjudicated.
	ESR float64 `json:"esrPercent"`
	UBQ float64 `json:"ubqPercent"`
	// Cost-to-verified metrics use top-level runs only (a parent run's usage
	// already rolls up its child runs, so summing every run would double count).
	TotalTokens       int64             `json:"totalTokens"`
	TotalCostUSD      float64           `json:"totalCostUsd"`
	TotalCostCNY      float64           `json:"totalCostCny"`
	CostToVerifiedUSD float64           `json:"costToVerifiedUsd"`
	CostToVerifiedCNY float64           `json:"costToVerifiedCny"`
	TokensToVerified  int64             `json:"tokensToVerified"`
	ProofLevels       map[string]int    `json:"proofLevels"`
	Rows              []FindingAuditRow `json:"rows,omitempty"`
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
	Adjudication          string `json:"adjudication,omitempty"`
	AdjudicationReason    string `json:"adjudicationReason,omitempty"`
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
		Adjudications: map[string]int{},
	}
	for _, verdict := range Adjudications() {
		out.Adjudications[verdict] = 0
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
		if f.Adjudication != "" {
			out.Adjudicated++
			out.Adjudications[f.Adjudication]++
			switch f.Adjudication {
			case AdjudicationTruePositive, AdjudicationTruePositiveExtra:
				out.SupportedFindings++
			case AdjudicationUnsupported:
				if strings.TrimSpace(f.Quote) != "" {
					out.UnsupportedWithQuote++
				}
			}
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
			Adjudication:          f.Adjudication, AdjudicationReason: f.AdjudicationReason,
			ClaimType: f.ClaimType, Reason: truth.Reason,
		})
	}
	if out.Adjudicated > 0 {
		out.ESR = math.Round(float64(out.SupportedFindings)*1000/float64(out.Adjudicated)) / 10
		out.UBQ = math.Round(float64(out.UnsupportedWithQuote)*1000/float64(out.Adjudicated)) / 10
	}
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT usage_json FROM runs WHERE task_id = ? AND (parent_run_id IS NULL OR parent_run_id = '')`, taskID)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return out, err
		}
		if strings.TrimSpace(raw) == "" {
			continue
		}
		var usage struct {
			TotalCostUSD float64 `json:"total_cost_usd"`
			TotalCostCNY float64 `json:"total_cost_cny"`
			Usage        struct {
				InputTokens              int `json:"input_tokens"`
				OutputTokens             int `json:"output_tokens"`
				CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
				CacheReadInputTokens     int `json:"cache_read_input_tokens"`
				PromptTokens             int `json:"prompt_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal([]byte(raw), &usage) != nil {
			continue
		}
		promptTokens := usage.Usage.PromptTokens
		if promptTokens <= 0 {
			promptTokens = usage.Usage.InputTokens + usage.Usage.CacheCreationInputTokens + usage.Usage.CacheReadInputTokens
		}
		out.TotalTokens += int64(promptTokens + usage.Usage.OutputTokens)
		out.TotalCostUSD += usage.TotalCostUSD
		out.TotalCostCNY += usage.TotalCostCNY
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if out.Verified > 0 {
		out.CostToVerifiedUSD = out.TotalCostUSD / float64(out.Verified)
		out.CostToVerifiedCNY = out.TotalCostCNY / float64(out.Verified)
		out.TokensToVerified = out.TotalTokens / int64(out.Verified)
	}
	return out, nil
}
