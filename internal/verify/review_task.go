package verify

import (
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// Task-level review: turn stored platform findings into review inputs.
//
// ReviewFinding (reviewer.go) is deliberately a pure function of one finding's
// material. This file is the bridge from the engagement database to that
// function: it builds a ReviewInput from a Finding plus the evidence and oracle
// receipts attached to it, and it renders a task-level summary.

// ReviewFindingRecord builds a ReviewInput for one stored finding.
//
// evidence is the finding's evidence rows (bodies are summarised, never sent
// anywhere — Reviewer is local and deterministic) and oracleReceipts are the
// trusted deterministic receipts already attached to the finding. A non-empty
// receipt makes Reviewer abstain, because the oracle already decided the claim.
func ReviewFindingRecord(f platform.Finding, evidence []platform.Evidence, oracleReceipts []string) ReviewInput {
	bodies := make([]string, 0, len(evidence))
	for _, item := range evidence {
		// A reviewer needs whatever proves the claim: prefer the recorded
		// content, then the claim + repro command, then the title.
		var parts []string
		for _, candidate := range []string{item.Content, item.Claim, item.ReproCmd, item.Title} {
			if text := strings.TrimSpace(candidate); text != "" {
				parts = append(parts, text)
			}
		}
		if len(parts) > 0 {
			bodies = append(bodies, strings.Join(parts, "\n"))
		}
	}
	return ReviewInput{
		Title:          f.Title,
		Category:       f.Category,
		Severity:       f.Severity,
		Target:         f.Target,
		URL:            f.URL,
		Description:    f.Description,
		Impact:         f.Impact,
		Reproduction:   f.Reproduction,
		Request:        f.Request,
		Response:       f.Response,
		EvidenceBodies: bodies,
		OracleReceipts: oracleReceipts,
	}
}

// ReviewTaskResult pairs a finding with its review verdict so callers can print
// or persist the association.
type ReviewTaskResult struct {
	FindingID string       `json:"findingId"`
	Title     string       `json:"title"`
	Severity  string       `json:"severity"`
	Status    string       `json:"status,omitempty"`
	Result    ReviewResult `json:"result"`
}

// ReviewTaskSummary is the aggregate verdict for one engagement task.
type ReviewTaskSummary struct {
	TaskID  string                `json:"taskId"`
	Results []ReviewTaskResult    `json:"results"`
	Counts  map[ReviewVerdict]int `json:"counts"`
	// Untrusted lists the findings that must not be reported as verified.
	// Always non-nil so JSON consumers see [] rather than null.
	Untrusted []string `json:"untrusted"`
}

// Blocking reports whether any finding was refuted.
func (s ReviewTaskSummary) Blocking() bool { return s.Counts[ReviewRefuted] > 0 }

// ReviewTask reviews a batch of stored findings.
func ReviewTask(taskID string, inputs []ReviewInput, findingIDs []string, titles []string, severities []string, statuses []string) ReviewTaskSummary {
	summary := ReviewTaskSummary{
		TaskID:    taskID,
		Counts:    map[ReviewVerdict]int{},
		Results:   make([]ReviewTaskResult, 0, len(inputs)),
		Untrusted: []string{},
	}
	for i, in := range inputs {
		result := ReviewFinding(in)
		row := ReviewTaskResult{Result: result}
		if i < len(findingIDs) {
			row.FindingID = findingIDs[i]
		}
		if i < len(titles) {
			row.Title = titles[i]
		}
		if i < len(severities) {
			row.Severity = severities[i]
		}
		if i < len(statuses) {
			row.Status = statuses[i]
		}
		summary.Results = append(summary.Results, row)
		summary.Counts[result.Verdict]++
		if result.Verdict == ReviewRefuted && row.FindingID != "" {
			summary.Untrusted = append(summary.Untrusted, row.FindingID)
		}
	}
	return summary
}
