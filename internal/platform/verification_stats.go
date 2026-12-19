package platform

import (
	"context"
	"encoding/json"
	"strings"
)

// TaskFindingCounts are evidence-derived finding counters for one task.
type TaskFindingCounts struct {
	Verified       int `json:"verified"`
	Candidates     int `json:"candidates"`
	Total          int `json:"total"`
	FalsePositives int `json:"falsePositives"`
}

// FindingCounts computes the same verified/candidate split that
// GenerateReport persists (Report.FindingCount == Verified). CLI callers use it
// to print candidate counts without mislabelling them as findings.
func (s *Store) FindingCounts(ctx context.Context, taskID string) (TaskFindingCounts, error) {
	findings, err := s.ListFindings(ctx, FindingFilter{TaskID: strings.TrimSpace(taskID), Limit: 500})
	if err != nil {
		return TaskFindingCounts{}, err
	}
	split, err := s.SplitFindingsByVerification(ctx, strings.TrimSpace(taskID), findings)
	if err != nil {
		return TaskFindingCounts{}, err
	}
	return TaskFindingCounts{
		Verified:       split.VerifiedCount(),
		Candidates:     split.CandidateCount(),
		Total:          split.Total(),
		FalsePositives: len(split.FalsePositives),
	}, nil
}

// The helpers in this file compute task/dashboard finding counters from the
// read-time verification ledger instead of the persisted workflow status. Only
// verified findings (at least one supporting evidence item verified by
// deterministic_rule/operator) count towards Findings/Critical/High/...;
// candidate findings and false positives/duplicates are excluded so unverified
// model claims never alarm on the board or dashboard.

func (s *Store) verifiedFindingSeverityCounts(ctx context.Context, taskIDs []string) (map[string]map[string]int, error) {
	out := make(map[string]map[string]int, len(taskIDs))
	if len(taskIDs) == 0 {
		return out, nil
	}
	ids := make([]any, 0, len(taskIDs))
	placeholders := make([]string, 0, len(taskIDs))
	for _, id := range taskIDs {
		ids = append(ids, id)
		placeholders = append(placeholders, "?")
	}
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, status, evidence_ids_json, severity
		FROM findings WHERE task_id IN (`+strings.Join(placeholders, ",")+`)`, ids...)
	if err != nil {
		return nil, err
	}
	byTask := make(map[string][]Finding, len(taskIDs))
	for rows.Next() {
		var id, taskID, status, evidenceRaw, severity string
		if err := rows.Scan(&id, &taskID, &status, &evidenceRaw, &severity); err != nil {
			_ = rows.Close()
			return nil, err
		}
		var evidenceIDs []string
		_ = json.Unmarshal([]byte(evidenceRaw), &evidenceIDs)
		byTask[taskID] = append(byTask[taskID], Finding{
			ID: id, TaskID: taskID, Status: status, EvidenceIDs: evidenceIDs, Severity: severity,
		})
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	for _, taskID := range taskIDs {
		if len(byTask[taskID]) == 0 {
			continue
		}
		ledger, err := s.loadVerificationLedger(ctx, taskID)
		if err != nil {
			return nil, err
		}
		counts := map[string]int{}
		for _, f := range byTask[taskID] {
			if !ledger.findingTruth(f).Verified {
				continue
			}
			counts[NormalizeSeverity(f.Severity)]++
		}
		if len(counts) > 0 {
			out[taskID] = counts
		}
	}
	return out, nil
}

func (s *Store) allVerifiedFindingSeverityCounts(ctx context.Context) (map[string]int, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT DISTINCT task_id FROM findings`)
	if err != nil {
		return nil, err
	}
	var taskIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		taskIDs = append(taskIDs, id)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	perTask, err := s.verifiedFindingSeverityCounts(ctx, taskIDs)
	if err != nil {
		return nil, err
	}
	total := map[string]int{}
	for _, counts := range perTask {
		for sev, n := range counts {
			total[sev] += n
		}
	}
	return total, nil
}
