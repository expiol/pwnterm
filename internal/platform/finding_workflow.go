package platform

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// Finding retest and duplicate-merge workflow.

// AddRetest records one verification attempt and moves the finding's status
// accordingly (fixed / open / retest).
func (s *Store) AddRetest(ctx context.Context, findingID, status, note, trafficID string) (FindingRetestRecord, Finding, error) {
	finding, err := s.GetFinding(ctx, findingID)
	if err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case "still_vulnerable", "fixed", "inconclusive":
	default:
		return FindingRetestRecord{}, Finding{}, fmt.Errorf("retest status must be still_vulnerable, fixed or inconclusive")
	}
	now := time.Now()
	record := FindingRetestRecord{
		ID:        NewID("rts"),
		FindingID: findingID,
		Status:    status,
		Note:      strings.TrimSpace(note),
		TrafficID: strings.TrimSpace(trafficID),
		CreatedAt: now,
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_retests
		(id, finding_id, status, note, traffic_id, created_at) VALUES(?,?,?,?,?,?)`,
		record.ID, record.FindingID, record.Status, record.Note, record.TrafficID, ms(now)); err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	nextStatus := FindingRetest
	switch status {
	case "fixed":
		nextStatus = FindingFixed
	case "still_vulnerable":
		nextStatus = FindingOpen
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status = ?, retest_count = retest_count + 1,
		last_retested_at = ?, updated_at = ? WHERE id = ?`,
		nextStatus, ms(now), ms(now), findingID); err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	if err := tx.Commit(); err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	updated, err := s.GetFinding(ctx, findingID)
	if err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	record.FindingID = finding.ID
	return record, updated, nil
}

// ListRetests returns retest history, newest first.
func (s *Store) ListRetests(ctx context.Context, findingID string, limit int) ([]FindingRetestRecord, error) {
	limit = clampLimit(limit, 100)
	rows, err := s.db.QueryContext(ctx, `SELECT id, finding_id, status, note, traffic_id, created_at
		FROM finding_retests WHERE finding_id = ? ORDER BY created_at DESC, rowid DESC LIMIT ?`, findingID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records []FindingRetestRecord
	for rows.Next() {
		var record FindingRetestRecord
		var created int64
		if err := rows.Scan(&record.ID, &record.FindingID, &record.Status, &record.Note, &record.TrafficID, &created); err != nil {
			return nil, err
		}
		record.CreatedAt = fromMS(created)
		records = append(records, record)
	}
	return records, rows.Err()
}

// MergeFindings marks duplicates as duplicate, links them to primary and moves
// their evidence onto the primary finding.
func (s *Store) MergeFindings(ctx context.Context, primaryID string, duplicateIDs []string) (Finding, int, error) {
	primary, err := s.GetFinding(ctx, primaryID)
	if err != nil {
		return Finding{}, 0, err
	}
	now := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Finding{}, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	merged := 0
	for _, duplicateID := range duplicateIDs {
		duplicateID = strings.TrimSpace(duplicateID)
		if duplicateID == "" || duplicateID == primaryID {
			continue
		}
		res, err := tx.ExecContext(ctx, `UPDATE findings SET status = ?, merged_into = ?, updated_at = ?
			WHERE id = ? AND task_id = ? AND status != ?`,
			FindingDuplicate, primaryID, ms(now), duplicateID, primary.TaskID, FindingDuplicate)
		if err != nil {
			return Finding{}, merged, err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE evidence SET finding_id = ? WHERE finding_id = ?`, primaryID, duplicateID); err != nil {
			return Finding{}, merged, err
		}
		merged++
	}
	if err := tx.Commit(); err != nil {
		return Finding{}, merged, err
	}
	updated, err := s.GetFinding(ctx, primaryID)
	if err != nil {
		return Finding{}, merged, err
	}
	return updated, merged, nil
}

// FindSimilarFindings returns likely duplicates of a finding (same target/url/
// title), excluding merged records.
func (s *Store) FindSimilarFindings(ctx context.Context, findingID string, limit int) ([]Finding, error) {
	finding, err := s.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	limit = clampLimit(limit, 20)
	rows, err := s.db.QueryContext(ctx, `SELECT id, task_id, asset_id, title, severity, confidence, status,
		category, target, url, description, impact, reproduction, remediation, request, response, cve,
		cvss, source, tool, evidence_ids_json, merged_into, retest_count, last_retested_at,
		runtime_id, via_runtime_id, created_at, updated_at FROM findings
		WHERE task_id = ? AND id != ? AND status NOT IN (?, ?)
		  AND (
			(LOWER(TRIM(target)) != '' AND LOWER(TRIM(target)) = LOWER(TRIM(?))) OR
			(LOWER(TRIM(url)) != '' AND LOWER(TRIM(url)) = LOWER(TRIM(?))) OR
			LOWER(TRIM(title)) = LOWER(TRIM(?))
		  )
		ORDER BY created_at DESC LIMIT ?`,
		finding.TaskID, finding.ID, FindingDuplicate, FindingFalsePos,
		finding.Target, finding.URL, finding.Title, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var findings []Finding
	for rows.Next() {
		candidate, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		findings = append(findings, candidate)
	}
	return findings, rows.Err()
}

// FilterDuplicates drops merged duplicates from a finding slice.
func FilterDuplicates(findings []Finding) []Finding {
	out := make([]Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.Status == FindingDuplicate {
			continue
		}
		out = append(out, finding)
	}
	return out
}
