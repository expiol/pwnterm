package platform

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Finding retest and duplicate-merge workflow. Retest records live in
// <engDir>/retests.jsonl while finding status/counters remain in SQLite findings.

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
		FindingID: finding.ID,
		Status:    status,
		Note:      strings.TrimSpace(note),
		TrafficID: strings.TrimSpace(trafficID),
		CreatedAt: now,
	}
	engDir, err := s.EnsureEngagementDir(ctx, finding.TaskID)
	if err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	if err := s.appendJSONLine(filepath.Join(engDir, "retests.jsonl"), record); err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}

	nextStatus := FindingRetest
	switch status {
	case "fixed":
		nextStatus = FindingFixed
	case "still_vulnerable":
		nextStatus = FindingOpen
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET status = ?, retest_count = retest_count + 1,
		last_retested_at = ?, updated_at = ? WHERE id = ?`,
		nextStatus, ms(now), ms(now), finding.ID); err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	updated, err := s.GetFinding(ctx, finding.ID)
	if err != nil {
		return FindingRetestRecord{}, Finding{}, err
	}
	return record, updated, nil
}

// ListRetests returns retest history, newest first.
func (s *Store) ListRetests(ctx context.Context, findingID string, limit int) ([]FindingRetestRecord, error) {
	limit = clampLimit(limit, 100)
	findingID = strings.TrimSpace(findingID)
	if findingID == "" {
		return nil, nil
	}

	var candidatePaths []string
	if finding, err := s.GetFinding(ctx, findingID); err == nil {
		if engDir, derr := s.EngagementDir(ctx, finding.TaskID); derr == nil {
			candidatePaths = []string{filepath.Join(engDir, "retests.jsonl")}
		}
	} else {
		dirs, derr := s.ListEngagementDirs()
		if derr != nil {
			return nil, derr
		}
		for _, dir := range dirs {
			candidatePaths = append(candidatePaths, filepath.Join(dir, "retests.jsonl"))
		}
	}

	var records []FindingRetestRecord
	for _, path := range candidatePaths {
		items, err := readJSONLines[FindingRetestRecord](s, path)
		if err != nil {
			return nil, err
		}
		for _, r := range items {
			if r.FindingID == findingID {
				records = append(records, r)
			}
		}
	}
	for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
		records[i], records[j] = records[j], records[i]
	}
	sort.SliceStable(records, func(i, j int) bool {
		return records[i].CreatedAt.After(records[j].CreatedAt)
	})
	if len(records) > limit {
		records = records[:limit]
	}
	return records, nil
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
		// report_finding binds evidence through evidence_links (the modern
		// many-to-many table), not evidence.finding_id. Without reparenting
		// those links the duplicate's proof stays attached to a hidden
		// duplicate row after merge. Re-key links to the primary, dropping
		// exact (evidence, relation) duplicates already present there.
		linkRows, lerr := tx.QueryContext(ctx, `SELECT evidence_id, relation FROM evidence_links
			WHERE target_kind = 'finding' AND target_id = ?`, duplicateID)
		if lerr != nil {
			return Finding{}, merged, lerr
		}
		type evidenceLinkKey struct{ evidenceID, relation string }
		var links []evidenceLinkKey
		for linkRows.Next() {
			var item evidenceLinkKey
			if err := linkRows.Scan(&item.evidenceID, &item.relation); err != nil {
				_ = linkRows.Close()
				return Finding{}, merged, err
			}
			links = append(links, item)
		}
		if err := linkRows.Err(); err != nil {
			_ = linkRows.Close()
			return Finding{}, merged, err
		}
		_ = linkRows.Close()
		for _, link := range links {
			var existing int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM evidence_links
				WHERE evidence_id = ? AND target_kind = 'finding' AND target_id = ? AND relation = ?`,
				link.evidenceID, primaryID, link.relation).Scan(&existing); err != nil {
				return Finding{}, merged, err
			}
			if existing > 0 {
				if _, err := tx.ExecContext(ctx, `DELETE FROM evidence_links
					WHERE evidence_id = ? AND target_kind = 'finding' AND target_id = ? AND relation = ?`,
					link.evidenceID, duplicateID, link.relation); err != nil {
					return Finding{}, merged, err
				}
				continue
			}
			if _, err := tx.ExecContext(ctx, `UPDATE evidence_links SET target_id = ?
				WHERE evidence_id = ? AND target_kind = 'finding' AND target_id = ? AND relation = ?`,
				primaryID, link.evidenceID, duplicateID, link.relation); err != nil {
				return Finding{}, merged, err
			}
		}
		merged++
	}
	if err := tx.Commit(); err != nil {
		return Finding{}, merged, err
	}
	if merged > 0 {
		reparented := map[string]bool{}
		if evRows, rerr := s.ReadDB().QueryContext(ctx, `SELECT id FROM evidence WHERE task_id = ? AND finding_id = ?`, primary.TaskID, primaryID); rerr == nil {
			for evRows.Next() {
				var evID string
				if evRows.Scan(&evID) == nil && strings.TrimSpace(evID) != "" {
					reparented[evID] = true
				}
			}
			_ = evRows.Close()
		}
		if linkRows, lerr := s.ReadDB().QueryContext(ctx, `SELECT DISTINCT evidence_id FROM evidence_links
			WHERE target_kind = 'finding' AND target_id = ?`, primaryID); lerr == nil {
			for linkRows.Next() {
				var evID string
				if linkRows.Scan(&evID) == nil && strings.TrimSpace(evID) != "" {
					reparented[evID] = true
				}
			}
			_ = linkRows.Close()
		}
		for evID := range reparented {
			_ = s.SyncEvidenceDocument(ctx, primary.TaskID, evID)
		}
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:  primary.TaskID,
			Kind:    "findings_merged",
			NodeID:  primaryID,
			Summary: fmt.Sprintf("merged %d duplicate(s) into %s", merged, primaryID),
		})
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
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.enrichFindingNotes(ctx, findings)
	return findings, nil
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
