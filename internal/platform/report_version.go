package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// TaskEvidenceVersion returns a deterministic fingerprint of the task's
// findings, evidence, verification rows and evidence links. Reports store it at
// generation time; a mismatch at read time marks the report stale.
func (s *Store) TaskEvidenceVersion(ctx context.Context, taskID string) (string, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return "", nil
	}
	h := sha256.New()
	writeRows := func(query string, args ...any) error {
		rows, err := s.ReadDB().QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		cols, err := rows.Columns()
		if err != nil {
			return err
		}
		values := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				return err
			}
			for i, v := range values {
				if i == 0 {
					_, _ = fmt.Fprint(h, "|")
				}
				_, _ = fmt.Fprintf(h, "%v;", v)
			}
			_, _ = fmt.Fprintln(h)
		}
		return rows.Err()
	}
	if err := writeRows(`SELECT id, status, severity, retest_count, updated_at FROM findings WHERE task_id = ? ORDER BY id`, taskID); err != nil {
		return "", err
	}
	if err := writeRows(`SELECT id, verification_status, trust, sha256 FROM evidence WHERE task_id = ? ORDER BY id`, taskID); err != nil {
		return "", err
	}
	if err := writeRows(`SELECT id, evidence_id, verified_by, method, result, created_at FROM evidence_verifications WHERE task_id = ? ORDER BY id`, taskID); err != nil {
		return "", err
	}
	if err := writeRows(`SELECT l.evidence_id, l.target_kind, l.target_id, l.relation FROM evidence_links l JOIN evidence e ON e.id = l.evidence_id WHERE e.task_id = ? ORDER BY l.evidence_id, l.target_kind, l.target_id, l.relation`, taskID); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
