package platform

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// SetFindingContradictionOverride records or clears an operator-only override
// for a trusted contradiction on a finding. The override is persisted in the
// finding supplemental note with operator, reason and timestamp; it is not
// exposed as an agent tool.
func (s *Store) SetFindingContradictionOverride(ctx context.Context, findingID, by, reason, note string, enabled bool) (Finding, error) {
	findingID = strings.TrimSpace(findingID)
	if findingID == "" {
		return Finding{}, fmt.Errorf("finding id is required")
	}
	by = strings.TrimSpace(by)
	reason = strings.TrimSpace(reason)
	note = strings.TrimSpace(note)
	if by == "" {
		by = "operator"
	}
	if enabled && reason == "" {
		return Finding{}, fmt.Errorf("--reason is required when overriding a contradiction")
	}
	finding, err := s.GetFinding(ctx, findingID)
	if err != nil {
		return Finding{}, err
	}
	now := time.Now().UTC()
	if enabled {
		finding.ContradictionOverride = true
		finding.ContradictionOverrideBy = by
		finding.ContradictionOverrideReason = reason
		finding.ContradictionOverrideNote = note
		finding.ContradictionOverrideAt = &now
	} else {
		finding.ContradictionOverride = false
		finding.ContradictionOverrideBy = ""
		finding.ContradictionOverrideReason = ""
		finding.ContradictionOverrideNote = ""
		finding.ContradictionOverrideAt = nil
	}
	updated, err := s.UpdateFinding(ctx, finding)
	if err != nil {
		return Finding{}, err
	}
	title := "Operator cleared contradiction override: " + updated.Title
	if enabled {
		title = "Operator contradiction override: " + updated.Title
	}
	_, _ = s.AppendActivity(ctx, Activity{
		TaskID: updated.TaskID, Kind: ActivityFinding, Title: title,
		Detail: reason, Payload: map[string]any{
			"findingId": updated.ID, "override": enabled, "by": by, "reason": reason, "note": note,
		},
	})
	return updated, nil
}
