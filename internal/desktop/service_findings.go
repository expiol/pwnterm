package desktop

import (
	"fmt"

	"autopentest-go/internal/platform"
)

// Finding retests and duplicate merging.

// FindingRetest is the Wails-facing retest record.
type FindingRetest = platform.FindingRetestRecord

// MergeFindingsResult reports the surviving primary finding and merge count.
type MergeFindingsResult struct {
	Finding Finding `json:"finding"`
	Merged  int     `json:"merged"`
}

// ListFindingRetests returns retest history for one finding.
func (a *Service) ListFindingRetests(findingID string) ([]FindingRetest, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().ListRetests(a.platformCtx(), findingID, 100)
}

// RecordFindingRetest records a verification attempt and moves the finding's
// status (fixed / open / retest).
func (a *Service) RecordFindingRetest(findingID, status, note, trafficID string) (Finding, error) {
	svc, err := a.platformRef()
	if err != nil {
		return Finding{}, err
	}
	ctx := a.platformCtx()
	record, updated, err := svc.Store().AddRetest(ctx, findingID, status, note, trafficID)
	if err != nil {
		return Finding{}, err
	}
	label := map[string]string{"fixed": "已修复", "still_vulnerable": "仍可利用", "inconclusive": "无法确定"}[record.Status]
	_, _ = svc.RecordActivity(ctx, platform.Activity{
		TaskID: updated.TaskID, Kind: platform.ActivityFinding, Title: "复测：" + updated.Title,
		Detail:  fmt.Sprintf("%s · %s", label, record.Note),
		Payload: map[string]any{"findingId": updated.ID, "retestId": record.ID, "result": record.Status},
	})
	return updated, nil
}

// MergeFindings folds duplicates into a primary finding and returns the count.
func (a *Service) MergeFindings(primaryID string, duplicateIDs []string) (MergeFindingsResult, error) {
	svc, err := a.platformRef()
	if err != nil {
		return MergeFindingsResult{}, err
	}
	ctx := a.platformCtx()
	primary, merged, err := svc.Store().MergeFindings(ctx, primaryID, duplicateIDs)
	if err != nil {
		return MergeFindingsResult{}, err
	}
	if merged > 0 {
		_, _ = svc.RecordActivity(ctx, platform.Activity{
			TaskID: primary.TaskID, Kind: platform.ActivityFinding, Title: "归并重复发现：" + primary.Title,
			Detail:  fmt.Sprintf("合并 %d 条重复记录", merged),
			Payload: map[string]any{"findingId": primary.ID, "merged": merged},
		})
	}
	return MergeFindingsResult{Finding: primary, Merged: merged}, nil
}

// FindSimilarFindings lists likely duplicates of a finding.
func (a *Service) FindSimilarFindings(findingID string) ([]Finding, error) {
	svc, err := a.platformRef()
	if err != nil {
		return nil, err
	}
	return svc.Store().FindSimilarFindings(a.platformCtx(), findingID, 20)
}
