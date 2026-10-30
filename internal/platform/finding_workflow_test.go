package platform

import (
	"context"
	"testing"
)

func TestFindingRetestAndMerge(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "workflow"})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "反射型 XSS", Severity: "high", Target: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "XSS in search", Severity: "medium", Target: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "开放重定向", Severity: "low", Target: "www.example.com"}); err != nil {
		t.Fatal(err)
	}

	similar, err := store.FindSimilarFindings(ctx, primary.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(similar) != 1 || similar[0].ID != duplicate.ID {
		t.Fatalf("similar findings = %+v", similar)
	}

	evidence, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, FindingID: duplicate.ID, Kind: EvidenceHTTP, Title: "dup proof", Content: "GET /search?q=<script>"})
	if err != nil {
		t.Fatal(err)
	}

	updated, merged, err := store.MergeFindings(ctx, primary.ID, []string{duplicate.ID})
	if err != nil || merged != 1 {
		t.Fatalf("merge: merged=%d err=%v", merged, err)
	}
	if updated.ID != primary.ID {
		t.Fatalf("merge returned wrong primary: %+v", updated)
	}
	mergedDuplicate, err := store.GetFinding(ctx, duplicate.ID)
	if err != nil {
		t.Fatal(err)
	}
	if mergedDuplicate.Status != FindingDuplicate || mergedDuplicate.MergedInto != primary.ID {
		t.Fatalf("duplicate not marked: %+v", mergedDuplicate)
	}
	// Evidence follows the surviving finding.
	items, err := store.ListEvidence(ctx, task.ID, primary.ID, 10)
	if err != nil || len(items) != 1 || items[0].ID != evidence.ID {
		t.Fatalf("evidence not moved: %+v %v", items, err)
	}
	// Duplicates no longer surface as similar or in filtered reports.
	similar, _ = store.FindSimilarFindings(ctx, primary.ID, 10)
	if len(similar) != 0 {
		t.Fatalf("merged duplicate still similar: %+v", similar)
	}
	all, _ := store.ListFindings(ctx, FindingFilter{TaskID: task.ID})
	if len(FilterDuplicates(all)) != 2 {
		t.Fatalf("FilterDuplicates should drop the merged row: %+v", all)
	}
	stats, _ := store.GetTask(ctx, task.ID)
	if stats.Stats.Findings != 2 {
		t.Fatalf("stats should exclude duplicates: %+v", stats.Stats)
	}

	// Retest history drives the finding status.
	record, updated, err := store.AddRetest(ctx, primary.ID, "still_vulnerable", "payload still executes", "")
	if err != nil || record.Status != "still_vulnerable" {
		t.Fatalf("retest: %+v %v", record, err)
	}
	if updated.Status != FindingOpen || updated.RetestCount != 1 || updated.LastRetestedAt == nil {
		t.Fatalf("finding not updated by retest: %+v", updated)
	}
	if _, updated, err = store.AddRetest(ctx, primary.ID, "fixed", "patched", ""); err != nil {
		t.Fatal(err)
	}
	if updated.Status != FindingFixed || updated.RetestCount != 2 {
		t.Fatalf("fixed retest not applied: %+v", updated)
	}
	history, err := store.ListRetests(ctx, primary.ID, 10)
	if err != nil || len(history) != 2 || history[0].Status != "fixed" {
		t.Fatalf("retest history: %+v %v", history, err)
	}
	if _, _, err := store.AddRetest(ctx, primary.ID, "bogus", "", ""); err == nil {
		t.Fatal("invalid retest status should fail")
	}
}
