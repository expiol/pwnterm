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
	// Only a finding with trusted-verified evidence counts in stats; the merged
	// duplicate is excluded and the remaining "开放重定向" finding is a candidate.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidence.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify merged evidence: %v", err)
	}
	stats, _ := store.GetTask(ctx, task.ID)
	if stats.Stats.Findings != 1 || stats.Stats.High != 1 {
		t.Fatalf("stats should count only the verified finding and exclude duplicates/candidates: %+v", stats.Stats)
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

// report_finding/report evidence bind through evidence_links, not the legacy
// evidence.finding_id column. A merge must move those links too, otherwise the
// duplicate's proof disappears with the duplicate row.
func TestMergeFindingsReparentsEvidenceLinks(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "concurrent duplicate merge"})
	if err != nil {
		t.Fatal(err)
	}
	primary, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "WAF bypass via percent-encoding", Severity: "high", Target: "lab-target", URL: "http://lab-target:8080/%66lag"})
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "Duplicate WAF bypass", Severity: "high", Target: "lab-target", URL: "http://lab-target:8080/%66lag"})
	if err != nil {
		t.Fatal(err)
	}
	linked, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, Kind: EvidenceHTTP, Title: "modern linked proof", Content: "GET /%66lag -> 200"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{EvidenceID: linked.ID, TargetKind: "finding", TargetID: duplicate.ID, Relation: EvidenceRelSupports, CreatedBy: "agent"}); err != nil {
		t.Fatal(err)
	}
	// Evidence already linked to the primary with the same relation must not
	// produce a conflicting duplicate link during the merge.
	already, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, Kind: EvidenceHTTP, Title: "already on primary", Content: "control"})
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{primary.ID, duplicate.ID} {
		if err := store.LinkEvidence(ctx, EvidenceLink{EvidenceID: already.ID, TargetKind: "finding", TargetID: target, Relation: EvidenceRelSupports, CreatedBy: "agent"}); err != nil {
			t.Fatal(err)
		}
	}

	_, merged, err := store.MergeFindings(ctx, primary.ID, []string{duplicate.ID})
	if err != nil || merged != 1 {
		t.Fatalf("merge: merged=%d err=%v", merged, err)
	}
	primaryLinks, err := store.ListEvidenceLinksForTarget(ctx, "finding", primary.ID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, link := range primaryLinks {
		seen[link.EvidenceID] = true
	}
	if !seen[linked.ID] || !seen[already.ID] {
		t.Fatalf("primary links after merge missing evidence: %+v", primaryLinks)
	}
	dupLinks, err := store.ListEvidenceLinksForTarget(ctx, "finding", duplicate.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(dupLinks) != 0 {
		t.Fatalf("duplicate still has evidence links after merge: %+v", dupLinks)
	}
	items, err := store.ListEvidence(ctx, task.ID, primary.ID, 10)
	if err != nil || len(items) != 2 {
		t.Fatalf("primary evidence list = %d, want 2 (%v)", len(items), err)
	}
}
