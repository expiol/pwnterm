package platform

import (
	"context"
	"testing"
)

func TestReportEvidenceVersionAndStale(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "report version"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "initial", Severity: SeverityHigh, Status: FindingCandidate}); err != nil {
		t.Fatal(err)
	}
	service := NewService(store)
	first, err := service.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if first.EvidenceVersion == "" || first.Stale {
		t.Fatalf("first report version/stale = %q/%v", first.EvidenceVersion, first.Stale)
	}
	reports, err := store.ListReports(ctx, task.ID, 10)
	if err != nil || len(reports) != 1 || reports[0].Stale {
		t.Fatalf("fresh reports = %+v err=%v", reports, err)
	}

	if _, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "later", Severity: SeverityHigh, Status: FindingCandidate}); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetReport(ctx, first.ID)
	if err != nil || !got.Stale {
		t.Fatalf("report after finding change = stale %v err=%v", got.Stale, err)
	}
	reports, _ = store.ListReports(ctx, task.ID, 10)
	if len(reports) != 1 || !reports[0].Stale {
		t.Fatalf("stale reports = %+v", reports)
	}
	second, err := service.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatal(err)
	}
	if second.EvidenceVersion == "" || second.EvidenceVersion == first.EvidenceVersion || second.Stale {
		t.Fatalf("second report version/stale = %q/%v (first %q)", second.EvidenceVersion, second.Stale, first.EvidenceVersion)
	}
}
