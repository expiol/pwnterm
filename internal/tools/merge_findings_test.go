package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func callMergeFindings(t *testing.T, tool types.Tool, payload map[string]any) (string, error) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu-merge"}, nil, nil, nil)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(res.Output), nil
}

// Concurrent agents on the same task often report the same root cause as
// separate findings. merge_findings must consolidate them without losing the
// modern evidence_links rows that report_finding creates.
func TestMergeFindingsToolMergesDuplicatesAndMovesEvidenceLinks(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	store := service.Store()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "concurrent merge", Scope: []string{"lab-target"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "session-merge"); err != nil {
		t.Fatal(err)
	}
	primary, err := store.CreateFinding(ctx, platform.Finding{TaskID: task.ID, Title: "WAF bypass via percent-encoding", Severity: "high", Target: "lab-target", URL: "http://lab-target:8080/%66lag", Status: platform.FindingConfirmed})
	if err != nil {
		t.Fatal(err)
	}
	duplicate, err := store.CreateFinding(ctx, platform.Finding{TaskID: task.ID, Title: "Duplicate WAF bypass", Severity: "high", Target: "lab-target", URL: "http://lab-target:8080/%66lag", Status: platform.FindingConfirmed})
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := store.CreateFinding(ctx, platform.Finding{TaskID: task.ID, Title: "Unauth flag via encoded path", Severity: "high", Target: "lab-target", URL: "http://lab-target:8080/%66lag", Status: platform.FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	linked, err := store.AddEvidence(ctx, platform.Evidence{TaskID: task.ID, Kind: platform.EvidenceHTTP, Title: "linked proof", Content: "GET /%66lag -> 200 flag"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.LinkEvidence(ctx, platform.EvidenceLink{EvidenceID: linked.ID, TargetKind: "finding", TargetID: duplicate.ID, Relation: platform.EvidenceRelSupports, CreatedBy: "agent"}); err != nil {
		t.Fatal(err)
	}
	legacy, err := store.AddEvidence(ctx, platform.Evidence{TaskID: task.ID, FindingID: candidate.ID, Kind: platform.EvidenceHTTP, Title: "legacy proof", Content: "legacy"})
	if err != nil {
		t.Fatal(err)
	}

	tool := findPlatformTool(t, service, "session-merge", toolMergeFindings)
	output, err := callMergeFindings(t, tool, map[string]any{
		"primary_finding_id":    primary.ID,
		"duplicate_finding_ids": []string{duplicate.ID, candidate.ID, duplicate.ID, primary.ID},
	})
	if err != nil {
		t.Fatalf("merge_findings: %v", err)
	}
	if !strings.Contains(output, "Merged 2 duplicate finding(s)") {
		t.Fatalf("unexpected merge output: %s", output)
	}
	for _, id := range []string{duplicate.ID, candidate.ID} {
		finding, err := store.GetFinding(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if finding.Status != platform.FindingDuplicate || finding.MergedInto != primary.ID {
			t.Fatalf("finding %s not marked duplicate: %+v", id, finding)
		}
	}
	links, err := store.ListEvidenceLinksForTarget(ctx, "finding", primary.ID)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, link := range links {
		seen[link.EvidenceID] = true
	}
	if !seen[linked.ID] {
		t.Fatalf("modern evidence link was not moved to primary: %+v", links)
	}
	movedLegacy, err := store.GetEvidence(ctx, legacy.ID)
	if err != nil {
		t.Fatal(err)
	}
	if movedLegacy.FindingID != primary.ID {
		t.Fatalf("legacy evidence FindingID = %q, want %q", movedLegacy.FindingID, primary.ID)
	}
	dupLinks, err := store.ListEvidenceLinksForTarget(ctx, "finding", duplicate.ID)
	if err != nil || len(dupLinks) != 0 {
		t.Fatalf("duplicate still has links: %+v (%v)", dupLinks, err)
	}
}

func TestMergeFindingsToolRefusesConfirmedIntoUnconfirmed(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	store := service.Store()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "guard merge", Scope: []string{"lab-target"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetTaskSession(ctx, task.ID, "session-merge-guard"); err != nil {
		t.Fatal(err)
	}
	candidate, err := store.CreateFinding(ctx, platform.Finding{TaskID: task.ID, Title: "candidate primary", Severity: "high", Target: "lab-target", Status: platform.FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := store.CreateFinding(ctx, platform.Finding{TaskID: task.ID, Title: "confirmed duplicate", Severity: "high", Target: "lab-target", Status: platform.FindingConfirmed})
	if err != nil {
		t.Fatal(err)
	}
	tool := findPlatformTool(t, service, "session-merge-guard", toolMergeFindings)
	_, err = callMergeFindings(t, tool, map[string]any{
		"primary_finding_id":    candidate.ID,
		"duplicate_finding_ids": []string{confirmed.ID},
	})
	if err == nil || !strings.Contains(err.Error(), "refusing to merge confirmed finding") {
		t.Fatalf("expected confirmation guard error, got %v", err)
	}
	finding, _ := store.GetFinding(ctx, confirmed.ID)
	if finding.Status != platform.FindingConfirmed {
		t.Fatalf("guarded merge changed finding status: %+v", finding)
	}
}

func TestMergeFindingsToolRejectsCrossTask(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	store := service.Store()
	taskA, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "task A", Scope: []string{"lab-target"}})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "task B", Scope: []string{"lab-target"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SetTaskSession(ctx, taskA.ID, "session-merge-task"); err != nil {
		t.Fatal(err)
	}
	primary, err := store.CreateFinding(ctx, platform.Finding{TaskID: taskA.ID, Title: "primary A", Severity: "high", Target: "lab-target", Status: platform.FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := store.CreateFinding(ctx, platform.Finding{TaskID: taskB.ID, Title: "foreign B", Severity: "high", Target: "lab-target", Status: platform.FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	tool := findPlatformTool(t, service, "session-merge-task", toolMergeFindings)
	_, err = callMergeFindings(t, tool, map[string]any{
		"primary_finding_id":    primary.ID,
		"duplicate_finding_ids": []string{foreign.ID},
	})
	if err == nil || !strings.Contains(err.Error(), "not the active task") {
		t.Fatalf("expected cross-task rejection, got %v", err)
	}
	finding, _ := store.GetFinding(ctx, foreign.ID)
	if finding.Status != platform.FindingCandidate {
		t.Fatalf("cross-task merge modified foreign finding: %+v", finding)
	}
}
