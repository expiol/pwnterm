package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestReportFindingSuggestsMatchingTrafficWithoutAutoBinding(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Traffic hint test",
		Scope: []string{"lab-target"},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID:     task.ID,
		Method:     "GET",
		URL:        "http://lab-target:8080/%66lag",
		StatusCode: 200,
	})
	if err != nil {
		t.Fatal(err)
	}
	tr404, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID:     task.ID,
		Method:     "GET",
		URL:        "http://lab-target:8080/missing",
		StatusCode: 404,
	})
	if err != nil {
		t.Fatal(err)
	}

	var rf types.Tool
	for _, tl := range NewPlatformToolsForTask(svc, "ses_test", task.ID) {
		if tl.Name() == "report_finding" {
			rf = tl
			break
		}
	}
	if rf == nil {
		t.Fatal("report_finding tool not found")
	}

	args, _ := json.Marshal(map[string]any{
		"title":    "WAF path decoding bypass",
		"severity": "high",
		"target":   "lab-target",
	})
	res, err := rf.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_hint"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("report_finding: %v", err)
	}
	out := fmt.Sprint(res.Output)
	if !strings.Contains(out, "Recorded traffic that may support this finding") || !strings.Contains(out, tr.ID) {
		t.Fatalf("candidate response missing matching traffic hint: %s", out)
	}
	if !strings.Contains(out, "record_evidence traffic_id=trf_...") {
		t.Fatalf("traffic hint names the wrong record_evidence field: %s", out)
	}
	if strings.Index(out, tr.ID) > strings.Index(out, tr404.ID) {
		t.Fatalf("successful traffic should rank before a newer 404: %s", out)
	}

	// A model-authored evidence item is not real target evidence; it must not
	// suppress the traffic hint.
	modelEvidence, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, Title: "model claim", Content: "GET /%66lag returned the flag",
		Trust: platform.TrustAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	args, _ = json.Marshal(map[string]any{
		"title":        "WAF path decoding bypass (model evidence)",
		"severity":     "high",
		"target":       "lab-target",
		"evidence_ids": []string{modelEvidence.ID},
	})
	res, err = rf.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_hint_model"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("report_finding with model evidence: %v", err)
	}
	out = fmt.Sprint(res.Output)
	if !strings.Contains(out, "Recorded traffic that may support this finding") || !strings.Contains(out, tr.ID) {
		t.Fatalf("model-authored evidence suppressed traffic hint: %s", out)
	}

	// Binding the real traffic exchange satisfies the hint and must not be
	// suggested again.
	args, _ = json.Marshal(map[string]any{
		"title":        "WAF path decoding bypass (real traffic)",
		"severity":     "high",
		"target":       "lab-target",
		"evidence_ids": []string{tr.ID},
	})
	res, err = rf.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_hint_real"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("report_finding with real traffic: %v", err)
	}
	out = fmt.Sprint(res.Output)
	if strings.Contains(out, "Recorded traffic that may support this finding") {
		t.Fatalf("real traffic evidence should suppress the hint: %s", out)
	}

	findings, err := svc.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 3 {
		t.Fatalf("ListFindings: len=%d err=%v", len(findings), err)
	}
	for _, finding := range findings {
		if finding.Status != platform.FindingCandidate {
			t.Fatalf("hint must not auto-verify the finding: status=%s", finding.Status)
		}
	}
	byTitle := map[string]platform.Finding{}
	for _, finding := range findings {
		byTitle[finding.Title] = finding
	}
	plain, ok := byTitle["WAF path decoding bypass"]
	if !ok {
		t.Fatalf("missing plain finding in %+v", findings)
	}
	links, err := svc.Store().ListEvidenceLinksForTarget(ctx, "finding", plain.ID)
	if err != nil {
		t.Fatalf("ListEvidenceLinks: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("hint must not auto-link traffic: %+v", links)
	}
}
