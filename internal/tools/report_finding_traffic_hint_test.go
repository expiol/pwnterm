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

	findings, err := svc.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("ListFindings: len=%d err=%v", len(findings), err)
	}
	if findings[0].Status != platform.FindingCandidate {
		t.Fatalf("hint must not auto-verify the finding: status=%s", findings[0].Status)
	}
	links, err := svc.Store().ListEvidenceLinksForTarget(ctx, "finding", findings[0].ID)
	if err != nil {
		t.Fatalf("ListEvidenceLinks: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("hint must not auto-link traffic: %+v", links)
	}
}
