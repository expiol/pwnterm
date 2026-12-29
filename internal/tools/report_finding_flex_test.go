package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestReportFindingAcceptsNumericStringScores(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Numeric string score compatibility",
		Scope: []string{"lab-target"},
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
		"title":      "WAF path decoding bypass",
		"severity":   "high",
		"target":     "lab-target:8080",
		"confidence": "0.8",
		"cvss":       "5.3",
	})
	if _, err := rf.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_flex"}, nil, nil, nil); err != nil {
		t.Fatalf("report_finding rejected numeric strings: %v", err)
	}

	findings, err := svc.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("ListFindings: len=%d err=%v", len(findings), err)
	}
	got := findings[0]
	if got.Confidence != 0.8 || got.CVSS != 5.3 {
		t.Fatalf("finding confidence=%v cvss=%v, want 0.8 / 5.3", got.Confidence, got.CVSS)
	}
}
