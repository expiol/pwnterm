package tools

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"autopentest-go/internal/platform"
	"autopentest-go/internal/types"
)

func newPlatformTestStore(t *testing.T) *platform.Service {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return platform.NewService(store)
}

func TestReportFindingToolWritesWorkspace(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "assess example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-1"); err != nil {
		t.Fatal(err)
	}

	var report types.Tool
	for _, candidate := range NewPlatformTools(service, "session-1") {
		if candidate.Name() == toolReportFinding {
			report = candidate
		}
	}
	if report == nil {
		t.Fatal("report_finding tool not registered")
	}

	input, _ := json.Marshal(map[string]any{
		"title": "SQL 注入", "severity": "critical", "target": "api.example.com",
		"reproduction": "id=1' OR 1=1--", "remediation": "参数化查询",
	})
	result, err := report.Call(ctx, input, &types.ToolContext{ToolUseId: "tu-1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("call tool: %v", err)
	}
	if result.ToolUseID != "tu-1" {
		t.Fatalf("tool use id mismatch: %+v", result)
	}

	findings, err := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID})
	if err != nil || len(findings) != 1 {
		t.Fatalf("finding not recorded: %d %v", len(findings), err)
	}
	if findings[0].Severity != platform.SeverityCritical || findings[0].Tool != "api.example.com" {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
	graph, err := service.Store().GetGraph(ctx, task.ID)
	if err != nil || len(graph.Nodes) != 2 || len(graph.Edges) != 1 {
		t.Fatalf("graph not linked: %+v %v", graph, err)
	}
	activity, _ := service.Store().ListActivity(ctx, task.ID, 0, 10)
	if len(activity) != 1 || activity[0].Kind != platform.ActivityFinding {
		t.Fatalf("activity not recorded: %+v", activity)
	}
}

func TestPlatformToolsRequireTaskContext(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	tools := NewPlatformTools(service, "unbound-session")
	var report types.Tool
	for _, candidate := range tools {
		if candidate.Name() == toolReportFinding {
			report = candidate
		}
	}
	input, _ := json.Marshal(map[string]any{"title": "x", "severity": "low"})
	if _, err := report.Call(ctx, input, &types.ToolContext{}, nil, nil, nil); err == nil {
		t.Fatal("unbound session should fail without an explicit task_id")
	}

	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "g"})
	if err != nil {
		t.Fatal(err)
	}
	input, _ = json.Marshal(map[string]any{"task_id": task.ID, "title": "x", "severity": "low"})
	if _, err := report.Call(ctx, input, &types.ToolContext{}, nil, nil, nil); err != nil {
		t.Fatalf("explicit task_id should work: %v", err)
	}
}

func TestInsertAssetsToolDeduplicates(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "g"})

	var assetTool types.Tool
	for _, candidate := range NewPlatformTools(service, "") {
		if candidate.Name() == toolInsertAssets {
			assetTool = candidate
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"task_id": task.ID,
		"assets": []map[string]any{
			{"type": "domain", "value": "www.example.com"},
			{"type": "domain", "value": "www.example.com", "title": "WWW"},
		},
	})
	if _, err := assetTool.Call(ctx, payload, &types.ToolContext{}, nil, nil, nil); err != nil {
		t.Fatalf("insert assets: %v", err)
	}
	assets, err := service.Store().ListAssets(ctx, task.ID, "", 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets should dedupe: %d %v", len(assets), err)
	}
	if assets[0].Title != "WWW" {
		t.Fatalf("second upsert should refresh the title: %+v", assets[0])
	}
}

func TestGoalMetToolFinishesTask(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "finish me", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-g"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().SetTaskStatus(ctx, task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}

	var goalTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-g") {
		if candidate.Name() == toolGoalMet {
			goalTool = candidate
		}
	}
	if goalTool == nil {
		t.Fatal("goal_met not registered")
	}
	payload, _ := json.Marshal(map[string]any{"summary": "all external surfaces verified"})
	if _, err := goalTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-g"}, nil, nil, nil); err != nil {
		t.Fatalf("goal_met: %v", err)
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != platform.TaskDone || updated.AutoRun {
		t.Fatalf("task should be done with auto-run off: %+v", updated)
	}
	if updated.CompletedAt == nil {
		t.Fatal("completed_at should be set")
	}
	activity, _ := service.Store().ListActivity(ctx, task.ID, 0, 10)
	if len(activity) != 1 || activity[0].Kind != platform.ActivityTask {
		t.Fatalf("completion activity missing: %+v", activity)
	}
}
