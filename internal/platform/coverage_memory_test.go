package platform

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildCoverageMemorySeparatesPriorAndCurrentRuns(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Coverage memory", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	run, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain, Status: RunStatusRunning})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	base := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
	if err := store.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, uerr := tx.ExecContext(ctx, `UPDATE runs SET created_at = ? WHERE id = ?`, ms(base), run.ID)
		return uerr
	}); err != nil {
		t.Fatalf("set run start: %v", err)
	}
	add := func(at time.Time, method, path, query string, status int) Traffic {
		t.Helper()
		tr, aerr := store.AddTraffic(ctx, Traffic{
			TaskID: task.ID, Method: method,
			URL: "https://example.test" + path + query, Host: "example.test", Path: path,
			StatusCode: status, Source: "tool", CreatedAt: at,
		})
		if aerr != nil {
			t.Fatalf("AddTraffic: %v", aerr)
		}
		return tr
	}
	add(base.Add(-30*time.Minute), "GET", "/api/prior-a", "?token=PRIOR-SECRET", 200)
	add(base.Add(-20*time.Minute), "GET", "/api/prior-b", "", 405)
	cur1 := add(base.Add(1*time.Minute), "GET", "/api/current", "", 401)
	cur2 := add(base.Add(2*time.Minute), "GET", "/api/current", "?token=CURRENT-SECRET", 200)
	if _, err := store.UpsertGraphNode(ctx, GraphNode{
		TaskID: task.ID, Kind: NodeFact, Title: "Route map captured",
		Payload: map[string]any{"detail": "Software gateway routes and auth boundary mapped", "trust_tier": "agent"},
	}); err != nil {
		t.Fatalf("UpsertGraphNode fact: %v", err)
	}

	mem, err := store.BuildCoverageMemory(ctx, task.ID, run.ID, 6)
	if err != nil {
		t.Fatalf("BuildCoverageMemory: %v", err)
	}
	if mem.PriorTotal != 2 || mem.PriorEndpoints != 2 {
		t.Fatalf("prior totals = %d/%d, want 2/2", mem.PriorTotal, mem.PriorEndpoints)
	}
	if mem.CurrentTotal != 2 || mem.CurrentEndpoints != 1 {
		t.Fatalf("current totals = %d/%d, want 2/1", mem.CurrentTotal, mem.CurrentEndpoints)
	}
	if len(mem.CurrentTop) != 1 || mem.CurrentTop[0].Count != 2 {
		t.Fatalf("current top = %+v", mem.CurrentTop)
	}
	top := mem.CurrentTop[0]
	if top.Method != "GET" || top.Host != "example.test" || top.Path != "/api/current" {
		t.Fatalf("current endpoint = %+v", top)
	}
	if top.StatusCounts[401] != 1 || top.StatusCounts[200] != 1 || top.LastStatus != 200 || top.LastTrafficID != cur2.ID {
		t.Fatalf("current status memory = %+v, want 401×1,200×1,last=%s", top, cur2.ID)
	}
	if cur1.ID == cur2.ID {
		t.Fatal("unexpected duplicate traffic ids")
	}
	if mem.FactCount != 1 || len(mem.RecentFacts) != 1 || mem.RecentFacts[0].Title != "Route map captured" || mem.RecentFacts[0].Detail == "" {
		t.Fatalf("fact memory = count %d facts %+v", mem.FactCount, mem.RecentFacts)
	}
	for _, ep := range mem.PriorTop {
		if ep.Path == "/api/prior-a?token=PRIOR-SECRET" || ep.Path == "" {
			t.Fatalf("prior endpoint path was not normalized: %+v", ep)
		}
	}

	// Without a current run id every stored probe is prior memory.
	allPrior, err := store.BuildCoverageMemory(ctx, task.ID, "", 6)
	if err != nil {
		t.Fatalf("BuildCoverageMemory without run: %v", err)
	}
	if allPrior.PriorTotal != 4 || allPrior.CurrentTotal != 0 {
		t.Fatalf("no-run totals = %d/%d, want 4/0", allPrior.PriorTotal, allPrior.CurrentTotal)
	}
}

func TestBuildCoverageMemoryEmptyTaskIsEmpty(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	mem, err := store.BuildCoverageMemory(ctx, "", "", 6)
	if err != nil {
		t.Fatalf("BuildCoverageMemory: %v", err)
	}
	if mem.PriorTotal != 0 || mem.CurrentTotal != 0 || len(mem.PriorTop) != 0 || len(mem.CurrentTop) != 0 {
		t.Fatalf("empty task memory = %+v", mem)
	}
}

func TestBuildCoverageMemoryCarriesPriorRunHandoff(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Handoff memory", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	prior, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain, Status: RunStatusCompleted})
	if err != nil {
		t.Fatalf("CreateRun prior: %v", err)
	}
	if _, err := store.AppendRunEvent(ctx, RunEvent{
		RunID: prior.ID, Type: "assistant_message",
		Data: `{"message":{"role":"assistant","content":[{"type":"thinking","thinking":"SECRET-THINKING-NOT-IN-HANDOFF"},{"type":"text","text":"测试完成：候选 finding 已记录；下一步由 operator 验证。"}]}}`,
	}); err != nil {
		t.Fatalf("append assistant event: %v", err)
	}
	// A newer interrupted run without a final summary must not replace the completed handoff.
	current, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain, Status: RunStatusRunning})
	if err != nil {
		t.Fatalf("CreateRun current: %v", err)
	}
	mem, err := store.BuildCoverageMemory(ctx, task.ID, current.ID, 6)
	if err != nil {
		t.Fatalf("BuildCoverageMemory: %v", err)
	}
	if mem.PriorRunID != prior.ID || mem.PriorRunStatus != RunStatusCompleted {
		t.Fatalf("prior run = %q/%q, want %s/completed", mem.PriorRunID, mem.PriorRunStatus, prior.ID)
	}
	if !strings.Contains(mem.PriorRunSummary, "候选 finding 已记录") || !strings.Contains(mem.PriorRunSummary, "operator 验证") {
		t.Fatalf("prior summary = %q", mem.PriorRunSummary)
	}
	if strings.Contains(mem.PriorRunSummary, "SECRET-THINKING") {
		t.Fatalf("handoff leaked thinking text: %q", mem.PriorRunSummary)
	}
}
