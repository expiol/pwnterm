package platform

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func strPtr(s string) *string { return &s }

func TestV18MigrationPluginTaskFieldsAndC2Actions(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	// Latest migration is v18 and the new columns exist.
	var maxVersion int
	if err := store.ReadDB().QueryRowContext(ctx, `SELECT MAX(version) FROM platform_migrations`).Scan(&maxVersion); err != nil {
		t.Fatalf("read max migration: %v", err)
	}
	if maxVersion != 18 {
		t.Fatalf("max migration version = %d, want 18", maxVersion)
	}
	for _, col := range []string{"allowed_plugins_json", "report_plugin_id"} {
		var count int
		if err := store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('tasks') WHERE name = ?`, col).Scan(&count); err != nil {
			t.Fatalf("pragma_table_info(%s): %v", col, err)
		}
		if count != 1 {
			t.Fatalf("tasks.%s column missing", col)
		}
	}

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "v18 plugin task", Scope: []string{"example.test"}, AllowedPlugins: []string{"B-Plugin", "a-plugin", "B-Plugin"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if len(task.AllowedPlugins) != 2 || task.AllowedPlugins[0] != "a-plugin" || task.AllowedPlugins[1] != "b-plugin" {
		t.Fatalf("created AllowedPlugins = %v, want normalized [a-plugin b-plugin]", task.AllowedPlugins)
	}
	loaded, err := store.GetTask(ctx, task.IssueKey)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if len(loaded.AllowedPlugins) != 2 {
		t.Fatalf("GetTask AllowedPlugins = %v", loaded.AllowedPlugins)
	}

	// Update clears/replaces the allowlist and report plugin id.
	empty := []string{}
	if _, err := store.UpdateTask(ctx, task.ID, UpdateTaskInput{AllowedPlugins: &empty, ReportPluginID: strPtr("acme-report")}); err != nil {
		t.Fatalf("UpdateTask: %v", err)
	}
	loaded, _ = store.GetTask(ctx, task.ID)
	if len(loaded.AllowedPlugins) != 0 || loaded.ReportPluginID != "acme-report" {
		t.Fatalf("updated task = %+v", loaded)
	}

	// ---- c2_actions ----
	pending, err := store.CreateC2Action(ctx, C2Action{
		TaskID: task.IssueKey, PluginID: "C2-Mock", PluginVersion: "1.0.0", Provider: "mock",
		Operation: "list_sessions", SessionID: "sess-1", Target: "10.0.0.5",
	})
	if err != nil {
		t.Fatalf("CreateC2Action: %v", err)
	}
	if pending.ID == "" || pending.TaskID != task.ID || pending.PluginID != "c2-mock" || pending.Status != C2ActionPending {
		t.Fatalf("created action = %+v", pending)
	}
	if pending.CreatedAt.IsZero() || pending.UpdatedAt.IsZero() {
		t.Fatalf("timestamps not set: %+v", pending)
	}

	// pending -> accepted
	acceptedAt := time.Now().UTC().Truncate(time.Millisecond)
	accepted, err := store.UpdateC2Action(ctx, pending.ID, C2ActionUpdate{
		Status: strPtr(C2ActionAccepted), ProviderTaskID: strPtr("c2-task-42"),
		ActionID: strPtr("act_1"), CommandHash: strPtr("deadbeef"), AcceptedAt: &acceptedAt,
	})
	if err != nil {
		t.Fatalf("UpdateC2Action accepted: %v", err)
	}
	if accepted.Status != C2ActionAccepted || accepted.ProviderTaskID != "c2-task-42" || accepted.AcceptedAt == nil || !accepted.AcceptedAt.Equal(acceptedAt) {
		t.Fatalf("accepted action = %+v", accepted)
	}

	// accepted -> unknown_crash (never auto-retried; recorded explicitly)
	crashed, err := store.UpdateC2Action(ctx, pending.ID, C2ActionUpdate{
		Status: strPtr(C2ActionUnknownCrash), ErrorCode: strPtr("adapter_eof"), Error: strPtr("adapter pipe closed after send"),
	})
	if err != nil {
		t.Fatalf("UpdateC2Action unknown_crash: %v", err)
	}
	if crashed.Status != C2ActionUnknownCrash || crashed.ErrorCode != "adapter_eof" || crashed.Error == "" {
		t.Fatalf("crashed action = %+v", crashed)
	}

	// Lookup by action_id.
	byAction, err := store.GetC2ActionByActionID(ctx, task.ID, "act_1")
	if err != nil || byAction.ID != pending.ID {
		t.Fatalf("GetC2ActionByActionID = %+v err=%v", byAction, err)
	}

	// Complete with artifact reference.
	completedAt := time.Now().UTC()
	completed, err := store.UpdateC2Action(ctx, pending.ID, C2ActionUpdate{
		Status: strPtr(C2ActionCompleted), OutputArtifactID: strPtr("art_123"),
		OutputSummary: strPtr("redacted summary"), CompletedAt: &completedAt, Retryable: boolPtr(false),
	})
	if err != nil {
		t.Fatalf("UpdateC2Action completed: %v", err)
	}
	if completed.Status != C2ActionCompleted || completed.OutputArtifactID != "art_123" || completed.CompletedAt == nil {
		t.Fatalf("completed action = %+v", completed)
	}

	// Second action for list filtering.
	second, err := store.CreateC2Action(ctx, C2Action{TaskID: task.ID, PluginID: "c2-mock", Operation: "task_execute", Status: C2ActionStopped})
	if err != nil {
		t.Fatalf("CreateC2Action second: %v", err)
	}
	list, err := store.ListC2Actions(ctx, task.IssueKey, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListC2Actions = %+v err=%v", list, err)
	}
	if list[0].ID != second.ID {
		t.Fatalf("ListC2Actions not newest-first: %+v", list)
	}

	// Invalid status rejected on create and update.
	if _, err := store.CreateC2Action(ctx, C2Action{TaskID: task.ID, Operation: "x", Status: "exploded"}); err == nil {
		t.Fatal("invalid c2 action status accepted on create")
	}
	if _, err := store.UpdateC2Action(ctx, pending.ID, C2ActionUpdate{Status: strPtr("exploded")}); err == nil {
		t.Fatal("invalid c2 action status accepted on update")
	}
	// Unknown task rejected.
	if _, err := store.CreateC2Action(ctx, C2Action{TaskID: "PWN-9999", Operation: "list_sessions"}); err == nil {
		t.Fatal("c2 action for unknown task accepted")
	}
	if _, err := store.GetC2Action(ctx, "c2a_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetC2Action missing err = %v, want ErrNotFound", err)
	}
}

func boolPtr(b bool) *bool { return &b }
