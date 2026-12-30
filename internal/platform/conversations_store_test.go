package platform

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestConversationSchemaMigrationAndCRUD(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	var maxVersion int
	if err := store.ReadDB().QueryRowContext(ctx, `SELECT MAX(version) FROM platform_migrations`).Scan(&maxVersion); err != nil {
		t.Fatalf("read max migration: %v", err)
	}
	if maxVersion != 23 {
		t.Fatalf("max migration version = %d, want 23", maxVersion)
	}
	var convTable int
	if err := store.ReadDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'conversations'`).Scan(&convTable); err != nil {
		t.Fatalf("check conversations table: %v", err)
	}
	if convTable != 1 {
		t.Fatalf("conversations table count = %d, want 1", convTable)
	}
	for _, col := range []string{"session_id", "runtime_id"} {
		var count int
		if err := store.ReadDB().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM pragma_table_info('runs') WHERE name = ?`, col).Scan(&count); err != nil {
			t.Fatalf("pragma_table_info(runs.%s): %v", col, err)
		}
		if count != 1 {
			t.Fatalf("runs.%s column count = %d, want 1", col, count)
		}
	}

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Conversation CRUD"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// CreateConversation generates a ses_ ID, trims the title and becomes the
	// task's active session pointer when none is set.
	conv, err := store.CreateConversation(ctx, Conversation{Title: "  Kickoff  ", TaskID: task.ID})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	if !strings.HasPrefix(conv.ID, ConversationIDPrefix) {
		t.Fatalf("conversation ID = %q, want ses_ prefix", conv.ID)
	}
	if conv.Title != "Kickoff" || conv.TaskID != task.ID || conv.RuntimeID != "" {
		t.Fatalf("created conversation = %+v", conv)
	}
	gotTask, err := store.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if gotTask.SessionID != conv.ID {
		t.Fatalf("task session_id = %q, want %q", gotTask.SessionID, conv.ID)
	}

	got, err := store.GetConversation(ctx, conv.ID)
	if err != nil {
		t.Fatalf("GetConversation: %v", err)
	}
	if got.ID != conv.ID || got.Title != conv.Title || got.TaskID != task.ID {
		t.Fatalf("GetConversation = %+v, want %+v", got, conv)
	}
	if _, err := store.GetConversation(ctx, "ses_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetConversation(missing) err = %v, want ErrNotFound", err)
	}

	// A second conversation for the same task must not steal the active pointer.
	second, err := store.CreateConversation(ctx, Conversation{Title: "Second", TaskID: task.ID})
	if err != nil {
		t.Fatalf("CreateConversation(second): %v", err)
	}
	gotTask, _ = store.GetTask(ctx, task.ID)
	if gotTask.SessionID != conv.ID {
		t.Fatalf("task session_id after second conversation = %q, want first %q", gotTask.SessionID, conv.ID)
	}

	list, err := store.ListConversations(ctx, task.ID, 10)
	if err != nil {
		t.Fatalf("ListConversations: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("ListConversations len = %d, want 2", len(list))
	}
	if list[0].ID != second.ID {
		t.Fatalf("ListConversations first = %q, want newest %q", list[0].ID, second.ID)
	}
	all, err := store.ListConversations(ctx, "", 10)
	if err != nil || len(all) != 2 {
		t.Fatalf("ListConversations(all) = (%d, %v), want 2", len(all), err)
	}

	renamed, err := store.UpdateConversationTitle(ctx, conv.ID, "  Renamed  ")
	if err != nil {
		t.Fatalf("UpdateConversationTitle: %v", err)
	}
	if renamed.Title != "Renamed" {
		t.Fatalf("renamed title = %q, want Renamed", renamed.Title)
	}
	if _, err := store.UpdateConversationTitle(ctx, "ses_missing", "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("UpdateConversationTitle(missing) err = %v, want ErrNotFound", err)
	}

	latest, err := store.LatestConversationForTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("LatestConversationForTask: %v", err)
	}
	if latest.TaskID != task.ID {
		t.Fatalf("LatestConversationForTask = %+v, want task %q", latest, task.ID)
	}

	// Bind an unbound conversation; it never steals one already bound elsewhere.
	unbound, err := store.CreateConversation(ctx, Conversation{Title: "Unbound"})
	if err != nil {
		t.Fatalf("CreateConversation(unbound): %v", err)
	}
	bound, err := store.BindConversationToTask(ctx, unbound.ID, task.ID, "runtime-1")
	if err != nil {
		t.Fatalf("BindConversationToTask: %v", err)
	}
	if bound.TaskID != task.ID || bound.RuntimeID != "runtime-1" {
		t.Fatalf("bound conversation = %+v", bound)
	}
	gotTask, _ = store.GetTask(ctx, task.ID)
	if gotTask.SessionID != unbound.ID {
		t.Fatalf("task session_id after bind = %q, want %q", gotTask.SessionID, unbound.ID)
	}

	otherTask, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Other engagement"})
	if err != nil {
		t.Fatalf("CreateTask(other): %v", err)
	}
	if _, err := store.BindConversationToTask(ctx, unbound.ID, otherTask.ID, "runtime-2"); !errors.Is(err, ErrConversationBoundToAnotherTask) {
		t.Fatalf("steal bind err = %v, want ErrConversationBoundToAnotherTask", err)
	}
	still, _ := store.GetConversation(ctx, unbound.ID)
	if still.TaskID != task.ID || still.RuntimeID != "runtime-1" {
		t.Fatalf("conversation changed after rejected steal: %+v", still)
	}
	otherAfter, _ := store.GetTask(ctx, otherTask.ID)
	if otherAfter.SessionID != "" {
		t.Fatalf("other task session_id = %q, want empty after rejected bind", otherAfter.SessionID)
	}
	// Re-binding to the same task is idempotent and may update runtime.
	rebound, err := store.BindConversationToTask(ctx, unbound.ID, task.ID, "runtime-3")
	if err != nil {
		t.Fatalf("re-bind: %v", err)
	}
	if rebound.TaskID != task.ID || rebound.RuntimeID != "runtime-3" {
		t.Fatalf("rebound conversation = %+v", rebound)
	}
	if _, err := store.BindConversationToTask(ctx, "ses_missing", task.ID, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BindConversationToTask(missing conversation) err = %v, want ErrNotFound", err)
	}
	if _, err := store.BindConversationToTask(ctx, second.ID, "tsk_missing", ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BindConversationToTask(missing task) err = %v, want ErrNotFound", err)
	}

	// Run SessionID/RuntimeID persist through CreateRun, GetRun, ListRuns and
	// ListRunsForConversation.
	run1, err := store.CreateRun(ctx, Run{TaskID: task.ID, SessionID: unbound.ID, RuntimeID: "runtime-3", Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun(run1): %v", err)
	}
	run2, err := store.CreateRun(ctx, Run{TaskID: task.ID, SessionID: unbound.ID, RuntimeID: "runtime-3", Kind: RunKindWorker})
	if err != nil {
		t.Fatalf("CreateRun(run2): %v", err)
	}
	otherRun, err := store.CreateRun(ctx, Run{TaskID: task.ID, SessionID: conv.ID, RuntimeID: "runtime-x"})
	if err != nil {
		t.Fatalf("CreateRun(other): %v", err)
	}
	gotRun, err := store.GetRun(ctx, run1.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if gotRun.SessionID != unbound.ID || gotRun.RuntimeID != "runtime-3" {
		t.Fatalf("GetRun session/runtime = (%q, %q)", gotRun.SessionID, gotRun.RuntimeID)
	}
	runs, err := store.ListRunsForConversation(ctx, unbound.ID, 10)
	if err != nil {
		t.Fatalf("ListRunsForConversation: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("ListRunsForConversation len = %d, want 2", len(runs))
	}
	seen := map[string]bool{}
	for _, r := range runs {
		seen[r.ID] = true
		if r.SessionID != unbound.ID || r.RuntimeID != "runtime-3" {
			t.Fatalf("run %s session/runtime = (%q, %q)", r.ID, r.SessionID, r.RuntimeID)
		}
	}
	if !seen[run1.ID] || !seen[run2.ID] || seen[otherRun.ID] {
		t.Fatalf("ListRunsForConversation returned wrong runs: %+v", runs)
	}
	if runs[0].ID != run2.ID {
		t.Fatalf("ListRunsForConversation first = %q, want newest %q", runs[0].ID, run2.ID)
	}
	listed, err := store.ListRunsFiltered(ctx, task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListRunsFiltered: %v", err)
	}
	foundRun1 := false
	for _, r := range listed {
		if r.ID == run1.ID {
			foundRun1 = true
			if r.SessionID != unbound.ID || r.RuntimeID != "runtime-3" {
				t.Fatalf("ListRunsFiltered run1 session/runtime = (%q, %q)", r.SessionID, r.RuntimeID)
			}
		}
	}
	if !foundRun1 {
		t.Fatalf("ListRunsFiltered missing run1")
	}
}

func TestLegacyConversationBackfillAndMigrationRepeat(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Legacy backfill"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	// A legacy run with a user message: the conversation title comes from it.
	runWithMsg, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun(runWithMsg): %v", err)
	}
	msgPayload, _ := json.Marshal(map[string]any{
		"message": map[string]any{"role": "user", "content": "  Investigate   login \n bypass  "},
	})
	if _, err := store.AppendRunEvent(ctx, RunEvent{RunID: runWithMsg.ID, Type: RunEventUserMessage, Data: string(msgPayload)}); err != nil {
		t.Fatalf("AppendRunEvent: %v", err)
	}
	// Legacy runs without events fall back to model_id, then kind.
	runModel, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindWorker, ModelID: "model-x"})
	if err != nil {
		t.Fatalf("CreateRun(runModel): %v", err)
	}
	runKind, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindPlanner})
	if err != nil {
		t.Fatalf("CreateRun(runKind): %v", err)
	}
	// A long first message must be truncated to the title cap.
	runLong, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun(runLong): %v", err)
	}
	longPayload, _ := json.Marshal(map[string]any{
		"message": map[string]any{"role": "user", "content": strings.Repeat("A", 200)},
	})
	if _, err := store.AppendRunEvent(ctx, RunEvent{RunID: runLong.ID, Type: RunEventUserMessage, Data: string(longPayload)}); err != nil {
		t.Fatalf("AppendRunEvent(long): %v", err)
	}
	// Evidence rows must not be rewritten by the backfill.
	evidence, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, Title: "legacy evidence", Content: "proof"})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}

	// First backfill.
	if err := store.BackfillLegacyConversations(ctx); err != nil {
		t.Fatalf("BackfillLegacyConversations: %v", err)
	}
	countConversations := func() int {
		t.Helper()
		var n int
		if err := store.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM conversations`).Scan(&n); err != nil {
			t.Fatalf("count conversations: %v", err)
		}
		return n
	}
	if got := countConversations(); got != 4 {
		t.Fatalf("conversation count after backfill = %d, want 4", got)
	}
	checkLegacy := func(runID, wantTitle string) {
		t.Helper()
		run, err := store.GetRun(ctx, runID)
		if err != nil {
			t.Fatalf("GetRun(%s): %v", runID, err)
		}
		wantConvID := LegacyConversationIDPrefix + runID
		if run.SessionID != wantConvID {
			t.Fatalf("run %s session_id = %q, want %q", runID, run.SessionID, wantConvID)
		}
		if run.RuntimeID != "" {
			t.Fatalf("legacy run %s runtime_id = %q, want empty", runID, run.RuntimeID)
		}
		conv, err := store.GetConversation(ctx, wantConvID)
		if err != nil {
			t.Fatalf("GetConversation(%s): %v", wantConvID, err)
		}
		if conv.Title != wantTitle {
			t.Fatalf("legacy conversation title = %q, want %q", conv.Title, wantTitle)
		}
		if conv.TaskID != task.ID {
			t.Fatalf("legacy conversation task_id = %q, want %q", conv.TaskID, task.ID)
		}
	}
	checkLegacy(runWithMsg.ID, "Investigate login bypass")
	checkLegacy(runModel.ID, "model-x")
	checkLegacy(runKind.ID, "planner")
	checkLegacy(runLong.ID, strings.Repeat("A", MaxConversationTitleRunes-1)+"…")
	if got := countConversations(); got != 4 {
		t.Fatalf("conversation count after checks = %d, want 4", got)
	}

	// Evidence provenance is untouched.
	gotEvidence, err := store.GetEvidence(ctx, evidence.ID)
	if err != nil {
		t.Fatalf("GetEvidence: %v", err)
	}
	if gotEvidence.SessionID != "" || gotEvidence.Title != "legacy evidence" {
		t.Fatalf("evidence changed by backfill: %+v", gotEvidence)
	}

	// Second call is a no-op.
	if err := store.BackfillLegacyConversations(ctx); err != nil {
		t.Fatalf("second BackfillLegacyConversations: %v", err)
	}
	if got := countConversations(); got != 4 {
		t.Fatalf("conversation count after second backfill = %d, want 4", got)
	}
	checkLegacy(runWithMsg.ID, "Investigate login bypass")

	// Reopening triggers the idempotent backfill again.
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	store, err = Open(dbPath)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer store.Close()
	if got := countConversations(); got != 4 {
		t.Fatalf("conversation count after reopen = %d, want 4", got)
	}
	checkLegacy(runWithMsg.ID, "Investigate login bypass")

	// Force the v23 migration to run again on an already-migrated database: the
	// guarded DDL and backfill must be safe.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM platform_migrations WHERE version = 23`); err != nil {
		t.Fatalf("delete v23 marker: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close before repeat migration: %v", err)
	}
	store, err = Open(dbPath)
	if err != nil {
		t.Fatalf("reopen after deleting v23 marker: %v", err)
	}
	defer store.Close()
	if got := countConversations(); got != 4 {
		t.Fatalf("conversation count after repeat migration = %d, want 4", got)
	}
	var v23 int
	if err := store.ReadDB().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM platform_migrations WHERE version = 23`).Scan(&v23); err != nil {
		t.Fatalf("count v23 marker: %v", err)
	}
	if v23 != 1 {
		t.Fatalf("v23 marker count = %d, want 1", v23)
	}
	checkLegacy(runWithMsg.ID, "Investigate login bypass")
}

func TestTaskForSessionConversationFallback(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	// Primary path: tasks.session_id wins.
	directTask, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Direct session"})
	if err != nil {
		t.Fatalf("CreateTask(direct): %v", err)
	}
	if err := store.SetTaskSession(ctx, directTask.ID, "ses_direct"); err != nil {
		t.Fatalf("SetTaskSession: %v", err)
	}
	found, err := store.TaskForSession(ctx, "ses_direct")
	if err != nil {
		t.Fatalf("TaskForSession(direct): %v", err)
	}
	if found.ID != directTask.ID {
		t.Fatalf("TaskForSession(direct) = %q, want %q", found.ID, directTask.ID)
	}

	// Fallback path: no task points at the conversation, so resolve through
	// conversations.task_id.
	convTask, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Conversation task"})
	if err != nil {
		t.Fatalf("CreateTask(conv): %v", err)
	}
	conv, err := store.CreateConversation(ctx, Conversation{ID: "ses_conv_fallback", Title: "Fallback", TaskID: convTask.ID})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	// Clear the active pointer so only conversations.task_id remains.
	if _, err := store.DB().ExecContext(ctx, `UPDATE tasks SET session_id = '' WHERE id = ?`, convTask.ID); err != nil {
		t.Fatalf("clear task session pointer: %v", err)
	}
	found, err = store.TaskForSession(ctx, conv.ID)
	if err != nil {
		t.Fatalf("TaskForSession(conversation fallback): %v", err)
	}
	if found.ID != convTask.ID {
		t.Fatalf("TaskForSession(conversation fallback) = %q, want %q", found.ID, convTask.ID)
	}

	// Primary pointer takes precedence over the conversation binding.
	overrideTask, err := store.CreateTask(ctx, CreateTaskInput{Goal: "Primary override"})
	if err != nil {
		t.Fatalf("CreateTask(override): %v", err)
	}
	if err := store.SetTaskSession(ctx, overrideTask.ID, conv.ID); err != nil {
		t.Fatalf("SetTaskSession(override): %v", err)
	}
	found, err = store.TaskForSession(ctx, conv.ID)
	if err != nil {
		t.Fatalf("TaskForSession(override): %v", err)
	}
	if found.ID != overrideTask.ID {
		t.Fatalf("TaskForSession(override) = %q, want %q", found.ID, overrideTask.ID)
	}

	// Unbound conversation and unknown session resolve to ErrNotFound.
	unbound, err := store.CreateConversation(ctx, Conversation{ID: "ses_unbound_task", Title: "Unbound"})
	if err != nil {
		t.Fatalf("CreateConversation(unbound): %v", err)
	}
	if _, err := store.TaskForSession(ctx, unbound.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TaskForSession(unbound) err = %v, want ErrNotFound", err)
	}
	if _, err := store.TaskForSession(ctx, "ses_missing_task"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TaskForSession(missing) err = %v, want ErrNotFound", err)
	}
	if _, err := store.TaskForSession(ctx, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("TaskForSession(empty) err = %v, want ErrNotFound", err)
	}
}
