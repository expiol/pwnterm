package c2broker

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// TestBrokerTaskResolverWinsOverSessionMapping proves the broker resolves the
// authorizing/attributing task from the host TaskResolver (the App's unified
// run-scope-aware resolver) and NEVER from the legacy tasks.session_id lookup:
// the session stays bound to task A, while the resolver returns delegated task
// B — every adapter call, c2_actions row and evidence/audit must follow B.
func TestBrokerTaskResolverWinsOverSessionMapping(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)

	taskB, err := h.store.CreateTask(ctx, platform.CreateTaskInput{Goal: "delegated task B", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, h.store, h.plugins, "c2-mock", taskB.IssueKey); err != nil {
		t.Fatalf("GrantPluginForTask B: %v", err)
	}
	taskB, err = h.store.GetTask(ctx, taskB.IssueKey)
	if err != nil {
		t.Fatalf("reload task B: %v", err)
	}
	// Sanity: the DB session mapping still points at task A (the harness bound
	// "sess-test" to A). The broker must ignore it.
	if bound, serr := h.store.TaskForSession(ctx, "sess-test"); serr != nil || bound.ID != h.task.ID {
		t.Fatalf("session mapping precondition: bound=%q err=%v, want task A %q", bound.ID, serr, h.task.ID)
	}
	h.b.SetTaskResolver(func(context.Context) (*platform.Task, error) { return &taskB, nil })

	// Read path: list_sessions is authorized/attributed to B.
	out, err := h.b.ListSessions(ctx, []byte(`{}`))
	if err != nil {
		t.Fatalf("ListSessions for resolved task B: %v", err)
	}
	if len(out.Sessions) == 0 || out.Sessions[0].ID != "mock-sess-1" {
		t.Fatalf("ListSessions result = %+v", out)
	}
	runner.mu.Lock()
	params := append([]any(nil), runner.params...)
	runner.mu.Unlock()
	if len(params) != 1 {
		t.Fatalf("runner params = %d, want 1", len(params))
	}
	if lp, ok := params[0].(c2protocol.ListParams); !ok || lp.PwntermTaskID != taskB.ID {
		t.Fatalf("list_sessions pwntermTaskId = %#v, want resolved task B %q", params[0], taskB.ID)
	}

	// Write path: execute is authorized, persisted and attributed to B only.
	raw := execArgs(map[string]any{"action_id": "resolver-b-act-1"})
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve execute for task B: %v", err)
	}
	if res.Task.ID != taskB.ID {
		t.Fatalf("resolution task = %q, want B %q", res.Task.ID, taskB.ID)
	}
	h.b.GrantApproval(res)
	exec, err := h.b.Execute(ctx, raw)
	if err != nil {
		t.Fatalf("Execute for task B: %v", err)
	}
	if exec.Action.TaskID != taskB.ID {
		t.Fatalf("c2_action task_id = %q, want B %q", exec.Action.TaskID, taskB.ID)
	}
	rowsB, err := h.store.ListC2Actions(ctx, taskB.ID, 10)
	if err != nil || len(rowsB) != 1 || rowsB[0].ActionID != "resolver-b-act-1" {
		t.Fatalf("c2_actions for B = %+v err=%v, want 1 row", rowsB, err)
	}
	rowsA, err := h.store.ListC2Actions(ctx, h.task.ID, 10)
	if err != nil || len(rowsA) != 0 {
		t.Fatalf("c2_actions for A = %+v err=%v, want none (no session fallback)", rowsA, err)
	}
	var execTaskID string
	runner.mu.Lock()
	for _, p := range runner.params {
		if ep, ok := p.(c2protocol.TaskExecuteParams); ok {
			execTaskID = ep.PwntermTaskID
		}
	}
	runner.mu.Unlock()
	if execTaskID != taskB.ID {
		t.Fatalf("adapter execute pwntermTaskId = %q, want B %q", execTaskID, taskB.ID)
	}
	// No artifact/evidence rows leaked onto the session-bound task A.
	if evs, _ := h.store.ListEvidence(ctx, h.task.ID, "", 50); len(evs) != 0 {
		t.Fatalf("evidence leaked onto task A: %+v", evs)
	}
	if acts, _ := h.store.ListActivity(ctx, h.task.ID, 0, 200); len(acts) != 0 {
		t.Fatalf("activity leaked onto task A: %+v", acts)
	}
}

// TestBrokerFailsClosedWithoutResolvableTask proves the broker never degrades
// to the session mapping: a resolver error, nil resolver, nil task or a task
// that cannot be loaded fresh all fail closed before any adapter frame.
func TestBrokerFailsClosedWithoutResolvableTask(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)

	// Resolver error (e.g. explicit run task cannot be loaded): error surfaces,
	// nothing reaches the adapter.
	h.b.SetTaskResolver(func(context.Context) (*platform.Task, error) {
		return nil, errors.New("load run task tsk_missing for plugin authorization: not found")
	})
	if _, err := h.b.ListSessions(ctx, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "tsk_missing") {
		t.Fatalf("resolver error was not surfaced: %v", err)
	}
	if n := runner.count(c2protocol.MethodListSessions); n != 0 {
		t.Fatalf("resolver-error list_sessions reached adapter %d times", n)
	}

	// nil task (no task bound to this run) fails closed.
	h.b.SetTaskResolver(func(context.Context) (*platform.Task, error) { return nil, nil })
	if _, err := h.b.ListSessions(ctx, []byte(`{}`)); err == nil {
		t.Fatal("nil resolved task was not rejected")
	}

	// nil resolver fails closed.
	h.b.SetTaskResolver(nil)
	if _, err := h.b.ListSessions(ctx, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "no task resolver") {
		t.Fatalf("nil resolver err = %v, want fail-closed error", err)
	}

	// A resolved task that no longer exists fails closed (stale capture).
	gone := platform.Task{ID: "tsk_deleted", IssueKey: "PWN-999"}
	h.b.SetTaskResolver(func(context.Context) (*platform.Task, error) { return &gone, nil })
	if _, err := h.b.ListSessions(ctx, []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "tsk_deleted") {
		t.Fatalf("deleted task err = %v, want load error", err)
	}
	if n := runner.count(c2protocol.MethodListSessions); n != 0 {
		t.Fatalf("failed-closed list_sessions reached adapter %d times", n)
	}
}

// TestBrokerCloseDropsApprovalsAndFailsClosed covers Shutdown cleanup: Close
// invalidates pending one-shot approval tickets and every later call.
func TestBrokerCloseDropsApprovalsAndFailsClosed(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	runner := h.b.Runner.(*scriptedRunner)
	raw := execArgs(map[string]any{"action_id": "close-act-1"})
	res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	h.b.GrantApproval(res)
	if n := len(h.b.approvals); n != 1 {
		t.Fatalf("pending approvals = %d, want 1", n)
	}
	h.b.Close()
	h.b.Close() // idempotent
	h.b.mu.Lock()
	pending := len(h.b.approvals)
	closed := h.b.closed
	h.b.mu.Unlock()
	if pending != 0 || !closed {
		t.Fatalf("after Close: pending=%d closed=%v, want 0/true", pending, closed)
	}
	if _, err := h.b.Resolve(ctx, ToolTaskExecute, raw); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("Resolve after Close err = %v, want closed", err)
	}
	if _, err := h.b.Execute(ctx, raw); err == nil {
		t.Fatal("Execute after Close was not rejected")
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("execute after Close reached adapter %d times", n)
	}
}

// TestBrokerDropApprovalsForPluginAndTask covers task switch / plugin disable
// cleanup of pending tickets.
func TestBrokerDropApprovalsForPluginAndTask(t *testing.T) {
	ctx := context.Background()
	h := newTestHarness(t, "c2-mock", "mock", allOps(), nil)
	mk := func(actionID string) {
		t.Helper()
		raw := execArgs(map[string]any{"action_id": actionID})
		res, err := h.b.Resolve(ctx, ToolTaskExecute, raw)
		if err != nil {
			t.Fatalf("Resolve(%s): %v", actionID, err)
		}
		h.b.GrantApproval(res)
	}
	mk("drop-a1")
	mk("drop-a2")
	h.b.DropApprovalsForTask("tsk_other")
	if n := len(h.b.approvals); n != 2 {
		t.Fatalf("drop for unrelated task removed tickets: %d left", n)
	}
	h.b.DropApprovalsForTask(h.task.ID)
	if n := len(h.b.approvals); n != 0 {
		t.Fatalf("DropApprovalsForTask left %d tickets", n)
	}
	mk("drop-b1")
	h.b.DropApprovalsForPlugin("c2-other")
	if n := len(h.b.approvals); n != 1 {
		t.Fatalf("drop for unrelated plugin removed tickets: %d left", n)
	}
	h.b.DropApprovalsForPlugin("c2-mock")
	if n := len(h.b.approvals); n != 0 {
		t.Fatalf("DropApprovalsForPlugin left %d tickets", n)
	}
}
