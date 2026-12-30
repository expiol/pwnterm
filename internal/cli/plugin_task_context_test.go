package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ---------------------------------------------------------------------------
// Shared helpers for the v3.3 unified plugin task-context tests.

// c2TaskCtxRunner is a deterministic in-process c2broker.Runner. It records the
// LaunchPolicy plugin id of every adapter call so tests can assert WHICH
// task's authorized plugin was used (task B's c2-sliver, never task A's
// c2-mock), and returns the same canned envelopes as the c2broker test runner.
type c2TaskCtxRunner struct {
	mu    sync.Mutex
	calls []c2TaskCtxCall
}

type c2TaskCtxCall struct {
	Method   string
	PluginID string
}

func (r *c2TaskCtxRunner) Call(_ context.Context, pol plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error) {
	r.mu.Lock()
	r.calls = append(r.calls, c2TaskCtxCall{Method: method, PluginID: pol.PluginID})
	r.mu.Unlock()
	switch method {
	case c2protocol.MethodListSessions:
		p := params.(c2protocol.ListParams)
		data, _ := json.Marshal(c2protocol.ListSessionsData{Sessions: []c2protocol.Session{
			{ID: "mock-sess-1", Target: "mock-host-1.invalid", Session: "mock-sess-1", Status: "alive", Platform: "linux"},
		}})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusOK, Data: data}, nil
	case c2protocol.MethodTaskExecute:
		p := params.(c2protocol.TaskExecuteParams)
		data, _ := json.Marshal(c2protocol.TaskExecuteData{
			ProviderTaskID: "prov-" + p.ActionID, Status: c2protocol.StatusAccepted, AcceptedAt: "2026-01-02T03:04:05Z",
			CommandHash: p.CommandHash, SessionID: p.SessionID, Target: "mock-host-1.invalid",
		})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusAccepted, AcceptedAt: "2026-01-02T03:04:05Z", Data: data}, nil
	case c2protocol.MethodTaskOutput:
		p := params.(c2protocol.TaskOutputParams)
		data, _ := json.Marshal(c2protocol.TaskOutputData{
			ProviderTaskID: p.ProviderTaskID, Status: c2protocol.StatusCompleted,
			Output: "uid=0(root)\n", CompletedAt: "2026-01-02T03:05:00Z",
		})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusCompleted, Data: data}, nil
	case c2protocol.MethodTaskStop:
		p := params.(c2protocol.TaskStopParams)
		data, _ := json.Marshal(c2protocol.TaskStopData{ProviderTaskID: p.ProviderTaskID, Status: c2protocol.StatusStopped, StoppedAt: "2026-01-02T03:06:00Z"})
		return c2protocol.Envelope{TaskID: p.PwntermTaskID, ActionID: p.ActionID, Status: c2protocol.StatusStopped, Data: data}, nil
	}
	return c2protocol.Envelope{}, fmt.Errorf("unexpected c2 method %s", method)
}

func (r *c2TaskCtxRunner) reset() {
	r.mu.Lock()
	r.calls = nil
	r.mu.Unlock()
}

func (r *c2TaskCtxRunner) snapshot() []c2TaskCtxCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]c2TaskCtxCall(nil), r.calls...)
}

func (r *c2TaskCtxRunner) count(method string) int {
	n := 0
	for _, c := range r.snapshot() {
		if c.Method == method {
			n++
		}
	}
	return n
}

func (r *c2TaskCtxRunner) onlyPlugin(t *testing.T, want string) {
	t.Helper()
	calls := r.snapshot()
	if len(calls) == 0 {
		t.Fatalf("c2 adapter was never called (want plugin %s)", want)
	}
	for _, c := range calls {
		if c.PluginID != want {
			t.Fatalf("c2 adapter call %s used plugin %q, want only %q (calls=%+v)", c.Method, c.PluginID, want, calls)
		}
	}
}

// pluginCtxInvoke runs canUseTool and then the registered tool with the SAME
// raw args and execution context (so a run-scoped ProxyRunScope survives into
// both the permission precheck and the tool call).
func pluginCtxInvoke(t *testing.T, app *App, ctx context.Context, toolName string, args any) (string, *types.PermissionDecision, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal %s args: %v", toolName, err)
	}
	dec, derr := app.canUseTool(ctx, toolName, raw)
	if derr != nil {
		return "", nil, derr
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		return "", dec, nil
	}
	if tool, ok := app.toolRegistry.Get(toolName); ok {
		res, cerr := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_pluginctx"}, nil, nil, nil)
		if cerr != nil {
			return "", dec, cerr
		}
		s, _ := res.Output.(string)
		return s, dec, nil
	}
	if strings.HasPrefix(toolName, "mcp__") {
		// Plugin MCP tools are exposed dynamically (not registered in the
		// static registry); call them through the same host caller the model
		// tool wrapper uses.
		text, isErr, cerr := app.CallPluginMCPTool(ctx, toolName, raw)
		if cerr != nil {
			return "", dec, cerr
		}
		if isErr {
			return text, dec, fmt.Errorf("plugin MCP tool %s reported an error", toolName)
		}
		return text, dec, nil
	}
	t.Fatalf("tool %s not registered", toolName)
	return "", dec, nil
}

func pluginCtxMustRun(t *testing.T, app *App, ctx context.Context, toolName string, args any) string {
	t.Helper()
	out, dec, err := pluginCtxInvoke(t, app, ctx, toolName, args)
	if err != nil {
		t.Fatalf("%s failed: %v", toolName, err)
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("%s denied: %s", toolName, dec.Message)
	}
	return out
}

func pluginCtxMustDeny(t *testing.T, app *App, ctx context.Context, toolName string, args any) string {
	t.Helper()
	out, dec, err := pluginCtxInvoke(t, app, ctx, toolName, args)
	if err != nil {
		return err.Error()
	}
	if dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("%s was NOT denied (out=%q dec=%+v)", toolName, out, dec)
	}
	return dec.Message
}

func hasC2Tool(toolList []types.Tool) bool {
	for _, tl := range toolList {
		if strings.HasPrefix(tl.Name(), "c2_") {
			return true
		}
	}
	return false
}

// closedRoEWindow returns a time window that is guaranteed to be closed "now"
// (UTC): every weekday except today and tomorrow, 00:00-23:59 UTC. Excluding
// both days keeps the window closed even if the evaluation crosses midnight.
func closedRoEWindow() []platform.RoETimeWindow {
	now := time.Now().UTC()
	exclude := map[string]bool{
		now.Weekday().String()[:3]:                     true,
		now.Add(24 * time.Hour).Weekday().String()[:3]: true,
	}
	var days []string
	for _, d := range []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"} {
		if !exclude[d] {
			days = append(days, d)
		}
	}
	return []platform.RoETimeWindow{{Days: days, Start: "00:00", End: "23:59", TZ: "UTC"}}
}

// ---------------------------------------------------------------------------
// 1. Unified task resolver: ProxyRunScope first / fail closed, else active.

func TestPluginTaskResolverContextWinsForMCPAndC2(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	taskA := bindProxyTestTask(t, app, "", nil)
	store := app.platform.Store()
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "delegated plugin task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	runCtxB := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: taskB.ID})
	badRunCtx := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: "tsk_missing_plugin_ctx"})

	// ---- resolver ---- //
	got, gerr := app.currentTaskForPluginGateContext(runCtxB)
	if gerr != nil || got == nil || got.ID != taskB.ID {
		t.Fatalf("run-scope resolver = %v err=%v, want task B %s", got, gerr, taskB.ID)
	}
	if _, gerr := app.currentTaskForPluginGateContext(badRunCtx); gerr == nil || !strings.Contains(gerr.Error(), "tsk_missing_plugin_ctx") {
		t.Fatalf("unknown run task resolver err = %v, want fail-closed load error", gerr)
	}
	got, gerr = app.currentTaskForPluginGateContext(ctx)
	if gerr != nil || got == nil || got.ID != taskA.ID {
		t.Fatalf("no-run-scope resolver = %v err=%v, want active task A %s", got, gerr, taskA.ID)
	}

	// ---- MCP: A-only HTTP plugin; B-only mcp-cve-kb example ---- //
	srv, hostPort, _ := startPluginMCPHTTPTestServer(t)
	installPluginMCPHTTPTestForApp(t, app, taskA.IssueKey, srv.URL, hostPort)
	installMCPCveKBExampleForTest(t, app, taskB)

	active := app.activeSessionTools()
	if !hasToolName(active, "mcp__http-test__http-echo-target") {
		t.Fatalf("active task A does not see its own granted MCP tool: %v", pluginMCPNames(active))
	}
	if hasToolName(active, "mcp__mcp-cve-kb__lookup-cve") {
		t.Fatal("active task A sees task B's plugin MCP tool")
	}

	// A's plugin is not callable under B's run scope.
	msg := pluginCtxMustDeny(t, app, runCtxB, "mcp__http-test__http-echo", map[string]any{"text": "x"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("run task B denial for A's MCP plugin = %q, want not-authorized", msg)
	}
	if _, _, err := app.CallPluginMCPTool(runCtxB, "mcp__http-test__http-echo", []byte(`{"text":"x"}`)); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("run task B direct call to A's MCP plugin err = %v, want ErrNotAuthorized", err)
	}

	// B's plugin is callable under B's run scope, but not under active A.
	cveArgs := []byte(`{"cve":"CVE-2021-44228"}`)
	text, isErr, err := app.CallPluginMCPTool(runCtxB, "mcp__mcp-cve-kb__lookup-cve", cveArgs)
	if err != nil || isErr || !strings.Contains(text, "Log4Shell") {
		t.Fatalf("run task B plugin MCP call text=%q isErr=%v err=%v", text, isErr, err)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__mcp-cve-kb__lookup-cve", cveArgs); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("active task A plugin MCP call err = %v, want ErrNotAuthorized", err)
	}

	// ---- C2: A-only c2-mock; B-only c2-sliver ---- //
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2StageSignedPlugin(t, app, "c2-sliver", "sliver", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", taskA)
	c2Grant(t, app, "c2-sliver", taskB)
	runner := &c2TaskCtxRunner{}
	broker := app.c2BrokerOrNew()
	if broker == nil {
		t.Fatal("C2 broker was not initialized")
	}
	broker.SetRunner(runner)

	// Visibility: per-task (not global). Default filter hides c2; the explicit
	// run-task predicate shows them; an unbound/unauthorized task hides them.
	if !hasC2Tool(app.activeSessionTools()) {
		t.Fatal("active task A (c2-mock grant) does not see c2_* tools")
	}
	if hasC2Tool(tools.FilterToolsForSession(app.toolRegistry.List(), "attack", true)) {
		t.Fatal("FilterToolsForSession exposed c2_* tools without an explicit task predicate (global leak)")
	}
	if !hasC2Tool(tools.FilterToolsForSessionWithC2(app.toolRegistry.List(), "attack", true, app.c2ToolsAuthorizedForTask(&taskA))) {
		t.Fatal("run-task predicate for A hid its authorized c2_* tools")
	}
	if hasC2Tool(tools.FilterToolsForSessionWithC2(app.toolRegistry.List(), "attack", true, app.c2ToolsAuthorizedForTask(nil))) {
		t.Fatal("nil run task exposed c2_* tools")
	}
	// An MCP-only task must NOT see c2 tools even though A/B authorize one.
	taskC, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "mcp-only task C", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask C: %v", err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, store, app.PluginStore(), "http-test", taskC.IssueKey); err != nil {
		t.Fatalf("grant http-test to C: %v", err)
	}
	if hasC2Tool(tools.FilterToolsForSessionWithC2(app.toolRegistry.List(), "attack", true, app.c2ToolsAuthorizedForTask(&taskC))) {
		t.Fatal("task C without a c2-adapter grant sees c2_* tools")
	}

	// Active A lists via c2-mock.
	pluginCtxMustRun(t, app, ctx, "c2_list_sessions", map[string]any{})
	// Run scope B lists via c2-sliver only.
	outB := pluginCtxMustRun(t, app, runCtxB, "c2_list_sessions", map[string]any{})
	if !strings.Contains(outB, "c2-sliver") || strings.Contains(outB, "c2-mock") {
		t.Fatalf("run task B c2_list_sessions output = %q, want c2-sliver only", outB)
	}
	// B cannot select A's plugin explicitly; A cannot select B's plugin.
	msg = pluginCtxMustDeny(t, app, runCtxB, "c2_list_sessions", map[string]any{"plugin_id": "c2-mock"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("run task B explicit c2-mock denial = %q, want not-authorized", msg)
	}
	msg = pluginCtxMustDeny(t, app, ctx, "c2_list_sessions", map[string]any{"plugin_id": "c2-sliver"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("active task A explicit c2-sliver denial = %q, want not-authorized", msg)
	}

	// Run scope B executes via c2-sliver; action/activity/evidence all land on B.
	app.asyncPromptHook = func(context.Context, string, string, bool) (string, error) { return "y", nil }
	runner.reset()
	execArgs := map[string]any{
		"action_id": "ctx-b-act-1", "session_id": "mock-sess-1", "command_kind": "shell",
		"command": "id", "timeout_sec": 30,
	}
	execOut := pluginCtxMustRun(t, app, runCtxB, "c2_task_execute", execArgs)
	c2MustContain(t, execOut, "c2_action_id=c2a_", "status=accepted", "plugin=c2-sliver")
	row, err := store.GetC2ActionByActionID(ctx, taskB.ID, "ctx-b-act-1")
	if err != nil {
		t.Fatalf("GetC2ActionByActionID(B): %v", err)
	}
	if row.TaskID != taskB.ID || row.PluginID != "c2-sliver" {
		t.Fatalf("c2 action attribution = %+v, want task B / plugin c2-sliver", row)
	}
	if _, err := store.GetC2ActionByActionID(ctx, taskA.ID, "ctx-b-act-1"); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("task B's c2 action is visible under task A: %v", err)
	}
	runner.onlyPlugin(t, "c2-sliver")

	// Poll the action under B -> completed + artifact + evidence on B only.
	out := pluginCtxMustRun(t, app, runCtxB, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, out, "status=completed", "uid=0(root)")
	evsB, err := store.ListEvidence(ctx, taskB.ID, "", 100)
	if err != nil || len(evsB) != 1 || evsB[0].TaskID != taskB.ID {
		t.Fatalf("evidence for B = %+v err=%v, want exactly 1 on B", evsB, err)
	}
	if evsA, _ := store.ListEvidence(ctx, taskA.ID, "", 100); len(evsA) != 0 {
		t.Fatalf("evidence leaked onto task A: %+v", evsA)
	}
	actsB, _ := store.ListActivity(ctx, taskB.ID, 0, 500)
	foundB := false
	for _, act := range actsB {
		if act.Payload["tool"] == "c2_task_execute" && act.Payload["plugin"] == "c2-sliver" {
			foundB = true
		}
	}
	if !foundB {
		t.Fatalf("no c2_task_execute Activity on task B; acts=%+v", actsB)
	}
	actsA, _ := store.ListActivity(ctx, taskA.ID, 0, 500)
	for _, act := range actsA {
		if act.Payload["tool"] == "c2_task_execute" {
			t.Fatalf("task B's c2_task_execute Activity leaked onto task A: %+v", act)
		}
	}

	// Unknown run task fails closed for C2 (never falls back to active A).
	if msg := pluginCtxMustDeny(t, app, badRunCtx, "c2_list_sessions", map[string]any{}); !strings.Contains(msg, "tsk_missing_plugin_ctx") {
		t.Fatalf("unknown run task C2 denial = %q, want run-task load error", msg)
	}
}

// ---------------------------------------------------------------------------
// 2. RoE target/time-window follows the run task (MCP + C2).

func TestPluginRoEUsesRunTaskForTargetAndTimeWindow(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	taskA := bindProxyTestTask(t, app, "", nil) // default RoE: include 127.0.0.1, no time window
	store := app.platform.Store()
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "delegated RoE task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	// Baseline active RoE v1 for B (include 127.0.0.1, no time window).
	openB := func() platform.RoE {
		return platform.DefaultConservativeRoE(taskB.IssueKey, []string{"127.0.0.1"}, nil)
	}
	if _, err := store.SaveActiveRoE(ctx, taskB.ID, openB(), "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE B baseline: %v", err)
	}
	runCtxB := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: taskB.ID})

	// HTTP MCP plugin granted to BOTH tasks so the same tool call can be
	// evaluated under active task A vs delegated run task B.
	srv, hostPort, hits := startPluginMCPHTTPTestServer(t)
	installPluginMCPHTTPTestForApp(t, app, taskA.IssueKey, srv.URL, hostPort)
	if _, err := plugin.GrantPluginForTask(ctx, store, app.PluginStore(), "http-test", taskB.IssueKey); err != nil {
		t.Fatalf("grant http-test to B: %v", err)
	}
	targetArgs := map[string]any{"target": "127.0.0.1"}
	toolName := "mcp__http-test__http-echo-target"

	// (a) Target scope follows the RUN task: B's RoE excludes 127.0.0.1 (and
	// the derived scope policy does too), while active A allows it.
	excludedB := platform.DefaultConservativeRoE(taskB.IssueKey, []string{"127.0.0.1"}, []string{"127.0.0.1"})
	if _, err := store.SaveActiveRoE(ctx, taskB.ID, excludedB, "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE B excluded: %v", err)
	}
	before := hits.Load()
	msg := pluginCtxMustDeny(t, app, runCtxB, toolName, targetArgs)
	if !strings.Contains(msg, "127.0.0.1") {
		t.Fatalf("run task B target denial = %q, want target mention", msg)
	}
	if hits.Load() != before {
		t.Fatal("scope-denied MCP target call reached the HTTP MCP server")
	}
	// Same call under active task A (which allows 127.0.0.1) succeeds.
	pluginCtxMustRun(t, app, ctx, toolName, targetArgs)

	// (b) Time window follows the RUN task: B has a closed RoE window, A is
	// open -> run scope B is denied by B's RoE; active A is allowed. The
	// target passes B's scope + target gate, so this exercises the RoE block.
	closedB := openB()
	closedB.TimeWindows = closedRoEWindow()
	if _, err := store.SaveActiveRoE(ctx, taskB.ID, closedB, "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE B closed window: %v", err)
	}
	msg = pluginCtxMustDeny(t, app, runCtxB, toolName, targetArgs)
	if !strings.Contains(msg, "blocked by active RoE") || !strings.Contains(msg, "time_window") {
		t.Fatalf("run task B RoE time-window denial = %q, want roe.time_window.outside", msg)
	}
	pluginCtxMustRun(t, app, ctx, toolName, targetArgs)

	// (c) Reverse: A closed, B open -> no-run-scope (active A) is denied while
	// delegated run task B is allowed. This proves the RoE block no longer
	// reads the UI-active task when a run task is present.
	if _, err := store.SaveActiveRoE(ctx, taskB.ID, openB(), "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE B reopen: %v", err)
	}
	closedA := platform.DefaultConservativeRoE(taskA.IssueKey, []string{"127.0.0.1"}, nil)
	closedA.TimeWindows = closedRoEWindow()
	if _, err := store.SaveActiveRoE(ctx, taskA.ID, closedA, "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE A closed window: %v", err)
	}
	msg = pluginCtxMustDeny(t, app, ctx, toolName, targetArgs)
	if !strings.Contains(msg, "blocked by active RoE") || !strings.Contains(msg, "time_window") {
		t.Fatalf("active task A RoE time-window denial = %q", msg)
	}
	pluginCtxMustRun(t, app, runCtxB, toolName, targetArgs)

	// (d) C2 target-bearing tool: the time-window check uses the run task.
	if _, err := store.SaveActiveRoE(ctx, taskA.ID, platform.DefaultConservativeRoE(taskA.IssueKey, []string{"127.0.0.1"}, nil), "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE A reopen: %v", err)
	}
	if _, err := store.SaveActiveRoE(ctx, taskB.ID, closedB, "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE B closed again: %v", err)
	}
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2StageSignedPlugin(t, app, "c2-sliver", "sliver", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", taskA)
	c2Grant(t, app, "c2-sliver", taskB)
	runner := &c2TaskCtxRunner{}
	if broker := app.c2BrokerOrNew(); broker == nil {
		t.Fatal("C2 broker was not initialized")
	} else {
		broker.SetRunner(runner)
	}
	app.asyncPromptHook = func(context.Context, string, string, bool) (string, error) { return "y", nil }
	execArgs := map[string]any{
		"action_id": "roe-b-act-1", "session_id": "mock-sess-1", "command_kind": "shell",
		"command": "id", "timeout_sec": 30,
	}
	msg = pluginCtxMustDeny(t, app, runCtxB, "c2_task_execute", execArgs)
	if !strings.Contains(msg, "blocked by active RoE") || !strings.Contains(msg, "time_window") {
		t.Fatalf("run task B C2 RoE time-window denial = %q, want roe.time_window.outside", msg)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("RoE-denied C2 execute reached the adapter %d times", n)
	}
	if _, err := store.GetC2ActionByActionID(ctx, taskB.ID, "roe-b-act-1"); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("RoE-denied C2 execute persisted an action: %v", err)
	}
	// Reopen B's window: the same call under run scope B is approved and runs.
	if _, err := store.SaveActiveRoE(ctx, taskB.ID, openB(), "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE B reopen again: %v", err)
	}
	out := pluginCtxMustRun(t, app, runCtxB, "c2_task_execute", execArgs)
	c2MustContain(t, out, "status=accepted", "plugin=c2-sliver")
	if _, err := store.GetC2ActionByActionID(ctx, taskB.ID, "roe-b-act-1"); err != nil {
		t.Fatalf("C2 action not attributed to run task B: %v", err)
	}
	runner.onlyPlugin(t, "c2-sliver")
}

// ---------------------------------------------------------------------------
// 3. Real runSubAgent with explicit task B under active task A (MCP + C2).

type pluginTaskMockAction struct {
	Tool  string
	Args  map[string]any
	Build func(messages []map[string]any) map[string]any
	Final string
}

type pluginTaskMockRequest struct {
	ToolNames []string
	Raw       string
}

type pluginTaskMockLLM struct {
	mu       sync.Mutex
	actions  []pluginTaskMockAction
	requests []pluginTaskMockRequest
	server   *httptest.Server
}

var c2ActionIDPattern = regexp.MustCompile(`c2_action_id=([A-Za-z0-9_]+)`)

func newPluginTaskMockLLM(t *testing.T, actions []pluginTaskMockAction) *pluginTaskMockLLM {
	t.Helper()
	m := &pluginTaskMockLLM{actions: actions}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var body struct {
			Model    string           `json:"model"`
			Messages []map[string]any `json:"messages"`
			Tools    []map[string]any `json:"tools"`
		}
		if err := json.Unmarshal(rawBody, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		names := make([]string, 0, len(body.Tools))
		for _, tl := range body.Tools {
			if fn, ok := tl["function"].(map[string]any); ok {
				if name, _ := fn["name"].(string); name != "" {
					names = append(names, name)
					continue
				}
			}
			if name, _ := tl["name"].(string); name != "" {
				names = append(names, name)
			}
		}
		m.mu.Lock()
		idx := len(m.requests)
		m.requests = append(m.requests, pluginTaskMockRequest{ToolNames: names, Raw: string(rawBody)})
		act := pluginTaskMockAction{Final: "Delegated plugin task report: finished."}
		if idx < len(m.actions) {
			act = m.actions[idx]
		}
		m.mu.Unlock()

		message := map[string]any{"role": "assistant"}
		finish := "stop"
		if act.Tool != "" {
			args := act.Args
			if act.Build != nil {
				args = act.Build(body.Messages)
			}
			argRaw, _ := json.Marshal(args)
			finish = "tool_calls"
			message["content"] = ""
			message["tool_calls"] = []map[string]any{{
				"id":   fmt.Sprintf("call_pluginctx_%d", idx),
				"type": "function",
				"function": map[string]any{
					"name":      act.Tool,
					"arguments": string(argRaw),
				},
			}}
		} else {
			message["content"] = act.Final
		}
		promptTokens := len(rawBody) / 4
		if promptTokens < 100 {
			promptTokens = 100
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":      "chatcmpl-pluginctx",
			"object":  "chat.completion",
			"created": 1,
			"model":   body.Model,
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
		})
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *pluginTaskMockLLM) requestsSnapshot() []pluginTaskMockRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]pluginTaskMockRequest(nil), m.requests...)
}

func newPluginTaskSubAgentApp(t *testing.T, baseURL, sessionID string) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	t.Setenv("PWNTERM_BROWSER_RECORDING", "0")
	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_NO_BROWSER", "1")
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     baseURL,
		APIKey:      "sk-plugin-task-ctx",
		Model:       "eval-local-model",
		AutoApprove: true,
		PrintMode:   false,
		SessionID:   sessionID,
		MaxTurns:    8,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

func findC2ActionIDFromMessages(messages []map[string]any) string {
	raw, _ := json.Marshal(messages)
	m := c2ActionIDPattern.FindSubmatch(raw)
	if len(m) != 2 {
		return ""
	}
	return string(m[1])
}

func TestRunSubAgentExplicitTaskBPluginMCPAndC2(t *testing.T) {
	ctx := context.Background()
	mock := newPluginTaskMockLLM(t, []pluginTaskMockAction{
		{Tool: "ToolSearch", Args: map[string]any{
			"query":       "mcp__mcp-cve-kb__lookup-cve c2_task_execute c2_task_output c2_list_sessions",
			"max_results": 8,
		}},
		{Tool: "mcp__mcp-cve-kb__lookup-cve", Args: map[string]any{"cve": "CVE-2021-44228"}},
		{Tool: "c2_task_execute", Args: map[string]any{
			"action_id": "subact-b-1", "session_id": "mock-sess-1", "command_kind": "shell",
			"command": "id", "timeout_sec": 30,
		}},
		{Tool: "c2_task_output", Build: func(messages []map[string]any) map[string]any {
			return map[string]any{"c2_action_id": findC2ActionIDFromMessages(messages)}
		}},
		{Final: "Delegated plugin task report: looked up the CVE and ran the authorized C2 task."},
	})
	app := newPluginTaskSubAgentApp(t, mock.server.URL+"/v1", "session_pluginctx_subagent")
	store := app.platform.Store()

	// Active task A (c2-mock, http-test) and delegated task B (c2-sliver,
	// mcp-cve-kb). Both have scopes that allow 127.0.0.1.
	taskA, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "active task A", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "delegated task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A: %v", err)
	}
	runA, err := store.CreateRun(ctx, platform.Run{TaskID: taskA.ID, Kind: platform.RunKindMain, Status: platform.RunStatusRunning})
	if err != nil {
		t.Fatalf("CreateRun A: %v", err)
	}
	runB, err := store.CreateRun(ctx, platform.Run{TaskID: taskB.ID, Kind: platform.RunKindSubagent, Status: platform.RunStatusRunning})
	if err != nil {
		t.Fatalf("CreateRun B: %v", err)
	}
	// Simulate a live main-session run for task A: the active run owns task A.
	app.runMu.Lock()
	app.activeRunID = runA.ID
	app.runMu.Unlock()

	// B-only plugin MCP example; A-only HTTP MCP plugin.
	installMCPCveKBExampleForTest(t, app, taskB)
	srv, hostPort, _ := startPluginMCPHTTPTestServer(t)
	installPluginMCPHTTPTestForApp(t, app, taskA.IssueKey, srv.URL, hostPort)

	// A-only c2-mock, B-only c2-sliver.
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2StageSignedPlugin(t, app, "c2-sliver", "sliver", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", taskA)
	c2Grant(t, app, "c2-sliver", taskB)
	runner := &c2TaskCtxRunner{}
	broker := app.c2BrokerOrNew()
	if broker == nil {
		t.Fatal("C2 broker was not initialized")
	}
	broker.SetRunner(runner)
	app.asyncPromptHook = func(context.Context, string, string, bool) (string, error) { return "y", nil }

	// ---- run the real sub-agent with EXPLICIT task B while A is active ---- //
	result, err := app.runSubAgent(ctx, tools.AgentRunRequest{
		ID:               "arun_pluginctx_b",
		Description:      "Delegated plugin task context run",
		EngagementTaskID: taskB.ID,
	}, "Use the authorized MCP and C2 tools to look up the CVE and run the task, then report.")
	if err != nil {
		t.Fatalf("runSubAgent: %v", err)
	}
	if !strings.Contains(result, "Delegated plugin task report") {
		t.Fatalf("unexpected sub-agent result: %q", result)
	}

	reqs := mock.requestsSnapshot()
	if len(reqs) != 5 {
		t.Fatalf("sub-agent model requests = %d, want 5 (ToolSearch, MCP call, C2 execute, C2 output, final)", len(reqs))
	}
	// Tool visibility handed to the delegated model AFTER ToolSearch loaded
	// the plugin tools: B's plugins only (never A's http-test plugin).
	loaded := map[string]bool{}
	for _, name := range reqs[1].ToolNames {
		loaded[name] = true
	}
	for _, want := range []string{"mcp__mcp-cve-kb__lookup-cve", "c2_task_execute", "c2_list_sessions", "c2_task_output"} {
		if !loaded[want] {
			t.Fatalf("delegated run task B tool surface missing %q after ToolSearch (got %v)", want, reqs[1].ToolNames)
		}
	}
	for _, forbidden := range []string{"mcp__http-test__http-echo", "mcp__http-test__http-echo-target"} {
		if loaded[forbidden] {
			t.Fatalf("delegated run task B exposed active task A's plugin tool %q", forbidden)
		}
	}

	// Worker traces: every tool call follows run task B; task A sees none.
	tracesB, err := store.SearchWorkerTraces(ctx, platform.WorkerTraceFilter{TaskID: taskB.ID})
	if err != nil {
		t.Fatalf("SearchWorkerTraces(B): %v", err)
	}
	seenTraces := map[string]bool{}
	for _, tr := range tracesB {
		if tr.TaskID != taskB.ID {
			t.Fatalf("trace attributed to %q, want B", tr.TaskID)
		}
		seenTraces[tr.ToolName] = true
	}
	for _, want := range []string{"mcp__mcp-cve-kb__lookup-cve", "c2_task_execute", "c2_task_output"} {
		if !seenTraces[want] {
			t.Fatalf("no worker trace for %q on task B (traces=%v)", want, seenTraces)
		}
	}
	if tracesA, _ := store.SearchWorkerTraces(ctx, platform.WorkerTraceFilter{TaskID: taskA.ID}); len(tracesA) != 0 {
		t.Fatalf("sub-agent traces leaked onto active task A: %+v", tracesA)
	}

	// C2 action / evidence / activity / run events all belong to B.
	row, err := store.GetC2ActionByActionID(ctx, taskB.ID, "subact-b-1")
	if err != nil {
		t.Fatalf("GetC2ActionByActionID(B): %v", err)
	}
	if row.TaskID != taskB.ID || row.PluginID != "c2-sliver" {
		t.Fatalf("c2 action attribution = %+v, want task B / c2-sliver", row)
	}
	if _, err := store.GetC2ActionByActionID(ctx, taskA.ID, "subact-b-1"); !errors.Is(err, platform.ErrNotFound) {
		t.Fatalf("sub-agent C2 action leaked onto task A: %v", err)
	}
	runner.onlyPlugin(t, "c2-sliver")

	evsB, err := store.ListEvidence(ctx, taskB.ID, "", 100)
	if err != nil || len(evsB) != 1 || evsB[0].TaskID != taskB.ID {
		t.Fatalf("evidence for B = %+v err=%v, want exactly 1 on B", evsB, err)
	}
	subRunID := evsB[0].RunID
	if subRunID == "" || subRunID == runA.ID || subRunID == runB.ID {
		t.Fatalf("evidence RunID = %q, want dedicated sub-agent durable run for task B (neither active task A's %q nor pre-existing %q)", subRunID, runA.ID, runB.ID)
	}
	subRunRow, err := store.GetRun(ctx, subRunID)
	if err != nil || subRunRow.TaskID != taskB.ID || subRunRow.Kind != platform.RunKindSubagent {
		t.Fatalf("sub-agent durable run = %+v err=%v, want task=%s kind=%s", subRunRow, err, taskB.ID, platform.RunKindSubagent)
	}
	if evsA, _ := store.ListEvidence(ctx, taskA.ID, "", 100); len(evsA) != 0 {
		t.Fatalf("sub-agent evidence leaked onto task A: %+v", evsA)
	}

	actsB, _ := store.ListActivity(ctx, taskB.ID, 0, 500)
	foundAct := false
	for _, act := range actsB {
		if act.Payload["tool"] == "c2_task_execute" && act.Payload["plugin"] == "c2-sliver" {
			foundAct = true
		}
	}
	if !foundAct {
		t.Fatalf("no c2_task_execute Activity on task B; acts=%+v", actsB)
	}
	actsA, _ := store.ListActivity(ctx, taskA.ID, 0, 500)
	for _, act := range actsA {
		if act.Payload["tool"] == "c2_task_execute" {
			t.Fatalf("sub-agent C2 Activity leaked onto active task A: %+v", act)
		}
	}

	// RunEvents for the sub-agent trajectory + C2 action + policy decisions go to
	// task B's dedicated sub-agent run, never to active task A's run.
	evsRunB, err := store.ListRunEvents(ctx, subRunID, 0, 1000)
	if err != nil {
		t.Fatalf("ListRunEvents(B subRun): %v", err)
	}
	var foundC2RunEvent, foundAssistantEvent, foundFinishedEvent bool
	for _, ev := range evsRunB {
		switch ev.Type {
		case "c2_action":
			foundC2RunEvent = true
		case platform.RunEventAssistantMessage:
			foundAssistantEvent = true
		case platform.RunEventFinished:
			foundFinishedEvent = true
		}
	}
	if !foundC2RunEvent || !foundAssistantEvent || !foundFinishedEvent {
		t.Fatalf("task B sub-agent run %s missing expected events (c2=%v assistant=%v finished=%v)", subRunID, foundC2RunEvent, foundAssistantEvent, foundFinishedEvent)
	}
	evsRunA, err := store.ListRunEvents(ctx, runA.ID, 0, 1000)
	if err != nil {
		t.Fatalf("ListRunEvents(A): %v", err)
	}
	for _, ev := range evsRunA {
		if ev.Type == "c2_action" || ev.Tool == "c2_task_execute" || ev.Tool == "c2_task_output" {
			t.Fatalf("sub-agent C2 audit RunEvent leaked onto active task A's run: %+v", ev)
		}
	}
	if app.currentRunID() != runA.ID {
		t.Fatalf("sub-agent run replaced the app active run: got %q, want A's %q", app.currentRunID(), runA.ID)
	}

	// ---- A's plugin stays invisible/callable under B's run task; B's plugin
	// stays invisible under active A ---- //
	runCtxB := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: taskB.ID})
	msg := pluginCtxMustDeny(t, app, runCtxB, "mcp__http-test__http-echo", map[string]any{"text": "x"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("run task B denial for A's MCP plugin = %q", msg)
	}
	msg = pluginCtxMustDeny(t, app, runCtxB, "c2_list_sessions", map[string]any{"plugin_id": "c2-mock"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("run task B denial for A's C2 plugin = %q", msg)
	}
	msg = pluginCtxMustDeny(t, app, ctx, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("active task A denial for B's MCP plugin = %q", msg)
	}
	msg = pluginCtxMustDeny(t, app, ctx, "c2_list_sessions", map[string]any{"plugin_id": "c2-sliver"})
	if !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") && !strings.Contains(msg, "allowed_plugins") {
		t.Fatalf("active task A denial for B's C2 plugin = %q", msg)
	}
}

// TestRunSubAgentUnknownExplicitTaskFailsClosed proves an explicit delegated
// task that cannot be loaded never silently falls back to the UI-active task
// (which would hand the run the wrong task's plugin grants/attribution).
func TestRunSubAgentUnknownExplicitTaskFailsClosed(t *testing.T) {
	ctx := context.Background()
	mock := newPluginTaskMockLLM(t, nil)
	app := newPluginTaskSubAgentApp(t, mock.server.URL+"/v1", "session_pluginctx_bad_task")
	taskA, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "active task A", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A: %v", err)
	}
	result, err := app.runSubAgent(ctx, tools.AgentRunRequest{
		ID:               "arun_pluginctx_bad",
		Description:      "Unknown delegated task",
		EngagementTaskID: "tsk_does_not_exist",
	}, "Run the delegated work.")
	if err == nil || !strings.Contains(err.Error(), "tsk_does_not_exist") {
		t.Fatalf("runSubAgent(unknown explicit task) = %q err=%v, want fail-closed task load error", result, err)
	}
	if reqs := mock.requestsSnapshot(); len(reqs) != 0 {
		t.Fatalf("model was called %d times for an unloadable delegated task", len(reqs))
	}
}

// ---------------------------------------------------------------------------
// 4. bindTask/session consistency, task switch/revocation, shutdown cleanup.

func TestPluginTaskSwitchUnbindRevocationSessionConsistency(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()
	taskA := bindProxyTestTask(t, app, "", nil)
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "switch target task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	// A gets c2-mock; B starts without any plugin grant.
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", taskA)
	if broker := app.c2BrokerOrNew(); broker != nil {
		broker.SetRunner(&c2TaskCtxRunner{})
	}
	if !hasC2Tool(app.activeSessionTools()) {
		t.Fatal("active task A (granted c2-mock) does not see c2 tools")
	}

	// Conversation mapping: switching to B keeps A's conversation (and its
	// session pointer) intact while opening a separate conversation for B.
	convA := app.sessionID
	if err := app.bindTask(taskB.ID); err != nil {
		t.Fatalf("bindTask B: %v", err)
	}
	if app.sessionID == convA {
		t.Fatalf("task switch reused A's conversation %q; want a conversation for B", convA)
	}
	gotA, err := store.GetTask(ctx, taskA.ID)
	if err != nil {
		t.Fatalf("GetTask A: %v", err)
	}
	if gotA.SessionID != convA {
		t.Fatalf("task A session_id = %q after switching to B, want preserved %q", gotA.SessionID, convA)
	}
	gotB, err := store.GetTask(ctx, taskB.ID)
	if err != nil {
		t.Fatalf("GetTask B: %v", err)
	}
	if gotB.SessionID != app.sessionID {
		t.Fatalf("task B session_id = %q, want %q", gotB.SessionID, app.sessionID)
	}
	if bound, berr := store.TaskForSession(ctx, app.sessionID); berr != nil || bound.ID != taskB.ID {
		t.Fatalf("TaskForSession after switch = %q err=%v, want B", bound.ID, berr)
	}
	if oldConv, cerr := store.GetConversation(ctx, convA); cerr != nil || oldConv.TaskID != taskA.ID {
		t.Fatalf("previous conversation %s after switch = %+v err=%v, want preserved under task A", convA, oldConv, cerr)
	}
	// Task switch must immediately hide A's c2 tools (B has no grant).
	if hasC2Tool(app.activeSessionTools()) {
		t.Fatal("task switch A->B left stale c2_* tools visible")
	}
	if msg := pluginCtxMustDeny(t, app, ctx, "c2_list_sessions", map[string]any{}); !strings.Contains(msg, "explicitly allowed") && !strings.Contains(msg, "c2-adapter") {
		t.Fatalf("c2_list_sessions on ungranted task B denial = %q", msg)
	}

	// Unbind: the in-memory task binding is cleared, but the durable
	// conversation (and its immutable engagement binding) is preserved.
	if err := app.bindTask(""); err != nil {
		t.Fatalf("bindTask(\"\"): %v", err)
	}
	if app.Task() != nil {
		t.Fatal("bindTask(\"\") left the in-memory task bound")
	}
	if app.config.TaskID != "" {
		t.Fatalf("config.TaskID = %q after unbind, want empty", app.config.TaskID)
	}
	gotB, err = store.GetTask(ctx, taskB.ID)
	if err != nil {
		t.Fatalf("GetTask B after unbind: %v", err)
	}
	if gotB.SessionID != app.sessionID {
		t.Fatalf("task B session_id = %q after unbind, want preserved %q", gotB.SessionID, app.sessionID)
	}
	if bound, serr := store.TaskForSession(ctx, app.sessionID); serr != nil || bound.ID != taskB.ID {
		t.Fatalf("TaskForSession after unbind = %q err=%v, want conversation-bound B", bound.ID, serr)
	}
	if hasC2Tool(app.activeSessionTools()) {
		t.Fatal("unbound session still exposes c2_* tools")
	}
	if msg := pluginCtxMustDeny(t, app, ctx, "c2_list_sessions", map[string]any{}); !strings.Contains(msg, "bound task") {
		t.Fatalf("c2_list_sessions after unbind denial = %q", msg)
	}
	// The old task cannot be resolved by a run scope through "active task"
	// fallback either: a run scope naming the old task still works only via
	// its own explicit task record, while no-scope calls see no task.
	if got, gerr := app.currentTaskForPluginGateContext(ctx); gerr != nil || got != nil {
		t.Fatalf("resolver after unbind = %v err=%v, want nil", got, gerr)
	}

	// Rebind A and revoke the plugin: tools hide, calls fail closed, adapter
	// sessions/circuit are reconciled for the active task.
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("rebind A: %v", err)
	}
	if !hasC2Tool(app.activeSessionTools()) {
		t.Fatal("rebound task A does not see c2 tools")
	}
	if _, err := plugin.RevokePluginForTask(ctx, store, app.PluginStore(), "c2-mock", taskA.IssueKey); err != nil {
		t.Fatalf("RevokePluginForTask: %v", err)
	}
	if hasC2Tool(app.activeSessionTools()) {
		t.Fatal("revoking c2-mock kept c2_* tools visible")
	}
	if msg := pluginCtxMustDeny(t, app, ctx, "c2_list_sessions", map[string]any{}); !strings.Contains(msg, "explicitly allowed") && !strings.Contains(msg, "c2-adapter") {
		t.Fatalf("c2_list_sessions after revoke denial = %q", msg)
	}
	// Restore the grant: visibility is recomputed per turn, no restart needed.
	c2Grant(t, app, "c2-mock", taskA)
	if !hasC2Tool(app.activeSessionTools()) {
		t.Fatal("re-granting c2-mock did not restore c2 tools")
	}
}

// TestPluginShutdownCleansMCPAdaptersAndC2Broker covers Shutdown cleanup:
// live plugin MCP adapter processes are killed, pending C2 approval tickets are
// dropped, the broker fails closed and no global C2 visibility state remains.
func TestPluginShutdownCleansMCPAdaptersAndC2Broker(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	task := bindProxyTestTask(t, app, "", nil)

	// Launch a real mcp-cve-kb adapter process through one read-only call.
	installMCPCveKBExampleForTest(t, app, task)
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__mcp-cve-kb__lookup-cve", []byte(`{"cve":"CVE-2021-44228"}`)); err != nil {
		t.Fatalf("CallPluginMCPTool: %v", err)
	}
	if app.pluginMCP == nil || len(app.pluginMCP.manager.ActiveSessions()) == 0 {
		t.Fatal("plugin MCP adapter session was not active before Shutdown")
	}

	// Leave a pending one-shot C2 approval ticket in the broker.
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", task)
	if broker := app.c2BrokerOrNew(); broker != nil {
		broker.SetRunner(&c2TaskCtxRunner{})
	}
	app.asyncPromptHook = func(context.Context, string, string, bool) (string, error) { return "y", nil }
	execArgs := map[string]any{"action_id": "shutdown-act-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "id"}
	raw, _ := json.Marshal(execArgs)
	if dec, derr := app.canUseTool(ctx, "c2_task_execute", raw); derr != nil || dec == nil || dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("precheck before Shutdown: dec=%+v err=%v", dec, derr)
	}

	// The default tool filter never exposes c2_* without an explicit predicate
	// (the old process-global visibility singleton is gone).
	if hasC2Tool(tools.FilterToolsForSession(app.toolRegistry.List(), "attack", true)) {
		t.Fatal("default FilterToolsForSession exposed c2_* tools (global leak)")
	}

	app.Shutdown()

	if got := app.pluginMCP.manager.ActiveSessions(); len(got) != 0 {
		t.Fatalf("plugin MCP adapter sessions survived Shutdown: %v", got)
	}
	if app.c2Broker == nil {
		t.Fatal("C2 broker was nil")
	}
	if _, err := app.c2Broker.Resolve(ctx, "c2_list_sessions", []byte(`{}`)); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("C2 broker Resolve after Shutdown err = %v, want closed", err)
	}
	if _, err := app.c2Broker.Execute(ctx, raw); err == nil {
		t.Fatal("C2 broker Execute after Shutdown was not rejected")
	}
	// Shutdown is idempotent (t.Cleanup calls it again).
	app.Shutdown()
}
