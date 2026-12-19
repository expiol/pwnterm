package cli

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// TestC2ApprovalCardShowsOperationArgsAndExplicitTruncation covers the
// approval-card deception fix end to end through the real app / plugin store /
// builtin adapter: operation id and ALL args are on the card; the hash binds
// operation id + command + args + timeout; an oversized identity is explicitly
// marked TRUNCATED PREVIEW with the full hash (never silently cut); and
// modified args cannot be executed under the old action id.
func TestC2ApprovalCardShowsOperationArgsAndExplicitTruncation(t *testing.T) {
	app, task, runner := newC2E2EApp(t)
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", task)
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()

	args := []string{"--alpha", "beta value", "-n"}
	execArgs := map[string]any{
		"action_id": "card-args-1", "session_id": "mock-sess-1", "command_kind": "shell",
		"command": "echo args-card", "operation_id": "op-card-1", "args": args,
	}
	wantHash := c2protocol.CanonicalCommandHash("shell", "op-card-1", "echo args-card", args, 60)
	prompts.reset("y")
	out := c2Run(t, app, "c2_task_execute", execArgs)
	c2MustContain(t, out, "status=accepted", "command_hash="+wantHash)
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("execute prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0],
		"operation id: op-card-1",
		"command hash (sha256): "+wantHash,
		`"echo args-card"`,
		"args (3, ",
		`"--alpha"`, `"beta value"`, `"-n"`,
		"timeout sec: 60",
		"JSON string", "JSON array",
	)
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("execute adapter calls = %d, want 1", n)
	}

	// Same action_id with modified args is a conflicting replay: rejected before
	// any prompt/adapter call (the old hash cannot authorize the new argv).
	modArgs := map[string]any{
		"action_id": "card-args-1", "session_id": "mock-sess-1", "command_kind": "shell",
		"command": "echo args-card", "operation_id": "op-card-1", "args": []string{"--alpha", "beta value", "-m"},
	}
	prompts.reset("n")
	msg := c2Denied(t, app, "c2_task_execute", modArgs)
	c2MustContain(t, msg, "already used")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("conflicting-args replay prompted the operator: %v", ps)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("conflicting args reached the adapter: calls=%d", n)
	}

	// Oversized identity: explicit TRUNCATED PREVIEW markers + full operation id
	// + full command hash, still accepted (hash binds the exact all-args value).
	longCmd := "echo " + strings.Repeat("L", 4000)
	longArgs := make([]string, 20)
	for i := range longArgs {
		longArgs[i] = fmt.Sprintf("--a%02d=%s", i, strings.Repeat("x", 80))
	}
	longExec := map[string]any{
		"action_id": "card-long-1", "session_id": "mock-sess-1", "command_kind": "shell",
		"command": longCmd, "operation_id": "op-long-1", "args": longArgs,
	}
	longHash := c2protocol.CanonicalCommandHash("shell", "op-long-1", longCmd, longArgs, 60)
	prompts.reset("y")
	out = c2Run(t, app, "c2_task_execute", longExec)
	c2MustContain(t, out, "status=accepted", "command_hash="+longHash)
	ps = prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("long execute prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0],
		"TRUNCATED PREVIEW",
		"exact bytes bound by command hash",
		"exact args bound by command hash",
		"operation id: op-long-1", // full operation id is always shown
		"command hash (sha256): "+longHash,
		"command (4005 bytes",
		"args (20, ",
	)
	if n := runner.count(c2protocol.MethodTaskExecute); n != 2 {
		t.Fatalf("execute adapter calls = %d, want 2", n)
	}
}

// TestC2EgressGuardBlocksLockedAndPinnedEgress: C2 adapters make direct HTTP
// from a child process and cannot be routed through the host egress gateway, so
// the host egress guard must fail closed whenever the global /proxy is locked
// or pinned, or the task pins a default proxy profile. No adapter is spawned,
// no approval prompt is shown, and the error says why.
func TestC2EgressGuardBlocksLockedAndPinnedEgress(t *testing.T) {
	ctx := context.Background()
	app, task, runner := newC2E2EApp(t)
	c2StageSignedPlugin(t, app, "c2-mock", "mock", c2protocol.Operations(), nil, nil)
	c2Grant(t, app, "c2-mock", task)
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()

	prompts.reset("y")
	out := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "mock-sess-1")
	baselineList := runner.count(c2protocol.MethodListSessions)
	execArgs := map[string]any{"action_id": "guard-exec-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "id"}

	// ---- 1) global /proxy kill-switch LOCKED ----
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead upstream: %v", err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	if _, err := app.egressGateway.SetUpstream(ctx, egress.UpstreamConfig{URL: "http://" + deadAddr}, true); err != nil {
		_ = err // expected: startup probe failure locks the gateway
	}
	if !app.egressGateway.UpstreamStatus().Locked {
		t.Fatal("global /proxy gateway should be LOCKED after the failed startup probe")
	}

	prompts.reset("n")
	_, _, cerr := c2Invoke(t, app, "c2_list_sessions", map[string]any{})
	if cerr == nil || !strings.Contains(cerr.Error(), "egress_guard_blocked") || !strings.Contains(cerr.Error(), "LOCKED") {
		t.Fatalf("locked-egress c2_list_sessions err = %v, want egress_guard_blocked + LOCKED", cerr)
	}
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("locked-egress read prompted the operator: %v", ps)
	}
	if n := runner.count(c2protocol.MethodListSessions); n != baselineList {
		t.Fatalf("locked egress still called the adapter: list calls %d -> %d", baselineList, n)
	}
	msg := c2Denied(t, app, "c2_task_execute", execArgs)
	c2MustContain(t, msg, "egress_guard_blocked", "LOCKED")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("locked-egress execute showed an approval prompt: %v", ps)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("locked egress reached execute: calls=%d", n)
	}

	// ---- 2) global /proxy upstream PINNED (reachable) ----
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	setCLIGlobalProxyA(t, app, proxyA)
	if app.egressGateway.UpstreamStatus().Locked {
		t.Fatal("gateway unexpectedly locked after restoring a reachable upstream")
	}
	if !app.egressGateway.UpstreamStatus().Enabled {
		t.Fatal("global upstream should be pinned/enabled")
	}
	_, _, cerr = c2Invoke(t, app, "c2_list_sessions", map[string]any{})
	if cerr == nil || !strings.Contains(cerr.Error(), "egress_guard_blocked") || !strings.Contains(cerr.Error(), "pinned") {
		t.Fatalf("pinned-egress c2_list_sessions err = %v, want egress_guard_blocked + pinned", cerr)
	}
	msg = c2Denied(t, app, "c2_task_execute", execArgs)
	c2MustContain(t, msg, "egress_guard_blocked", "pinned")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("pinned egress reached execute: calls=%d", n)
	}
	app.egressGateway.ClearUpstream()

	// ---- 3) task pins default_proxy_profile ----
	pinned := "pinned-profile"
	if _, err := app.platform.Store().UpdateTask(ctx, task.ID, platform.UpdateTaskInput{DefaultProxyProfile: &pinned}); err != nil {
		t.Fatalf("pin task default proxy profile: %v", err)
	}
	_, _, cerr = c2Invoke(t, app, "c2_list_sessions", map[string]any{})
	if cerr == nil || !strings.Contains(cerr.Error(), "egress_guard_blocked") || !strings.Contains(cerr.Error(), "pins default proxy profile") || !strings.Contains(cerr.Error(), pinned) {
		t.Fatalf("task-pinned c2_list_sessions err = %v, want egress_guard_blocked + task profile", cerr)
	}
	msg = c2Denied(t, app, "c2_task_execute", execArgs)
	c2MustContain(t, msg, "egress_guard_blocked", "pins default proxy profile")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("task-pinned egress reached execute: calls=%d", n)
	}

	// Clearing the task proxy pin restores C2 (the guard was the only blocker).
	none := ""
	if _, err := app.platform.Store().UpdateTask(ctx, task.ID, platform.UpdateTaskInput{DefaultProxyProfile: &none}); err != nil {
		t.Fatalf("clear task default proxy profile: %v", err)
	}
	prompts.reset("y")
	out = c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "mock-sess-1")
	if n := runner.count(c2protocol.MethodListSessions); n <= baselineList {
		t.Fatalf("guard clear did not restore C2 list: calls=%d baseline=%d", n, baselineList)
	}
}
