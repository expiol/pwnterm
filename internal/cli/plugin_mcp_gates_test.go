package cli

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/mcplauncher"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func httpPluginToolNames(tools []types.Tool) []string {
	out := make([]string, 0, 4)
	for _, tool := range tools {
		if strings.HasPrefix(tool.Name(), "mcp__http-test__") {
			out = append(out, tool.Name())
		}
	}
	return out
}

// TestPluginMCPHTTPEgressPolicyFailClosed proves HTTP MCP never bypasses the
// active egress policy: a pinned global proxy, a locked global kill-switch and
// a task default proxy profile all block discovery and calls before any HTTP
// request reaches the endpoint (v3.3 has no tunnel path for HTTP MCP).
func TestPluginMCPHTTPEgressPolicyFailClosed(t *testing.T) {
	t.Run("pinned global upstream proxy blocks direct HTTP MCP dial", func(t *testing.T) {
		proxy := startCLIMockProxy(t, "")
		app := newProxyCLIApp(t, nil)
		setCLIGlobalProxyA(t, app, proxy)
		up := app.egressGateway.UpstreamStatus()
		if !up.Enabled || up.Locked {
			t.Fatalf("expected pinned (enabled, unlocked) upstream: %+v", up)
		}
		task := bindProxyTestTask(t, app, "", nil)
		srv, hostPort, hits := startPluginMCPHTTPTestServer(t)
		installPluginMCPHTTPTestForApp(t, app, task.IssueKey, srv.URL, hostPort)

		if got := httpPluginToolNames(app.activeSessionTools()); len(got) != 0 {
			t.Fatalf("pinned-proxy app exposed HTTP MCP tools: %v", got)
		}
		_, _, err := app.CallPluginMCPTool(context.Background(), "mcp__http-test__http-echo", []byte(`{"text":"x"}`))
		if !errors.Is(err, mcplauncher.ErrEgressBlocked) {
			t.Fatalf("call err = %v, want ErrEgressBlocked", err)
		}
		if !strings.Contains(err.Error(), "pinned") {
			t.Fatalf("error should explain the pinned proxy, got: %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("HTTP MCP endpoint was contacted (%d hits) despite pinned global proxy", hits.Load())
		}
	})

	t.Run("locked global kill-switch blocks direct HTTP MCP dial", func(t *testing.T) {
		app := newProxyCLIApp(t, nil)
		task := bindProxyTestTask(t, app, "", nil)
		// An unreachable upstream with lockOnFail=true engages the global
		// kill-switch (fail-closed).
		if _, err := app.egressGateway.SetUpstream(context.Background(), egress.UpstreamConfig{URL: "http://127.0.0.1:1"}, true); err == nil {
			t.Fatal("expected unreachable upstream to lock the kill-switch")
		}
		if st := app.egressGateway.UpstreamStatus(); !st.Locked {
			t.Fatalf("expected locked kill-switch, got %+v", st)
		}
		srv, hostPort, hits := startPluginMCPHTTPTestServer(t)
		installPluginMCPHTTPTestForApp(t, app, task.IssueKey, srv.URL, hostPort)

		if got := httpPluginToolNames(app.activeSessionTools()); len(got) != 0 {
			t.Fatalf("kill-switched app exposed HTTP MCP tools: %v", got)
		}
		_, _, err := app.CallPluginMCPTool(context.Background(), "mcp__http-test__http-echo", []byte(`{"text":"x"}`))
		if !errors.Is(err, mcplauncher.ErrEgressBlocked) {
			t.Fatalf("call err = %v, want ErrEgressBlocked", err)
		}
		if !strings.Contains(err.Error(), "kill-switch") {
			t.Fatalf("error should explain the kill-switch, got: %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("HTTP MCP endpoint was contacted (%d hits) despite locked kill-switch", hits.Load())
		}
	})

	t.Run("task default proxy profile blocks direct HTTP MCP dial", func(t *testing.T) {
		proxy := startCLIMockProxy(t, "")
		app := newProxyCLIApp(t, map[string]settings.ProxyProfile{"profile-b": {URL: "http://" + proxy.addr()}})
		task := bindProxyTestTask(t, app, "profile-b", []string{"profile-b"})
		if task.DefaultProxyProfile != "profile-b" {
			t.Fatalf("task default proxy profile = %q, want profile-b", task.DefaultProxyProfile)
		}
		srv, hostPort, hits := startPluginMCPHTTPTestServer(t)
		installPluginMCPHTTPTestForApp(t, app, task.IssueKey, srv.URL, hostPort)

		if got := httpPluginToolNames(app.activeSessionTools()); len(got) != 0 {
			t.Fatalf("proxy-profiled task exposed HTTP MCP tools: %v", got)
		}
		_, _, err := app.CallPluginMCPTool(context.Background(), "mcp__http-test__http-echo", []byte(`{"text":"x"}`))
		if !errors.Is(err, mcplauncher.ErrEgressBlocked) {
			t.Fatalf("call err = %v, want ErrEgressBlocked", err)
		}
		if !strings.Contains(err.Error(), "default proxy profile") || !strings.Contains(err.Error(), "profile-b") {
			t.Fatalf("error should explain the task proxy profile, got: %v", err)
		}
		if hits.Load() != 0 {
			t.Fatalf("HTTP MCP endpoint was contacted (%d hits) despite task proxy profile", hits.Load())
		}
	})
}

// TestPluginMCPHTTPTargetGatePendingDeniedApproved exercises the operator
// new-host approval gate for MCP target-bearing tools at the App/canUseTool
// layer: pending and denied hosts are refused before any server call, an
// approved in-scope host proceeds, and approving an out-of-scope host never
// widens the scope gate. It also checks the strict scopeArgs forms at the App
// precheck layer.
func TestPluginMCPHTTPTargetGatePendingDeniedApproved(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	// Wildcard scope: subdomains are in scope and in the default RoE, but a
	// discovered subdomain still starts PENDING at the target gate (exact-host
	// scope entries auto-approve, wildcards do not).
	task, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "mcp target gate app test", Scope: []string{"*.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	if !task.TargetGateEnabled {
		t.Fatal("new task should default target_gate_enabled=true")
	}
	if _, err := app.platform.Store().UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "pending.example.test"}); err != nil {
		t.Fatalf("UpsertAsset pending: %v", err)
	}
	if dec, gerr := app.platform.Store().CheckTargetGate(ctx, task.ID, "pending.example.test"); gerr != nil || dec.State != platform.TargetStatePending || dec.Allowed {
		t.Fatalf("pending gate = %+v err=%v", dec, gerr)
	}
	if _, err := app.platform.Store().DenyTarget(ctx, task.ID, "denied.example.test", "tester", "operator denied"); err != nil {
		t.Fatalf("DenyTarget: %v", err)
	}
	if _, err := app.platform.Store().ApproveTarget(ctx, task.ID, "approved.example.test", "tester", ""); err != nil {
		t.Fatalf("ApproveTarget: %v", err)
	}
	if _, err := app.platform.Store().ApproveTarget(ctx, task.ID, "evil.test", "tester", "approved out of scope"); err != nil {
		t.Fatalf("ApproveTarget evil: %v", err)
	}

	srv, hostPort, hits := startPluginMCPHTTPTestServer(t)
	installPluginMCPHTTPTestForApp(t, app, task.IssueKey, srv.URL, hostPort)

	// Baseline: a non-target tool still works while the gate is enabled.
	mustAllow(t, app, "mcp__http-test__http-echo", map[string]any{"text": "hi"})

	pendingArgs := map[string]any{"target": "pending.example.test"}
	if msg := decisionDenied(t, app, "mcp__http-test__http-echo-target", pendingArgs); !strings.Contains(msg, "target approval gate") || !strings.Contains(msg, "pending") {
		t.Fatalf("pending target canUseTool denial = %q, want target-gate pending", msg)
	}
	deniedArgs := map[string]any{"target": "denied.example.test"}
	if msg := decisionDenied(t, app, "mcp__http-test__http-echo-target", deniedArgs); !strings.Contains(msg, "target approval gate") || !strings.Contains(msg, "denied") {
		t.Fatalf("denied target canUseTool denial = %q, want target-gate denied", msg)
	}
	// Caller-layer defense in depth: bypassing canUseTool still refuses before
	// the server request.
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":"pending.example.test"}`)); !errors.Is(err, mcplauncher.ErrTargetGateDenied) {
		t.Fatalf("pending call err = %v, want ErrTargetGateDenied", err)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":"denied.example.test"}`)); !errors.Is(err, mcplauncher.ErrTargetGateDenied) {
		t.Fatalf("denied call err = %v, want ErrTargetGateDenied", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("target-gate-blocked calls reached the HTTP MCP endpoint (%d hits)", hits.Load())
	}

	// Approved + in scope: allowed and reaches the server.
	approvedArgs := map[string]any{"target": "approved.example.test"}
	mustAllow(t, app, "mcp__http-test__http-echo-target", approvedArgs)
	text, isErr, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":"approved.example.test"}`))
	if err != nil || isErr || text != "HTTP_TARGET:approved.example.test" {
		t.Fatalf("approved call text=%q isErr=%v err=%v", text, isErr, err)
	}
	before := hits.Load()
	if before == 0 {
		t.Fatal("approved call did not reach the HTTP MCP endpoint")
	}

	// Approved but out of scope: still denied by the scope gate; approval never
	// widens scope and no request is made.
	if msg := decisionDenied(t, app, "mcp__http-test__http-echo-target", map[string]any{"target": "evil.test"}); !strings.Contains(msg, "outside authorized include scope") {
		t.Fatalf("approved out-of-scope denial = %q, want scope denial", msg)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":"evil.test"}`)); err == nil {
		t.Fatal("approved out-of-scope target call succeeded")
	}
	if hits.Load() != before {
		t.Fatalf("out-of-scope target reached the HTTP MCP endpoint (%d -> %d hits)", before, hits.Load())
	}

	// Strict scopeArgs at the App precheck layer: partial/malformed forms are
	// denied before the target gate and before any request.
	for name, args := range map[string]map[string]any{
		"missing":          {},
		"object":           {"target": map[string]any{"host": "approved.example.test"}},
		"number":           {"target": 7},
		"empty":            {"target": "  "},
		"empty array":      {"target": []any{}},
		"array empty elem": {"target": []any{"approved.example.test", ""}},
		"array object":     {"target": []any{"approved.example.test", map[string]any{"x": 1}}},
	} {
		if msg := decisionDenied(t, app, "mcp__http-test__http-echo-target", args); msg == "" {
			t.Errorf("malformed scopeArgs form %q was allowed by canUseTool", name)
		}
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":["approved.example.test",{"x":1}]}`)); err == nil {
		t.Fatal("malformed scopeArgs array call succeeded")
	}
	if hits.Load() != before {
		t.Fatalf("malformed scopeArgs calls reached the HTTP MCP endpoint (%d -> %d hits)", before, hits.Load())
	}
}

// TestPluginMCPRunTaskContextForSubagent proves the run-task-aware plugin MCP
// path used by sub-agents: a run ctx carrying ProxyRunScope.TaskID authorizes
// and calls plugin MCP tools for the DELEGATED task even when the UI-active
// task does not have the grant, while calls without a run scope stay bound to
// the active task and fail closed. A run task that cannot be loaded fails
// closed.
func TestPluginMCPRunTaskContextForSubagent(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	taskA := bindProxyTestTask(t, app, "", nil)

	taskB, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "delegated sub-agent plugin task", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask taskB: %v", err)
	}
	// Install + enable + grant ONLY to taskB (not the active taskA).
	installMCPCveKBExampleForTest(t, app, taskB)

	name := "mcp__mcp-cve-kb__lookup-cve"
	args := []byte(`{"cve":"CVE-2021-44228"}`)
	argMap := map[string]any{"cve": "CVE-2021-44228"}

	// Active taskA has no grant: no visibility, no call, no canUseTool allow.
	if got := pluginMCPNames(app.PluginMCPTools()); len(got) != 0 {
		t.Fatalf("active unauthorized taskA sees plugin MCP tools: %v", got)
	}
	if msg := decisionDenied(t, app, name, argMap); !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") {
		t.Fatalf("taskA canUseTool denial = %q, want not-authorized", msg)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, name, args); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("taskA call err = %v, want ErrNotAuthorized", err)
	}
	// Explicit-task helper: taskB gets tools, taskA/nil fail closed.
	if got := app.PluginMCPToolsForTask(ctx, &taskB); len(got) != 2 {
		t.Fatalf("PluginMCPToolsForTask(taskB) = %v, want 2 tools", pluginMCPNames(got))
	}
	if got := app.PluginMCPToolsForTask(ctx, &taskA); len(got) != 0 {
		t.Fatalf("PluginMCPToolsForTask(taskA) = %v, want none", pluginMCPNames(got))
	}
	if got := app.PluginMCPToolsForTask(ctx, nil); len(got) != 0 {
		t.Fatalf("PluginMCPToolsForTask(nil) = %v, want none (fail closed)", pluginMCPNames(got))
	}

	// A sub-agent run ctx carries the delegated task in ProxyRunScope.TaskID.
	runCtx := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: taskB.ID})
	dec, derr := app.canUseTool(runCtx, name, []byte(`{"cve":"CVE-2021-44228"}`))
	if derr != nil || (dec != nil && dec.Behavior == types.PermissionBehaviorDeny) {
		t.Fatalf("run-task canUseTool for taskB denied: dec=%+v err=%v", dec, derr)
	}
	text, isErr, err := app.CallPluginMCPTool(runCtx, name, args)
	if err != nil || isErr || !strings.Contains(text, "Log4Shell") {
		t.Fatalf("run-task call for taskB text=%q isErr=%v err=%v", text, isErr, err)
	}

	// Without a run scope, the same call stays bound to active taskA → denied.
	if msg := decisionDenied(t, app, name, argMap); !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") {
		t.Fatalf("no-run-scope canUseTool denial = %q, want not-authorized", msg)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, name, args); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("no-run-scope call err = %v, want ErrNotAuthorized", err)
	}

	// A run task that cannot be loaded fails closed for both precheck and call.
	badRunCtx := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: "tsk_does_not_exist"})
	dec, derr = app.canUseTool(badRunCtx, name, []byte(`{"cve":"CVE-2021-44228"}`))
	if derr == nil && (dec == nil || dec.Behavior != types.PermissionBehaviorDeny) {
		t.Fatalf("unknown run task was not denied by canUseTool: dec=%+v err=%v", dec, derr)
	}
	if derr != nil && !strings.Contains(derr.Error(), "run task") {
		t.Fatalf("unknown run task canUseTool err = %v, want run-task load error", derr)
	}
	if _, _, err := app.CallPluginMCPTool(badRunCtx, name, args); err == nil || !strings.Contains(err.Error(), "run task") {
		t.Fatalf("unknown run task call err = %v, want run-task load error", err)
	}
}
