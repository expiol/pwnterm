package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// pluginInvoke runs the CLI permission precheck exactly like the query engine,
// then calls the registered tool with the same raw args when allowed.
func pluginInvoke(t *testing.T, app *App, ctx context.Context, toolName string, args any) (string, *types.PermissionDecision, error) {
	t.Helper()
	if ctx == nil {
		ctx = context.Background()
	}
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	dec, derr := app.canUseTool(ctx, toolName, raw)
	if derr != nil {
		t.Fatalf("canUseTool(%s): %v", toolName, derr)
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		return "", dec, nil
	}
	tool, ok := app.toolRegistry.Get(toolName)
	if !ok || tool == nil {
		t.Fatalf("tool %s not registered", toolName)
	}
	res, cerr := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_plugin_agent"}, nil, nil, nil)
	if cerr != nil {
		return "", dec, cerr
	}
	out, _ := res.Output.(string)
	return out, dec, nil
}

func pluginMustRun(t *testing.T, app *App, ctx context.Context, toolName string, args any) string {
	t.Helper()
	out, dec, err := pluginInvoke(t, app, ctx, toolName, args)
	if err != nil {
		t.Fatalf("%s returned error: %v", toolName, err)
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("%s denied: %s", toolName, dec.Message)
	}
	return out
}

func pluginMustDeny(t *testing.T, app *App, ctx context.Context, toolName string, args any) string {
	t.Helper()
	_, dec, err := pluginInvoke(t, app, ctx, toolName, args)
	if err != nil {
		t.Fatalf("%s precheck returned error: %v", toolName, err)
	}
	if dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("%s was NOT denied", toolName)
	}
	return dec.Message
}

func pluginLockExists(t *testing.T, home string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(home, "plugin-lock.json"))
	return err == nil
}

func pluginLock(t *testing.T, home string) plugin.Lock {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(home, "plugin-lock.json"))
	if err != nil {
		t.Fatalf("read plugin-lock.json: %v", err)
	}
	var lock plugin.Lock
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("parse plugin-lock.json: %v", err)
	}
	return lock
}

func pluginTaskRef(task platform.Task) string {
	if strings.TrimSpace(task.IssueKey) != "" {
		return task.IssueKey
	}
	return task.ID
}

func agentSliverConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operator.cfg")
	raw := `{"operator":"op","lhost":"127.0.0.1","lport":31337,"token":"cfg-token-secret","ca_certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write sliver cfg: %v", err)
	}
	return path
}

// TestPluginSearchToolReadOnlyAndTaskContext covers the main-agent read-only
// search: resident visibility, real catalog entries, c2-mock hidden, installed/
// enabled/task-authorization reflected fresh, delegated run-task resolution,
// no task bound, and no secret values.
func TestPluginSearchToolReadOnlyAndTaskContext(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	taskA := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()

	// plugin_search is resident/always-available to the main agent.
	if !hasToolName(app.visibleSessionTools(), "plugin_search") {
		t.Fatalf("plugin_search not resident in visibleSessionTools: %v", app.visibleSessionTools())
	}
	// plugin_install is deferred (ToolSearch-loadable) to keep the resident
	// footprint small, but it is in the allowed main-agent surface.
	if !hasToolName(app.activeSessionTools(), "plugin_install") {
		t.Fatalf("plugin_install missing from the main-agent allowed surface: %v", app.activeSessionTools())
	}
	if hasToolName(app.visibleSessionTools(), "plugin_install") {
		t.Fatalf("plugin_install should be ToolSearch-deferred, not resident: %v", app.visibleSessionTools())
	}
	tlSearch := app.toolLoader.SearchTool()
	searchRaw, _ := json.Marshal(map[string]any{"query": "plugin_install"})
	if _, serr := tlSearch.Call(ctx, searchRaw, &types.ToolContext{ToolUseId: "tu_load_install"}, nil, nil, nil); serr != nil {
		t.Fatalf("ToolSearch plugin_install: %v", serr)
	}
	if !hasToolName(app.visibleSessionTools(), "plugin_install") {
		t.Fatalf("plugin_install not visible after ToolSearch load: %v", app.visibleSessionTools())
	}

	out := pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "c2"})
	c2MustContain(t, out, "c2-caldera", "c2-sliver", "c2-adapter", "task authorization: not authorized: plugin is not installed")
	if strings.Contains(out, "c2-mock") {
		t.Fatalf("plugin_search leaked test-only c2-mock:\n%s", out)
	}
	out = pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "cve"})
	c2MustContain(t, out, "mcp-cve-kb", "CVE", "requirements:", "operator CLI: pwnterm plugin add mcp-cve-kb --task "+pluginTaskRef(taskA))
	out = pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "授权"})
	c2MustContain(t, out, "playbook-authz-review")
	out = pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "report"})
	c2MustContain(t, out, "report-executive-brief")
	out = pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "mock"})
	c2MustContain(t, out, "no bundled first-party catalog plugins matched")
	if strings.Contains(out, "c2-mock") {
		t.Fatalf("query mock output mentions/returns c2-mock:\n%s", out)
	}

	// Operator installs mcp-cve-kb for taskA; fresh state is reflected.
	res, _, _ := app.handleSlash("/plugin add mcp-cve-kb --task " + pluginTaskRef(taskA))
	c2MustContain(t, res, "Added bundled plugin mcp-cve-kb")

	out = pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "cve"})
	c2MustContain(t, out, "mcp-cve-kb", "state: installed; enabled", "task authorization: authorized for task "+pluginTaskRef(taskA), "install: PROPOSE with plugin_install")
	if strings.Contains(out, "task authorization: not authorized") {
		t.Fatalf("authorized plugin reported not authorized:\n%s", out)
	}

	// Delegated run task B (ProxyRunScope) under active task A: auth follows B.
	taskB, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "plugin search task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	runCtxB := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: taskB.ID})
	out = pluginMustRun(t, app, runCtxB, "plugin_search", map[string]any{"query": "cve"})
	c2MustContain(t, out, "Task: "+pluginTaskRef(taskB)+" ("+taskB.ID+")", "task authorization: not authorized")
	if !strings.Contains(out, "does not include plugin mcp-cve-kb") {
		t.Fatalf("run-task B auth reason missing:\n%s", out)
	}
	// A task-B run cannot see task-A authorization even though A is UI-active.
	app.config.AutoApprove = false

	// Subagents may call plugin_search (read-only) but never plugin_install.
	subHost := app.hostTools()
	subTools := tools.SubAgentTools(subHost)
	if !hasToolName(subTools, "plugin_search") {
		t.Fatalf("subagent tool set missing plugin_search: %v", subTools)
	}
	if hasToolName(subTools, "plugin_install") {
		t.Fatalf("subagent tool set exposed plugin_install: %v", subTools)
	}
	// Defense in depth: a delegated run context is denied plugin_install even
	// if the tool were somehow invoked directly.
	msg := pluginMustDeny(t, app, runCtxB, "plugin_install", map[string]any{"id": "mcp-cve-kb"})
	c2MustContain(t, msg, "not available to subagents", "nothing was installed")
	if pluginLockExists(t, app.pluginStore.Layout().Home) {
		lock := pluginLock(t, app.pluginStore.Layout().Home)
		if _, ok := lock.Plugins["mcp-cve-kb"]; !ok {
			t.Fatal("subagent plugin_install mutated the lockfile")
		}
	}

	// No task bound: catalog still returned, authorization explicitly unavailable.
	if err := app.bindTask(""); err != nil {
		t.Fatalf("unbind task: %v", err)
	}
	out = pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "cve"})
	c2MustContain(t, out, "no task bound", "task authorization: unavailable: no task bound")
	if strings.Contains(out, "task authorization: authorized") {
		t.Fatalf("no-task search claimed authorization:\n%s", out)
	}
}

// TestPluginInstallNonInteractiveAndBypassDenied proves --yes / AutoApprove /
// bypassPermissions / print mode / non-interactive contexts can NEVER approve
// a plugin install: no prompt, no install, no lockfile/workspace mutation.
func TestPluginInstallNonInteractiveAndBypassDenied(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	home := app.pluginStore.Layout().Home

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })

	// Non-interactive print mode + --yes (AutoApprove) + bypassPermissions.
	app.config.PrintMode = true
	app.config.AutoApprove = true
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	prompts.reset("y")

	msg := pluginMustDeny(t, app, ctx, "plugin_install", map[string]any{"id": "mcp-cve-kb"})
	c2MustContain(t, msg, "live interactive operator approval", "non-interactive", "--yes")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("non-interactive run showed %d prompt(s): %v", len(ps), ps)
	}
	if _, gerr := app.pluginStore.Get("mcp-cve-kb"); !errors.Is(gerr, plugin.ErrNotInstalled) {
		t.Fatalf("non-interactive install mutated state: %v", gerr)
	}
	if pluginLockExists(t, home) {
		t.Fatal("non-interactive plugin_install wrote plugin-lock.json")
	}
	// Direct tool call bypassing the precheck is also refused (needs a ticket).
	raw, _ := json.Marshal(map[string]any{"id": "mcp-cve-kb"})
	tl, _ := app.toolRegistry.Get("plugin_install")
	if _, cerr := tl.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_direct"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "no live interactive operator approval") {
		t.Fatalf("direct plugin_install without approval = %v, want approval refusal", cerr)
	}
	if pluginLockExists(t, home) {
		t.Fatal("direct plugin_install bypassed the approval precheck and wrote the lockfile")
	}
	app.config.PrintMode = false
	app.config.AutoApprove = false
	app.permissionManager.SetMode(types.PermissionModeDefault)
	prompts.taken()

	// Interactive AutoApprove ("--yes"): still prompts; operator declines → no mutation.
	app.config.AutoApprove = true
	prompts.reset("n")
	msg = pluginMustDeny(t, app, ctx, "plugin_install", map[string]any{"id": "mcp-cve-kb"})
	c2MustContain(t, msg, "operator declined installing bundled plugin mcp-cve-kb", "nothing was installed")
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("AutoApprove install prompts = %d, want 1 live confirmation", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin_install requires approval", "plugin: mcp-cve-kb v1.0.0 (stdio-mcp)",
		"source: bundled first-party", "bundle sha256:", "permissions: spawn=true; network=none; secrets/env refs=none",
		"task: "+pluginTaskRef(task), "action: install bundled package + enable + allow task",
		"parameters: none required", "guard:", "--yes/AutoApprove/bypassPermissions cannot bypass")
	if pluginLockExists(t, home) {
		t.Fatal("declined plugin_install wrote plugin-lock.json")
	}
	app.config.AutoApprove = false

	// Interactive bypassPermissions: still prompts; operator declines → no mutation.
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	prompts.reset("n")
	msg = pluginMustDeny(t, app, ctx, "plugin_install", map[string]any{"id": "playbook-authz-review"})
	c2MustContain(t, msg, "operator declined installing bundled plugin playbook-authz-review")
	if ps := prompts.taken(); len(ps) != 1 {
		t.Fatalf("bypassPermissions install prompts = %d, want 1 live confirmation", len(ps))
	}
	if pluginLockExists(t, home) {
		t.Fatal("declined bypassPermissions plugin_install wrote plugin-lock.json")
	}
	app.permissionManager.SetMode(types.PermissionModeDefault)

	// No live operator input available (no prompt hooks, non-TTY): denied
	// without blocking on a read and without mutation.
	app.asyncPromptHook = nil
	msg = pluginMustDeny(t, app, ctx, "plugin_install", map[string]any{"id": "mcp-cve-kb"})
	c2MustContain(t, msg, "no interactive operator input is available", "nothing was installed")
	if pluginLockExists(t, home) {
		t.Fatal("headless plugin_install wrote plugin-lock.json")
	}
}

// TestPluginInstallPlanModeDenied proves plan mode (read-only planning) cannot
// install, while read-only catalog search stays allowed.
func TestPluginInstallPlanModeDenied(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	home := app.pluginStore.Layout().Home

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })
	prompts.reset("y")

	if err := app.EnterPlanMode(ctx, "plan a plugin install"); err != nil {
		t.Fatalf("EnterPlanMode: %v", err)
	}
	msg := pluginMustDeny(t, app, ctx, "plugin_install", map[string]any{"id": "mcp-cve-kb"})
	if !strings.Contains(strings.ToLower(msg), "plan mode") {
		t.Fatalf("plan-mode denial = %q, want plan mode", msg)
	}
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("plan mode prompted for plugin_install: %v", ps)
	}
	if pluginLockExists(t, home) {
		t.Fatal("plan-mode plugin_install wrote plugin-lock.json")
	}
	// Read-only search is allowed in plan mode.
	if out := pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "cve"}); !strings.Contains(out, "mcp-cve-kb") {
		t.Fatalf("plan-mode plugin_search output = %s", out)
	}
	app.planMode = false
	app.permissionManager.SetMode(types.PermissionModeDefault)
}

// TestPluginInstallApprovalInstallsMCPTool covers the full operator-approved
// path for mcp-cve-kb: approval card, install+enable+task allow, idempotent
// reuse, audit, single-use/bound approval ticket, and the new MCP tool becoming
// callable after ToolSearch.
func TestPluginInstallApprovalInstallsMCPTool(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	home := app.pluginStore.Layout().Home

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })
	prompts.reset("y")

	// Approve/precheck only (no tool call yet): one prompt, ticket issued.
	raw, _ := json.Marshal(map[string]any{"id": "mcp-cve-kb"})
	dec, derr := app.canUseTool(ctx, "plugin_install", raw)
	if derr != nil || dec == nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("approved plugin_install precheck = %+v err=%v", dec, derr)
	}
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("approved install prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin: mcp-cve-kb v1.0.0 (stdio-mcp)", "source: bundled first-party",
		"task: "+pluginTaskRef(task)+" ("+task.ID+")", "current state: not installed",
		"secrets/env state: none declared", "/plugin secret set <id> <VAR>")

	// A changed request cannot reuse the approval ticket.
	changedRaw, _ := json.Marshal(map[string]any{"id": "playbook-authz-review"})
	tl, _ := app.toolRegistry.Get("plugin_install")
	if _, cerr := tl.Call(ctx, changedRaw, &types.ToolContext{ToolUseId: "tu_changed"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "no live interactive operator approval") {
		t.Fatalf("changed request after approval = %v, want ticket refusal", cerr)
	}
	if _, gerr := app.pluginStore.Get("playbook-authz-review"); !errors.Is(gerr, plugin.ErrNotInstalled) {
		t.Fatalf("changed request installed a different plugin: %v", gerr)
	}

	// The exact approved request installs using the ticket issued above
	// (no second prompt, no second precheck).
	tres, cerr := tl.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_install_mcp"}, nil, nil, nil)
	if cerr != nil {
		t.Fatalf("plugin_install call: %v", cerr)
	}
	out, _ := tres.Output.(string)
	c2MustContain(t, out, "plugin_install applied after live operator approval: mcp-cve-kb v1.0.0",
		"installed now", "enabled now", "AUTHORIZED", "available tools: mcp__mcp-cve-kb__lookup-cve, mcp__mcp-cve-kb__search-cves",
		"ToolSearch", "mcp__mcp-cve-kb__lookup-cve")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("plugin_install execution prompted again: %v", ps)
	}

	// Verify installed/enabled/task-authorized from fresh state.
	entry, gerr := app.pluginStore.Get("mcp-cve-kb")
	if gerr != nil || !entry.Enabled || entry.SourceType != "bundled" || entry.SignatureStatus != plugin.SignatureVerified {
		t.Fatalf("installed entry = %+v err=%v", entry, gerr)
	}
	freshTask, _ := app.platform.Store().GetTask(ctx, task.ID)
	if err := app.pluginStore.PluginAuthorizedForTask("mcp-cve-kb", freshTask); err != nil {
		t.Fatalf("installed plugin not authorized for task: %v", err)
	}
	found := false
	for _, id := range freshTask.AllowedPlugins {
		if id == "mcp-cve-kb" {
			found = true
		}
	}
	if !found {
		t.Fatalf("task allowedPlugins = %v, want mcp-cve-kb", freshTask.AllowedPlugins)
	}

	// Search now reports authorized.
	searchOut := pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "cve"})
	c2MustContain(t, searchOut, "state: installed; enabled", "task authorization: authorized for task "+pluginTaskRef(task))

	// The new MCP tool is in the dynamically allowed surface, and becomes
	// visible/callable through ToolSearch (the core refreshes on next turn).
	if !hasToolName(app.activeSessionTools(), "mcp__mcp-cve-kb__lookup-cve") {
		t.Fatalf("activeSessionTools missing installed plugin MCP tool: %v", app.activeSessionTools())
	}
	results, _ := app.toolLoader.SearchAndLoad("lookup cve", 8)
	foundTool := false
	for _, r := range results {
		if r.Name == "mcp__mcp-cve-kb__lookup-cve" {
			foundTool = true
		}
	}
	if !foundTool {
		t.Fatalf("ToolSearch did not find mcp__mcp-cve-kb__lookup-cve after install: %+v", results)
	}
	if !hasToolName(app.visibleSessionTools(), "mcp__mcp-cve-kb__lookup-cve") {
		t.Fatalf("installed plugin tool not visible after ToolSearch: %v", app.visibleSessionTools())
	}
	mustAllow(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"})
	mcpTool := findAppTool(t, app.activeSessionTools(), "mcp__mcp-cve-kb__lookup-cve")
	mcpArgs, _ := json.Marshal(map[string]any{"cve": "CVE-2021-44228"})
	mcpRes, mcpErr := mcpTool.Call(ctx, mcpArgs, &types.ToolContext{ToolUseId: "tu_plugin_mcp"}, nil, nil, nil)
	if mcpErr != nil || mcpRes == nil || mcpRes.Error != nil {
		t.Fatalf("installed lookup-cve call failed after approval: res=%+v err=%v", mcpRes, mcpErr)
	}
	mcpOut, _ := mcpRes.Output.(string)
	c2MustContain(t, mcpOut, "CVE-2021-44228")

	// Direct second call without a fresh precheck: ticket was consumed.
	if _, cerr := tl.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_replay"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "no live interactive operator approval") {
		t.Fatalf("ticket replay = %v, want refusal", cerr)
	}

	// Idempotent second install: prompts again (every install asks the live
	// operator), verifies + reuses without changing the installed package.
	before := entry
	prompts.reset("y")
	out = pluginMustRun(t, app, ctx, "plugin_install", map[string]any{"id": "mcp-cve-kb"})
	c2MustContain(t, out, "plugin_install applied after live operator approval", "mcp-cve-kb v1.0.0",
		"already installed matching package", "verified and reused", "already enabled", "AUTHORIZED",
		"available tools: mcp__mcp-cve-kb__lookup-cve, mcp__mcp-cve-kb__search-cves")
	if ps := prompts.taken(); len(ps) != 1 {
		t.Fatalf("idempotent install prompts = %d, want 1", len(ps))
	}
	after, _ := app.pluginStore.Get("mcp-cve-kb")
	if !after.InstalledAt.Equal(before.InstalledAt) || after.ArchiveSHA256 != before.ArchiveSHA256 {
		t.Fatalf("idempotent install changed the installed package:\nbefore=%+v\nafter=%+v", before, after)
	}

	// Plugin audit log records the agent-initiated, operator-approved install
	// (no secret values anywhere).
	auditRaw, aerr := os.ReadFile(filepath.Join(home, "audit.log"))
	if aerr != nil {
		t.Fatalf("read audit log: %v", aerr)
	}
	audit := string(auditRaw)
	c2MustContain(t, audit, `"action":"agent_install"`, `"approvedBy":"live_interactive_operator_approval"`, `"via":"plugin_install"`, `"taskId":"`+task.ID+`"`)
}

// TestPluginInstallCalderaApprovesThenSecretGuidanceAndRealList is the real
// C2 E2E for the agent install path: approval card (id/version/kind/source/
// permissions/network/task/url, no secret) → setup semantics with network
// rewrite → missing CALDERA_API_KEY guidance → operator sets the secret via
// the hidden TUI prompt → real builtin c2-caldera adapter lists sessions.
func TestPluginInstallCalderaApprovesThenSecretGuidanceAndRealList(t *testing.T) {
	fake := newC2FakeCaldera("agent-caldera-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	// Force the stored-secret path (no process env key/URL).
	t.Setenv("CALDERA_API_KEY", "")
	t.Setenv("CALDERA_URL", "")
	t.Setenv("SLIVER_CONFIG", "")
	t.Setenv("SLIVER_BRIDGE_URL", "")
	t.Setenv("SLIVER_BRIDGE_TOKEN", "")

	app, task, _ := newC2E2EApp(t)
	ctx := context.Background()

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })
	prompts.reset("y")

	// Capture the approval card, then approve.
	raw, _ := json.Marshal(map[string]any{"id": "c2-caldera", "url": srv.URL})
	dec, derr := app.canUseTool(ctx, "plugin_install", raw)
	if derr != nil || dec == nil || dec.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("caldera precheck = %+v err=%v", dec, derr)
	}
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("caldera prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin: c2-caldera v1.0.0 (c2-adapter)", "source: bundled first-party", "bundle sha256:",
		"permissions: spawn=true; network=[127.0.0.1:8888] -> rewritten to "+u.Host,
		"secrets/env refs=env:CALDERA_API_KEY, env:CALDERA_URL",
		"task: "+pluginTaskRef(task)+" ("+task.ID+")", "url: "+srv.URL, "current state: not installed",
		"CALDERA_API_KEY=not set", "after approval: missing secrets are NOT prompted for or stored by this tool",
		"/plugin secret set <id> <VAR>", "guard:", "--yes/AutoApprove/bypassPermissions cannot bypass")
	if strings.Contains(ps[0], "agent-caldera-key") {
		t.Fatalf("approval card leaked the API key:\n%s", ps[0])
	}

	// Execute the approved request (ticket from precheck above).
	tl, _ := app.toolRegistry.Get("plugin_install")
	tres, cerr := tl.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_caldera_install"}, nil, nil, nil)
	if cerr != nil {
		t.Fatalf("caldera plugin_install call: %v", cerr)
	}
	out, _ := tres.Output.(string)
	c2MustContain(t, out, "plugin_install applied after live operator approval: c2-caldera v1.0.0",
		"installed now", "enabled now", "AUTHORIZED", "endpoint: "+u.Host,
		"MISSING REQUIRED SECRETS: CALDERA_API_KEY", "/plugin secret set c2-caldera CALDERA_API_KEY",
		"pwnterm plugin secret set c2-caldera CALDERA_API_KEY", "c2_list_sessions", "ToolSearch",
		"c2_task_execute and c2_task_stop still require live interactive per-call operator approval")
	if strings.Contains(out, "agent-caldera-key") {
		t.Fatalf("install result leaked the API key:\n%s", out)
	}

	// Setup semantics: installed, enabled, valid signature, network rewritten,
	// task authorized. The non-secret CALDERA_URL is stored; the API key is not.
	entry, gerr := app.pluginStore.Get("c2-caldera")
	if gerr != nil || !entry.Enabled || entry.SourceType != "bundled" || entry.SignatureStatus != plugin.SignatureVerified {
		t.Fatalf("c2-caldera entry = %+v err=%v", entry, gerr)
	}
	man, merr := app.pluginStore.InstalledManifest("c2-caldera")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != u.Host {
		t.Fatalf("permissions.network = %v, want [%s]", man.Permissions.Network, u.Host)
	}
	freshCalderaTask, _ := app.platform.Store().GetTask(ctx, task.ID)
	if err := app.pluginStore.PluginAuthorizedForTask("c2-caldera", freshCalderaTask); err != nil {
		t.Fatalf("c2-caldera not authorized for task: %v", err)
	}
	home := app.pluginStore.Layout().Home
	stored, rerr := plugin.ReadPluginEnv(home, "c2-caldera")
	if rerr != nil {
		t.Fatalf("ReadPluginEnv: %v", rerr)
	}
	if stored["CALDERA_URL"] != srv.URL {
		t.Fatalf("stored CALDERA_URL = %q, want %q", stored["CALDERA_URL"], srv.URL)
	}
	if _, ok := stored["CALDERA_API_KEY"]; ok {
		t.Fatal("agent plugin_install stored a CALDERA_API_KEY value (it must never provide secrets)")
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), "agent-caldera-key") {
			t.Fatalf("%s leaked the API key", p)
		}
	}

	// C2 visibility refresh: after task allow the c2 tools are in the allowed
	// surface (the loader still defers them until ToolSearch).
	if !hasToolName(app.activeSessionTools(), "c2_list_sessions") {
		t.Fatalf("c2_list_sessions not in activeSessionTools after install: %v", app.activeSessionTools())
	}

	// Operator sets the secret through the hidden TUI prompt (never the model).
	app.promptHook = func(label string, secret bool) (string, error) {
		if strings.Contains(label, "CALDERA_API_KEY") && secret {
			return "agent-caldera-key", nil
		}
		return "", nil
	}
	t.Cleanup(func() { app.promptHook = nil })
	secretOut, _, _ := app.handleSlash("/plugin secret set c2-caldera CALDERA_API_KEY")
	c2MustContain(t, secretOut, "stored CALDERA_API_KEY for c2-caldera", "value hidden")
	if strings.Contains(secretOut, "agent-caldera-key") {
		t.Fatalf("operator secret prompt echoed the key:\n%s", secretOut)
	}
	app.promptHook = nil

	// Real builtin c2-caldera adapter now lists sessions from the fake server.
	listOut := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, listOut, "c2-caldera v1.0.0", "cal-paw-1", "caldera-host.test")
	sawAgents := false
	fake.mu.Lock()
	for _, req := range fake.requests {
		if req == "GET /api/v2/agents" {
			sawAgents = true
		}
	}
	fake.mu.Unlock()
	if !sawAgents {
		t.Fatal("installed c2-caldera adapter never reached the fake /api/v2/agents endpoint")
	}

	// Idempotent re-install now shows the stored secret as set (hidden) in the
	// card and never the value; the package is reused, not replaced.
	prompts.reset("y")
	raw2, _ := json.Marshal(map[string]any{"id": "c2-caldera", "url": srv.URL})
	dec2, derr2 := app.canUseTool(ctx, "plugin_install", raw2)
	if derr2 != nil || dec2 == nil || dec2.Behavior != types.PermissionBehaviorAllow {
		t.Fatalf("second caldera precheck = %+v err=%v", dec2, derr2)
	}
	ps = prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("second caldera prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "CALDERA_API_KEY=set (stored, hidden)", "CALDERA_URL=set (stored, hidden)", "current state: installed")
	if strings.Contains(ps[0], "agent-caldera-key") {
		t.Fatalf("second approval card leaked the stored key:\n%s", ps[0])
	}
	tres2, cerr2 := tl.Call(ctx, raw2, &types.ToolContext{ToolUseId: "tu_caldera_reuse"}, nil, nil, nil)
	if cerr2 != nil {
		t.Fatalf("caldera re-install: %v", cerr2)
	}
	out2, _ := tres2.Output.(string)
	c2MustContain(t, out2, "already installed matching package", "verified and reused", "AUTHORIZED")
	if strings.Contains(out2, "MISSING REQUIRED SECRETS") {
		t.Fatalf("second install reported a missing secret that is set:\n%s", out2)
	}
	if strings.Contains(out2, "agent-caldera-key") {
		t.Fatalf("second install result leaked the stored key:\n%s", out2)
	}
}

// TestPluginInstallSliverSetupWithoutSecret covers the c2-sliver agent install
// with a valid operator .cfg + bridge URL: approval card shows config path and
// bridge URL (never contents), install/enable/task-allow, optional token not
// treated as a required missing secret, no secret value stored by the agent.
func TestPluginInstallSliverSetupWithoutSecret(t *testing.T) {
	cfg := agentSliverConfig(t)
	wantCfg := mustEvalSymlinks(t, cfg)
	t.Setenv("SLIVER_CONFIG", "")
	t.Setenv("SLIVER_BRIDGE_URL", "")
	t.Setenv("SLIVER_BRIDGE_TOKEN", "")

	app := newProxyCLIApp(t, nil)
	bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })
	prompts.reset("y")

	out := pluginMustRun(t, app, ctx, "plugin_install", map[string]any{
		"id": "c2-sliver", "config": cfg, "bridge_url": "https://bridge.example:9443",
	})
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("sliver install prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin: c2-sliver v1.0.0 (c2-adapter)", "config: "+wantCfg+" (validated Sliver operator .cfg JSON; contents are not shown or copied)",
		"bridge_url: https://bridge.example:9443", "network=[127.0.0.1:8080] -> rewritten to bridge.example:9443",
		"SLIVER_BRIDGE_TOKEN=not set", "SLIVER_CONFIG=not set", "SLIVER_BRIDGE_URL=not set")
	if strings.Contains(ps[0], "cfg-token-secret") || strings.Contains(ps[0], "PRIVATE KEY") {
		t.Fatalf("sliver approval card leaked the operator config contents:\n%s", ps[0])
	}
	c2MustContain(t, out, "plugin_install applied after live operator approval: c2-sliver v1.0.0",
		"endpoint: bridge.example:9443", "AUTHORIZED", "c2_list_sessions")
	if strings.Contains(out, "MISSING REQUIRED SECRETS") {
		t.Fatalf("sliver install falsely treated the optional token as a required missing secret:\n%s", out)
	}

	entry, gerr := app.pluginStore.Get("c2-sliver")
	if gerr != nil || !entry.Enabled {
		t.Fatalf("c2-sliver entry = %+v err=%v", entry, gerr)
	}
	man, merr := app.pluginStore.InstalledManifest("c2-sliver")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != "bridge.example:9443" {
		t.Fatalf("sliver permissions.network = %v", man.Permissions.Network)
	}
	home := app.pluginStore.Layout().Home
	stored, _ := plugin.ReadPluginEnv(home, "c2-sliver")
	if stored["SLIVER_CONFIG"] != wantCfg || stored["SLIVER_BRIDGE_URL"] != "https://bridge.example:9443" {
		t.Fatalf("sliver stored config env = %v", stored)
	}
	if _, ok := stored["SLIVER_BRIDGE_TOKEN"]; ok {
		t.Fatal("agent plugin_install stored a SLIVER_BRIDGE_TOKEN value")
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		if data, rerr := os.ReadFile(p); rerr == nil && (strings.Contains(string(data), "cfg-token-secret") || strings.Contains(string(data), "PRIVATE KEY")) {
			t.Fatalf("%s leaked the operator Sliver config contents", p)
		}
	}
}

// TestPluginInstallRejectsInvalidBeforePromptOrMutation covers bad ids, the
// test-only c2-mock, secret params, arbitrary bundles/dirs, bad URLs/config
// and bad tasks: all fail BEFORE any operator prompt and before any mutation.
func TestPluginInstallRejectsInvalidBeforePromptOrMutation(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	home := app.pluginStore.Layout().Home

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })
	prompts.reset("y")

	cases := []struct {
		name string
		args map[string]any
		want []string
	}{
		{"unknown id", map[string]any{"id": "no-such-plugin"}, []string{"only installs bundled first-party catalog plugins", "nothing was installed"}},
		{"test-only c2-mock", map[string]any{"id": "c2-mock"}, []string{"only installs bundled first-party catalog plugins", "nothing was installed"}},
		{"arbitrary bundle path", map[string]any{"id": "/tmp/evil.pwnterm-plugin"}, []string{"invalid plugin_install id", "nothing was installed"}},
		{"arbitrary bundle field", map[string]any{"id": "mcp-cve-kb", "bundle": "/tmp/evil.zip"}, []string{"unknown field", "NEVER pass secrets"}},
		{"secret api_key field", map[string]any{"id": "c2-caldera", "url": "https://caldera.example:8443", "api_key": "sk-secret-value"}, []string{"unknown field", "NEVER pass secrets"}},
		{"caldera missing url", map[string]any{"id": "c2-caldera"}, []string{"requires url"}},
		{"caldera url creds", map[string]any{"id": "c2-caldera", "url": "https://user:pw@caldera.example:8443"}, []string{"must not embed credentials"}},
		{"caldera url http remote", map[string]any{"id": "c2-caldera", "url": "http://caldera.example:8443"}, []string{"https is required"}},
		{"caldera config field", map[string]any{"id": "c2-caldera", "url": "https://caldera.example:8443", "config": "/tmp/op.cfg"}, []string{"url only"}},
		{"add with url", map[string]any{"id": "mcp-cve-kb", "url": "https://example.test:8443"}, []string{"takes no url/config/bridge_url"}},
		{"sliver missing config", map[string]any{"id": "c2-sliver", "bridge_url": "https://bridge.example:9443"}, []string{"requires config"}},
		{"sliver missing bridge", map[string]any{"id": "c2-sliver", "config": agentSliverConfig(t)}, []string{"requires bridge_url"}},
		{"bad task", map[string]any{"id": "mcp-cve-kb", "task": "PWN-999999"}, []string{"not usable", "not found", "nothing was installed"}},
		{"bad task with caldera", map[string]any{"id": "c2-caldera", "url": "https://caldera.example:8443", "task": "tsk_missing"}, []string{"not usable"}},
	}
	for _, tc := range cases {
		msg := pluginMustDeny(t, app, ctx, "plugin_install", tc.args)
		for _, w := range tc.want {
			if !strings.Contains(msg, w) {
				t.Errorf("%s: denial %q missing %q", tc.name, msg, w)
			}
		}
		if strings.Contains(msg, "sk-secret-value") || strings.Contains(msg, "user:pw") {
			t.Errorf("%s: denial leaked a credential: %q", tc.name, msg)
		}
		if tc.name == "test-only c2-mock" {
			for _, forbidden := range []string{"c2-mock", "test-only", "--test-only"} {
				if strings.Contains(strings.ToLower(msg), forbidden) {
					t.Errorf("c2-mock plugin_install denial leaks %q: %q", forbidden, msg)
				}
			}
		}
	}
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("invalid plugin_install inputs prompted the operator %d time(s): %v", len(ps), ps)
	}
	if pluginLockExists(t, home) {
		t.Fatal("invalid plugin_install inputs wrote plugin-lock.json")
	}
	if _, serr := os.Stat(filepath.Join(home, "plugin-keys")); !os.IsNotExist(serr) {
		t.Fatal("invalid plugin_install inputs created an operator signing key")
	}
	if _, gerr := app.pluginStore.Get("c2-caldera"); !errors.Is(gerr, plugin.ErrNotInstalled) {
		t.Fatalf("invalid input installed c2-caldera: %v", gerr)
	}
	// No task allowlist mutation either.
	freshTask, _ := app.platform.Store().GetTask(ctx, task.ID)
	if len(freshTask.AllowedPlugins) != 0 {
		t.Fatalf("invalid plugin_install changed task.allowedPlugins: %v", freshTask.AllowedPlugins)
	}
}

// TestPluginInstallExplicitTask covers the optional task parameter: the
// operator approval card names task B (not the active A), the plugin is
// authorized for B only, and search under active A reports it as not authorized.
func TestPluginInstallExplicitTask(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	taskA := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()
	taskB, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "explicit target task B", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}
	taskB, _ = app.platform.Store().GetTask(ctx, taskB.ID)

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })
	prompts.reset("y")

	out := pluginMustRun(t, app, ctx, "plugin_install", map[string]any{"id": "playbook-authz-review", "task": taskB.IssueKey})
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("explicit-task install prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "task: "+taskB.IssueKey+" ("+taskB.ID+")", "plugin: playbook-authz-review v1.0.0 (playbook)")
	c2MustContain(t, out, "task: "+taskB.IssueKey+" ("+taskB.ID+") — AUTHORIZED", "skill `plugin:playbook-authz-review`")
	freshB, _ := app.platform.Store().GetTask(ctx, taskB.ID)
	if err := app.pluginStore.PluginAuthorizedForTask("playbook-authz-review", freshB); err != nil {
		t.Fatalf("plugin not authorized for explicit task B: %v", err)
	}
	// The active task A must NOT have been granted.
	freshA, _ := app.platform.Store().GetTask(ctx, taskA.ID)
	for _, id := range freshA.AllowedPlugins {
		if id == "playbook-authz-review" {
			t.Fatalf("explicit-task install leaked a grant to active task %s", taskA.ID)
		}
	}
	searchOut := pluginMustRun(t, app, ctx, "plugin_search", map[string]any{"query": "playbook"})
	c2MustContain(t, searchOut, "task authorization: not authorized")
	// The delegated/run task view for B reports authorized.
	runCtxB := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{TaskID: taskB.ID})
	searchB := pluginMustRun(t, app, runCtxB, "plugin_search", map[string]any{"query": "playbook"})
	c2MustContain(t, searchB, "task authorization: authorized for task "+taskB.IssueKey)
}
