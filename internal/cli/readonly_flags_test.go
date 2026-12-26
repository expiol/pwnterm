package cli

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	browserpkg "github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	rtpkg "github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func buildFullTestSurfaceRegistry(t *testing.T) (*platform.Service, platform.Task, *tools.Registry, tools.HostTools) {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open platform store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "ReadOnly Isolation Test",
		Goal:  "Inspect workspace only",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	cat, err := catalog.NewManager()
	if err != nil {
		t.Fatalf("catalog manager: %v", err)
	}
	mcpSrc := testMCPSource{tools: []mcp.SerializedTool{
		{Name: "mcp__audit__read_state", Description: "read state", ReadOnlyHint: true},
		{Name: "mcp__audit__mutate_state", Description: "mutate state", ReadOnlyHint: false},
	}}
	host := tools.HostTools{
		TaskManager:       tasks.NewManager(types.NewAppStateStore()),
		BackgroundContext: context.Background(),
		Catalog:           cat,
		Platform:          svc,
		SessionID:         "sess_ro_test",
		TaskID:            task.ID,
		ActiveTaskID:      func() string { return task.ID },
		SessionManager:    rtpkg.NewSessionManager(nil),
		Browser:           browserpkg.NewManager(browserpkg.Config{Headless: true}),
		C2:                c2broker.New(c2broker.Options{}),
		C2Visible:         true,
		MCPTools: func() []types.Tool {
			return tools.NewMCPTools(mcpSrc)
		},
	}
	reg := tools.NewToolRegistry()
	tools.RegisterHostTools(reg, host)
	for _, mt := range tools.NewMCPTools(mcpSrc) {
		reg.Register(mt)
	}
	return svc, task, reg, host
}

func toolNameSet(list []types.Tool) map[string]bool {
	set := make(map[string]bool, len(list))
	for _, tl := range list {
		if tl != nil {
			set[tl.Name()] = true
		}
	}
	return set
}

func TestFilterReadOnlyAndDisallowedPhysicalSurface(t *testing.T) {
	_, _, reg, _ := buildFullTestSurfaceRegistry(t)
	all := append(reg.List(), tools.NewToolLoader(nil, reg.List).SearchTool())

	ro := tools.FilterReadOnlyAndDisallowed(all, true, nil)
	got := toolNameSet(ro)

	mustKeep := []string{
		"Read", "Glob", "Grep", "ToolSearch",
		"list_findings", "list_assets", "list_untested_assets", "list_identities",
		"list_hypotheses", "traffic_search", "read_artifact_slice",
		"search_worker_traces", "attack_paths",
		"mcp__audit__read_state",
	}
	for _, name := range mustKeep {
		if !got[name] {
			t.Errorf("--readonly dropped safe read-only tool %q", name)
		}
	}

	mustExclude := []string{
		"Bash", "Write", "Edit", "MultiEdit", "WebFetch", "browser", "browser_agent",
		"Agent", "http_request", "traffic_replay_matrix", "run_oracle",
		"session_open", "session_send", "session_exec", "session_close",
		"report_finding", "insert_assets", "record_fact", "propose_hypothesis",
		"update_hypothesis", "record_evidence", "sync_recon", "plugin_install",
		"tool_catalog", "configure_engagement", "configure_runtime",
		"mcp__audit__mutate_state",
	}
	for _, name := range mustExclude {
		if got[name] {
			t.Errorf("--readonly leaked forbidden tool %q", name)
		}
	}
	for name := range got {
		if strings.HasPrefix(strings.ToLower(name), "c2_") {
			t.Errorf("--readonly leaked C2 tool %q", name)
		}
	}

	// Case-insensitive + comma-separated --disallow-tools filtering.
	disallowed := tools.FilterReadOnlyAndDisallowed(all, false, []string{" bAsH , WRITE ", "http_REQUEST", "C2_SESSIONS_LIST"})
	dset := toolNameSet(disallowed)
	for _, blocked := range []string{"Bash", "Write", "http_request", "c2_sessions_list"} {
		if dset[blocked] {
			t.Errorf("--disallow-tools failed to remove %q", blocked)
		}
	}
	if !dset["Read"] || !dset["Edit"] {
		t.Errorf("--disallow-tools unexpectedly removed non-disallowed tools: Read=%v Edit=%v", dset["Read"], dset["Edit"])
	}
}

func TestAppSessionAndSubAgentToolsHonorReadOnlyAndDisallowTools(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	svc, task, reg, _ := buildFullTestSurfaceRegistry(t)

	app := newPermissionTestApp(true)
	app.settings = settings.Default()
	app.platform = svc
	app.task = &task
	app.toolRegistry = reg
	app.config.ReadOnly = true
	app.config.DisallowedTools = []string{"gReP", "ToolSearch"}
	app.toolLoader = tools.NewToolLoader(nil, app.activeSessionTools)

	activeSet := toolNameSet(app.activeSessionTools())
	visibleSet := toolNameSet(app.visibleSessionTools())
	subSet := toolNameSet(tools.SubAgentTools(app.hostTools()))

	for label, set := range map[string]map[string]bool{
		"activeSessionTools":  activeSet,
		"visibleSessionTools": visibleSet,
		"SubAgentTools":       subSet,
	} {
		for _, forbidden := range []string{
			"Bash", "Write", "Edit", "MultiEdit", "WebFetch", "browser", "Agent",
			"http_request", "traffic_replay_matrix", "tool_catalog",
			"configure_engagement", "configure_runtime", "report_finding",
			"propose_hypothesis", "update_hypothesis", "Grep",
		} {
			if set[forbidden] {
				t.Errorf("%s exposed forbidden/disallowed tool %q", label, forbidden)
			}
		}
		for name := range set {
			if strings.HasPrefix(strings.ToLower(name), "c2_") {
				t.Errorf("%s exposed C2 tool %q under --readonly", label, name)
			}
		}
		if !set["Read"] {
			t.Errorf("%s missing expected safe tool Read", label)
		}
	}
	if visibleSet["ToolSearch"] {
		t.Errorf("visibleSessionTools exposed ToolSearch despite --disallow-tools ToolSearch")
	}
}

func TestCanUseToolReadOnlyAndDisallowFailClosedBeforeYesAndBypass(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	svc, task, reg, _ := buildFullTestSurfaceRegistry(t)

	app := newPermissionTestApp(true)
	app.settings = settings.Default()
	app.platform = svc
	app.task = &task
	app.toolRegistry = reg
	// Enable EVERY auto-approval fast path at once: --yes, bypassPermissions,
	// and explicit session allow rules.
	app.config.AutoApprove = true
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	app.permissionManager.AddAllowRule(types.SourceSession, "Bash")
	app.permissionManager.AddAllowRule(types.SourceSession, "Write")
	app.permissionManager.AddAllowRule(types.SourceSession, "Read")
	app.config.ReadOnly = true
	app.config.DisallowedTools = []string{"gLoB"}

	deniedInReadOnly := []struct {
		name  string
		input any
	}{
		{"Bash", map[string]any{"command": "ls -la"}},
		{"Write", map[string]any{"file_path": "a.txt", "content": "x"}},
		{"Edit", map[string]any{"file_path": "a.txt", "old_string": "a", "new_string": "b"}},
		{"MultiEdit", map[string]any{"file_path": "a.txt"}},
		{"WebFetch", map[string]any{"url": "https://example.com"}},
		// Per-input read-only actions on excluded tools must STILL fail closed!
		{"browser", map[string]any{"action": "snapshot"}},
		{"browser_agent", map[string]any{"prompt": "inspect"}},
		{"Agent", map[string]any{"description": "sub", "prompt": "inspect"}},
		{"http_request", map[string]any{"url": "http://127.0.0.1/"}},
		{"traffic_replay_matrix", map[string]any{"url": "http://127.0.0.1/", "roles": []string{"unauth"}}},
		{"run_oracle", map[string]any{"url": "http://127.0.0.1/"}},
		{"session_open", map[string]any{"command": "sh"}},
		{"session_send", map[string]any{"session_id": "s1", "input": "id"}},
		{"session_exec", map[string]any{"session_id": "s1", "input": "id"}},
		{"session_close", map[string]any{"session_id": "s1"}},
		{"report_finding", map[string]any{"title": "bug"}},
		{"insert_assets", map[string]any{}},
		{"record_fact", map[string]any{}},
		{"propose_hypothesis", map[string]any{"title": "h1"}},
		{"update_hypothesis", map[string]any{"hypothesis_id": "h1", "status": "falsified"}},
		{"record_evidence", map[string]any{}},
		{"sync_recon", map[string]any{}},
		{"plugin_install", map[string]any{"plugin_id": "p1"}},
		{"tool_catalog", map[string]any{"action": "list"}},
		{"configure_engagement", map[string]any{"action": "list"}},
		{"configure_runtime", map[string]any{"action": "status"}},
		{"c2_sessions_list", map[string]any{}},
		{"c2_task_execute", map[string]any{}},
		{"mcp__audit__mutate_state", map[string]any{}},
		{"unknown_unregistered_tool", map[string]any{}},
		// Disallowed even though Glob is normally read-only!
		{"Glob", map[string]any{"pattern": "*.go"}},
	}
	for _, tc := range deniedInReadOnly {
		dec, err := app.canUseTool(context.Background(), tc.name, rawJSON(t, tc.input))
		if err != nil {
			t.Fatalf("canUseTool(%s) unexpected error: %v", tc.name, err)
		}
		if dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
			t.Errorf("canUseTool(%s) under --readonly --yes bypassPermissions = %+v, want deny", tc.name, dec)
		}
	}

	allowedInReadOnly := []struct {
		name  string
		input any
	}{
		{"Read", map[string]any{"file_path": "README.md"}},
		{"Grep", map[string]any{"pattern": "func"}},
		{"ToolSearch", map[string]any{"query": "traffic"}},
		{"list_findings", map[string]any{}},
		{"list_assets", map[string]any{}},
		{"list_untested_assets", map[string]any{}},
		{"list_identities", map[string]any{}},
		{"list_hypotheses", map[string]any{}},
		{"traffic_search", map[string]any{}},
		{"read_artifact_slice", map[string]any{"artifact_id": "art_1"}},
		{"search_worker_traces", map[string]any{}},
		{"attack_paths", map[string]any{}},
		{"mcp__audit__read_state", map[string]any{}},
	}
	for _, tc := range allowedInReadOnly {
		dec, err := app.canUseTool(context.Background(), tc.name, rawJSON(t, tc.input))
		if err != nil {
			t.Fatalf("canUseTool(%s) unexpected error: %v", tc.name, err)
		}
		if dec == nil || dec.Behavior != types.PermissionBehaviorAllow {
			t.Errorf("canUseTool(%s) under --readonly = %+v, want allow", tc.name, dec)
		}
	}

	// Verify fail-closed even when permissionManager is nil!
	bare := &App{config: &Config{ReadOnly: true, AutoApprove: true, DisallowedTools: []string{"Read"}}}
	if dec, err := bare.canUseTool(context.Background(), "Bash", rawJSON(t, map[string]string{"command": "id"})); err != nil || dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("nil permissionManager --readonly Bash = (%+v, %v), want deny", dec, err)
	}
	if dec, err := bare.canUseTool(context.Background(), "read", rawJSON(t, map[string]string{"file_path": "a"})); err != nil || dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("nil permissionManager --disallow-tools Read (case-insensitive) = (%+v, %v), want deny", dec, err)
	}
}
