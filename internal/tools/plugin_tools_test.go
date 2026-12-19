package tools

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/types"
)

type fakePluginAgent struct {
	searchReq  plugin.AgentSearchRequest
	searchRes  plugin.AgentSearchResult
	searchErr  error
	installReq plugin.AgentInstallRequest
	installRes plugin.AgentInstallResult
	installErr error
	calls      int
}

func (f *fakePluginAgent) SearchPlugins(_ context.Context, req plugin.AgentSearchRequest) (plugin.AgentSearchResult, error) {
	f.calls++
	f.searchReq = req
	return f.searchRes, f.searchErr
}

func (f *fakePluginAgent) InstallPlugin(_ context.Context, req plugin.AgentInstallRequest) (plugin.AgentInstallResult, error) {
	f.calls++
	f.installReq = req
	return f.installRes, f.installErr
}

func toolNames(list []types.Tool) []string {
	out := make([]string, 0, len(list))
	for _, tl := range list {
		out = append(out, tl.Name())
	}
	return out
}

func callPluginTool(t *testing.T, tl types.Tool, args any) (string, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, cerr := tl.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu_plugin"}, nil, nil, nil)
	if cerr != nil {
		return "", cerr
	}
	out, _ := res.Output.(string)
	return out, nil
}

func TestRegisterHostToolsRegistersPluginTools(t *testing.T) {
	provider := &fakePluginAgent{
		searchRes: plugin.AgentSearchResult{Query: "cve", Total: 1, Count: 1, MaxResults: 10, Plugins: []plugin.AgentPluginInfo{{
			ID: "mcp-cve-kb", Kind: plugin.KindStdioMCP, Name: "CVE Knowledge Base", Version: "1.0.0",
			Source: "bundled first-party (embedded in this pwnterm binary)", Bundled: true, Action: "add",
			TaskAuthorization: "unavailable: no task bound", CanInstall: true,
			InstallHint: `PROPOSE with plugin_install {"id":"mcp-cve-kb","task":"<task-ref>"}`,
		}}},
		installRes: plugin.AgentInstallResult{
			ID: "mcp-cve-kb", Version: "1.0.0", Kind: plugin.KindStdioMCP,
			InstalledNow: true, EnabledNow: true, TaskGranted: true, TaskID: "tsk_1", TaskIssueKey: "PWN-1",
			ToolNames: []string{"mcp__mcp-cve-kb__lookup-cve"},
		},
	}
	reg := NewToolRegistry()
	RegisterHostTools(reg, HostTools{PluginAgent: provider})

	search, ok := reg.Get(plugin.AgentSearchToolName)
	if !ok || search == nil {
		t.Fatal("plugin_search not registered via RegisterHostTools")
	}
	install, ok := reg.Get(plugin.AgentInstallToolName)
	if !ok || install == nil {
		t.Fatal("plugin_install not registered via RegisterHostTools")
	}
	if !search.IsReadOnly(nil) || !search.IsConcurrencySafe(nil) {
		t.Fatal("plugin_search must be read-only + concurrency-safe")
	}
	if install.IsReadOnly(nil) || install.IsConcurrencySafe(nil) {
		t.Fatal("plugin_install must NOT be marked read-only or concurrency-safe")
	}

	schema := search.InputSchema()
	if schema.Type != "object" {
		t.Fatalf("plugin_search schema type = %q", schema.Type)
	}
	for _, prop := range []string{"query", "max_results", "include_installed"} {
		if _, ok := schema.Properties[prop]; !ok {
			t.Errorf("plugin_search schema missing property %s", prop)
		}
	}
	installSchema := install.InputSchema()
	for _, prop := range []string{"id", "task", "url", "config", "bridge_url"} {
		if _, ok := installSchema.Properties[prop]; !ok {
			t.Errorf("plugin_install schema missing property %s", prop)
		}
	}
	if len(installSchema.Required) != 1 || installSchema.Required[0] != "id" {
		t.Errorf("plugin_install required = %v, want [id]", installSchema.Required)
	}
	for _, forbidden := range []string{"api_key", "apiKey", "token", "secret", "bundle", "path"} {
		if _, ok := installSchema.Properties[forbidden]; ok {
			t.Errorf("plugin_install schema exposes secret/arbitrary-bundle field %q", forbidden)
		}
	}

	// Search delegates to the provider.
	out, err := callPluginTool(t, search, map[string]any{"query": "cve", "max_results": 3, "include_installed": false})
	if err != nil {
		t.Fatalf("plugin_search call: %v", err)
	}
	if provider.searchReq.Query != "cve" || provider.searchReq.MaxResults != 3 || provider.searchReq.IncludeInstalled == nil || *provider.searchReq.IncludeInstalled {
		t.Fatalf("provider received search request %+v", provider.searchReq)
	}
	for _, want := range []string{"plugin_search:", "mcp-cve-kb", "no task bound", "plugin_install"} {
		if !strings.Contains(out, want) {
			t.Errorf("plugin_search output missing %q:\n%s", want, out)
		}
	}

	// Install delegates the strictly decoded request; the provider is the
	// only path and (in production) requires the CLI approval ticket.
	out, err = callPluginTool(t, install, map[string]any{"id": "mcp-cve-kb", "task": "PWN-1"})
	if err != nil {
		t.Fatalf("plugin_install call: %v", err)
	}
	if provider.installReq.ID != "mcp-cve-kb" || provider.installReq.Task != "PWN-1" {
		t.Fatalf("provider received install request %+v", provider.installReq)
	}
	for _, want := range []string{"plugin_install applied after live operator approval", "mcp-cve-kb", "ToolSearch"} {
		if !strings.Contains(out, want) {
			t.Errorf("plugin_install output missing %q:\n%s", want, out)
		}
	}

	// Unknown fields (secret parameters, bundle paths) are rejected before the
	// provider is ever called.
	before := provider.calls
	if _, err := callPluginTool(t, install, map[string]any{"id": "mcp-cve-kb", "api_key": "sk-x"}); err == nil || !strings.Contains(err.Error(), "NEVER pass secrets") {
		t.Fatalf("secret field error = %v", err)
	}
	if _, err := callPluginTool(t, install, map[string]any{"id": "mcp-cve-kb", "bundle": "/tmp/evil.zip"}); err == nil {
		t.Fatal("bundle field accepted by plugin_install")
	}
	if provider.calls != before {
		t.Fatalf("provider was called %d time(s) for rejected inputs", provider.calls-before)
	}

	// Provider errors surface as tool errors.
	provider.installErr = errors.New("no live interactive operator approval")
	if _, err := callPluginTool(t, install, map[string]any{"id": "mcp-cve-kb"}); err == nil || !strings.Contains(err.Error(), "live interactive operator approval") {
		t.Fatalf("provider error = %v", err)
	}
}

func TestPluginToolsUnavailableWithoutProvider(t *testing.T) {
	reg := NewToolRegistry()
	RegisterHostTools(reg, HostTools{})
	search, _ := reg.Get(plugin.AgentSearchToolName)
	install, _ := reg.Get(plugin.AgentInstallToolName)
	if search == nil || install == nil {
		t.Fatal("plugin tools not registered when HostTools.PluginAgent is nil (surface must stay stable)")
	}
	if _, err := callPluginTool(t, search, map[string]any{"query": "cve"}); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("nil-provider search error = %v", err)
	}
	if _, err := callPluginTool(t, install, map[string]any{"id": "mcp-cve-kb"}); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("nil-provider install error = %v", err)
	}
}

// TestSubAgentToolsPluginSearchOnly proves the agent allowlist exposes only
// the read-only plugin_search to subagents/workers: plugin_install is hidden
// even when the host provider is present.
func TestSubAgentToolsPluginSearchOnly(t *testing.T) {
	provider := &fakePluginAgent{}
	sub := SubAgentTools(HostTools{PluginAgent: provider})
	if _, ok := findTool(sub, plugin.AgentSearchToolName); !ok {
		t.Fatalf("SubAgentTools missing %s: %v", plugin.AgentSearchToolName, toolNames(sub))
	}
	if _, ok := findTool(sub, plugin.AgentInstallToolName); ok {
		t.Fatalf("SubAgentTools exposed %s (operator-only install must stay hidden): %v", plugin.AgentInstallToolName, toolNames(sub))
	}
	// The session workflow filter must not drop plugin_search for the
	// capabilities where subagents commonly hit capability gaps.
	for _, wf := range []string{"attack", "recon", "audit", "analysis", "report"} {
		for _, hasTask := range []bool{false, true} {
			filtered := FilterToolsForSessionWithC2(sub, wf, hasTask, false)
			if _, ok := findTool(filtered, plugin.AgentSearchToolName); !ok {
				t.Errorf("workflow %s hasTask=%v dropped plugin_search from the subagent surface", wf, hasTask)
			}
			if _, ok := findTool(filtered, plugin.AgentInstallToolName); ok {
				t.Errorf("workflow %s hasTask=%v exposed plugin_install to a subagent", wf, hasTask)
			}
		}
	}
}

func findTool(list []types.Tool, name string) (types.Tool, bool) {
	for _, tl := range list {
		if tl.Name() == name {
			return tl, true
		}
	}
	return nil, false
}

// TestPluginToolsInMainSessionFiltersAndResidentSet proves both tools are
// mounted for the main agent in every workflow (including before a task is
// bound): plugin_search is always-resident, while plugin_install is a
// deferred (ToolSearch-loadable) tool so the compact prompt footprint stays
// small; loading it via ToolSearch makes it visible/callable.
func TestPluginToolsInMainSessionFiltersAndResidentSet(t *testing.T) {
	provider := &fakePluginAgent{}
	reg := NewToolRegistry()
	RegisterHostTools(reg, HostTools{PluginAgent: provider})
	all := reg.List()
	for _, wf := range []string{"", "attack", "recon", "audit", "analysis", "report"} {
		for _, hasTask := range []bool{false, true} {
			filtered := FilterToolsForSessionWithC2(all, wf, hasTask, false)
			for _, name := range []string{plugin.AgentSearchToolName, plugin.AgentInstallToolName} {
				if _, ok := findTool(filtered, name); !ok {
					t.Errorf("main session workflow %q hasTask=%v dropped %s", wf, hasTask, name)
				}
			}
		}
	}

	resident := ResidentToolNames()
	if !resident[plugin.AgentSearchToolName] {
		t.Errorf("ResidentToolNames missing %s", plugin.AgentSearchToolName)
	}
	if resident[plugin.AgentInstallToolName] {
		t.Errorf("plugin_install must stay deferred (ToolSearch-loadable) to keep the resident prompt footprint small")
	}
	recon := ResidentToolNamesForWorkflow("recon")
	if !recon[plugin.AgentSearchToolName] {
		t.Errorf("recon resident set missing %s", plugin.AgentSearchToolName)
	}
	if recon[plugin.AgentInstallToolName] {
		t.Errorf("recon resident set must keep plugin_install deferred")
	}

	loader := NewToolLoader(nil, func() []types.Tool { return all })
	visible := toolNames(loader.Visible())
	if !containsString(visible, plugin.AgentSearchToolName) {
		t.Errorf("plugin_search is not resident (requires ToolSearch): %v", visible)
	}
	if containsString(visible, plugin.AgentInstallToolName) {
		t.Errorf("plugin_install leaked into the resident visible set: %v", visible)
	}
	loaded, _ := loader.SearchAndLoad("plugin_install", 8)
	sawInstall := false
	for _, r := range loaded {
		if r.Name == plugin.AgentInstallToolName {
			sawInstall = true
		}
	}
	if !sawInstall {
		t.Errorf("ToolSearch did not make plugin_install loadable: %+v", loaded)
	}
	if !containsString(toolNames(loader.Visible()), plugin.AgentInstallToolName) {
		t.Errorf("plugin_install not visible after ToolSearch load: %v", toolNames(loader.Visible()))
	}
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
