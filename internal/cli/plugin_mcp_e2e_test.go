package cli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/types"
)

// installMCPCveKBExampleForTest installs the signed examples/plugins/mcp-cve-kb
// package through the real plugin.Store (operator key = fresh ephemeral Ed25519
// test key), enables it and grants it to the task via the real operator grant
// helper. The test binary doubles as pwnterm for `__plugin-adapter mcp-cve-kb`
// via TestMain + mcpbuiltin.HandleProcess.
func installMCPCveKBExampleForTest(t *testing.T, app *App, task platform.Task) {
	t.Helper()
	dir := filepath.Join("..", "..", "examples", "plugins", "mcp-cve-kb")
	manifestBytes, err := os.ReadFile(filepath.Join(dir, plugin.ManifestFileName))
	if err != nil {
		t.Fatalf("read example manifest: %v", err)
	}
	pub, priv, err := plugin.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatalf("ComputeDirSHA256: %v", err)
	}
	if _, err := app.PluginStore().Install(context.Background(), plugin.InstallOptions{
		Source: dir, SHA256: digest,
		Signature:   plugin.SignManifestEd25519(priv, manifestBytes),
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(pub)},
	}); err != nil {
		t.Fatalf("install mcp-cve-kb example: %v", err)
	}
	if _, err := app.PluginStore().SetEnabled("mcp-cve-kb", true); err != nil {
		t.Fatalf("enable mcp-cve-kb: %v", err)
	}
	if _, err := plugin.GrantPluginForTask(context.Background(), app.platform.Store(), app.PluginStore(), "mcp-cve-kb", task.IssueKey); err != nil {
		t.Fatalf("grant mcp-cve-kb: %v", err)
	}
}

func pluginMCPNames(tools []types.Tool) []string {
	out := make([]string, 0, len(tools))
	for _, tool := range tools {
		if strings.HasPrefix(tool.Name(), "mcp__mcp-cve-kb__") {
			out = append(out, tool.Name())
		}
	}
	return out
}

func findAppTool(t *testing.T, tools []types.Tool, name string) types.Tool {
	t.Helper()
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
	}
	t.Fatalf("tool %q not found in surface %v", name, append([]string(nil), pluginMCPNames(tools)...))
	return nil
}

func hasToolName(tools []types.Tool, name string) bool {
	for _, tool := range tools {
		if tool.Name() == name {
			return true
		}
	}
	return false
}

// TestPluginMCPEndToEndSurfaceAuthAndReferenceAdapter drives the real App with
// the real signed mcp-cve-kb example: install → enable → task grant → dynamic
// tool exposure → ToolSearch → canUseTool → call → undeclared write hidden →
// untrusted fencing/taint → unauthorized task blocked → task switch kills the
// adapter → disable/revoke hide + kill → re-grant restores.
func TestPluginMCPEndToEndSurfaceAuthAndReferenceAdapter(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	task := bindProxyTestTask(t, app, "", nil)

	// Default footprint: nothing installed → no plugin tools at all.
	if got := app.PluginMCPTools(); len(got) != 0 {
		t.Fatalf("plugin MCP tools exposed before install: %d", len(got))
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 0 {
		t.Fatalf("activeSessionTools exposed plugin MCP tools before install: %v", got)
	}

	installMCPCveKBExampleForTest(t, app, task)

	// Dynamic exposure for the active task: only the manifest-declared
	// read-only tools; the adapter's undeclared write_note is hidden.
	active := app.activeSessionTools()
	if got := strings.Join(pluginMCPNames(active), ","); got != "mcp__mcp-cve-kb__lookup-cve,mcp__mcp-cve-kb__search-cves" {
		t.Fatalf("activeSessionTools plugin tools = %s", got)
	}
	if hasToolName(active, "mcp__mcp-cve-kb__write_note") {
		t.Fatal("undeclared write_note tool exposed in activeSessionTools")
	}
	// Default ToolLoader keeps MCP tools deferred (same as ordinary MCP):
	// visible only after ToolSearch loads them.
	if got := pluginMCPNames(app.visibleSessionTools()); len(got) != 0 {
		t.Fatalf("plugin MCP tools should be deferred until ToolSearch: %v", got)
	}
	results, _ := app.toolLoader.SearchAndLoad("lookup cve", 8)
	found := false
	for _, r := range results {
		if r.Name == "mcp__mcp-cve-kb__lookup-cve" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ToolSearch did not find the plugin MCP tool: %+v", results)
	}
	if got := pluginMCPNames(app.visibleSessionTools()); len(got) == 0 {
		t.Fatalf("ToolSearch-loaded plugin tool missing from visibleSessionTools")
	}
	active = app.activeSessionTools()
	lookup := findAppTool(t, active, "mcp__mcp-cve-kb__lookup-cve")

	// Tool descriptions are marked untrusted and sanitized (the reference
	// adapter deliberately injects an ANSI escape + instruction-like text).
	desc, err := lookup.Description(ctx, nil, types.ToolOptions{})
	if err != nil {
		t.Fatalf("description: %v", err)
	}
	if !strings.HasPrefix(desc, "UNTRUSTED plugin MCP tool") {
		t.Fatalf("description not marked untrusted: %q", desc)
	}
	if strings.ContainsAny(desc, "\x1b\x00") {
		t.Fatalf("description kept control chars: %q", desc)
	}

	// canUseTool: declared read-only tool allowed; undeclared write tool denied
	// by the plugin precheck before any allow path.
	mustAllow(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"})
	if msg := decisionDenied(t, app, "mcp__mcp-cve-kb__write_note", map[string]any{"note": "x"}); !strings.Contains(msg, "not declared") {
		t.Fatalf("write_note canUseTool denial = %q, want not-declared", msg)
	}
	// The plugin MCP read-only policy hook treats declared tools as read-only
	// (so the default permission policy does not ask for an authorized read tool)
	// without hiding the authorization precheck.
	if !app.pluginMCPToolIsReadOnly("mcp__mcp-cve-kb__lookup-cve") {
		t.Fatal("pluginMCPToolIsReadOnly(lookup-cve) = false")
	}
	if app.pluginMCPToolIsReadOnly("mcp__mcp-cve-kb__write_note") {
		t.Fatal("pluginMCPToolIsReadOnly(write_note) = true; undeclared tool must not be treated as read-only")
	}

	// Invoke the authorized read-only tool through the real agent tool object.
	args, _ := json.Marshal(map[string]any{"cve": "CVE-2021-44228"})
	toolCtx := &types.ToolContext{ToolUseId: "tu_plugin_mcp"}
	res, err := lookup.Call(ctx, args, toolCtx, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("lookup-cve call: res=%+v err=%v", res, err)
	}
	out, _ := res.Output.(string)
	if !strings.Contains(out, "Log4Shell") || !strings.Contains(out, "CVE-2021-44228") {
		t.Fatalf("lookup-cve output missing fixture data: %q", out)
	}
	if !strings.Contains(out, "<untrusted_target_data") || !strings.Contains(out, `source="plugin-mcp:mcp-cve-kb:lookup-cve"`) {
		t.Fatalf("lookup-cve output not wrapped as untrusted data: %q", out)
	}
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("lookup-cve output kept ANSI control: %q", out)
	}
	// The fence drives the host taint observer exactly like target data.
	app.observeToolOutputForTaint(ctx, "mcp__mcp-cve-kb__lookup-cve", out)
	if tainted, _, _ := app.isSessionTainted(); !tainted {
		t.Fatal("plugin MCP untrusted output did not taint the session")
	}

	// A second, explicit call still works (same cached session).
	res, err = lookup.Call(ctx, []byte(`{"cve":"CVE-2023-34362"}`), toolCtx, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("second lookup-cve call: res=%+v err=%v", res, err)
	}
	if body, _ := res.Output.(string); !strings.Contains(body, "MOVEit") {
		t.Fatalf("second lookup-cve output = %q", body)
	}

	// Unauthorized task: not visible, not callable, and the previous task's
	// adapter process is killed on task switch.
	other, err := app.platform.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "unauthorized plugin MCP task", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask other: %v", err)
	}
	if err := app.bindTask(other.ID); err != nil {
		t.Fatalf("bindTask(other): %v", err)
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 0 {
		t.Fatalf("unauthorized task sees plugin MCP tools: %v", got)
	}
	if msg := decisionDenied(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"}); !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") {
		t.Fatalf("unauthorized task canUseTool denial = %q, want not-authorized", msg)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__mcp-cve-kb__lookup-cve", []byte(`{"cve":"CVE-2021-44228"}`)); !errors.Is(err, plugin.ErrNotAuthorized) {
		t.Fatalf("unauthorized task CallPluginMCPTool err = %v, want ErrNotAuthorized", err)
	}
	if sessions := app.pluginMCP.manager.ActiveSessions(); len(sessions) != 0 {
		t.Fatalf("adapter survived task switch to unauthorized task: %v", sessions)
	}

	// Rebind the authorized task → tools return and calls work again.
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask(original): %v", err)
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 2 {
		t.Fatalf("rebound authorized task plugin tools = %v", got)
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__mcp-cve-kb__lookup-cve", []byte(`{"cve":"CVE-2021-44228"}`)); err != nil {
		t.Fatalf("call after rebind: %v", err)
	}
	if sessions := app.pluginMCP.manager.ActiveSessions(); len(sessions) != 1 {
		t.Fatalf("active sessions after rebind = %v", sessions)
	}

	// Disable (operator lifecycle): tools vanish, canUseTool denies, process is
	// killed, and the next surface evaluation does not show the plugin.
	if _, err := app.PluginStore().SetEnabled("mcp-cve-kb", false); err != nil {
		t.Fatal(err)
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 0 {
		t.Fatalf("disabled plugin still visible: %v", got)
	}
	if sessions := app.pluginMCP.manager.ActiveSessions(); len(sessions) != 0 {
		t.Fatalf("disabled plugin adapter still running: %v", sessions)
	}
	if msg := decisionDenied(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"}); !strings.Contains(msg, "disabled") {
		t.Fatalf("disabled plugin canUseTool denial = %q, want disabled", msg)
	}

	// Re-enable via /plugin slash command: slash path resets the circuit and the
	// next surface evaluation relaunches the adapter.
	if out := app.pluginCommand([]string{"enable", "mcp-cve-kb"}); !strings.Contains(out, "enabled") {
		t.Fatalf("plugin enable output = %q", out)
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 2 {
		t.Fatalf("re-enabled plugin tools = %v", got)
	}
	if sessions := app.pluginMCP.manager.ActiveSessions(); len(sessions) != 1 {
		t.Fatalf("active sessions after re-enable = %v", sessions)
	}

	// Revoke the task grant via /plugin task deny: hidden + killed immediately.
	if out := app.pluginTaskSlash([]string{"deny", "mcp-cve-kb", task.IssueKey}); !strings.Contains(out, "revoked") {
		t.Fatalf("plugin task deny output = %q", out)
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 0 {
		t.Fatalf("revoked plugin still visible: %v", got)
	}
	if sessions := app.pluginMCP.manager.ActiveSessions(); len(sessions) != 0 {
		t.Fatalf("revoked plugin adapter still running: %v", sessions)
	}
	if msg := decisionDenied(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"}); !strings.Contains(msg, "not authorized") && !strings.Contains(msg, "allowedPlugins") {
		t.Fatalf("revoked canUseTool denial = %q, want not-authorized", msg)
	}
	// Re-grant: tools return again.
	if out := app.pluginTaskSlash([]string{"allow", "mcp-cve-kb", task.IssueKey}); !strings.Contains(out, "allowed") {
		t.Fatalf("plugin task allow output = %q", out)
	}
	if got := pluginMCPNames(app.activeSessionTools()); len(got) != 2 {
		t.Fatalf("re-granted plugin tools = %v", got)
	}
}
