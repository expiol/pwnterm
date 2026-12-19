package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/mcplauncher"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// pluginMCPRuntime owns the App's read-only plugin MCP launcher. It is a thin
// host glue layer: authorization/filtering/process lifecycle live in
// internal/plugin/mcplauncher.
type pluginMCPRuntime struct {
	app     *App
	manager *mcplauncher.Manager

	mu      sync.Mutex
	lastErr string
}

// Close kills every adapter process owned by this runtime.
func (rt *pluginMCPRuntime) Close() {
	if rt != nil && rt.manager != nil {
		rt.manager.Close()
	}
}

func newPluginMCPRuntime(a *App) *pluginMCPRuntime {
	var store *plugin.Store
	if a != nil {
		store = a.pluginStore
	}
	return &pluginMCPRuntime{app: a, manager: mcplauncher.NewManager(store)}
}

// ensurePluginMCP lazily creates the runtime for callers that built an App
// without Initialize (tests) or for an App whose plugin store was set later.
func (a *App) ensurePluginMCP() *pluginMCPRuntime {
	if a == nil || a.pluginStore == nil {
		return nil
	}
	if a.pluginMCP == nil {
		a.pluginMCP = newPluginMCPRuntime(a)
	}
	return a.pluginMCP
}

// noteDiscoveryErrors surfaces per-plugin launch/discovery failures to the
// operator on stderr, once per distinct message (never per turn, never with
// secrets: launcher errors are stable redacted classes).
func (rt *pluginMCPRuntime) noteDiscoveryErrors(err error) {
	if rt == nil || err == nil {
		return
	}
	msg := err.Error()
	rt.mu.Lock()
	changed := msg != rt.lastErr
	rt.lastErr = msg
	rt.mu.Unlock()
	if changed {
		fmt.Fprintf(os.Stderr, "[plugin-mcp] %s\n", msg)
	}
}

// PluginMCPTools returns the task-authorized, manifest-filtered read-only
// plugin MCP tools for the ACTIVE task. It is evaluated on every turn from
// activeSessionTools (the QueryEngine's ToolsFunc), so enable/disable, task
// grants/revokes, uninstall, package tampering and crash-circuit changes take
// effect without restarting the engine. With no bound task, or no authorized
// plugin, it returns nil and the default tool footprint is unchanged.
func (a *App) PluginMCPTools() []types.Tool {
	if a == nil {
		return nil
	}
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return nil
	}
	if a.ctx != nil && a.ctx.Err() != nil {
		return nil
	}
	task, err := a.currentTaskForPluginGate()
	if err != nil || task == nil {
		return nil
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	discovered, derr := rt.manager.DiscoverForTask(ctx, *task)
	rt.noteDiscoveryErrors(derr)
	if len(discovered) == 0 {
		return nil
	}
	reserved := make(map[string]bool)
	if a.toolRegistry != nil {
		for _, t := range a.toolRegistry.List() {
			reserved[t.Name()] = true
			for _, alias := range t.Aliases() {
				reserved[alias] = true
			}
		}
	}
	return tools.NewPluginMCPTools(discovered, a, reserved)
}

// CallPluginMCPTool implements tools.PluginMCPCaller. It resolves the active
// task FRESH (so a task switch / revoke between visibility and call is
// enforced) and delegates to the launcher, which re-verifies the full plugin
// gate and manifest declaration before one non-retried tools/call request.
func (a *App) CallPluginMCPTool(ctx context.Context, namespacedTool string, args json.RawMessage) (string, bool, error) {
	if a == nil {
		return "", false, fmt.Errorf("plugin MCP launcher is not configured")
	}
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return "", false, fmt.Errorf("plugin MCP launcher is not configured")
	}
	task, err := a.currentTaskForPluginGate()
	if err != nil {
		return "", false, err
	}
	if task == nil {
		return "", false, fmt.Errorf("plugin MCP tool %s requires a bound task that authorizes plugin access", namespacedTool)
	}
	res, err := rt.manager.CallForTask(ctx, *task, namespacedTool, args)
	if err != nil {
		return "", false, err
	}
	return res.Text, res.IsError, nil
}

// precheckPluginMCPCall is invoked from pluginPermissionPrecheck after the
// installed+enabled+task-authorized gate passed for an mcp__<plugin-id>__<tool>
// call. It rejects undeclared/non-read-only tools and enforces manifest
// scopeArgs against the task's ScopePolicy BEFORE any allow/bypass fast path.
func (a *App) precheckPluginMCPCall(task platform.Task, toolName string, input json.RawMessage) error {
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return nil
	}
	return rt.manager.PrecheckForTask(task, toolName, input)
}

// pluginMCPToolIsReadOnly reports whether toolName is a manifest-declared
// read-only tool of an installed read-only MCP plugin. It only informs the
// default permission policy's readOnly flag so an authorized plugin tool is not
// treated like an unannotated/mutating MCP tool; the plugin precheck still runs
// before any allow/bypass fast path and enforces installed → enabled → task
// authorization → manifest declaration → scopeArgs.
func (a *App) pluginMCPToolIsReadOnly(toolName string) bool {
	if a == nil || a.pluginStore == nil || !strings.HasPrefix(toolName, "mcp__") {
		return false
	}
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return false
	}
	return rt.manager.IsDeclaredReadOnly(toolName)
}

// pluginMCPRoEClassification overrides the generic `mcp__` RoE classification
// ("external MCP tool call", scope unverifiable → operator ask) for
// manifest-declared read-only plugin tools:
//   - a read-only plugin tool with no scopeArgs does not contact engagement
//     targets, so it is classified NonTarget (task authorization + manifest
//     readOnly declaration already gate it);
//   - a read-only plugin tool with scopeArgs is classified as recon against the
//     declared argument values, so active RoE target/time-window checks still
//     apply on top of the ScopePolicy precheck.
//
// It returns ok=false for ordinary MCP server tools and non-plugin tools, which
// keep the existing conservative classification.
func (a *App) pluginMCPRoEClassification(toolName string, input json.RawMessage) (platform.ActionClassification, bool) {
	if a == nil || a.pluginStore == nil || !strings.HasPrefix(toolName, "mcp__") {
		return platform.ActionClassification{}, false
	}
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return platform.ActionClassification{}, false
	}
	spec, ok := rt.manager.DeclaredTool(toolName)
	if !ok {
		return platform.ActionClassification{}, false
	}
	if len(spec.ScopeArgs) == 0 {
		return platform.ActionClassification{Technique: platform.TechniqueNonTarget, NoiseLevel: "none"}, true
	}
	var args map[string]any
	_ = json.Unmarshal(input, &args)
	targets := make([]string, 0, len(spec.ScopeArgs))
	for _, target := range mcplauncher.ScopeTargetValues(spec, args) {
		if t := strings.TrimSpace(target); t != "" {
			targets = append(targets, t)
		}
	}
	return platform.ActionClassification{
		Technique:  platform.TechniqueRecon,
		NoiseLevel: "low",
		Targets:    targets,
	}, true
}

// closePluginMCP kills the adapter process for one plugin immediately
// (disable/remove path).
func (a *App) closePluginMCP(id string) {
	if a != nil && a.pluginMCP != nil && a.pluginMCP.manager != nil {
		a.pluginMCP.manager.ClosePlugin(id)
	}
}

// resetPluginMCPCircuit clears the crash circuit for one plugin (enable path).
func (a *App) resetPluginMCPCircuit(id string) {
	if a != nil && a.pluginMCP != nil && a.pluginMCP.manager != nil {
		a.pluginMCP.manager.ResetCircuit(id)
	}
}

// reconcilePluginMCP kills sessions that are no longer authorized for the
// active task (task allow/deny, task bind switch). Newly authorized plugins are
// launched lazily on the next tool-surface evaluation.
func (a *App) reconcilePluginMCP() {
	if a == nil || a.pluginMCP == nil || a.pluginMCP.manager == nil {
		return
	}
	task, err := a.currentTaskForPluginGate()
	if err != nil {
		return
	}
	if task == nil {
		a.pluginMCP.manager.CloseSessions()
		return
	}
	_ = a.pluginMCP.manager.SyncAuthorization(*task)
}

// ClosePluginMCP releases every adapter process owned by this App.
func (a *App) ClosePluginMCP() {
	if a != nil && a.pluginMCP != nil && a.pluginMCP.manager != nil {
		a.pluginMCP.manager.Close()
	}
}
