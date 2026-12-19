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
	opt := mcplauncher.Options{}
	if a != nil {
		store = a.pluginStore
		// Host-injected gates: target approval gate for manifest scopeArgs
		// targets and the egress policy guard for HTTP MCP direct dials.
		opt.TargetGate = a.pluginMCPTargetGate
		opt.EgressGuard = a.pluginMCPEgressGuard
	}
	return &pluginMCPRuntime{app: a, manager: mcplauncher.NewManagerWithOptions(store, opt)}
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
	task, err := a.currentTaskForPluginGate()
	if err != nil || task == nil {
		return nil
	}
	return a.pluginMCPToolsForTask(a.ctx, task)
}

// PluginMCPToolsForTask is the explicit-task variant used by sub-agent runs.
// The delegated run task (req.EngagementTaskID first, else the active task,
// carried on ProxyRunScope.TaskID) is passed directly; a nil task (no run task)
// fails closed and returns no plugin MCP tools.
func (a *App) PluginMCPToolsForTask(ctx context.Context, task *platform.Task) []types.Tool {
	if a == nil || task == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Reload the task fresh so a grant/revoke applied after the caller captured
	// its task copy is honored on the next evaluation; a task that cannot be
	// loaded fails closed.
	if a.platform != nil && a.platform.Store() != nil && strings.TrimSpace(task.ID) != "" {
		fresh, err := a.platform.Store().GetTask(ctx, task.ID)
		if err != nil {
			return nil
		}
		task = &fresh
	}
	return a.pluginMCPToolsForTask(ctx, task)
}

func (a *App) pluginMCPToolsForTask(ctx context.Context, task *platform.Task) []types.Tool {
	if a == nil || task == nil {
		return nil
	}
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return nil
	}
	if a.ctx != nil && a.ctx.Err() != nil {
		return nil
	}
	if ctx == nil || ctx.Err() != nil {
		ctx = a.ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return nil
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

// currentTaskForPluginGateContext resolves the task that authorizes a plugin
// tool call from the EXECUTION context first: a sub-agent run carries its
// delegated task in ProxyRunScope.TaskID, so its plugin calls must be gated by
// that task (not the UI-active task). Main-session calls have no run scope and
// fall back to the UI-active task. The task is always loaded fresh from the
// workspace store; a run task that cannot be loaded fails closed.
func (a *App) currentTaskForPluginGateContext(ctx context.Context) (*platform.Task, error) {
	if a == nil {
		return nil, nil
	}
	if ctx != nil {
		if scope := tools.ProxyRunScopeFrom(ctx); strings.TrimSpace(scope.TaskID) != "" {
			tid := strings.TrimSpace(scope.TaskID)
			if a.platform == nil || a.platform.Store() == nil {
				return nil, fmt.Errorf("run task %s is not available: workspace store is unavailable; refusing plugin authorization", tid)
			}
			t, err := a.platform.Store().GetTask(ctx, tid)
			if err != nil {
				return nil, fmt.Errorf("load run task %s for plugin authorization: %w", tid, err)
			}
			return &t, nil
		}
	}
	return a.currentTaskForPluginGate()
}

// CallPluginMCPTool implements tools.PluginMCPCaller. It resolves the task
// FRESH from the execution context (sub-agent run task via ProxyRunScope, else
// the active task), so a task switch / revoke between visibility and call is
// enforced, and delegates to the launcher, which re-verifies the full plugin
// gate, manifest declaration, scopeArgs, target gate and egress guard before
// one non-retried tools/call request.
func (a *App) CallPluginMCPTool(ctx context.Context, namespacedTool string, args json.RawMessage) (string, bool, error) {
	if a == nil {
		return "", false, fmt.Errorf("plugin MCP launcher is not configured")
	}
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return "", false, fmt.Errorf("plugin MCP launcher is not configured")
	}
	task, err := a.currentTaskForPluginGateContext(ctx)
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
// call. It rejects undeclared/non-read-only tools, enforces manifest scopeArgs
// against the task's ScopePolicy, and applies the task's operator target
// approval gate for target-bearing tools BEFORE any allow/bypass fast path.
func (a *App) precheckPluginMCPCall(ctx context.Context, task platform.Task, toolName string, input json.RawMessage) error {
	rt := a.ensurePluginMCP()
	if rt == nil || rt.manager == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return rt.manager.PrecheckForTask(ctx, task, toolName, input)
}

// pluginMCPTargetGate is the host-injected new-host approval gate for manifest
// scopeArgs targets. It wraps platform.Store.CheckTargetGate: pending/denied
// hosts are refused, approved hosts proceed (the manager already checked the
// authorized scope first, so approval never widens scope). A missing workspace
// store fails closed.
func (a *App) pluginMCPTargetGate(ctx context.Context, task platform.Task, target string) error {
	if a == nil || a.platform == nil || a.platform.Store() == nil {
		return fmt.Errorf("target approval gate unavailable: workspace store is not configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dec, err := a.platform.Store().CheckTargetGate(ctx, task.ID, target)
	if err != nil {
		return fmt.Errorf("target approval gate evaluation failed: %w", err)
	}
	if dec.Allowed {
		return nil
	}
	reason := strings.TrimSpace(dec.Reason)
	if reason == "" {
		reason = fmt.Sprintf("target %s is %s", dec.Host, dec.State)
	}
	return fmt.Errorf("target approval gate blocked %s (state=%s): %s", dec.Host, dec.State, reason)
}

// pluginMCPEgressGuard is the host-injected egress policy guard for HTTP MCP
// and for network-enabled OS-sandboxed binary stdio plugins. Both are direct
// network paths that do not tunnel through the egress gateway or task/run
// proxy profiles in v3.4, so they fail closed when:
//   - the global egress proxy kill-switch is locked;
//   - a global upstream proxy is pinned (direct dial would leak outside it);
//   - the task has a default proxy profile, or the run inherited a profile.
//
// The returned error text is stable and contains no credentials (UpstreamStatus
// already redacts the proxy URL).
func (a *App) pluginMCPEgressGuard(ctx context.Context, task platform.Task, endpoint string) error {
	if a == nil {
		return fmt.Errorf("egress guard unavailable: app is nil; refusing direct plugin dial to %s", endpoint)
	}
	if a.egressGateway == nil {
		// Without an initialized egress gateway there is no kill-switch/proxy
		// state to consult; fail closed rather than allowing a direct dial.
		return fmt.Errorf("egress gateway is not initialized; refusing direct plugin dial to %s", endpoint)
	}
	st := a.egressGateway.UpstreamStatus()
	if st.Locked {
		reason := strings.TrimSpace(st.LockReason)
		if reason == "" {
			reason = "kill-switch engaged"
		}
		return fmt.Errorf("global egress proxy kill-switch is locked (%s); refusing direct plugin dial to %s", reason, endpoint)
	}
	if st.Enabled {
		proxyURL := strings.TrimSpace(st.URL)
		if proxyURL == "" {
			proxyURL = "pinned upstream proxy"
		}
		return fmt.Errorf("global egress proxy is pinned (%s); the plugin network transport (HTTP MCP / sandboxed binary) does not tunnel through the upstream proxy in v3.4; refusing direct dial to %s", proxyURL, endpoint)
	}
	if def := strings.TrimSpace(task.DefaultProxyProfile); def != "" {
		return fmt.Errorf("task %s has default proxy profile %q; the plugin network transport (HTTP MCP / sandboxed binary) does not tunnel through task proxy profiles in v3.4; refusing direct dial to %s", task.IssueKey, def, endpoint)
	}
	if scope := tools.ProxyRunScopeFrom(ctx); strings.TrimSpace(scope.InheritedProfile) != "" {
		return fmt.Errorf("run-level proxy profile %q is inherited; the plugin network transport (HTTP MCP / sandboxed binary) does not tunnel through run proxy profiles in v3.4; refusing direct dial to %s", scope.InheritedProfile, endpoint)
	}
	return nil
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
	targets, terr := mcplauncher.ScopeTargetValues(spec, args)
	if terr != nil {
		// ScopeArgs are malformed (the precheck already denies); fall back to
		// the generic conservative MCP classification for the RoE pass.
		return platform.ActionClassification{}, false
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
