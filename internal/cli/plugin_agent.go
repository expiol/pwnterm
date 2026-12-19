package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ---------------------------------------------------------------------------
// Agent-facing plugin tools (v3.5.1): plugin_search + operator-approved
// plugin_install.
//
// Security model:
//   - plugin_search is read-only: it searches the bundled first-party catalog
//     plus installed plugins for the executing task and never returns secret
//     values (only manifest-declared env names + set/missing state).
//   - plugin_install NEVER installs on the model's say-so. The CLI permission
//     precheck (pluginInstallPrecheck) validates the request and requires a
//     live interactive operator [y/N] approval via confirmInteractiveOnly,
//     which is not bypassed by --yes / AutoApprove / bypassPermissions and is
//     denied in non-interactive / print / JSON / daemon / subagent / plan runs.
//     Only after the operator types y is a one-shot approval ticket issued for
//     the exact request; App.InstallPlugin consumes it and re-validates the
//     task + bundled catalog id before invoking the existing core install/setup
//     functions (no arbitrary bundles, dirs, URLs or test-only c2-mock).
//   - The agent tool has no secret parameter: the operator (never the model)
//     sets API keys/tokens with /plugin secret set <id> <VAR> (or CLI). Missing
//     secret env vars do not block install; the result prints the exact
//     operator command and never a value.

const pluginInstallApprovalTTL = 2 * time.Minute

// SearchPlugins implements tools.PluginAgent: read-only catalog search for the
// executing task. The task is resolved with the unified plugin gate resolver
// (delegated run task via ProxyRunScope first, else the active task; fresh).
// A task-context error fails closed: the catalog is still returned, but task
// authorization is reported unavailable rather than falling back to another
// task. No task bound → catalog + "no task bound" authorization.
func (a *App) SearchPlugins(ctx context.Context, req plugin.AgentSearchRequest) (plugin.AgentSearchResult, error) {
	if a == nil || a.pluginStore == nil {
		return plugin.AgentSearchResult{}, fmt.Errorf("plugin registry unavailable: plugin_search cannot read the catalog in this session")
	}
	opts := plugin.AgentSearchOptions{
		Store:            a.pluginStore,
		Home:             a.pluginStore.Layout().Home,
		Query:            req.Query,
		MaxResults:       req.MaxResults,
		IncludeInstalled: req.IncludeInstalled,
	}
	task, terr := a.currentTaskForPluginGateContext(ctx)
	if terr != nil {
		opts.TaskAuthError = terr.Error()
	} else {
		opts.Task = task
	}
	return plugin.SearchAgentCatalog(opts)
}

// resolveAgentInstallTask resolves the task a plugin_install is for: the
// explicit task reference first (must exist; fail closed), else the task bound
// to the executing context (fresh; delegated run task first, else active).
// plugin_install requires a valid task because it installs + enables + grants;
// a missing task is an error BEFORE any prompt or mutation.
func (a *App) resolveAgentInstallTask(ctx context.Context, explicit string) (*platform.Task, error) {
	if a.platform == nil || a.platform.Store() == nil {
		return nil, fmt.Errorf("plugin_install requires an engagement workspace with a valid task, but the workspace store is unavailable; nothing was installed")
	}
	if ref := strings.TrimSpace(explicit); ref != "" {
		t, err := plugin.LookupTaskForPluginGrant(ctx, a.platform.Store(), ref)
		if err != nil {
			return nil, fmt.Errorf("plugin_install task %q is not usable: %w — nothing was installed", ref, err)
		}
		return &t, nil
	}
	t, err := a.currentTaskForPluginGateContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("plugin_install cannot resolve the executing task: %w — nothing was installed", err)
	}
	if t == nil {
		return nil, fmt.Errorf("plugin_install requires a bound task: bind one with /task use <task-ref> (or create one with /task create ...), or pass task=<task-ref>; nothing was installed")
	}
	return t, nil
}

// pluginInstallCurrentState renders a read-only "current state" line for the
// approval card. It never mutates.
func pluginInstallCurrentState(store *plugin.Store, id string) string {
	if store == nil {
		return "unknown"
	}
	entry, err := store.Get(id)
	if err != nil {
		return "not installed"
	}
	if entry.Enabled {
		return fmt.Sprintf("installed v%s, enabled — will verify against this request and reuse (no reinstall); a different same-id package is never replaced", entry.Version)
	}
	return fmt.Sprintf("installed v%s, disabled — will verify against this request and enable", entry.Version)
}

// pluginInstallFingerprint binds an approval ticket to the exact request the
// operator saw: bundled id+version, resolved task ID and the canonical
// parameters (normalized endpoint URL, validated config path).
func pluginInstallFingerprint(plan plugin.AgentInstallPlan, taskID string) string {
	h := sha256.New()
	for _, part := range []string{"plugin_install/v1", plan.Catalog.ID, plan.Catalog.Version, strings.TrimSpace(taskID), plan.CanonicalParams()} {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// grantPluginInstallApproval records a one-shot, short-lived approval ticket
// for the exact operator-approved request. Only called AFTER confirmInteractiveOnly
// returned true.
func (a *App) grantPluginInstallApproval(key string) {
	if a == nil || key == "" {
		return
	}
	now := time.Now()
	a.pluginInstallMu.Lock()
	if a.pluginInstallApprovals == nil {
		a.pluginInstallApprovals = map[string]time.Time{}
	}
	for k, exp := range a.pluginInstallApprovals {
		if now.After(exp) {
			delete(a.pluginInstallApprovals, k)
		}
	}
	a.pluginInstallApprovals[key] = now.Add(pluginInstallApprovalTTL)
	a.pluginInstallMu.Unlock()
}

// consumePluginInstallApproval atomically consumes a one-shot approval ticket.
// The ticket is deleted whether or not it is still valid (a stale ticket can
// never be replayed).
func (a *App) consumePluginInstallApproval(key string) bool {
	if a == nil || key == "" {
		return false
	}
	now := time.Now()
	a.pluginInstallMu.Lock()
	defer a.pluginInstallMu.Unlock()
	exp, ok := a.pluginInstallApprovals[key]
	if !ok {
		return false
	}
	delete(a.pluginInstallApprovals, key)
	return now.Before(exp)
}

// dropPluginInstallApprovals clears every pending approval ticket (task switch
// / shutdown). The model cannot install anything without a fresh live prompt.
func (a *App) dropPluginInstallApprovals() {
	if a == nil {
		return
	}
	a.pluginInstallMu.Lock()
	a.pluginInstallApprovals = nil
	a.pluginInstallMu.Unlock()
}

// liveOperatorApprovalAvailable reports whether a live interactive operator
// [y/N] prompt can actually be shown and answered in this session. --yes /
// AutoApprove / bypassPermissions do NOT make this true without a live prompt:
// confirmInteractiveOnly still asks the operator (it simply never bypasses).
// Print/JSON modes, daemon/headless runs and scripts have no live operator and
// are denied before any prompt is attempted.
func (a *App) liveOperatorApprovalAvailable() bool {
	if a == nil || a.config == nil {
		return false
	}
	if a.config.PrintMode || a.config.JSON {
		return false
	}
	if a.asyncPromptHook != nil || a.promptHook != nil {
		return true
	}
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// pluginInstallPrecheck is the agent plugin_install gate inside canUseTool. It
// runs BEFORE any explicit-allow / --yes / bypassPermissions fast path (and
// before the generic default policy), exactly like the C2 execute approval.
//
// Order of checks (every failure denies with no prompt and no mutation):
//  1. plugin registry + workspace + a valid task are available;
//  2. not a subagent/delegated/autonomous-worker context (ProxyRunScope task);
//  3. not plan mode (read-only planning can never install);
//  4. strict argument decode (unknown fields, including secret-like params,
//     are rejected) and bundled-catalog-only validation with per-plugin
//     parameter rules (no arbitrary bundles/dirs/URLs, no c2-mock);
//  5. a live interactive operator prompt is actually available (print/JSON/
//     daemon/headless are denied; --yes cannot bypass a missing operator);
//  6. confirmInteractiveOnly shows the approval card and requires a live y;
//     AutoApprove / bypassPermissions do NOT skip this prompt;
//  7. only after approval: issue a one-shot ticket bound to the exact request.
func (a *App) pluginInstallPrecheck(ctx context.Context, input json.RawMessage) (*types.PermissionDecision, error) {
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	auditDeny := func(taskID, reason string) {
		if strings.TrimSpace(taskID) != "" {
			a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionDeny, "plugin.agent_install", reason, plugin.AgentInstallToolName, "")
			return
		}
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "plugin.agent_install", reason, plugin.AgentInstallToolName, "")
	}
	if a == nil || a.pluginStore == nil {
		return deny("plugin_install is unavailable: the plugin registry is not initialized"), nil
	}
	if a.platform == nil || a.platform.Store() == nil {
		return deny("plugin_install is unavailable: an engagement workspace with a valid task is required; nothing was installed"), nil
	}

	// Defense in depth: plugin_install is hidden from the sub-agent/worker
	// allowlist, and any delegated run context is denied outright.
	if scope := tools.ProxyRunScopeFrom(ctx); strings.TrimSpace(scope.TaskID) != "" {
		msg := "plugin_install is not available to subagents, delegated runs or autonomous workers: only the interactive main session can propose a bundled plugin install, and the live operator must approve it; nothing was installed"
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "plugin.agent_install", msg, plugin.AgentInstallToolName, "")
		return deny(msg), nil
	}

	// Read-only planning must never install/enable/grant. The permission
	// manager also denies non-read-only tools in plan mode; this explicit
	// branch keeps the guarantee even if the manager is absent.
	if a.planMode || (a.permissionManager != nil && a.permissionManager.GetMode() == types.PermissionModePlan) {
		msg := "plugin_install is denied in plan mode (read-only planning cannot install, enable or grant plugins); exit plan mode first and propose it again; nothing was installed"
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "plugin.agent_install", msg, plugin.AgentInstallToolName, "")
		return deny(msg), nil
	}

	// Strict decode: unknown fields (api_key, token, secret, bundle, path...)
	// are rejected before validation/prompt/mutation.
	req, derr := plugin.DecodeAgentInstallRequest(input)
	if derr != nil {
		auditDeny("", derr.Error())
		return deny(derr.Error() + " — nothing was installed"), nil
	}

	// Bundled-catalog-only validation (side-effect free). Rejects unknown ids,
	// test-only c2-mock, arbitrary bundles and bad/missing URL/config params.
	plan, perr := plugin.ResolveAgentInstallPlan(req)
	if perr != nil {
		auditDeny("", perr.Error())
		return deny(perr.Error() + " — nothing was installed"), nil
	}

	// Task validation BEFORE any prompt or mutation.
	task, terr := a.resolveAgentInstallTask(ctx, req.Task)
	if terr != nil {
		auditDeny("", terr.Error())
		return deny(terr.Error()), nil
	}

	// Non-interactive runs (print/JSON/daemon/headless) are denied WITHOUT a
	// prompt. --yes/AutoApprove/bypassPermissions never turn this into an
	// approval: they cannot approve what the operator never saw.
	if a.config != nil && (a.config.PrintMode || a.config.JSON) {
		msg := "plugin_install requires live interactive operator approval; non-interactive/print/JSON runs (including --yes and AutoApprove) cannot approve a plugin install; nothing was installed"
		auditDeny(task.ID, msg)
		return deny(msg), nil
	}
	if !a.liveOperatorApprovalAvailable() {
		msg := "plugin_install requires a live interactive operator [y/N] approval prompt, but no interactive operator input is available in this run (daemon/headless/non-interactive); nothing was installed — --yes/AutoApprove/bypassPermissions cannot bypass the operator"
		auditDeny(task.ID, msg)
		return deny(msg), nil
	}

	// Build the approval card from read-only state. Secret values are never
	// read into the card: only manifest-declared names + set/missing state.
	home := a.pluginStore.Layout().Home
	approval := plugin.AgentInstallApproval{
		Plan:         plan,
		Task:         task,
		CurrentState: pluginInstallCurrentState(a.pluginStore, plan.Catalog.ID),
	}
	if states, serr := plugin.PluginSecretStates(home, plan.Catalog.ID, plan.Manifest.SecretEnvNames(), os.LookupEnv); serr != nil {
		approval.SecretsError = serr.Error()
	} else {
		approval.SecretStates = states
	}
	detail := plugin.FormatAgentInstallApproval(approval)
	ref := tuiTaskRef(task)
	reason := fmt.Sprintf("Install bundled first-party plugin %s v%s and allow it for task %s — every plugin install needs this live operator approval; --yes cannot bypass it", plan.Catalog.ID, plan.Catalog.Version, ref)

	// Live interactive confirmation. confirmInteractiveOnly is never bypassed
	// by --yes / AutoApprove / bypassPermissions and denies in print mode.
	if !a.confirmInteractiveOnly(ctx, plugin.AgentInstallToolName, detail, reason) {
		msg := fmt.Sprintf("operator declined installing bundled plugin %s for task %s; nothing was installed (the model cannot grant itself plugins; --yes cannot bypass)", plan.Catalog.ID, ref)
		auditDeny(task.ID, "operator declined: "+reason)
		return deny(msg), nil
	}

	// Operator typed y at the live prompt: issue a one-shot ticket bound to
	// the exact validated request. The tool must consume it to install.
	a.grantPluginInstallApproval(pluginInstallFingerprint(plan, task.ID))
	a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionAllow, "plugin.agent_install",
		fmt.Sprintf("live operator approved bundled plugin_install %s v%s for task %s", plan.Catalog.ID, plan.Catalog.Version, ref),
		plugin.AgentInstallToolName, "")
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

// InstallPlugin implements tools.PluginAgent: the execution half of an
// operator-approved plugin_install. It never prompts by itself and never runs
// without a valid one-shot approval ticket for the exact request. It re-validates
// the bundled id, parameters and task, then reuses the existing core semantics:
//
//	add-able (mcp-cve-kb / playbook-authz-review / report-executive-brief):
//	    plugin.EnsureAdd = install -> enable -> task allow
//	c2-caldera / c2-sliver:
//	    plugin.SetupC2Caldera / SetupC2Sliver with the validated URL/config
//	    (no interactive secret prompting, no secret values passed or stored;
//	    missing required secrets are reported as operator next steps)
//
// No arbitrary bundles/dirs/URLs and no test-only c2-mock are reachable.
func (a *App) InstallPlugin(ctx context.Context, req plugin.AgentInstallRequest) (plugin.AgentInstallResult, error) {
	var zero plugin.AgentInstallResult
	if a == nil || a.pluginStore == nil {
		return zero, fmt.Errorf("plugin_install is unavailable: the plugin registry is not initialized")
	}
	if a.platform == nil || a.platform.Store() == nil {
		return zero, fmt.Errorf("plugin_install is unavailable: an engagement workspace with a valid task is required")
	}
	// Defense in depth: never execute from a delegated/autonomous run context.
	if scope := tools.ProxyRunScopeFrom(ctx); strings.TrimSpace(scope.TaskID) != "" {
		return zero, fmt.Errorf("plugin_install is not available to subagents, delegated runs or autonomous workers; nothing was installed")
	}
	plan, perr := plugin.ResolveAgentInstallPlan(req)
	if perr != nil {
		return zero, perr
	}
	task, terr := a.resolveAgentInstallTask(ctx, req.Task)
	if terr != nil {
		return zero, terr
	}
	if !a.consumePluginInstallApproval(pluginInstallFingerprint(plan, task.ID)) {
		return zero, fmt.Errorf("plugin_install refused: no live interactive operator approval for this exact request (the operator declined, the approval expired or the request changed, or the call did not come from the interactive main session). Every plugin_install requires a live operator [y/N] approval; --yes/AutoApprove/bypassPermissions cannot approve it; nothing was installed")
	}

	a.pluginInstallExecMu.Lock()
	defer a.pluginInstallExecMu.Unlock()

	id := plan.Catalog.ID
	taskRef := tuiTaskRef(task)
	store := a.platform.Store()

	res := plugin.AgentInstallResult{
		ID:      id,
		Version: plan.Catalog.Version,
		Kind:    plan.Catalog.Kind,
		Name:    plan.Catalog.Name,
		Action:  plan.Catalog.Action,
		TaskRef: taskRef,
		TaskID:  task.ID,
	}

	switch plan.Catalog.Action {
	case plugin.CatalogActionAdd:
		out, err := plugin.EnsureAdd(ctx, plugin.AddOptions{
			Store:    a.pluginStore,
			Platform: store,
			ID:       id,
			TaskRef:  taskRef,
		})
		if err != nil {
			return zero, fmt.Errorf("plugin_install %s: %w", id, err)
		}
		res.InstalledNow = out.InstalledNow
		res.Reused = out.Reused
		res.EnabledNow = out.EnabledNow
		res.AlreadyEnabled = out.AlreadyEnabled
		res.TaskGranted = out.TaskGranted
		res.AlreadyAuthorized = out.AlreadyAuthorized
		res.TaskIssueKey = out.TaskIssueKey
		res.Surfaces = append([]string(nil), out.Surfaces...)
		res.NextPrompt = out.NextPrompt
		res.NextCommand = out.NextCommand
		if out.Catalog.Version != "" {
			res.Version = out.Catalog.Version
		}
	case plugin.CatalogActionSetup:
		opts := plugin.SetupC2Options{
			Store:    a.pluginStore,
			Platform: store,
			TaskRef:  taskRef,
			// No secret values are passed: the operator sets them separately
			// with /plugin secret set. NoStore=false lets the core persist the
			// non-secret endpoint/config env (CALDERA_URL, SLIVER_CONFIG,
			// SLIVER_BRIDGE_URL) so the adapter can launch after the operator
			// supplies the secret.
			NoStore: false,
		}
		var out plugin.SetupResult
		var err error
		if id == plugin.C2CalderaID {
			if plan.Endpoint == nil {
				return zero, fmt.Errorf("plugin_install %s: missing validated Caldera URL", id)
			}
			opts.URL = plan.Endpoint.URL
			out, err = plugin.SetupC2Caldera(ctx, opts)
		} else {
			if plan.Endpoint == nil {
				return zero, fmt.Errorf("plugin_install %s: missing validated Sliver bridge URL", id)
			}
			opts.ConfigPath = plan.ConfigPath
			opts.BridgeURL = plan.Endpoint.URL
			out, err = plugin.SetupC2Sliver(ctx, opts)
		}
		if err != nil {
			return zero, fmt.Errorf("plugin_install %s: %w", id, err)
		}
		res.InstalledNow = out.InstalledNow
		res.Reused = out.Reused
		res.EnabledNow = out.EnabledNow
		res.AlreadyEnabled = out.AlreadyEnabled
		res.TaskGranted = out.TaskGranted
		res.AlreadyAuthorized = out.AlreadyAuthorized
		res.TaskIssueKey = out.TaskIssueKey
		res.Endpoint = out.Endpoint
		res.EndpointURL = out.EndpointURL
		res.ConfigPath = out.ConfigPath
		res.Surfaces = append([]string(nil), out.Surfaces...)
		res.NextPrompt = out.NextPrompt
		res.NextCommand = out.NextCommand
		res.Warnings = append([]string(nil), out.Warnings...)
		if out.Version != "" {
			res.Version = out.Version
		}
		if out.Kind != "" {
			res.Kind = out.Kind
		}
		if out.Name != "" {
			res.Name = out.Name
		}
	default:
		return zero, fmt.Errorf("plugin_install: unsupported bundled catalog action %q for %s", plan.Catalog.Action, id)
	}

	// Fresh post-install state for the result + audit.
	entry, gerr := a.pluginStore.Get(id)
	if gerr != nil {
		return zero, fmt.Errorf("plugin_install %s completed but the installed entry could not be re-read: %w", id, gerr)
	}
	// Confirm task authorization from fresh state (never trust stale copies).
	authorized := false
	if freshTask, ferr := store.GetTask(ctx, task.ID); ferr == nil {
		if aerr := a.pluginStore.PluginAuthorizedForTask(id, freshTask); aerr == nil {
			authorized = true
		}
	}
	res.TaskIssueKey = firstNonEmptyString(res.TaskIssueKey, task.IssueKey)

	// Manifest-declared env names + fresh set/missing state (never values).
	manifest, merr := a.pluginStore.InstalledManifest(id)
	if merr != nil {
		manifest = &plan.Manifest
	}
	home := a.pluginStore.Layout().Home
	if states, serr := plugin.PluginSecretStates(home, id, manifest.SecretEnvNames(), os.LookupEnv); serr == nil {
		res.SecretStates = states
		res.MissingSecrets = plugin.MissingAgentSecrets(id, states)
	} else {
		// Fail closed on an unreadable/insecure secret store: report the names
		// as unknown (never values) and treat required ones as missing.
		for _, name := range manifest.SecretEnvNames() {
			res.SecretStates = append(res.SecretStates, plugin.PluginSecretStatus{Name: name, State: "unknown (secret store unreadable)"})
		}
		res.MissingSecrets = plugin.AgentRequiredSecretNames(id)
	}
	res.ToolNames = append([]string(nil), manifest.AgentToolNames()...)

	switch {
	case res.Kind == plugin.KindC2Adapter:
		res.Note = "c2_task_execute and c2_task_stop still require live interactive per-call operator approval; c2_list_* and c2_task_output are read-only and task-authorized."
		if !authorized {
			res.Note += " Task authorization could not be confirmed after install: run /plugin doctor " + id + " --task " + taskRef + "."
		}
	case res.Kind == plugin.KindReport:
		res.Note = "report packs are rendered by the operator CLI (`pwnterm plugin render " + id + " --task " + taskRef + "`); the agent does not render reports."
	}

	// Audit: the core added install/enable/task_allow/setup entries; add an
	// explicit agent_install record tying the mutation to live operator
	// approval (no secret values, no URLs with credentials).
	_ = a.pluginStore.AppendAudit("agent_install", entry, map[string]any{
		"via":            plugin.AgentInstallToolName,
		"agentInitiated": true,
		"approvedBy":     "live_interactive_operator_approval",
		"taskRef":        taskRef,
		"taskId":         task.ID,
		"taskGranted":    res.TaskGranted || res.AlreadyAuthorized || authorized,
		"endpoint":       res.Endpoint,
		"configPath":     res.ConfigPath,
	})
	a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionAllow, "plugin.agent_install",
		fmt.Sprintf("applied operator-approved plugin_install %s v%s for task %s (installedNow=%v reused=%v enabledNow=%v taskAuthorized=%v)", id, res.Version, taskRef, res.InstalledNow, res.Reused, res.EnabledNow, authorized),
		plugin.AgentInstallToolName, "")

	// Refresh adapter visibility for the main session, exactly like the
	// operator /plugin add/setup paths. C2 authorizes fresh per call; new MCP
	// tools are discovered lazily on the next tool-surface evaluation.
	a.resetPluginMCPCircuit(id)
	a.reconcilePluginMCP()

	return res, nil
}
