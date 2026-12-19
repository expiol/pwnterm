package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	"github.com/expiol/pwnterm/internal/types"
)

// c2BrokerOrNew lazily builds the fixed pwnterm-c2/1 broker for this App and
// installs the C2 tool visibility predicate. It is called from hostTools() so
// the broker exists before RegisterHostTools registers the six c2_* tools.
//
// This is the ONLY place the C2 broker is constructed: it binds the broker to
// the operator plugin registry (four-layer task auth), the engagement
// workspace (c2_actions + Activity/RunEvent/artifacts/evidence) and the
// current session/run.
func (a *App) c2BrokerOrNew() *c2broker.Broker {
	if a == nil {
		return nil
	}
	if a.c2Broker != nil {
		return a.c2Broker
	}
	if a.pluginStore == nil || a.platform == nil {
		return nil
	}
	b := c2broker.New(c2broker.Options{
		Plugins:     a.pluginStore,
		Store:       a.platform.Store(),
		Service:     a.platform,
		SessionID:   a.sessionID,
		Version:     a.version,
		RunID:       a.c2AuditRunID,
		EgressGuard: a.c2EgressGuard,
		// Unified execution-task resolver shared with MCP/RoE: ProxyRunScope
		// TaskID first (fail closed), else the active task. The broker never
		// falls back to the tasks.session_id DB lookup, so a sub-agent run for
		// task B can never attribute/authorize through the UI-active task A.
		TaskResolver: a.currentTaskForPluginGateContext,
	})
	a.c2Broker = b
	return b
}

// c2EgressGuard is the broker's pluggable host egress guard. It runs before
// EVERY C2 adapter call. C2 adapters make their own HTTP requests from a child
// process and cannot be routed through the host egress gateway, so an operator
// egress policy that pins or locks outbound traffic must block C2 calls
// instead of being silently bypassed:
//
//   - global /proxy kill-switch LOCKED            -> deny
//   - global /proxy upstream pinned (enabled)     -> deny
//   - task pins default_proxy_profile             -> deny
//
// It returns a clear operator-facing error; the broker wraps it as
// egress_guard_blocked and fails closed before any adapter frame is written.
func (a *App) c2EgressGuard(_ context.Context, task platform.Task, provider string) error {
	if a == nil {
		return fmt.Errorf("C2 egress guard unavailable: no active app")
	}
	label := strings.TrimSpace(task.IssueKey)
	if label == "" {
		label = task.ID
	}
	if def := strings.TrimSpace(task.DefaultProxyProfile); def != "" {
		return fmt.Errorf("C2 egress blocked: task %s pins default proxy profile %q, but the C2 %s adapter makes network calls directly from its own process and would bypass the task's pinned proxy profile; C2 tools are denied while a task proxy profile is pinned (clear default_proxy_profile, or use a C2 adapter/steps that need no network egress)", label, def, provider)
	}
	if a.egressGateway != nil {
		st := a.egressGateway.UpstreamStatus()
		if st.Locked {
			return fmt.Errorf("C2 egress blocked: the global /proxy kill-switch is LOCKED (%s); the C2 %s adapter would bypass the locked egress gateway and is denied until the operator restores the global proxy (/proxy reconnect or /proxy clear)", st.LockReason, provider)
		}
		if st.Enabled || a.egressGateway.HasPinnedUpstreamOrLock() {
			return fmt.Errorf("C2 egress blocked: a global /proxy upstream is pinned (%s); the C2 %s adapter would bypass the pinned egress gateway and is denied until the operator clears the global proxy (/proxy clear) or uses a non-network path", st.URL, provider)
		}
	}
	return nil
}

// dropPluginC2Approvals clears pending one-shot C2 approval tickets for a
// disabled/removed plugin. The C2 adapter is spawned per call (no long-lived
// session to terminate); a call already in flight is bounded by its own RPC
// timeout and any later call re-resolves fresh authorization and fails closed.
func (a *App) dropPluginC2Approvals(id string) {
	if a != nil && a.c2Broker != nil {
		a.c2Broker.DropApprovalsForPlugin(id)
	}
}

// c2AuditRunID resolves the run used for the c2_action RunEvent audit trail,
// creating the session's active run when the model has not started one yet.
// It is task-aware: the run must belong to the task the C2 call is executing
// for. A sub-agent run for task B under UI-active task A never writes its C2
// audit events/evidence into A's run (it uses B's latest run when one exists,
// otherwise it skips the RunEvent rather than misattributing it).
func (a *App) c2AuditRunID(ctx context.Context) string {
	if a == nil || a.platform == nil {
		return ""
	}
	task, err := a.currentTaskForPluginGateContext(ctx)
	if err != nil || task == nil {
		return ""
	}
	return a.runIDForTask(ctx, task.ID, true)
}

// c2ToolsAuthorizedForTask reports whether the given task (loaded fresh here)
// currently authorizes at least one enabled c2-adapter plugin. Used only for
// tool VISIBILITY in the execution scope the host resolved (active task or a
// delegated run task); each call is re-validated against the specific plugin +
// declared operation. A nil task fails closed.
func (a *App) c2ToolsAuthorizedForTask(task *platform.Task) bool {
	if a == nil || a.pluginStore == nil || task == nil {
		return false
	}
	fresh := *task
	if a.platform != nil && a.platform.Store() != nil && strings.TrimSpace(task.ID) != "" {
		loaded, err := a.platform.Store().GetTask(context.Background(), task.ID)
		if err != nil {
			return false
		}
		fresh = loaded
	}
	entries, err := a.pluginStore.AuthorizedPluginsForTask(fresh)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.Kind == plugin.KindC2Adapter {
			return true
		}
	}
	return false
}

// c2ToolsAuthorized reports whether the active task currently authorizes at
// least one enabled c2-adapter plugin (main-session tool visibility).
func (a *App) c2ToolsAuthorized() bool {
	if a == nil || a.pluginStore == nil {
		return false
	}
	task, err := a.currentTaskForPluginGate()
	if err != nil {
		return false
	}
	return a.c2ToolsAuthorizedForTask(task)
}

// c2ToolPrecheck is the v3.3 C2 broker gate inside canUseTool. It runs before
// any allow / --yes / bypassPermissions fast path:
//
//   - c2_* requires a bound task that authorizes an installed, enabled
//     c2-adapter plugin (fresh state);
//   - the SPECIFIC target plugin_id (explicit, or the single authorized
//     c2-adapter that declares the operation) and its manifest c2.operations
//     entry must cover the requested operation;
//   - c2_task_execute / c2_task_stop additionally require live interactive
//     operator confirmation via confirmInteractiveOnly, showing plugin
//     id/version, session host, command kind and the canonical command SHA-256
//     (--yes / AutoApprove / bypassPermissions cannot bypass it; non-interactive
//     runs are denied). A one-shot approval ticket is issued only after the
//     operator approves and consumed by the broker tool call; a replay of an
//     existing action_id needs no new approval and never re-executes.
//
// Read-only list tools and c2_task_output need task authorization only.
func (a *App) c2ToolPrecheck(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	if a == nil {
		return deny("C2 broker is unavailable"), nil
	}
	broker := a.c2Broker
	if broker == nil {
		broker = a.c2BrokerOrNew()
	}
	if broker == nil || a.pluginStore == nil {
		return deny("C2 broker is unavailable: the plugin registry or engagement workspace is not initialized"), nil
	}

	// Layer 1-2: the execution task (sub-agent run task via ProxyRunScope
	// first, else the active task; fail closed) must authorize at least one
	// c2-adapter plugin.
	task, terr := a.currentTaskForPluginGateContext(ctx)
	if terr != nil {
		return deny(terr.Error()), nil
	}
	if task == nil {
		return deny("C2 tools require a bound task that authorizes a c2-adapter plugin; no task is bound to this run"), nil
	}
	entries, lerr := a.pluginStore.AuthorizedPluginsForTask(*task)
	if lerr != nil {
		return deny(lerr.Error()), nil
	}
	hasC2 := false
	for _, e := range entries {
		if e.Kind == plugin.KindC2Adapter {
			hasC2 = true
			break
		}
	}
	if !hasC2 {
		return deny("C2 tools require an installed, enabled c2-adapter plugin explicitly allowed for the executing task"), nil
	}

	// Layer 3-4: resolve the SPECIFIC plugin (explicit plugin_id or the single
	// authorized c2-adapter declaring the operation), its declared operation,
	// argument validity, session host and canonical command hash. Side-effect
	// free except for a read-only c2.list_sessions call before execute approval.
	res, rerr := broker.Resolve(ctx, toolName, input)
	if rerr != nil {
		a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionDeny, "plugin.c2_tool", rerr.Error(), toolName, "")
		return deny(rerr.Error()), nil
	}

	if !c2broker.IsMutatingTool(toolName) {
		// Read-only (list_* / task_output): task-auth + declared operation are
		// sufficient. Returning Allow short-circuits the generic unknown-tool
		// prompt; RoE/egress/target gate do not constrain remote C2 reads.
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	if res.Replay {
		// Idempotent replay of an existing action_id: no new dispatch happens
		// (the tool returns the existing c2_action), so no new approval prompt.
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	// Target-bearing mutating C2 tool: enforce the EXECUTING task's active RoE
	// (time windows, technique allow/deny, expiry, kill-switch) before asking
	// the operator. The generic canUseTool RoE block never runs for C2 execute/
	// stop because this precheck returns its own Allow after the per-call
	// approval; without this check C2 mutating tools would escape RoE entirely.
	if roeDecision := a.evaluateRoEAction(ctx, task.ID, toolName, input, platform.ClassifyToolAction(toolName, input)); roeDecision != nil {
		return roeDecision, nil
	}

	// Per-call, interactive-only approval. confirmInteractiveOnly is never
	// bypassed by --yes / AutoApprove / bypassPermissions and denies in
	// non-interactive (print/JSON) mode. It receives the full detail and
	// returns only when the operator types y/yes live.
	if !a.confirmInteractiveOnly(ctx, toolName, res.Detail, res.ApprovalReason) {
		code := "operator_denied"
		msg := fmt.Sprintf("operator declined C2 %s approval", res.Operation)
		if a.config != nil && a.config.PrintMode {
			code = "approval_required"
			msg = fmt.Sprintf("%s requires live interactive operator approval; non-interactive runs (including --yes) cannot approve C2 execute/stop", toolName)
		}
		// Persist the audit trail (and for execute a failed c2_actions row that
		// consumes the action_id, so a replay cannot execute); nothing is sent
		// to the adapter.
		broker.RecordDenied(ctx, res, code)
		a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionDeny, "plugin.c2_per_call_approval", res.AuditDetail, toolName, "")
		return deny(msg + " — " + res.AuditDetail), nil
	}

	// Issue the one-shot approval ticket for this exact tool call input. The
	// broker tool re-resolves fresh state and verifies the ticket fields
	// (plugin version/manifest hash, operation, session, target, command hash,
	// action id) before any request frame is written.
	broker.GrantApproval(res)
	a.appendPolicyDecisionAuditForTask(ctx, task.ID, platform.DecisionAllow, "plugin.c2_per_call_approval", res.AuditDetail, toolName, "")
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}
