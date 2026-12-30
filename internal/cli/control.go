package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin/c2broker"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

type toolApprovalStateKey struct{}

type toolApprovalState struct {
	rawInput    json.RawMessage
	modifiedRaw json.RawMessage
}

func (a *App) setModifiedApproval(promptID, normalizedJSON string) {
	promptID = strings.TrimSpace(promptID)
	if promptID == "" {
		return
	}
	a.approvalMu.Lock()
	if a.modifiedApprovals == nil {
		a.modifiedApprovals = make(map[string]string)
	}
	a.modifiedApprovals[promptID] = normalizedJSON
	a.approvalMu.Unlock()
}

func (a *App) takeModifiedApproval(promptID string) (string, bool) {
	promptID = strings.TrimSpace(promptID)
	if promptID == "" {
		return "", false
	}
	a.approvalMu.Lock()
	defer a.approvalMu.Unlock()
	if a.modifiedApprovals == nil {
		return "", false
	}
	val, ok := a.modifiedApprovals[promptID]
	if ok {
		delete(a.modifiedApprovals, promptID)
	}
	return val, ok
}

func (a *App) currentRemoteApprovalCh() chan string {
	a.webMu.Lock()
	defer a.webMu.Unlock()
	return a.remoteApprovalCh
}

func (a *App) hasModifiedApprovalState(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	st, _ := ctx.Value(toolApprovalStateKey{}).(*toolApprovalState)
	return st != nil && len(st.modifiedRaw) > 0
}

func (a *App) awaitApprovalLine(ctx context.Context, body, label string, leadingNewline bool) (string, error) {
	if a.asyncPromptHook != nil || a.promptHook != nil {
		return a.askOperatorPrompt(ctx, body, label, false)
	}
	if apvCh := a.currentRemoteApprovalCh(); apvCh != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		select {
		case choice := <-apvCh:
			return choice, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	return a.promptOnTerminal(body, label, leadingNewline)
}

// touchesSensitiveCredentialPath checks whether tool input references host
// credential locations (~/.ssh, ~/.aws, ~/.pwnterm, /etc/shadow, /etc/sudoers,
// ~/.kube, ~/.gnupg, ~/.docker/config.json, ~/.netrc, ~/.npmrc).
func touchesSensitiveCredentialPath(toolName string, input json.RawMessage) (bool, string) {
	home := storage.UserHomeDir()
	extraTokens := append([]string{
		"/.ssh/", "/.ssh", ".ssh/",
		"/.aws/", "/.aws", ".aws/",
		"/.kube/", "/.kube", ".kube/",
		"/.gnupg/", "/.gnupg", ".gnupg/",
	}, sensitiveHostTokens...)

	checkCandidate := func(candidate string) (bool, string) {
		c := strings.TrimSpace(candidate)
		if c == "" {
			return false, ""
		}
		if (c == "~" || strings.HasPrefix(c, "~/")) && home != "" {
			if c == "~" {
				c = home
			} else {
				c = filepath.Join(home, c[2:])
			}
		}
		lower := strings.ToLower(filepath.ToSlash(c))
		for _, tok := range extraTokens {
			if strings.Contains(lower, tok) {
				return true, tok
			}
		}
		return false, ""
	}

	var fields map[string]any
	if json.Unmarshal(input, &fields) == nil {
		for _, key := range []string{"target_file", "file_path", "path", "target_directory", "pattern", "config", "cwd"} {
			if v, ok := fields[key].(string); ok {
				if hit, tok := checkCandidate(v); hit {
					return true, fmt.Sprintf("%s.%s targets sensitive host path (%s)", toolName, key, tok)
				}
			}
		}
		if rawPaths, ok := fields["paths"].([]any); ok {
			for _, item := range rawPaths {
				if s, ok := item.(string); ok {
					if hit, tok := checkCandidate(s); hit {
						return true, fmt.Sprintf("%s.paths targets sensitive host path (%s)", toolName, tok)
					}
				}
			}
		}
	}

	switch toolName {
	case constants.ToolBash, "session_open", "session_send", "session_exec":
		rawLower := strings.ToLower(string(input))
		for _, tok := range extraTokens {
			if strings.Contains(rawLower, tok) {
				return true, fmt.Sprintf("%s command references sensitive host credential path (%s)", toolName, tok)
			}
		}
		for _, homeRef := range []string{"$home/.ssh", "~/.ssh", "$home/.aws", "~/.aws", "$home/.pwnterm", "~/.pwnterm", "$home/.kube", "~/.kube", "$home/.gnupg", "~/.gnupg"} {
			if strings.Contains(rawLower, homeRef) {
				return true, fmt.Sprintf("%s command references home credential directory (%s)", toolName, homeRef)
			}
		}
	}
	return false, ""
}

// ValidateModifiedToolInput enforces valid JSON object syntax, --readonly /
// --disallow-tools, ProxyPermissionPrecheck (~/.pwnterm block, proxy_profile
// validation & task route allowlist), sensitive host credential path checks,
// plugin gates, active RoE hard denials, and shell-safety hard blocks before
// operator-edited tool parameters (Edit & Allow) can execute.
func (a *App) ValidateModifiedToolInput(ctx context.Context, toolName string, raw json.RawMessage) error {
	if a == nil {
		return errors.New("CLI application is unavailable")
	}
	if ctx == nil {
		ctx = a.ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_, normJSON, jerr := daemon.ParseStrictJSONObject(string(raw))
	if jerr != nil {
		return jerr
	}
	cleanRaw := json.RawMessage(normJSON)

	if roDec := a.readOnlyAndDisallowedPrecheck(toolName, cleanRaw); roDec != nil && roDec.Behavior == types.PermissionBehaviorDeny {
		return errors.New(roDec.Message)
	}
	if a.permissionManager != nil {
		readOnly := a.toolIsReadOnly(toolName, cleanRaw)
		if res, perr := a.permissionManager.CheckPermission(ctx, toolName, cleanRaw, &types.ToolContext{ToolIsReadOnly: readOnly}); perr != nil {
			return perr
		} else if res != nil && res.Behavior == types.PermissionBehaviorDeny {
			return errors.New(res.Message)
		}
	}
	if err := a.pwntermHomeReadBlock(toolName, cleanRaw); err != nil {
		return err
	}
	if hit, why := touchesSensitiveCredentialPath(toolName, cleanRaw); hit {
		return errors.New(why)
	}
	if toolName == "configure_runtime" && !a.isBypassActive() {
		var rtReq tools.RuntimeConfigRequest
		if err := json.Unmarshal(cleanRaw, &rtReq); err != nil {
			return fmt.Errorf("invalid configure_runtime modifiedInput: %w", err)
		}
		if parsePermissionMode(rtReq.PermissionMode) == types.PermissionModeBypassPermissions {
			return errors.New("modifiedInput cannot enable bypassPermissions via Edit & Allow")
		}
	}

	if toolName == "configure_engagement" {
		if err := tools.ValidateProxyProfileArg(toolName, cleanRaw); err != nil {
			return err
		}
		var req tools.EngagementConfigRequest
		if err := json.Unmarshal(cleanRaw, &req); err != nil {
			return fmt.Errorf("invalid configure_engagement modifiedInput: %w", err)
		}
		if req.DefaultProxyProfile != nil || req.AllowedProxyProfiles != nil {
			return errors.New("modifiedInput cannot mutate task proxy profile policy via Edit & Allow")
		}
		if req.AllowedPlugins != nil {
			return errors.New("modifiedInput cannot widen task allowed_plugins via Edit & Allow")
		}
		if req.TargetGateEnabled != nil && !*req.TargetGateEnabled {
			return errors.New("modifiedInput cannot disable target_gate_enabled via Edit & Allow")
		}
	} else {
		if proxyDec, proxyErr := a.ProxyPermissionPrecheck(ctx, toolName, cleanRaw); proxyErr != nil {
			return proxyErr
		} else if proxyDec != nil && proxyDec.Behavior == types.PermissionBehaviorDeny {
			return errors.New(proxyDec.Message)
		}
	}

	if strictDec, strictErr := a.operatorOnlyPluginCLIPrecheck(ctx, toolName, cleanRaw); strictErr != nil {
		return strictErr
	} else if strictDec != nil && strictDec.Behavior == types.PermissionBehaviorDeny {
		return errors.New(strictDec.Message)
	}
	if toolName != "configure_engagement" && toolName != "plugin_install" {
		if plugDec, plugErr := a.pluginPermissionPrecheck(ctx, toolName, cleanRaw); plugErr != nil {
			return plugErr
		} else if plugDec != nil && plugDec.Behavior == types.PermissionBehaviorDeny {
			return errors.New(plugDec.Message)
		}
	}

	roeTask, roeTaskErr := a.currentTaskForPluginGateContext(ctx)
	if roeTaskErr != nil && strings.TrimSpace(tools.ProxyRunScopeFrom(ctx).TaskID) != "" {
		return fmt.Errorf("cannot evaluate RoE for the delegated run task: %w", roeTaskErr)
	}
	if roeTask != nil && a.platform != nil {
		cls := platform.ClassifyToolAction(toolName, cleanRaw)
		if pluginCls, ok := a.pluginMCPRoEClassification(toolName, cleanRaw); ok {
			cls = pluginCls
		}
		if cls.Technique != "" && cls.Technique != platform.TechniqueNonTarget {
			if rv, rerr := a.platform.Store().GetActiveRoE(ctx, roeTask.ID); rerr == nil {
				verdict := rv.RoE.EvaluateAction(cls, time.Now())
				if verdict.Outcome == platform.DecisionDeny {
					return fmt.Errorf("blocked by active RoE v%d (%s): %s", rv.Version, verdict.RuleID, verdict.Reason)
				}
			}
		}
	}

	if command, isShell := shellDerivedCommand(toolName, cleanRaw); isShell && strings.TrimSpace(command) != "" {
		if safety := utils.BashCommandIsSafe(command); safety.Behavior == "deny" {
			return fmt.Errorf("command blocked by shell safety policy: %s", safety.Message)
		}
	}
	return nil
}

func (a *App) canUseTool(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	state := &toolApprovalState{rawInput: input}
	ctx = context.WithValue(ctx, toolApprovalStateKey{}, state)

	decision, err := a.canUseToolInner(ctx, toolName, input)
	if err != nil || decision == nil || decision.Behavior != types.PermissionBehaviorAllow || len(state.modifiedRaw) == 0 {
		return decision, err
	}

	parsedMap, normJSON, jerr := daemon.ParseStrictJSONObject(string(state.modifiedRaw))
	if jerr != nil {
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  "modified approval input rejected: " + jerr.Error(),
		}, nil
	}
	if verr := a.ValidateModifiedToolInput(ctx, toolName, json.RawMessage(normJSON)); verr != nil {
		a.appendPolicyDecisionAudit(platform.DecisionDeny, "approval.modified_input", verr.Error(), toolName, "")
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  "modified approval input blocked by security precheck: " + verr.Error(),
		}, nil
	}
	if toolName == "configure_engagement" {
		var req tools.EngagementConfigRequest
		if json.Unmarshal([]byte(normJSON), &req) == nil {
			inc, _, _ := tools.NormalizeScopeEntries(req.IncludeScope, req.ExcludeScope)
			if len(inc) > 0 {
				a.rememberApprovedScopes(inc)
			}
		}
	} else if toolName == "add_task_scope" {
		var req struct {
			Target string `json:"target"`
		}
		if json.Unmarshal([]byte(normJSON), &req) == nil && strings.TrimSpace(req.Target) != "" {
			a.rememberApprovedScopes([]string{strings.TrimSpace(req.Target)})
		}
	}
	out := *decision
	out.UpdatedInput = parsedMap
	out.UserModified = true
	return &out, nil
}

func (a *App) canUseToolInner(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if roDecision := a.readOnlyAndDisallowedPrecheck(toolName, input); roDecision != nil {
		return roDecision, nil
	}
	if a.permissionManager == nil {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}
	readOnly := a.toolIsReadOnly(toolName, input)
	result, err := a.permissionManager.CheckPermission(ctx, toolName, input, &types.ToolContext{ToolIsReadOnly: readOnly})
	if err != nil {
		return nil, err
	}
	if result != nil && result.Behavior == types.PermissionBehaviorDeny {
		return &types.PermissionDecision{
			Behavior:       types.PermissionBehaviorDeny,
			Message:        result.Message,
			DecisionReason: result.DecisionReason,
		}, nil
	}

	// v3.2 Proxy Profiles gate. Runs BEFORE the taint/RoE/default-policy paths
	// and before any explicit-allow / --yes / bypassPermissions fast path:
	//   - proxy_profile on an unsupported tool, browser non-open actions, or
	//     combined with node/via is an explicit denial (never ignored);
	//   - task default/allowlist mutations require interactive-only operator
	//     confirmation (--yes cannot widen egress authorization);
	//   - every effective profile route must be task-bound + allowed and is
	//     denied while the global /proxy kill-switch is locked; accepted
	//     routes are audited without secrets.
	if proxyDecision, proxyErr := a.proxyPermissionPrecheck(ctx, toolName, input); proxyErr != nil {
		return nil, proxyErr
	} else if proxyDecision != nil {
		return proxyDecision, nil
	}

	// v3.3 plugin gate. Runs BEFORE any taint/RoE/default-policy/--yes/bypass
	// fast path:
	//   - configure_engagement allowed_plugins requires live interactive-only
	//     operator confirmation (--yes/AutoApprove/bypassPermissions cannot
	//     widen a task's plugin allowlist);
	//   - model-initiated `pwnterm plugin ...` shell commands are denied
	//     outright (plugin installation/lifecycle/grants are operator-only);
	//   - plugin-namespaced MCP tools (mcp__<plugin-id>__*) and c2_* tools
	//     require the plugin to be enabled and authorized for the active task.
	// The strict text backstop (plugin_cli_guard.go) runs first: it catches
	// `sh -c 'pwnterm plugin ...'`, `$(which pwnterm) tools ...` and scripting
	// wrappers that the command-position parser cannot see; the runtime
	// PWNTERM_AGENT_SUBPROCESS sentinel set on every Bash/session child closes
	// the remaining obfuscated forms.
	if strictDecision, strictErr := a.operatorOnlyPluginCLIPrecheck(ctx, toolName, input); strictErr != nil {
		return nil, strictErr
	} else if strictDecision != nil {
		return strictDecision, nil
	}
	if pluginDecision, pluginErr := a.pluginPermissionPrecheck(ctx, toolName, input); pluginErr != nil {
		return nil, pluginErr
	} else if pluginDecision != nil {
		return pluginDecision, nil
	}

	// P1-B target approval gate: disabling the gate via configure_engagement is
	// operator-only. Runs before any taint/RoE/--yes/bypassPermissions fast
	// path; the interactive-only [y/N] confirmation is never bypassed.
	if targetDecision, targetErr := a.targetGatePermissionPrecheck(ctx, toolName, input); targetErr != nil {
		return nil, targetErr
	} else if targetDecision != nil {
		return targetDecision, nil
	}

	// 2.0 Cross-Boundary Taint Guard (TRUST-03): once untrusted target data has
	// entered the session, sensitive host credential paths (~/.ssh, ~/.aws,
	// ~/.pwnterm/config.json, /etc/shadow) and host runtime/boundary mutations
	// require explicit interactive operator confirmation (never bypassed by --yes).
	if tainted, injAlert, src := a.isSessionTainted(); tainted {
		if hit, why := touchesSensitiveHostResource(toolName, input); hit {
			// When bypassPermissions is active and no prompt-injection alert fired,
			// routine runtime configuration updates proceed without nagging while
			// host credential paths (~/.ssh, ~/.aws, /etc/shadow) and RoE contract
			// proposals remain human-ratified.
			if !(a.isBypassActive() && !injAlert && toolName == "configure_runtime") {
				reason := fmt.Sprintf("Cross-boundary taint guard (tainted by %s): %s", src, why)
				if injAlert {
					reason = "PROMPT-INJECTION ALERT — " + reason
				}
				if !a.confirmInteractiveOnly(ctx, toolName, compactPolicyDetail(input), reason) {
					a.appendPolicyDecisionAudit(platform.DecisionDeny, "trust.cross_boundary_taint", reason, toolName, "host_sensitive")
					return &types.PermissionDecision{
						Behavior: types.PermissionBehaviorDeny,
						Message:  "blocked by cross-boundary taint guard: " + reason,
					}, nil
				}
			}
		}
	}

	// 2.0 Active RoE Policy Decision Point (ROE-05): pre-execution enforcement of
	// killSwitch, expiresAt, timeWindows, forbiddenSystems, technique allow/deny,
	// and raw-socket scope_unverifiable actions. RoE Deny is NEVER bypassed by --yes
	// or bypassPermissions.
	//
	// The RoE is evaluated against the task the call is EXECUTING for: a
	// sub-agent run carries its delegated task on ProxyRunScope.TaskID, so
	// its target/time-window checks use task B's RoE, never the UI-active
	// task A's. An explicit run task that cannot be loaded fails closed (it
	// never silently degrades to the active task). Main-session calls fall
	// back to the active task.
	roeTask, roeTaskErr := a.currentTaskForPluginGateContext(ctx)
	if roeTaskErr != nil && strings.TrimSpace(tools.ProxyRunScopeFrom(ctx).TaskID) != "" {
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "roe.run_task", roeTaskErr.Error(), toolName, "")
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  "cannot evaluate RoE for the delegated run task: " + roeTaskErr.Error(),
		}, nil
	}
	if roeTask != nil && a.platform != nil {
		tid := roeTask.ID
		cls := platform.ClassifyToolAction(toolName, input)
		// Read-only plugin MCP tools are manifest-declared and task-gated; do
		// not treat them as scope-unverifiable external MCP actions. Tools with
		// manifest scopeArgs are reclassified as recon against those targets so
		// RoE target/time-window checks still apply.
		if pluginCls, ok := a.pluginMCPRoEClassification(toolName, input); ok {
			cls = pluginCls
		}
		if roeDecision := a.evaluateRoEAction(ctx, tid, toolName, input, cls); roeDecision != nil {
			return roeDecision, nil
		}
	}

	// Hard shell-safety gate shared by Bash and the shell-derived session tools.
	// It runs even after a broad allow rule/bypass match so dangerous constructs
	// are denied and ambiguous ones require explicit approval.
	if command, isShellDerived := shellDerivedCommand(toolName, input); isShellDerived && strings.TrimSpace(command) != "" {
		switch safety := utils.BashCommandIsSafe(command); safety.Behavior {
		case "deny":
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  "command blocked by shell safety policy: " + safety.Message,
			}, nil
		case "ask":
			if !a.confirmToolExecution(ctx, toolName, command, safety.Message) {
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  "user declined command: " + safety.Message,
				}, nil
			}
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		}
	}

	// Scope expansion must be confirmed by the operator. The tool itself calls
	// canUseTool again after the executor already asked; dedupe by target.
	if toolName == "add_task_scope" {
		var payload struct {
			Target string `json:"target"`
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(input, &payload)
		target := strings.TrimSpace(payload.Target)
		if a.isScopeApproved(target) {
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		}
		detail := target
		if payload.Reason != "" {
			detail += " (" + payload.Reason + ")"
		}
		if !a.confirmSingleAction(ctx, toolName, detail, "Expand authorized engagement scope") {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  "operator declined scope expansion for " + target,
			}, nil
		}
		if !a.hasModifiedApprovalState(ctx) {
			a.rememberApprovedScopes([]string{target})
		}
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	// Honor explicit ask rules configured by the operator.
	if result != nil && result.Behavior == types.PermissionBehaviorAsk &&
		result.DecisionReason != nil && result.DecisionReason.Type == "rule" {
		if !a.confirmToolExecution(ctx, toolName, string(input), result.Message) {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  "user declined: " + result.Message,
			}, nil
		}
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	// An explicit allow rule or an allowing mode (bypassPermissions,
	// acceptEdits for file edits, plan mode for read-only tools) wins over the
	// default policy. Shell safety above still applied.
	if result != nil && result.Behavior == types.PermissionBehaviorAllow {
		// Escalating into bypassPermissions via configure_runtime always requires
		// explicit secondary confirmation when not already in bypass mode.
		if toolName == "configure_runtime" && !a.isBypassActive() {
			var req tools.RuntimeConfigRequest
			if json.Unmarshal(input, &req) == nil && parsePermissionMode(req.PermissionMode) == types.PermissionModeBypassPermissions {
				if !a.confirmBypassActivation(ctx, toolName, runtimePolicyDetail(req)) {
					return &types.PermissionDecision{
						Behavior: types.PermissionBehaviorDeny,
						Message:  "operator declined enabling bypassPermissions",
					}, nil
				}
			}
		}
		if toolName == "configure_engagement" && !a.hasModifiedApprovalState(ctx) {
			var req tools.EngagementConfigRequest
			if json.Unmarshal(input, &req) == nil {
				inc, _, _ := tools.NormalizeScopeEntries(req.IncludeScope, req.ExcludeScope)
				if len(inc) > 0 {
					a.rememberApprovedScopes(inc)
				}
			}
		}
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	// Default ask: apply the documented default safe policy. Read-only, scoped
	// workbench and benign-Bash operations proceed; writes, arbitrary network
	// fetches, mutating MCP tools, runtime/proxy changes and unknown tools are
	// explicitly confirmed.
	return a.applyDefaultToolPolicy(ctx, toolName, input, readOnly), nil
}

// evaluateRoEAction enforces the active RoE of taskID for one classified
// action. It returns a PermissionDecision when the action must be denied (or an
// operator confirmation was declined), and nil when the action may proceed.
//
// It is shared by the generic canUseTool RoE block and the C2 permission
// precheck: C2 mutating tools (c2_task_execute/c2_task_stop) carry their own
// per-call interactive approval ticket and return Allow from the precheck, so
// they would otherwise bypass the generic RoE block entirely. Evaluating the
// RoE here makes the run task's time-window / technique / expiry / kill-switch
// rules apply to target-bearing C2 tools as well.
func (a *App) evaluateRoEAction(ctx context.Context, taskID, toolName string, input json.RawMessage, cls platform.ActionClassification) *types.PermissionDecision {
	if a == nil || a.platform == nil || strings.TrimSpace(taskID) == "" {
		return nil
	}
	if cls.Technique == "" || cls.Technique == platform.TechniqueNonTarget {
		return nil
	}
	rv, rerr := a.platform.Store().GetActiveRoE(ctx, taskID)
	if rerr != nil {
		a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionDeny, "roe.resolve_error", "cannot load active RoE: "+rerr.Error(), toolName, cls.Technique)
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  "blocked: cannot load active RoE for task " + taskID + ": " + rerr.Error(),
		}
	}
	verdict := rv.RoE.EvaluateAction(cls, time.Now())
	switch verdict.Outcome {
	case platform.DecisionDeny:
		a.appendPolicyDecisionAuditForTask(ctx, taskID, verdict.Outcome, verdict.RuleID, verdict.Reason, toolName, verdict.Technique)
		a.recordDeniedRelayPrecheck(ctx, taskID, toolName, input, cls, rv, verdict)
		msg := fmt.Sprintf("blocked by active RoE v%d (%s): %s", rv.Version, verdict.RuleID, verdict.Reason)
		switch verdict.RuleID {
		case "roe.targets.empty_include", "roe.targets.no_include":
			msg += " (task has no authorized scope)"
		case "roe.targets.not_included", "roe.targets.exclude", "roe.targets.forbidden_system", "roe.targets.private_ip_denied", "roe.targets.out_of_scope", "roe.targets.excluded", "roe.targets.private_ip":
			msg += " (target is outside the authorized scope)"
		}
		if verdict.WaitingWindow && verdict.ResumeAfter != nil {
			msg += fmt.Sprintf(" (next authorized window opens at %s)", verdict.ResumeAfter.Format(time.RFC3339))
		}
		return &types.PermissionDecision{
			Behavior: types.PermissionBehaviorDeny,
			Message:  msg,
		}
	case platform.DecisionAsk:
		if verdict.RuleID == "roe.scope_unverifiable" {
			if !a.confirmToolExecution(ctx, toolName, compactPolicyDetail(input), verdict.Reason) {
				a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionDeny, verdict.RuleID, "operator declined: "+verdict.Reason, toolName, verdict.Technique)
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  "operator confirmation required by RoE (" + verdict.RuleID + "): " + verdict.Reason,
				}
			}
			a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionAllow, verdict.RuleID, "approved unverified-scope RoE action", toolName, verdict.Technique)
		} else if verdict.RuleID == "roe.approvals.high_risk_technique" && !strings.EqualFold(rv.RoE.Approvals.HighRiskTechnique, "pre_approved") {
			if !a.isBypassActive() && !a.confirmInteractiveOnly(ctx, toolName, compactPolicyDetail(input), verdict.Reason) {
				a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionDeny, verdict.RuleID, "operator declined: "+verdict.Reason, toolName, verdict.Technique)
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  "operator confirmation required by RoE (" + verdict.RuleID + "): " + verdict.Reason,
				}
			}
			a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionAllow, verdict.RuleID, "operator approved high-risk RoE action", toolName, verdict.Technique)
		}
	}
	return nil
}

// askOperatorPrompt dispatches an operator prompt to the active TUI session.
// Slash commands run on the TUI loop goroutine and use the synchronous hook;
// tool/engine goroutines route through the session's prompt request channel so
// only one reader touches keystrokes at a time.
func (a *App) askOperatorPrompt(ctx context.Context, message, label string, secret bool) (string, error) {
	if a.asyncPromptHook != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		return a.asyncPromptHook(ctx, message, label, secret)
	}
	if a.promptHook != nil {
		full := label
		if strings.TrimSpace(message) != "" {
			full = message + "\n" + label
		}
		return a.promptHook(full, secret)
	}
	return a.promptOnTerminal(message, label, false)
}

// confirmToolExecution asks the operator to approve a risky tool call. Choosing
// "a" / "always" whitelists the tool for the remainder of the current session
// (hard "deny" shell-safety rules still run prior to this prompt).
func (a *App) confirmToolExecution(ctx context.Context, toolName, detail, reason string) bool {
	return a.confirmExecution(ctx, toolName, detail, reason, true)
}

// confirmSingleAction asks for a one-off [y/N] confirmation without offering a
// blanket session-wide tool bypass (used for per-domain scope expansion).
func (a *App) confirmSingleAction(ctx context.Context, toolName, detail, reason string) bool {
	return a.confirmExecution(ctx, toolName, detail, reason, false)
}

// confirmInteractiveOnly demands a live human [y/N] confirmation and is NEVER
// bypassed by --yes (AutoApprove) or bypassPermissions. Used for RoE mutations,
// high-risk RoE techniques, scope_unverifiable raw-socket tools, and
// cross-boundary taint escalations.
func (a *App) confirmInteractiveOnly(ctx context.Context, toolName, detail, reason string) bool {
	if a.config.PrintMode {
		fmt.Fprintf(os.Stderr, "[roe/taint] denied %s in non-interactive mode (--yes does not bypass): %s\n", toolName, reason)
		return false
	}
	preview := strings.TrimSpace(detail)
	// The C2 execute approval card is built by the broker to at most
	// c2broker.ApprovalDetailMaxBytes so its full operation id, args and
	// command hash are never silently cut. Keep this preview capacity above
	// that bound (and cap arbitrary oversized tool details).
	const approvalPreviewLimit = c2broker.ApprovalDetailMaxBytes + 256
	if len(preview) > approvalPreviewLimit {
		preview = preview[:approvalPreviewLimit] + "..."
	}
	var tid, ikey, rawInputStr string
	if st, ok := ctx.Value(toolApprovalStateKey{}).(*toolApprovalState); ok && st != nil {
		rawInputStr = strings.TrimSpace(string(st.rawInput))
	}
	a.taskMu.RLock()
	if a.task != nil {
		tid, ikey = a.task.ID, a.task.IssueKey
	}
	a.taskMu.RUnlock()
	promptID := platform.NewID("apv")
	liveBuf := a.ensureLiveBuffer()
	liveBuf.SetPendingApproval(&daemon.PendingApprovalPrompt{
		ID:               promptID,
		ToolName:         toolName,
		ToolInput:        rawInputStr,
		Detail:           preview,
		Reason:           reason,
		AllowSessionTool: false,
		TaskID:           tid,
		IssueKey:         ikey,
	})
	defer func() {
		_, _ = a.takeModifiedApproval(promptID)
		liveBuf.SetPendingApproval(nil)
	}()

	body := approvalCard(toolName, reason, preview)
	label := "Explicit operator ratification required — Proceed? [y/N]: "
	line, _ := a.awaitApprovalLine(ctx, body, label, true)
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		if modRaw, ok := a.takeModifiedApproval(promptID); ok {
			if st, ok := ctx.Value(toolApprovalStateKey{}).(*toolApprovalState); ok && st != nil {
				st.modifiedRaw = json.RawMessage(modRaw)
			}
		}
		return true
	default:
		return false
	}
}

// isBypassActive reports whether tool confirmation prompts are globally
// auto-approved (--yes / AutoApprove or active bypassPermissions mode).
func (a *App) isBypassActive() bool {
	if a == nil {
		return false
	}
	if a.config != nil && a.config.AutoApprove {
		return true
	}
	return a.permissionManager != nil && a.permissionManager.GetMode() == types.PermissionModeBypassPermissions
}

func (a *App) markBypassRatified() {
	a.approvalMu.Lock()
	a.bypassRatifiedAt = time.Now()
	a.approvalMu.Unlock()
}

func (a *App) bypassRecentlyRatified() bool {
	a.approvalMu.Lock()
	defer a.approvalMu.Unlock()
	return !a.bypassRatifiedAt.IsZero() && time.Since(a.bypassRatifiedAt) < 10*time.Second
}

// confirmBypassActivation demands an explicit secondary [y/N] confirmation
// whenever switching from a non-bypass permission mode into bypassPermissions.
// Once ratified, subsequent tool calls in bypassPermissions no longer prompt.
func (a *App) confirmBypassActivation(ctx context.Context, toolName, detail string) bool {
	if a.isBypassActive() || a.bypassRecentlyRatified() {
		return true
	}
	reason := "Enable bypassPermissions (auto-approve subsequent tool & scope prompts; RoE & hard shell blocks remain active)"
	if a.config != nil && a.config.PrintMode {
		fmt.Fprintf(os.Stderr, "[permission] denied %s in non-interactive mode: %s\n", toolName, reason)
		return false
	}
	if !a.confirmInteractiveOnly(ctx, toolName, detail, reason) {
		return false
	}
	a.markBypassRatified()
	return true
}

func (a *App) confirmExecution(ctx context.Context, toolName, detail, reason string, allowSessionTool bool) bool {
	if a.config.PrintMode {
		if a.isBypassActive() {
			return true
		}
		fmt.Fprintf(os.Stderr, "[permission] denied %s in non-interactive mode: %s\n", toolName, reason)
		return false
	}
	if a.isBypassActive() {
		return true
	}
	preview := strings.TrimSpace(detail)
	// The C2 execute approval card is built by the broker to at most
	// c2broker.ApprovalDetailMaxBytes so its full operation id, args and
	// command hash are never silently cut. Keep this preview capacity above
	// that bound (and cap arbitrary oversized tool details).
	const approvalPreviewLimit = c2broker.ApprovalDetailMaxBytes + 256
	if len(preview) > approvalPreviewLimit {
		preview = preview[:approvalPreviewLimit] + "..."
	}
	toolKey := "tool:" + toolName
	exactKey := toolName + "\x00" + reason + "\x00" + preview
	a.approvalMu.Lock()
	if a.sessionAllowed != nil && (a.sessionAllowed[exactKey] || (allowSessionTool && a.sessionAllowed[toolKey])) {
		a.approvalMu.Unlock()
		return true
	}
	a.approvalMu.Unlock()

	var tid, ikey, rawInputStr string
	if st, ok := ctx.Value(toolApprovalStateKey{}).(*toolApprovalState); ok && st != nil {
		rawInputStr = strings.TrimSpace(string(st.rawInput))
	}
	a.taskMu.RLock()
	if a.task != nil {
		tid, ikey = a.task.ID, a.task.IssueKey
	}
	a.taskMu.RUnlock()
	promptID := platform.NewID("apv")
	liveBuf := a.ensureLiveBuffer()
	liveBuf.SetPendingApproval(&daemon.PendingApprovalPrompt{
		ID:               promptID,
		ToolName:         toolName,
		ToolInput:        rawInputStr,
		Detail:           preview,
		Reason:           reason,
		AllowSessionTool: allowSessionTool,
		TaskID:           tid,
		IssueKey:         ikey,
	})
	defer func() {
		_, _ = a.takeModifiedApproval(promptID)
		liveBuf.SetPendingApproval(nil)
	}()

	body := approvalCard(toolName, reason, preview)
	label := "Proceed? [y/N]: "
	if allowSessionTool {
		label = fmt.Sprintf("Proceed? [y/N] or [a]lways for this session (allow %s): ", toolName)
	}
	line, _ := a.awaitApprovalLine(ctx, body, label, true)
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		if modRaw, ok := a.takeModifiedApproval(promptID); ok {
			if st, ok := ctx.Value(toolApprovalStateKey{}).(*toolApprovalState); ok && st != nil {
				st.modifiedRaw = json.RawMessage(modRaw)
			}
		}
		return true
	case "a", "always":
		if modRaw, ok := a.takeModifiedApproval(promptID); ok {
			if st, ok := ctx.Value(toolApprovalStateKey{}).(*toolApprovalState); ok && st != nil {
				st.modifiedRaw = json.RawMessage(modRaw)
			}
			// Never record a blanket session-wide allow when parameters were edited.
			return true
		}
		if !allowSessionTool {
			return true
		}
		a.approvalMu.Lock()
		if a.sessionAllowed == nil {
			a.sessionAllowed = map[string]bool{}
		}
		a.sessionAllowed[toolKey] = true
		a.approvalMu.Unlock()
		return true
	default:
		return false
	}
}

// approvalCard renders a bounded, aligned approval prompt. Multi-line details
// are wrapped so long commands remain readable inside the box.
func approvalCard(toolName, reason, detail string) string {
	const width = 68
	inner := width - 4
	title := toolName + " requires approval"
	if maxTitle := width - 8; displayWidth(title) > maxTitle {
		title = fitDisplay(title, maxTitle)
	}
	dashes := width - 5 - displayWidth(title)
	if dashes < 0 {
		dashes = 0
	}
	row := func(content string) string {
		content = fitDisplay(content, inner)
		pad := inner - displayWidth(content)
		if pad < 0 {
			pad = 0
		}
		return "│ " + content + strings.Repeat(" ", pad) + " │"
	}
	var b strings.Builder
	b.WriteString("╭─ " + title + " " + strings.Repeat("─", dashes) + "╮\n")
	b.WriteString(row("Tool    "+toolName) + "\n")
	b.WriteString(row("Reason  "+reason) + "\n")
	const detailPrefix = "Detail  "
	lines := strings.Split(strings.TrimSpace(detail), "\n")
	if len(lines) == 0 {
		lines = []string{""}
	}
	// C2 execute cards carry up to ~11 logical lines (full command/args/hash);
	// keep enough capacity that they are never silently truncated (the loop
	// still prints an explicit "… (truncated)" marker if this is exceeded).
	const maxDetailLines = 24
	for i, line := range lines {
		if i >= maxDetailLines {
			b.WriteString(row(strings.Repeat(" ", len(detailPrefix))+"… (truncated)") + "\n")
			break
		}
		text := strings.TrimRight(line, "\r")
		prefix := strings.Repeat(" ", len(detailPrefix))
		if i == 0 {
			prefix = detailPrefix
		}
		wrapped := wrapDisplay(text, inner-len(detailPrefix))
		if len(wrapped) == 0 {
			wrapped = []string{""}
		}
		for j, part := range wrapped {
			if i == 0 && j == 0 {
				b.WriteString(row(prefix+part) + "\n")
				continue
			}
			b.WriteString(row(prefix+part) + "\n")
		}
	}
	b.WriteString("╰" + strings.Repeat("─", width-2) + "╯")
	return strings.TrimRight(b.String(), "\n")
}

// wrapDisplay wraps plain text to a cell budget without breaking wide runes.
func wrapDisplay(text string, max int) []string {
	if max <= 0 || displayWidth(text) <= max {
		return []string{text}
	}
	var out []string
	var current []rune
	width := 0
	for _, r := range text {
		w := runeCellWidth(r)
		if width+w > max && len(current) > 0 {
			out = append(out, string(current))
			current = nil
			width = 0
		}
		current = append(current, r)
		width += w
	}
	if len(current) > 0 {
		out = append(out, string(current))
	}
	return out
}

// EnterPlanMode switches the session into plan permission mode.
func (a *App) EnterPlanMode(ctx context.Context, goal string) error {
	if a.permissionManager == nil {
		return fmt.Errorf("permission manager is not configured")
	}
	if !a.planMode {
		a.prePlanMode = a.permissionManager.GetMode()
	}
	a.planMode = true
	a.permissionManager.SetMode(types.PermissionModePlan)
	return nil
}

// ExitPlanMode asks the operator to approve the plan and restores the mode.
func (a *App) ExitPlanMode(ctx context.Context, planSummary string) (bool, error) {
	planSummary = strings.TrimSpace(planSummary)
	if planSummary == "" {
		return false, fmt.Errorf("plan summary is required to exit plan mode")
	}
	if a.config.PrintMode && !a.config.AutoApprove {
		return false, fmt.Errorf("cannot approve plan mode exit in non-interactive print mode")
	}
	if !a.config.PrintMode {
		var line string
		if a.asyncPromptHook != nil || a.promptHook != nil {
			line, _ = a.askOperatorPrompt(ctx, "Approve plan?\n\n"+planSummary, "Proceed? [y/N] ", false)
		} else {
			line, _ = a.promptOnTerminal("Approve plan?\n\n"+planSummary, "Proceed? [y/N] ", true)
		}
		if ans := strings.ToLower(strings.TrimSpace(line)); ans != "y" && ans != "yes" {
			return false, nil
		}
	}
	mode := a.prePlanMode
	if mode == "" {
		mode = types.PermissionModeDefault
	}
	a.permissionManager.SetMode(mode)
	a.planMode = false
	a.prePlanMode = ""
	return true, nil
}

// promptOnTerminal renders a terminal prompt while pausing any active spinner,
// then reads one line from the shared REPL reader. It prevents spinner frames
// from overwriting approval/credential prompts in cooked REPL mode.
func (a *App) promptOnTerminal(message, label string, leadingNewline bool) (string, error) {
	resume := suspendActiveSpinner()
	defer resume()
	fmt.Fprint(os.Stderr, "\r\x1b[2K")
	if leadingNewline {
		fmt.Fprintln(os.Stderr)
	}
	if strings.TrimSpace(message) != "" {
		fmt.Fprintln(os.Stderr, message)
	}
	fmt.Fprint(os.Stderr, label)
	return a.readLine()
}

// readLine reads one line from the shared REPL reader when available so
// buffered input is not lost between prompts.
func (a *App) readLine() (string, error) {
	if a.reader == nil {
		return bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return a.reader.ReadString('\n')
}
