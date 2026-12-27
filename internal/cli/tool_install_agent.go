package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// ---------------------------------------------------------------------------
// Agent-facing catalog tool installer: tool_install (operator-approved).
//
// Security model (mirrors plugin_install):
//   - Deferred behind ToolSearch (never resident) and hidden from SubAgentTools
//     and --readonly sessions.
//   - NEVER installs on the model's say-so. toolInstallPrecheck runs inside
//     canUseTool BEFORE any --yes / AutoApprove / bypassPermissions fast path:
//     non-interactive / print / JSON / daemon / subagent / plan runs are denied
//     before any host mutation, active RoE is enforced fail-closed, cross-
//     boundary taint / prompt-injection alerts are mirrored into the approval
//     card, and only embedded catalog.json packs + whitelisted package managers
//     (brew, apt, go, pipx, cargo) are accepted.
//   - Only after the live operator types y at confirmInteractiveOnly is a
//     one-shot approval ticket issued for the exact SHA-256-fingerprinted plan.
// ---------------------------------------------------------------------------

const (
	toolInstallApprovalTTL = 2 * time.Minute
	toolInstallExecTimeout = 5 * time.Minute
)

type toolInstallPlan struct {
	Pack             catalog.Pack
	SkillPath        string
	SkillInstalled   bool
	BinaryOnPath     bool
	BinaryName       string
	BinaryPath       string
	RunBinary        bool
	Method           catalog.InstallMethod
	AlreadySatisfied bool
}

func (p toolInstallPlan) fingerprint(taskID string) string {
	h := sha256.New()
	parts := []string{
		"tool_install/v1",
		strings.TrimSpace(taskID),
		p.Pack.Name,
		p.SkillPath,
		fmt.Sprintf("run=%v", p.RunBinary),
		p.Method.Manager,
		p.Method.Command,
	}
	for _, part := range parts {
		_, _ = h.Write([]byte(part))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func (a *App) grantToolInstallApproval(key string) {
	if a == nil || key == "" {
		return
	}
	now := time.Now()
	a.toolInstallMu.Lock()
	if a.toolInstallApprovals == nil {
		a.toolInstallApprovals = map[string]time.Time{}
	}
	for k, exp := range a.toolInstallApprovals {
		if now.After(exp) {
			delete(a.toolInstallApprovals, k)
		}
	}
	a.toolInstallApprovals[key] = now.Add(toolInstallApprovalTTL)
	a.toolInstallMu.Unlock()
}

func (a *App) consumeToolInstallApproval(key string) bool {
	if a == nil || key == "" {
		return false
	}
	now := time.Now()
	a.toolInstallMu.Lock()
	defer a.toolInstallMu.Unlock()
	exp, ok := a.toolInstallApprovals[key]
	if !ok {
		return false
	}
	delete(a.toolInstallApprovals, key)
	return now.Before(exp)
}

func (a *App) dropToolInstallApprovals() {
	if a == nil {
		return
	}
	a.toolInstallMu.Lock()
	a.toolInstallApprovals = nil
	a.toolInstallMu.Unlock()
}

func (a *App) resolveToolInstallPlan(req tools.CatalogToolInstallRequest) (toolInstallPlan, error) {
	if a == nil || a.catalog == nil || a.catalog.Catalog() == nil {
		return toolInstallPlan{}, fmt.Errorf("tool_install is unavailable: embedded tool catalog is not initialized")
	}
	pack, ok := a.catalog.Catalog().Find(req.Name)
	if !ok {
		return toolInstallPlan{}, fmt.Errorf("catalog pack %q not found in embedded tool_catalog; call tool_catalog(action=\"search\") to inspect supported tools", req.Name)
	}
	binName, binPath, onPath := pack.DetectBinary()
	skillInstalled := a.catalog.InstalledOnDisk(pack.Name)
	skillPath := filepath.Join(storage.Current().SkillsDir, pack.Name, "SKILL.md")

	runBinary := !onPath || req.Manager != ""
	if req.InstallBinary != nil {
		runBinary = *req.InstallBinary
	}
	if !runBinary && req.Manager != "" {
		return toolInstallPlan{}, fmt.Errorf("invalid tool_install input: \"manager\" cannot be set when install_binary is false")
	}

	plan := toolInstallPlan{
		Pack:           pack,
		SkillPath:      skillPath,
		SkillInstalled: skillInstalled,
		BinaryOnPath:   onPath,
		BinaryName:     binName,
		BinaryPath:     binPath,
		RunBinary:      runBinary,
	}
	if !runBinary && skillInstalled && onPath {
		plan.AlreadySatisfied = true
		return plan, nil
	}
	if runBinary {
		method, err := catalog.SelectAgentInstallMethod(pack, req.Manager)
		if err != nil {
			return toolInstallPlan{}, err
		}
		plan.Method = method
	}
	return plan, nil
}

func (a *App) toolInstallTaintWarning(input json.RawMessage) string {
	tainted, injAlert, src := a.isSessionTainted()
	if !tainted {
		return ""
	}
	_, why := touchesSensitiveHostResource(tools.ToolInstallName, input)
	if strings.TrimSpace(why) == "" {
		why = "tool_install installs an embedded catalog adapter skill and/or host security tool package"
	}
	w := fmt.Sprintf("Cross-boundary taint guard (tainted by %s): %s", src, why)
	if injAlert {
		w = "PROMPT-INJECTION ALERT — " + w
	}
	return w
}

func (a *App) toolInstallRoEDecision(ctx context.Context, taskID string, input json.RawMessage) *types.PermissionDecision {
	if a == nil || a.platform == nil || a.platform.Store() == nil || strings.TrimSpace(taskID) == "" {
		return nil
	}
	cls := platform.ClassifyToolAction(tools.ToolInstallName, input)
	if d := a.evaluateRoEAction(ctx, taskID, tools.ToolInstallName, input, cls); d != nil {
		return d
	}
	rv, err := a.platform.Store().GetActiveRoE(ctx, taskID)
	if err != nil {
		return nil
	}
	roe := rv.RoE
	now := time.Now()
	denyRoe := func(ruleID, reason string) *types.PermissionDecision {
		msg := fmt.Sprintf("blocked by active RoE v%d (%s): %s", rv.Version, ruleID, reason)
		a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionDeny, ruleID, reason, tools.ToolInstallName, platform.TechniqueLocalAdmin)
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	if roe.Authorization.KillSwitch {
		return denyRoe("roe.authorization.kill_switch", "engagement emergency stop (kill switch) is active")
	}
	if exp := strings.TrimSpace(roe.Authorization.ExpiresAt); exp != "" {
		parsed, perr := time.Parse(time.RFC3339, exp)
		if perr != nil || !now.Before(parsed) {
			return denyRoe("roe.authorization.expired", "engagement authorization is expired or invalid")
		}
	}
	n := roe.Normalized()
	for _, d := range n.Techniques.Deny {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == platform.TechniqueLocalAdmin || d == "*" {
			return denyRoe("roe.techniques.deny", fmt.Sprintf("technique %q is denied by active RoE (tool_install is a local_admin host mutation)", platform.TechniqueLocalAdmin))
		}
	}
	return nil
}

func formatToolInstallApprovalCard(plan toolInstallPlan, taintWarning string, proxyPinned bool) string {
	var b strings.Builder
	if strings.TrimSpace(taintWarning) != "" {
		fmt.Fprintf(&b, "WARNING: %s\n", taintWarning)
	}
	fmt.Fprintf(&b, "tool: %s (category=%s, risk=%s)\n", plan.Pack.Name, plan.Pack.Category, plan.Pack.Risk)
	fmt.Fprintf(&b, "summary: %s\n", plan.Pack.Summary)
	if plan.BinaryOnPath {
		fmt.Fprintf(&b, "host binary: already on PATH (%s -> %s)\n", plan.BinaryName, plan.BinaryPath)
	} else {
		b.WriteString("host binary: missing on PATH\n")
	}
	if plan.SkillInstalled {
		fmt.Fprintf(&b, "adapter skill: installed (%s — will refresh)\n", plan.SkillPath)
	} else {
		fmt.Fprintf(&b, "adapter skill: will install %s\n", plan.SkillPath)
	}
	if plan.RunBinary {
		fmt.Fprintf(&b, "package command [%s]: %s", plan.Method.Manager, plan.Method.Command)
		if proxyPinned {
			b.WriteString("\negress note: OS package manager runs directly on the host (outside target-scoped /proxy)")
		}
	} else {
		b.WriteString("package command: (none — adapter SKILL.md only)")
	}
	return b.String()
}

func (a *App) toolInstallPrecheck(ctx context.Context, input json.RawMessage) (*types.PermissionDecision, error) {
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	auditDeny := func(taskID, reason string) {
		if strings.TrimSpace(taskID) != "" {
			a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionDeny, "catalog.agent_tool_install", reason, tools.ToolInstallName, "")
			return
		}
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "catalog.agent_tool_install", reason, tools.ToolInstallName, "")
	}

	if a == nil || a.catalog == nil {
		return deny("tool_install is unavailable: embedded tool catalog is not initialized"), nil
	}
	if pluginInstallDelegatedContext(ctx) {
		msg := "tool_install is not available to subagents, delegated runs or autonomous workers: only the interactive main session can propose a catalog tool install, and the live operator must approve it; nothing was installed"
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "catalog.agent_tool_install", msg, tools.ToolInstallName, "")
		return deny(msg), nil
	}
	if a.planMode || (a.permissionManager != nil && a.permissionManager.GetMode() == types.PermissionModePlan) {
		msg := "tool_install is denied in plan mode (read-only planning cannot install adapter skills or host packages); exit plan mode first and propose it again; nothing was installed"
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "catalog.agent_tool_install", msg, tools.ToolInstallName, "")
		return deny(msg), nil
	}
	if a.isReadOnlySession() {
		msg := "tool_install is blocked in --readonly mode; nothing was installed"
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "catalog.agent_tool_install", msg, tools.ToolInstallName, "")
		return deny(msg), nil
	}
	if a.egressGateway != nil {
		if up := a.egressGateway.UpstreamStatus(); up.Locked {
			msg := fmt.Sprintf("tool_install is blocked while the outbound egress proxy kill-switch is LOCKED (%s); restore or clear /proxy first; nothing was installed", up.LockReason)
			a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionDeny, "catalog.agent_tool_install", msg, tools.ToolInstallName, "")
			return deny(msg), nil
		}
	}

	req, derr := tools.DecodeToolInstallRequest(input)
	if derr != nil {
		auditDeny("", derr.Error())
		return deny(derr.Error() + " — nothing was installed"), nil
	}

	var taskID string
	if task, terr := a.currentTaskForPluginGateContext(ctx); terr != nil {
		msg := "tool_install cannot resolve the executing task: " + terr.Error() + " — nothing was installed"
		auditDeny("", msg)
		return deny(msg), nil
	} else if task != nil {
		taskID = task.ID
	}

	if a.config != nil && (a.config.PrintMode || a.config.JSON) {
		msg := "tool_install requires live interactive operator approval; non-interactive/print/JSON runs (including --yes and AutoApprove) cannot approve a catalog tool install; nothing was installed"
		auditDeny(taskID, msg)
		return deny(msg), nil
	}
	if !a.liveOperatorApprovalAvailable() {
		msg := "tool_install requires a live interactive operator [y/N] approval prompt, but no interactive operator input is available in this run (daemon/headless/non-interactive); nothing was installed — --yes/AutoApprove/bypassPermissions cannot bypass the operator"
		auditDeny(taskID, msg)
		return deny(msg), nil
	}

	if taskID != "" {
		if roeDecision := a.toolInstallRoEDecision(ctx, taskID, input); roeDecision != nil {
			auditDeny(taskID, "RoE denied tool_install: "+roeDecision.Message)
			return roeDecision, nil
		}
	}

	plan, perr := a.resolveToolInstallPlan(req)
	if perr != nil {
		auditDeny(taskID, perr.Error())
		return deny(perr.Error() + " — nothing was installed"), nil
	}

	// Read-only fast-path: both binary on PATH and SKILL.md are already present
	// and no binary reinstall was requested. Nothing will be written or executed.
	if plan.AlreadySatisfied {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}

	taintWarning := a.toolInstallTaintWarning(input)
	proxyPinned := a.egressGateway != nil && a.egressGateway.UpstreamStatus().Enabled
	detail := formatToolInstallApprovalCard(plan, taintWarning, proxyPinned)
	actionSummary := "install adapter SKILL.md"
	if plan.RunBinary {
		actionSummary = fmt.Sprintf("install adapter SKILL.md + run `%s` (%s)", plan.Method.Command, plan.Method.Manager)
	}
	reason := fmt.Sprintf("Install embedded catalog tool %s (%s) — requires live operator approval; --yes cannot bypass it", plan.Pack.Name, actionSummary)
	if strings.TrimSpace(taintWarning) != "" {
		reason = taintWarning + " | " + reason
	}

	if !a.confirmInteractiveOnly(ctx, tools.ToolInstallName, detail, reason) {
		msg := fmt.Sprintf("operator declined installing catalog tool %s; nothing was installed (the model cannot install tools without live approval; --yes cannot bypass)", plan.Pack.Name)
		auditDeny(taskID, "operator declined: "+reason)
		return deny(msg), nil
	}

	a.grantToolInstallApproval(plan.fingerprint(taskID))
	approvalNote := fmt.Sprintf("live operator approved tool_install %s (runBinary=%v manager=%s)", plan.Pack.Name, plan.RunBinary, plan.Method.Manager)
	if strings.TrimSpace(taintWarning) != "" {
		approvalNote += " (" + taintWarning + ")"
	}
	if taskID != "" {
		a.appendPolicyDecisionAuditForTask(ctx, taskID, platform.DecisionAllow, "catalog.agent_tool_install", approvalNote, tools.ToolInstallName, "")
	} else {
		a.appendExecutionPolicyDecisionAudit(ctx, platform.DecisionAllow, "catalog.agent_tool_install", approvalNote, tools.ToolInstallName, "")
	}
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

// InstallCatalogTool implements tools.CatalogToolInstaller: the execution half
// of a live-operator-approved tool_install. Never mutates without a valid
// one-shot approval ticket for the exact resolved plan.
func (a *App) InstallCatalogTool(ctx context.Context, req tools.CatalogToolInstallRequest) (tools.CatalogToolInstallResult, error) {
	var zero tools.CatalogToolInstallResult
	if a == nil || a.catalog == nil {
		return zero, fmt.Errorf("tool_install is unavailable: embedded tool catalog is not initialized")
	}
	if pluginInstallDelegatedContext(ctx) {
		return zero, fmt.Errorf("tool_install is not available to subagents, delegated runs or autonomous workers; nothing was installed")
	}
	if a.planMode || (a.permissionManager != nil && a.permissionManager.GetMode() == types.PermissionModePlan) {
		return zero, fmt.Errorf("tool_install is denied in plan mode; nothing was installed")
	}
	if a.isReadOnlySession() {
		return zero, fmt.Errorf("tool_install is blocked in --readonly mode; nothing was installed")
	}
	if a.egressGateway != nil {
		if up := a.egressGateway.UpstreamStatus(); up.Locked {
			return zero, fmt.Errorf("tool_install is blocked while the outbound egress proxy kill-switch is LOCKED (%s); nothing was installed", up.LockReason)
		}
	}
	var taskID string
	if task, terr := a.currentTaskForPluginGateContext(ctx); terr != nil {
		return zero, fmt.Errorf("tool_install cannot resolve the executing task: %w", terr)
	} else if task != nil {
		taskID = task.ID
	}
	plan, err := a.resolveToolInstallPlan(req)
	if err != nil {
		return zero, err
	}
	if plan.AlreadySatisfied {
		return tools.CatalogToolInstallResult{
			Name:             plan.Pack.Name,
			Category:         plan.Pack.Category,
			Risk:             plan.Pack.Risk,
			AlreadySatisfied: true,
			SkillPath:        plan.SkillPath,
			SkillInstalled:   true,
			BinaryOnPath:     true,
			BinaryName:       plan.BinaryName,
			BinaryPath:       plan.BinaryPath,
			VerifyHint:       plan.Pack.Verify,
		}, nil
	}

	if !a.consumeToolInstallApproval(plan.fingerprint(taskID)) {
		return zero, fmt.Errorf("tool_install refused: no live interactive operator approval for this exact request (the operator declined, the approval expired or the request changed, or the call did not come from the interactive main session). Every tool_install requires a live operator [y/N] approval; --yes/AutoApprove/bypassPermissions cannot approve it; nothing was installed")
	}

	a.toolInstallExecMu.Lock()
	defer a.toolInstallExecMu.Unlock()

	execCtx, cancel := context.WithTimeout(ctx, toolInstallExecTimeout)
	defer cancel()

	installRes, ierr := a.catalog.Install(plan.Pack.Name, catalog.InstallOptions{
		Context:        execCtx,
		Run:            plan.RunBinary,
		Manager:        plan.Method.Manager,
		NonInteractive: true,
		Env:            a.stripProxySecretEnv(os.Environ()),
	})
	a.invalidateCatalogSummaryCache()
	if ierr != nil {
		return zero, fmt.Errorf("tool_install %s: %w", plan.Pack.Name, ierr)
	}

	binName, binPath, onPath := plan.Pack.DetectBinary()
	return tools.CatalogToolInstallResult{
		Name:           plan.Pack.Name,
		Category:       plan.Pack.Category,
		Risk:           plan.Pack.Risk,
		SkillPath:      installRes.SkillPath,
		SkillInstalled: true,
		Manager:        plan.Method.Manager,
		RanCommand:     installRes.RanCommand,
		CommandOutput:  installRes.CommandOutput,
		BinaryOnPath:   onPath,
		BinaryName:     binName,
		BinaryPath:     binPath,
		VerifyHint:     plan.Pack.Verify,
	}, nil
}
