package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// targetGateActionAllowed reports which configure_engagement actions may carry
// target_gate_enabled (same set as the proxy task policy).
func targetGateActionAllowed(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "", "start_or_update", "new", "replace_scope":
		return true
	default:
		return false
	}
}

// targetGatePermissionPrecheck enforces the operator-only target gate switch.
// Disabling the gate (target_gate_enabled=false) always requires an explicit
// live [y/N] confirmation and is never bypassed by --yes / AutoApprove /
// bypassPermissions. Enabling (tightening) needs no confirmation because it
// only adds friction to future discovered hosts. It runs from canUseTool before
// any allow/bypass fast path (see control.go).
func (a *App) targetGatePermissionPrecheck(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if a == nil || toolName != "configure_engagement" {
		return nil, nil
	}
	var req tools.EngagementConfigRequest
	if len(input) == 0 || json.Unmarshal(input, &req) != nil || req.TargetGateEnabled == nil {
		return nil, nil
	}
	deny := func(msg string) *types.PermissionDecision {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny, Message: msg}
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		action = "start_or_update"
	}
	if !targetGateActionAllowed(action) {
		return deny(fmt.Sprintf("target_gate_enabled is only supported with action start_or_update, new or replace_scope (got %q)", req.Action)), nil
	}
	if *req.TargetGateEnabled {
		return nil, nil
	}
	detail := "target_gate_enabled=false (disable the new-host operator approval gate; scope/RoE enforcement remains active)"
	if !a.confirmInteractiveOnly(ctx, toolName, detail, "Disable the target approval gate: future discovered in-scope hosts may be contacted without per-host operator approval (--yes cannot bypass this)") {
		a.appendPolicyDecisionAudit(platform.DecisionDeny, "target.gate_disable", "operator declined: "+detail, toolName, "")
		return deny("operator declined disabling target approval gate: " + detail), nil
	}
	a.appendPolicyDecisionAudit(platform.DecisionAllow, "target.gate_disable", detail, toolName, "")
	return nil, nil
}

// targetsCommand implements `/targets [list] [task]`: list the target approval
// gate rows for the active task (or an explicitly named task).
func (a *App) targetsCommand(args []string) string {
	return a.targetListSlash(args)
}

// targetCommand implements `/target list|approve|deny ...`.
func (a *App) targetCommand(args []string) string {
	if len(args) == 0 {
		return targetUsage()
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	rest := args[1:]
	switch sub {
	case "list", "ls", "status":
		return a.targetListSlash(rest)
	case "approve", "allow", "approved":
		return a.targetDecideSlash(rest, true)
	case "deny", "block", "denied":
		return a.targetDecideSlash(rest, false)
	default:
		return targetUsage()
	}
}

func targetUsage() string {
	return "usage: /targets [list] [task] | /target list [task] | /target approve [task] <host> [feedback...] | /target deny [task] <host> [feedback...] (task defaults to the active task; approving/denying never widens scope)"
}

// targetFlagValue extracts a `--flag value` or `--flag=value` argument and
// returns the remaining positional arguments.
func targetFlagValue(args []string, names ...string) (string, []string) {
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	var out []string
	value := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "--") {
			name := arg
			inline := ""
			if idx := strings.Index(arg, "="); idx >= 0 {
				name, inline = arg[:idx], arg[idx+1:]
			}
			if want[name] {
				if inline != "" {
					value = inline
				} else if i+1 < len(args) {
					value = args[i+1]
					i++
				}
				continue
			}
		}
		out = append(out, arg)
	}
	return strings.TrimSpace(value), out
}

// targetListSlash renders pending/approved/denied hosts for a task.
func (a *App) targetListSlash(args []string) string {
	if a == nil || a.platform == nil {
		return "target approval gate unavailable: workspace not loaded"
	}
	flagTask, rest := targetFlagValue(args, "--task", "-t")
	ref := flagTask
	if ref == "" && len(rest) > 0 {
		ref = strings.TrimSpace(rest[0])
	}
	if ref == "" {
		ref = a.activeTaskID()
	}
	if ref == "" {
		return "no task bound; use `/task use <id>` or `/targets <task>` (or `pwnterm target list --task <task>`)"
	}
	ctx := context.Background()
	task, err := a.platform.Store().GetTask(ctx, ref)
	if err != nil {
		return fmt.Sprintf("target approval gate: task %q not found: %v", ref, err)
	}
	rows, err := a.platform.Store().ListTargetApprovals(ctx, task.ID)
	if err != nil {
		return fmt.Sprintf("target approval gate: list failed: %v", err)
	}
	return renderTargetApprovalList(task, rows)
}

// renderTargetApprovalList renders the task header plus one row per host.
func renderTargetApprovalList(task platform.Task, rows []platform.TargetApproval) string {
	var b strings.Builder
	gate := "ON"
	if !task.TargetGateEnabled {
		gate = "OFF (operator-disabled; scope/RoE still enforced)"
	}
	key := task.IssueKey
	if key == "" {
		key = task.ID
	}
	fmt.Fprintf(&b, "Target approval gate for %s (%s): %s\n", key, task.ID, gate)
	if len(rows) == 0 {
		b.WriteString("No target hosts recorded yet. Newly discovered hosts are auto-approved when they are known hosts or explicitly enumerated in the exact include scope; otherwise they start pending.\n")
		return strings.TrimRight(b.String(), "\n")
	}
	counts := map[string]int{}
	for _, row := range rows {
		counts[row.State]++
	}
	fmt.Fprintf(&b, "%d target host(s): pending=%d approved=%d denied=%d\n", len(rows), counts[platform.TargetStatePending], counts[platform.TargetStateApproved], counts[platform.TargetStateDenied])
	for _, row := range rows {
		decided := ""
		if row.DecidedBy != "" {
			decided = " decided_by=" + row.DecidedBy
			if row.DecidedAt != nil {
				decided += " decided_at=" + row.DecidedAt.Format("2006-01-02 15:04")
			}
		}
		feedback := ""
		if strings.TrimSpace(row.Feedback) != "" {
			feedback = " feedback=" + strings.ReplaceAll(strings.TrimSpace(row.Feedback), "\n", " ")
		}
		fmt.Fprintf(&b, "- [%s] %s source=%s%s%s\n", row.State, row.Host, row.Source, decided, feedback)
	}
	b.WriteString("Approve: `/target approve <host>` (or `pwnterm target approve <task> <host>`); deny: `/target deny <host>`. Approving never widens scope/RoE.\n")
	return strings.TrimRight(b.String(), "\n")
}

// targetDecideSlash handles `/target approve|deny [task] <host> [feedback...]`.
// The first positional is treated as a task reference when it resolves to an
// existing task and at least a host follows; otherwise the active task is used.
func (a *App) targetDecideSlash(args []string, approve bool) string {
	if a == nil || a.platform == nil {
		return "target approval gate unavailable: workspace not loaded"
	}
	flagTask, rest := targetFlagValue(args, "--task", "-t")
	if len(rest) == 0 {
		return targetUsage()
	}
	ctx := context.Background()
	store := a.platform.Store()
	taskID := ""
	hostArg := ""
	feedback := ""
	// Try `[task] <host> [feedback...]` only when an explicit second positional
	// exists (so a hostname can never be misread as a task on its own).
	if flagTask == "" && len(rest) >= 2 {
		if task, err := store.GetTask(ctx, rest[0]); err == nil {
			taskID = task.ID
			hostArg = rest[1]
			feedback = strings.Join(rest[2:], " ")
		}
	}
	if taskID == "" {
		if flagTask != "" {
			task, err := store.GetTask(ctx, flagTask)
			if err != nil {
				return fmt.Sprintf("target approval gate: task %q not found: %v", flagTask, err)
			}
			taskID = task.ID
			hostArg = rest[0]
			feedback = strings.Join(rest[1:], " ")
		} else {
			taskID = a.activeTaskID()
			if taskID == "" {
				return "no task bound; use `/task use <id>` or `/target approve <task> <host>`"
			}
			hostArg = rest[0]
			feedback = strings.Join(rest[1:], " ")
		}
	}
	host := platform.TargetHost(hostArg)
	if host == "" {
		return "target approval gate: a host (hostname, URL, or IP) is required"
	}
	var (
		row platform.TargetApproval
		err error
	)
	if approve {
		row, err = store.ApproveTarget(ctx, taskID, host, "operator:slash", feedback)
	} else {
		row, err = store.DenyTarget(ctx, taskID, host, "operator:slash", feedback)
	}
	if err != nil {
		return fmt.Sprintf("target approval gate: %v", err)
	}
	if a.webScheduler != nil {
		a.webScheduler.NudgeTask(taskID)
	}
	action := "approved"
	if !approve {
		action = "denied"
	}
	return fmt.Sprintf("Target %s: %s (task=%s, decided_by=%s, source=%s). Scope/RoE enforcement is unchanged; approving a target never widens scope. The scheduler will re-evaluate pending hypotheses on its next wake/poll.", action, row.Host, taskID, row.DecidedBy, row.Source)
}
