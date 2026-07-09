package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"autopentest-go/internal/services"
	"autopentest-go/internal/state"
	"autopentest-go/internal/types"
)

func toCLIPermissionMode(mode string) types.PermissionMode {
	switch strings.TrimSpace(mode) {
	case string(types.PermissionModeAcceptEdits):
		return types.PermissionModeAcceptEdits
	case string(types.PermissionModeBypassPermissions):
		return types.PermissionModeBypassPermissions
	case string(types.PermissionModeDontAsk):
		return types.PermissionModeDontAsk
	case string(types.PermissionModePlan):
		return types.PermissionModePlan
	default:
		return types.PermissionModeDefault
	}
}

func (a *App) canUseTool(ctx context.Context, toolName string, input json.RawMessage) (*types.PermissionDecision, error) {
	if a.permissionManager == nil {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}
	result, err := a.permissionManager.CheckPermission(ctx, toolName, input, &types.ToolContext{})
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
	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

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

func (a *App) ExitPlanMode(ctx context.Context, planSummary string) (bool, error) {
	planSummary = strings.TrimSpace(planSummary)
	if planSummary == "" {
		return false, fmt.Errorf("plan summary is required to exit plan mode")
	}
	if a.config.PrintMode {
		return false, fmt.Errorf("cannot approve plan mode exit in non-interactive print mode")
	}
	fmt.Printf("\nApprove implementation plan?\n\n%s\n\nProceed? [y/N] ", planSummary)
	var answer string
	_, _ = fmt.Scanln(&answer)
	if strings.ToLower(strings.TrimSpace(answer)) != "y" && strings.ToLower(strings.TrimSpace(answer)) != "yes" {
		return false, nil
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

func (a *App) EnterWorktree(path string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("worktree path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	if a.worktreeBase == "" {
		a.worktreeBase = a.config.Cwd
		if a.worktreeBase == "" {
			a.worktreeBase, _ = filepath.Abs(".")
		}
	}
	a.config.Cwd = absPath
	if a.permissionManager != nil {
		a.permissionManager.AddWorkingDirectory(absPath, types.SourceSession)
	}
	if a.queryEngine != nil {
		a.queryEngine.SetCwd(absPath)
	}
	return nil
}

func (a *App) ExitWorktree(path string) error {
	if a.worktreeBase != "" {
		a.config.Cwd = a.worktreeBase
		if a.queryEngine != nil {
			a.queryEngine.SetCwd(a.worktreeBase)
		}
		a.worktreeBase = ""
	}
	return nil
}

func (a *App) runCronTask(ctx context.Context, task services.CronTask) error {
	if strings.TrimSpace(task.AgentPrompt) == "" {
		return nil
	}
	runner := a.newSubAgentRunner(task.Cwd)
	_, err := runner(ctx, "cron-agent", task.AgentPrompt)
	return err
}

func (a *App) runGoalCommand(args string) string {
	goal, shouldSet, action := state.ParseGoalCommand(args)
	switch action {
	case "clear":
		a.goalManager.Clear()
		return "Goal cleared."
	case "status":
		if current, ok := a.goalManager.Current(); ok {
			return fmt.Sprintf("Active goal: %s (%s)", current.Text, current.Mode)
		}
		return "No active goal."
	default:
		if shouldSet {
			a.goalManager.Set(goal)
			return fmt.Sprintf("Goal set (%s mode): %s", goal.Mode, goal.Text)
		}
		return "Usage: /goal <description> (agent-judged), /goal keyword:<text>, /goal regex:<pattern>, /goal cmd:<command>, /goal status, /goal clear"
	}
}
