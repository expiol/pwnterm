package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/services"
	"autopentest-go/internal/state"
	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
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

	// Static shell-safety gate for command tools. Previously the CLI mapped
	// every non-deny result straight to Allow, so dangerous constructs
	// (curl|sh, eval, command substitution) ran with no friction. Deny outright
	// on "deny" and require confirmation on "ask".
	if toolName == constants.ToolBash || toolName == "PowerShell" {
		if command := extractCommandArg(input); command != "" {
			switch safety := utils.BashCommandIsSafe(command); safety.Behavior {
			case "deny":
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  "command blocked by shell safety policy: " + safety.Message,
				}, nil
			case "ask":
				if !a.confirmToolExecution(toolName, command, safety.Message) {
					return &types.PermissionDecision{
						Behavior: types.PermissionBehaviorDeny,
						Message:  "user declined command: " + safety.Message,
					}, nil
				}
				return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
			}
		}
	}

	// Honor explicit ask *rules* the user configured (they carry a rule reason).
	// The default catch-all ask has no reason and keeps the CLI autonomous.
	if result != nil && result.Behavior == types.PermissionBehaviorAsk &&
		result.DecisionReason != nil && result.DecisionReason.Type == "rule" {
		if !a.confirmToolExecution(toolName, string(input), result.Message) {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  "user declined: " + result.Message,
			}, nil
		}
	}

	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

// extractCommandArg pulls the "command" field from a tool input payload.
func extractCommandArg(input json.RawMessage) string {
	var args struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return ""
	}
	return args.Command
}

// confirmToolExecution asks the user to approve a risky tool call. In
// non-interactive (print) mode there is no one to ask, so it fails closed.
func (a *App) confirmToolExecution(toolName, detail, reason string) bool {
	if a.config != nil && a.config.PrintMode {
		fmt.Fprintf(os.Stderr, "[permission] denied %s in non-interactive mode: %s\n", toolName, reason)
		return false
	}
	preview := strings.TrimSpace(detail)
	if len(preview) > 200 {
		preview = preview[:200] + "…"
	}
	fmt.Fprintf(os.Stderr, "\n[permission] %s requires approval: %s\n  %s\nProceed? [y/N] ", toolName, reason, preview)
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes"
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
