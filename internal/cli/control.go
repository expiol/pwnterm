package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
	"autopentest-go/internal/utils"
)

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

	// Shell safety gate for Bash.
	if toolName == constants.ToolBash {
		if command := extractCommandArg(input); command != "" {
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
	}

	// Catalog adapter installation: installing instructions is low risk, but
	// running a package-manager recipe touches the host and needs approval.
	if toolName == "install_tool_pack" {
		var payload struct {
			Names []string `json:"names"`
			Run   bool     `json:"run"`
		}
		_ = json.Unmarshal(input, &payload)
		if payload.Run {
			detail := "install package-manager dependencies for: " + strings.Join(payload.Names, ", ")
			if !a.confirmToolExecution(ctx, toolName, detail, "Host package installation") {
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  "operator declined host package installation",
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
		if a.approvedScopes == nil {
			a.approvedScopes = map[string]bool{}
		}
		if a.approvedScopes[target] {
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		}
		detail := target
		if payload.Reason != "" {
			detail += " (" + payload.Reason + ")"
		}
		if !a.confirmToolExecution(ctx, toolName, detail, "Expand authorized engagement scope") {
			return &types.PermissionDecision{
				Behavior: types.PermissionBehaviorDeny,
				Message:  "operator declined scope expansion for " + target,
			}, nil
		}
		a.approvedScopes[target] = true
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
	}

	return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
}

func extractCommandArg(input json.RawMessage) string {
	var args struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal(input, &args); err != nil {
		return ""
	}
	return args.Command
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
	if strings.TrimSpace(message) != "" {
		fmt.Fprintln(os.Stderr, message)
	}
	fmt.Fprint(os.Stderr, label)
	return a.readLine()
}

// confirmToolExecution asks the operator to approve a risky tool call. In
// non-interactive print mode it fails closed unless AutoApprove is set.
func (a *App) confirmToolExecution(ctx context.Context, toolName, detail, reason string) bool {
	if a.config.PrintMode {
		if a.config.AutoApprove || a.permissionManager.GetMode() == types.PermissionModeBypassPermissions {
			return true
		}
		fmt.Fprintf(os.Stderr, "[permission] denied %s in non-interactive mode: %s\n", toolName, reason)
		return false
	}
	if a.config.AutoApprove || a.permissionManager.GetMode() == types.PermissionModeBypassPermissions {
		return true
	}
	preview := strings.TrimSpace(detail)
	if len(preview) > 300 {
		preview = preview[:300] + "..."
	}
	message := fmt.Sprintf("[permission] %s requires approval: %s\n  %s", toolName, reason, preview)
	var line string
	if a.asyncPromptHook != nil || a.promptHook != nil {
		line, _ = a.askOperatorPrompt(ctx, message, "Proceed? [y/N] ", false)
	} else {
		fmt.Fprintf(os.Stderr, "\n%s\nProceed? [y/N] ", message)
		line, _ = a.readLine()
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes"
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
			fmt.Printf("\nApprove plan?\n\n%s\n\nProceed? [y/N] ", planSummary)
			line, _ = a.readLine()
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

// readLine reads one line from the shared REPL reader when available so
// buffered input is not lost between prompts.
func (a *App) readLine() (string, error) {
	if a.reader == nil {
		return bufio.NewReader(os.Stdin).ReadString('\n')
	}
	return a.reader.ReadString('\n')
}
