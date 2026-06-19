package state

import (
	"context"
	"strings"

	"autopentest-go/internal/hooks"
)

// NewGoalStopHook returns a hook handler that blocks Stop while a goal is active.
func NewGoalStopHook(manager *GoalManager) hooks.HookHandler {
	return func(ctx context.Context, input hooks.HookInput) (hooks.HookOutput, error) {
		if input.EventName != hooks.HookEventStop || manager == nil {
			return hooks.HookOutput{Continue: true}, nil
		}
		eval := manager.ShouldBlockStop(ctx, input.SessionID, input.Message)
		if !eval.Block {
			return hooks.HookOutput{Continue: true, Reason: eval.Reason}, nil
		}
		return hooks.HookOutput{
			Continue:      false,
			Decision:      "block",
			Reason:        eval.Reason,
			SystemMessage: GoalContinuationPrompt(eval),
		}, nil
	}
}

// ParseGoalCommand parses simple CLI/desktop goal command text.
func ParseGoalCommand(args string) (Goal, bool, string) {
	args = strings.TrimSpace(args)
	if args == "" || args == "status" {
		return Goal{}, false, "status"
	}
	if args == "clear" || args == "off" {
		return Goal{}, false, "clear"
	}
	goal := Goal{Text: args, Mode: GoalModeKeyword, Pattern: args}
	if strings.HasPrefix(args, "regex:") {
		goal.Mode = GoalModeRegex
		goal.Pattern = strings.TrimSpace(strings.TrimPrefix(args, "regex:"))
		goal.Text = goal.Pattern
	}
	if strings.HasPrefix(args, "cmd:") {
		goal.Mode = GoalModeCommand
		goal.Command = strings.TrimSpace(strings.TrimPrefix(args, "cmd:"))
		goal.Text = goal.Command
	}
	return goal, true, "set"
}
