package state

import (
	"context"
	"strings"

	"github.com/expiol/pwnterm/internal/hooks"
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

// ParseGoalCommand parses simple CLI goal command text. A bare goal
// description defaults to agent mode (LLM-judged completion); the mechanical
// modes are opt-in via the "regex:", "cmd:", and "keyword:" prefixes.
func ParseGoalCommand(args string) (Goal, bool, string) {
	args = strings.TrimSpace(args)
	if args == "" || args == "status" {
		return Goal{}, false, "status"
	}
	if args == "clear" || args == "off" {
		return Goal{}, false, "clear"
	}
	switch {
	case strings.HasPrefix(args, "regex:"):
		pattern := strings.TrimSpace(strings.TrimPrefix(args, "regex:"))
		return Goal{Text: pattern, Mode: GoalModeRegex, Pattern: pattern}, true, "set"
	case strings.HasPrefix(args, "cmd:"):
		command := strings.TrimSpace(strings.TrimPrefix(args, "cmd:"))
		return Goal{Text: command, Mode: GoalModeCommand, Command: command}, true, "set"
	case strings.HasPrefix(args, "keyword:"):
		keyword := strings.TrimSpace(strings.TrimPrefix(args, "keyword:"))
		return Goal{Text: keyword, Mode: GoalModeKeyword, Pattern: keyword}, true, "set"
	default:
		return Goal{Text: args, Mode: GoalModeAgent}, true, "set"
	}
}
