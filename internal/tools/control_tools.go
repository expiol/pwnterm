package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

// PlanModeController is injected by hosts that support plan mode transitions.
type PlanModeController interface {
	EnterPlanMode(ctx context.Context, goal string) error
	ExitPlanMode(ctx context.Context, planSummary string) (bool, error)
}

// EnterPlanModeTool switches the session into plan permission mode.
type EnterPlanModeTool struct {
	*BaseTool
	controller PlanModeController
}

func NewEnterPlanModeTool(controller PlanModeController) *EnterPlanModeTool {
	return &EnterPlanModeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolEnterPlanMode,
			description: constants.DescEnterPlanMode,
			inputSchema: convertSchema(constants.GetEnterPlanModeToolSchema()),
			isEnabled:   true,
			isReadOnly:  false,
		},
		controller: controller,
	}
}

func (t *EnterPlanModeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Goal string `json:"goal"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.controller == nil {
		return &types.ToolResult{Error: fmt.Errorf("plan mode is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if err := t.controller.EnterPlanMode(ctx, input.Goal); err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Entered plan mode.", ToolUseID: toolUseID(toolCtx)}, nil
}

// ExitPlanModeTool requests approval and exits plan mode when approved.
type ExitPlanModeTool struct {
	*BaseTool
	controller PlanModeController
}

func NewExitPlanModeTool(controller PlanModeController) *ExitPlanModeTool {
	return &ExitPlanModeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolExitPlanMode,
			description: constants.DescExitPlanMode,
			inputSchema: convertSchema(constants.GetExitPlanModeToolSchema()),
			isEnabled:   true,
			isReadOnly:  false,
		},
		controller: controller,
	}
}

func (t *ExitPlanModeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		PlanSummary string `json:"plan_summary,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.PlanSummary = strings.TrimSpace(input.PlanSummary)
	if input.PlanSummary == "" {
		return &types.ToolResult{Error: fmt.Errorf("plan_summary is required to exit plan mode"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if t.controller == nil {
		return &types.ToolResult{Error: fmt.Errorf("plan mode is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	approved, err := t.controller.ExitPlanMode(ctx, input.PlanSummary)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	if !approved {
		return &types.ToolResult{Output: "Plan mode remains active; approval was denied.", ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Plan approved. Exited plan mode.", ToolUseID: toolUseID(toolCtx)}, nil
}

func toolUseID(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}

func cwdFromToolContext(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.Options.Cwd
}
