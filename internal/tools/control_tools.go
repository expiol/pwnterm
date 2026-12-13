package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/services"
	"autopentest-go/internal/types"
)

// PlanModeController is injected by hosts that support plan mode transitions.
type PlanModeController interface {
	EnterPlanMode(ctx context.Context, goal string) error
	ExitPlanMode(ctx context.Context, planSummary string) (bool, error)
}

// WorktreeController is injected by hosts that need to track the current cwd.
type WorktreeController interface {
	EnterWorktree(path string) error
	ExitWorktree(path string) error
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

// EnterWorktreeTool creates a git worktree and switches host cwd tracking.
type EnterWorktreeTool struct {
	*BaseTool
	manager    *services.WorktreeManager
	controller WorktreeController
}

func NewEnterWorktreeTool(manager *services.WorktreeManager, controller WorktreeController) *EnterWorktreeTool {
	return &EnterWorktreeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolEnterWorktree,
			description: "Create a git worktree for isolated work and switch subsequent tool execution to that directory.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"name":     {"type": "string", "description": "Short worktree name"},
					"base_ref": {"type": "string", "description": "Base git ref, default HEAD"},
				},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		manager:    manager,
		controller: controller,
	}
}

func (t *EnterWorktreeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Name    string `json:"name,omitempty"`
		BaseRef string `json:"base_ref,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	manager := t.manager
	if manager == nil {
		manager = services.NewWorktreeManager("")
	}
	info, err := manager.Create(ctx, cwdFromToolContext(toolCtx), input.BaseRef, input.Name)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	if t.controller != nil {
		if err := t.controller.EnterWorktree(info.Path); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Created worktree.\nPath: %s\nBranch: %s", info.Path, info.Branch),
		ToolUseID: toolUseID(toolCtx),
	}, nil
}

// ExitWorktreeTool removes or leaves a worktree and restores host cwd tracking.
type ExitWorktreeTool struct {
	*BaseTool
	manager    *services.WorktreeManager
	controller WorktreeController
}

func NewExitWorktreeTool(manager *services.WorktreeManager, controller WorktreeController) *ExitWorktreeTool {
	return &ExitWorktreeTool{
		BaseTool: &BaseTool{
			name:        constants.ToolExitWorktree,
			description: "Exit the current git worktree. By default dirty worktrees are kept and clean worktrees may be removed when keep is false.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"path":  {"type": "string", "description": "Worktree path; defaults to current cwd"},
					"keep":  {"type": "boolean", "description": "Leave the worktree on disk"},
					"force": {"type": "boolean", "description": "Force removal even with uncommitted changes"},
				},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
		manager:    manager,
		controller: controller,
	}
}

func (t *ExitWorktreeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Path  string `json:"path,omitempty"`
		Keep  bool   `json:"keep,omitempty"`
		Force bool   `json:"force,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	path := strings.TrimSpace(input.Path)
	if path == "" {
		path = cwdFromToolContext(toolCtx)
	}
	if !input.Keep {
		manager := t.manager
		if manager == nil {
			manager = services.NewWorktreeManager("")
		}
		if err := manager.Remove(ctx, cwdFromToolContext(toolCtx), path, input.Force); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	if t.controller != nil {
		if err := t.controller.ExitWorktree(path); err != nil {
			return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	if input.Keep {
		return &types.ToolResult{Output: "Exited worktree and kept it on disk.", ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Exited and removed worktree.", ToolUseID: toolUseID(toolCtx)}, nil
}

// CronCreateTool creates a scheduled task.
type CronCreateTool struct {
	*BaseTool
	scheduler *services.CronScheduler
}

func NewCronCreateTool(scheduler *services.CronScheduler) *CronCreateTool {
	return &CronCreateTool{
		BaseTool: &BaseTool{
			name:        constants.ToolCronCreate,
			description: "Schedule a command or agent prompt using a five-field cron expression.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"name":         {"type": "string", "description": "Human readable name"},
					"schedule":     {"type": "string", "description": "Cron expression, for example */15 * * * *"},
					"command":      {"type": "string", "description": "Shell command to run"},
					"agent_prompt": {"type": "string", "description": "Agent prompt to run instead of command"},
				},
				Required: []string{"schedule"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		scheduler: scheduler,
	}
}

func (t *CronCreateTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Name        string `json:"name,omitempty"`
		Schedule    string `json:"schedule"`
		Command     string `json:"command,omitempty"`
		AgentPrompt string `json:"agent_prompt,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.scheduler == nil {
		return &types.ToolResult{Error: fmt.Errorf("cron scheduler is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if strings.TrimSpace(input.Schedule) == "" {
		return &types.ToolResult{Error: fmt.Errorf("schedule is required"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if strings.TrimSpace(input.Command) == "" && strings.TrimSpace(input.AgentPrompt) == "" {
		return &types.ToolResult{Error: fmt.Errorf("command or agent_prompt is required so the task has something to run"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	task, err := t.scheduler.Create(services.CronTask{
		Name:        input.Name,
		Schedule:    input.Schedule,
		Command:     input.Command,
		AgentPrompt: input.AgentPrompt,
		Cwd:         cwdFromToolContext(toolCtx),
	})
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: fmt.Sprintf("Cron task created.\nID: %s\nSchedule: %s", task.ID, task.Schedule), ToolUseID: toolUseID(toolCtx)}, nil
}

// CronDeleteTool deletes a scheduled task.
type CronDeleteTool struct {
	*BaseTool
	scheduler *services.CronScheduler
}

func NewCronDeleteTool(scheduler *services.CronScheduler) *CronDeleteTool {
	return &CronDeleteTool{
		BaseTool: &BaseTool{
			name:        constants.ToolCronDelete,
			description: "Delete a scheduled cron task by id.",
			inputSchema: types.ToolInputJSONSchema{
				Type:       "object",
				Properties: map[string]map[string]any{"id": {"type": "string", "description": "Cron task id"}},
				Required:   []string{"id"},
			},
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
		scheduler: scheduler,
	}
}

func (t *CronDeleteTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.scheduler == nil {
		return &types.ToolResult{Error: fmt.Errorf("cron scheduler is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	if err := t.scheduler.Delete(input.ID); err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID(toolCtx)}, nil
	}
	return &types.ToolResult{Output: "Cron task deleted.", ToolUseID: toolUseID(toolCtx)}, nil
}

// CronListTool lists scheduled tasks.
type CronListTool struct {
	*BaseTool
	scheduler *services.CronScheduler
}

func NewCronListTool(scheduler *services.CronScheduler) *CronListTool {
	return &CronListTool{
		BaseTool: &BaseTool{
			name:        constants.ToolCronList,
			description: "List scheduled cron tasks.",
			inputSchema: types.ToolInputJSONSchema{
				Type:       "object",
				Properties: map[string]map[string]any{},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
		scheduler: scheduler,
	}
}

func (t *CronListTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	if t.scheduler == nil {
		return &types.ToolResult{Error: fmt.Errorf("cron scheduler is not configured"), ToolUseID: toolUseID(toolCtx)}, nil
	}
	tasks := t.scheduler.List()
	if len(tasks) == 0 {
		return &types.ToolResult{Output: "No cron tasks scheduled.", ToolUseID: toolUseID(toolCtx)}, nil
	}
	var b strings.Builder
	for _, task := range tasks {
		fmt.Fprintf(&b, "- %s %s %s enabled=%t", task.ID, task.Schedule, task.Name, task.Enabled)
		if task.LastError != "" {
			fmt.Fprintf(&b, " last_error=%q", task.LastError)
		}
		b.WriteByte('\n')
	}
	return &types.ToolResult{Output: b.String(), ToolUseID: toolUseID(toolCtx)}, nil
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
