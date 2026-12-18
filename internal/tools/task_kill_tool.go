package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

// TaskKillTool stops a running background task.
type TaskKillTool struct {
	*BaseTool
	manager *tasks.Manager
}

// NewTaskKillTool creates a new TaskKill tool.
func NewTaskKillTool(manager *tasks.Manager) *TaskKillTool {
	return &TaskKillTool{
		BaseTool: &BaseTool{
			name:              constants.ToolTaskKill,
			description:       constants.DescTaskKill,
			inputSchema:       convertSchema(constants.GetTaskKillToolSchema()),
			isEnabled:         true,
			isReadOnly:        false,
			isConcurrencySafe: false,
		},
		manager: manager,
	}
}

// Call kills a running task by ID.
func (t *TaskKillTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.TaskID = strings.TrimSpace(input.TaskID)
	useID := toolUseIDFromContext(toolCtx)
	if input.TaskID == "" {
		return &types.ToolResult{Error: fmt.Errorf("task_id is required"), ToolUseID: useID}, nil
	}
	if t.manager == nil {
		return &types.ToolResult{Error: fmt.Errorf("background task management is not configured in this environment"), ToolUseID: useID}, nil
	}
	task := t.manager.PeekTask(input.TaskID)
	if task == nil {
		return &types.ToolResult{Error: fmt.Errorf("task %s not found", input.TaskID), ToolUseID: useID}, nil
	}
	base := task.GetBase()
	if types.IsTerminalTaskStatus(types.TaskStatus(base.Status)) {
		return &types.ToolResult{Output: fmt.Sprintf("Task %s is already %s; nothing to kill.", input.TaskID, base.Status), ToolUseID: useID}, nil
	}
	if err := t.manager.KillTask(input.TaskID); err != nil {
		return &types.ToolResult{Error: fmt.Errorf("failed to kill task %s: %w", input.TaskID, err), ToolUseID: useID}, nil
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Task %s killed. Its process group was terminated; use TaskGet to inspect any captured output.", input.TaskID),
		ToolUseID: useID,
	}, nil
}
