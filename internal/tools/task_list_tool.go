package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

// TaskListTool lists background Bash commands and agents.
type TaskListTool struct {
	*BaseTool
	manager *tasks.Manager
}

// NewTaskListTool creates a new TaskList tool.
func NewTaskListTool(manager *tasks.Manager) *TaskListTool {
	return &TaskListTool{
		BaseTool: &BaseTool{
			name:              constants.ToolTaskList,
			description:       constants.DescTaskList,
			inputSchema:       convertSchema(constants.GetTaskListToolSchema()),
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
		manager: manager,
	}
}

// Call lists tasks, optionally filtered by status.
func (t *TaskListTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Status string `json:"status"`
	}
	if len(args) > 0 && strings.TrimSpace(string(args)) != "" {
		if err := json.Unmarshal(args, &input); err != nil {
			return nil, fmt.Errorf("failed to parse input: %w", err)
		}
	}
	useID := toolUseIDFromContext(toolCtx)
	if t.manager == nil {
		return &types.ToolResult{Error: fmt.Errorf("background task listing is not configured in this environment"), ToolUseID: useID}, nil
	}
	filter := strings.ToLower(strings.TrimSpace(input.Status))
	switch filter {
	case "", "all":
		filter = ""
	case "running", "pending", "completed", "failed", "killed":
	default:
		return &types.ToolResult{Error: fmt.Errorf("status must be one of: all, running, completed, failed, killed"), ToolUseID: useID}, nil
	}

	all := t.manager.GetAllTasks()
	list := make([]types.TaskState, 0, len(all))
	for _, task := range all {
		if task == nil {
			continue
		}
		status := strings.ToLower(string(task.GetBase().Status))
		if filter == "running" {
			if status != "running" && status != "pending" {
				continue
			}
		} else if filter != "" && status != filter {
			continue
		}
		list = append(list, task)
	}
	sort.SliceStable(list, func(i, j int) bool {
		return list[i].GetBase().StartTime.Before(list[j].GetBase().StartTime)
	})
	if len(list) == 0 {
		if filter == "" {
			return &types.ToolResult{Output: "No background tasks.", ToolUseID: useID}, nil
		}
		return &types.ToolResult{Output: fmt.Sprintf("No background tasks with status %q.", filter), ToolUseID: useID}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Background tasks (%d):\n", len(list))
	for _, task := range list {
		base := task.GetBase()
		typeName := strings.TrimPrefix(string(base.Type), "local_")
		exit := ""
		if shellTask, ok := task.(*tasks.LocalShellTaskState); ok && shellTask.ExitCode != nil {
			exit = fmt.Sprintf(" exit=%d", *shellTask.ExitCode)
		}
		errNote := ""
		if base.Status == types.TaskStatusFailed {
			if shellTask, ok := task.(*tasks.LocalShellTaskState); ok && strings.TrimSpace(shellTask.Error) != "" {
				errNote = " error=" + shellTask.Error
			} else if agentTask, ok := task.(*tasks.LocalAgentTaskState); ok && strings.TrimSpace(agentTask.Error) != "" {
				errNote = " error=" + agentTask.Error
			}
		}
		desc := strings.TrimSpace(base.Description)
		if desc == "" {
			desc = "(no description)"
		}
		fmt.Fprintf(&b, "- %s  type=%s  status=%s%s%s  desc=%s  output=%s\n", base.ID, typeName, base.Status, exit, errNote, desc, tasks.GetTaskOutputPath(base.ID))
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: useID}, nil
}
