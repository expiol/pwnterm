package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
)

// TaskGetTool retrieves the status or result of a background task.
type TaskGetTool struct {
	*BaseTool
	manager *tasks.Manager
}

// NewTaskGetTool creates a new TaskGet tool.
func NewTaskGetTool(manager *tasks.Manager) *TaskGetTool {
	return &TaskGetTool{
		BaseTool: &BaseTool{
			name:              constants.ToolTaskGet,
			description:       constants.DescTaskGet,
			inputSchema:       convertSchema(constants.GetTaskGetToolSchema()),
			isEnabled:         true,
			isReadOnly:        true,
			isConcurrencySafe: true,
		},
		manager: manager,
	}
}

func (t *TaskGetTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		TaskID string       `json:"task_id"`
		WaitMS *toolInteger `json:"wait_ms,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	input.TaskID = strings.TrimSpace(input.TaskID)
	waitMS := 0
	if input.WaitMS != nil {
		waitMS = int(*input.WaitMS)
		if waitMS < 0 || waitMS > constants.MaxTaskWaitMs {
			return &types.ToolResult{
				Error:     fmt.Errorf("wait_ms must be between 0 and %d milliseconds", constants.MaxTaskWaitMs),
				ToolUseID: toolUseIDFromContext(toolCtx),
			}, nil
		}
	}
	if input.TaskID == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("task_id is required"),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}
	if t.manager == nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("task retrieval is not configured in this environment"),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}

	task := t.manager.PeekTask(input.TaskID)
	if task == nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("task %s not found", input.TaskID),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}

	base := task.GetBase()
	if waitMS > 0 && !types.IsTerminalTaskStatus(types.TaskStatus(base.Status)) {
		task = t.waitForTask(ctx, input.TaskID, waitMS)
		if task == nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("task %s not found", input.TaskID),
				ToolUseID: toolUseIDFromContext(toolCtx),
			}, nil
		}
		base = task.GetBase()
	}
	if shellTask, ok := task.(*tasks.LocalShellTaskState); ok {
		return t.shellTaskResult(input.TaskID, shellTask, toolCtx, waitMS), nil
	}
	if !types.IsTerminalTaskStatus(types.TaskStatus(base.Status)) {
		note := ""
		if waitMS > 0 {
			note = fmt.Sprintf(" (waited %dms; still running)", waitMS)
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Task %s is still running (%s)%s.", input.TaskID, base.Status, note),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}

	if base.Status == tasks.TaskStatusKilled {
		msg := fmt.Sprintf("Task %s was killed.", input.TaskID)
		if agentTask, ok := task.(*tasks.LocalAgentTaskState); ok && strings.TrimSpace(agentTask.Error) != "" {
			msg += " " + strings.TrimSpace(agentTask.Error)
		}
		return &types.ToolResult{Output: msg, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}

	result, err := t.manager.RetrieveTask(input.TaskID)
	if err != nil {
		return &types.ToolResult{
			Error:     err,
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}

	agentTask, _ := task.(*tasks.LocalAgentTaskState)
	if base.Status == tasks.TaskStatusFailed {
		message := fmt.Sprintf("Task %s failed.", input.TaskID)
		if agentTask != nil && strings.TrimSpace(agentTask.Error) != "" {
			message += " " + strings.TrimSpace(agentTask.Error)
		}
		return &types.ToolResult{
			Output:    strings.TrimSpace(message),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}

	return &types.ToolResult{
		Output:    fmt.Sprintf("Task %s completed.\n%s", input.TaskID, strings.TrimSpace(fmt.Sprint(result))),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

// shellTaskResult renders a background Bash task's status, exit code and
// bounded output. Running tasks return partial output so the model can peek
// without blocking; terminal tasks return the final tail plus the full log path.
func (t *TaskGetTool) shellTaskResult(taskID string, task *tasks.LocalShellTaskState, toolCtx *types.ToolContext, waitMS int) *types.ToolResult {
	base := task.GetBase()
	output, truncated, readErr := tasks.ReadTaskOutputBounded(taskID, 96*1024)
	output = strings.TrimRight(output, "\n")
	outputNote := ""
	if readErr != nil {
		outputNote = fmt.Sprintf("\n(output log unavailable: %v)", readErr)
	} else if strings.TrimSpace(output) == "" {
		if types.IsTerminalTaskStatus(types.TaskStatus(base.Status)) {
			output = "(no output)"
		} else {
			output = "(no output yet)"
		}
	}
	if truncated {
		output += "\n… output truncated; read the full log at " + tasks.GetTaskOutputPath(taskID)
	}
	logPath := tasks.GetTaskOutputPath(taskID)
	useID := toolUseIDFromContext(toolCtx)

	switch types.TaskStatus(base.Status) {
	case types.TaskStatusRunning, types.TaskStatusPending:
		waitNote := ""
		if waitMS > 0 {
			waitNote = fmt.Sprintf(" (waited %dms; still running)", waitMS)
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Task %s is still running (%s)%s.\nOutput so far:\n%s\n(Log: %s)", taskID, base.Status, waitNote, output, logPath),
			ToolUseID: useID,
		}
	case types.TaskStatusKilled:
		return &types.ToolResult{
			Output:    fmt.Sprintf("Task %s was killed.\n%s%s\n(Log: %s)", taskID, output, outputNote, logPath),
			ToolUseID: useID,
		}
	case types.TaskStatusFailed:
		msg := fmt.Sprintf("Task %s failed.", taskID)
		if strings.TrimSpace(task.Error) != "" {
			msg += " " + strings.TrimSpace(task.Error)
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("%s\nOutput:\n%s%s\n(Log: %s)", msg, output, outputNote, logPath),
			ToolUseID: useID,
		}
	default:
		exit := ""
		if task.ExitCode != nil {
			exit = fmt.Sprintf(" (exit code %d)", *task.ExitCode)
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Task %s completed%s.\nOutput:\n%s%s\n(Log: %s)", taskID, exit, output, outputNote, logPath),
			ToolUseID: useID,
		}
	}
}

// waitForTask blocks (without busy-looping the model) until taskID reaches a
// terminal state or waitMS elapses. It polls the registry at a low frequency
// and honors context cancellation (Esc).
func (t *TaskGetTool) waitForTask(ctx context.Context, taskID string, waitMS int) types.TaskState {
	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	for {
		current := t.manager.PeekTask(taskID)
		if current == nil || types.IsTerminalTaskStatus(types.TaskStatus(current.GetBase().Status)) {
			return current
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return current
		}
		delay := 25 * time.Millisecond
		if remaining < delay {
			delay = remaining
		}
		select {
		case <-ctx.Done():
			return t.manager.PeekTask(taskID)
		case <-time.After(delay):
		}
	}
}
