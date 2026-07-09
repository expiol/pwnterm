package tools

import (
	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// BashTool executes shell commands.
type BashTool struct {
	*BaseTool
}

// NewBashTool creates a new Bash tool.
func NewBashTool() *BashTool {
	return &BashTool{
		BaseTool: &BaseTool{
			name:          constants.ToolBash,
			description:   constants.DescBash,
			inputSchema:   convertSchema(constants.GetBashToolSchema()),
			isEnabled:     true,
			isReadOnly:    false,
			isDestructive: true,
		},
	}
}

// Call executes the bash command.
func (t *BashTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input struct {
		Command      string `json:"command"`
		Timeout      int    `json:"timeout,omitempty"`
		IsBackground bool   `json:"is_background,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	// Check permissions
	permResult, err := t.CheckPermissions(ctx, args, toolCtx)
	if err != nil {
		return nil, err
	}
	if permResult.Behavior == types.PermissionBehaviorDeny {
		return &types.ToolResult{
			Error:     fmt.Errorf("permission denied: %s", permResult.Message),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	// Set timeout
	timeout := input.Timeout
	if timeout == 0 {
		timeout = constants.DefaultCommandTimeoutMs
	}
	if timeout > constants.MaxCommandTimeoutMs {
		timeout = constants.MaxCommandTimeoutMs
	}

	timeoutDuration := time.Duration(timeout) * time.Millisecond
	execCtx, cancel := context.WithTimeout(ctx, timeoutDuration)
	defer cancel()

	// Determine shell based on OS
	shell := "/bin/sh"
	shellFlag := "-c"
	if shellPath := os.Getenv("SHELL"); shellPath != "" {
		shell = shellPath
	}

	cmd := exec.CommandContext(execCtx, shell, shellFlag, input.Command)
	if toolCtx != nil && toolCtx.Options.Cwd != "" {
		cmd.Dir = toolCtx.Options.Cwd
	} else if cwd, err := os.Getwd(); err == nil {
		cmd.Dir = cwd
	}

	// Set environment
	cmd.Env = os.Environ()
	if toolCtx != nil && toolCtx.Options.Cwd != "" {
		cmd.Env = append(cmd.Env, "AUTOPENTEST_WORKSPACE="+toolCtx.Options.Cwd)
	}

	// Handle background execution
	if input.IsBackground {
		if err := cmd.Start(); err != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to start command: %w", err),
				ToolUseID: toolCtx.ToolUseId,
			}, nil
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Command started in background (PID: %d)", cmd.Process.Pid),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	output, err := cmd.CombinedOutput()
	if err != nil {
		return &types.ToolResult{
			Output:    string(output),
			Error:     fmt.Errorf("command failed: %w", err),
			ToolUseID: toolCtx.ToolUseId,
		}, nil
	}

	return &types.ToolResult{
		Output:    string(output),
		ToolUseID: toolCtx.ToolUseId,
	}, nil
}

func (t *BashTool) IsConcurrencySafe(input json.RawMessage) bool { return false }
