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

	output, err := combinedOutputCapped(cmd, maxCommandOutputBytes)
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

// maxCommandOutputBytes caps how much combined stdout+stderr a command tool
// buffers in memory. Tool results are truncated far below this afterward; the
// cap only exists so a runaway command (e.g. `cat huge.bin`, an infinite loop)
// cannot exhaust memory before truncation runs.
const maxCommandOutputBytes = 4 << 20 // 4 MiB

// cappedBuffer accumulates up to limit bytes and discards the rest. Write always
// reports the full length so the child process is never blocked or killed by a
// short write; it simply stops growing the in-memory buffer.
type cappedBuffer struct {
	buf   []byte
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if remaining := c.limit - len(c.buf); remaining > 0 {
		if len(p) <= remaining {
			c.buf = append(c.buf, p...)
		} else {
			c.buf = append(c.buf, p[:remaining]...)
		}
	}
	return len(p), nil
}

// combinedOutputCapped runs cmd capturing stdout+stderr into a single bounded
// buffer. Using one buffer for both streams is safe per os/exec: when Stdout and
// Stderr are the same writer, only one goroutine writes at a time.
func combinedOutputCapped(cmd *exec.Cmd, limit int) ([]byte, error) {
	buf := &cappedBuffer{limit: limit}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	return buf.buf, err
}
