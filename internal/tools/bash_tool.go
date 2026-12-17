package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// BashTool executes shell commands.
type BashTool struct {
	*BaseTool
}

var stderrDevNullRedirectRE = regexp.MustCompile(`(?:^|[\s;|&()])(?:2|&)\s*>>?\s*["']?/dev/null["']?(?:[\s;|&()]|$)`)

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
		Command      string       `json:"command"`
		Timeout      *toolInteger `json:"timeout,omitempty"`
		IsBackground bool         `json:"is_background,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	toolUseID := toolUseIDFromContext(toolCtx)
	if strings.TrimSpace(input.Command) == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("command is required"),
			ToolUseID: toolUseID,
		}, nil
	}
	if input.IsBackground {
		return &types.ToolResult{
			Error:     fmt.Errorf("background execution is not supported by Bash; use a task tool instead"),
			ToolUseID: toolUseID,
		}, nil
	}
	timeout, err := commandTimeoutMilliseconds(input.Timeout)
	if err != nil {
		return &types.ToolResult{
			Error:     err,
			ToolUseID: toolUseID,
		}, nil
	}

	// Check permissions
	permResult, err := t.CheckPermissions(ctx, args, toolCtx)
	if err != nil {
		return nil, err
	}
	if permResult.Behavior == types.PermissionBehaviorDeny {
		return &types.ToolResult{
			Error:     fmt.Errorf("permission denied: %s", permResult.Message),
			ToolUseID: toolUseID,
		}, nil
	}

	epochCtx, cancelEpoch := withSubprocessEpoch(ctx)
	defer cancelEpoch()
	timeoutDuration := time.Duration(timeout) * time.Millisecond
	execCtx, cancel := context.WithTimeout(epochCtx, timeoutDuration)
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
	cmd.Env = commandEnvironment(os.Environ())
	if toolCtx != nil && toolCtx.Options.Cwd != "" {
		cmd.Env = append(cmd.Env, "PWNTERM_WORKSPACE="+toolCtx.Options.Cwd)
	}

	output, err := combinedOutputCapped(cmd, maxCommandOutputBytes)
	if err != nil {
		commandErr := fmt.Errorf("command failed: %w", err)
		if stderrDevNullRedirectRE.MatchString(input.Command) {
			commandErr = fmt.Errorf("%w; stderr was redirected to /dev/null, retry without stderr suppression to inspect diagnostics", commandErr)
		}
		return &types.ToolResult{
			Output:    string(output),
			Error:     commandErr,
			ToolUseID: toolUseID,
		}, nil
	}

	return &types.ToolResult{
		Output:    distillCommandOutput(ctx, input.Command, output),
		ToolUseID: toolUseID,
	}, nil
}

func (t *BashTool) IsConcurrencySafe(input json.RawMessage) bool { return false }

// maxCommandOutputBytes caps how much combined stdout+stderr a command tool
// buffers in memory. Tool results are truncated far below this afterward; the
// cap only exists so a runaway command (e.g. `cat huge.bin`, an infinite loop)
// cannot exhaust memory before truncation runs.
const maxCommandOutputBytes = 4 << 20 // 4 MiB

// cappedBuffer preserves the beginning and diagnostic tail of a stream while
// bounding memory. Write always reports the full length so the child process is
// never blocked or killed by a short write.
type cappedBuffer struct {
	head  []byte
	tail  []byte
	limit int
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	written := len(p)
	if c.limit <= 0 {
		return written, nil
	}
	headLimit := (c.limit + 1) / 2
	if remaining := headLimit - len(c.head); remaining > 0 {
		take := min(remaining, len(p))
		c.head = append(c.head, p[:take]...)
		p = p[take:]
	}
	tailLimit := c.limit - headLimit
	if tailLimit <= 0 || len(p) == 0 {
		return written, nil
	}
	if len(p) >= tailLimit {
		c.tail = append(c.tail[:0], p[len(p)-tailLimit:]...)
		return written, nil
	}
	if overflow := len(c.tail) + len(p) - tailLimit; overflow > 0 {
		copy(c.tail, c.tail[overflow:])
		c.tail = c.tail[:len(c.tail)-overflow]
	}
	c.tail = append(c.tail, p...)
	return written, nil
}

func (c *cappedBuffer) Bytes() []byte {
	output := make([]byte, 0, len(c.head)+len(c.tail))
	output = append(output, c.head...)
	output = append(output, c.tail...)
	return output
}

// combinedOutputCapped runs cmd capturing stdout+stderr into a single bounded
// buffer. Using one buffer for both streams is safe per os/exec: when Stdout and
// Stderr are the same writer, only one goroutine writes at a time.
func combinedOutputCapped(cmd *exec.Cmd, limit int) ([]byte, error) {
	buf := &cappedBuffer{limit: limit}
	cmd.Stdout = buf
	cmd.Stderr = buf
	err := cmd.Run()
	return buf.Bytes(), err
}
