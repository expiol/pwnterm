package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/types"
)

// =============================================================================
// PowerShell Tool
// =============================================================================

// PowerShellTool executes PowerShell commands on Windows. It fills the gap left
// by BashTool, which uses a POSIX shell unavailable on Windows. Permission
// gating is handled at the execution layer by tool name, identically to Bash.
type PowerShellTool struct {
	*BaseTool
}

// NewPowerShellTool creates a new PowerShell tool.
func NewPowerShellTool() *PowerShellTool {
	return &PowerShellTool{
		BaseTool: &BaseTool{
			name:        constants.ToolPowerShell,
			description: "Execute a PowerShell command on Windows and return its output. Use this instead of Bash on Windows hosts. The working directory persists from the session.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"command": {
						"type":        "string",
						"description": "The PowerShell command to execute",
					},
					"timeout": {
						"type":        "integer",
						"minimum":     1,
						"maximum":     constants.MaxCommandTimeoutMs,
						"description": "Timeout in milliseconds (default 120000, max 600000)",
					},
				},
				Required: []string{"command"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
	}
}

// Call runs a PowerShell command.
func (t *PowerShellTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	toolUseID := toolUseIDFromContext(toolCtx)

	var input struct {
		Command string       `json:"command"`
		Timeout *toolInteger `json:"timeout,omitempty"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if strings.TrimSpace(input.Command) == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("command is required"),
			ToolUseID: toolUseID,
		}, nil
	}
	timeout, err := commandTimeoutMilliseconds(input.Timeout)
	if err != nil {
		return &types.ToolResult{Error: err, ToolUseID: toolUseID}, nil
	}
	if runtime.GOOS != "windows" {
		return &types.ToolResult{
			Error:     fmt.Errorf("PowerShell tool is only available on Windows; use Bash on this platform"),
			ToolUseID: toolUseID,
		}, nil
	}

	// Permission gating, mirroring BashTool.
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

	execCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(execCtx, "powershell", "-NoProfile", "-NonInteractive", "-Command", input.Command)
	if toolCtx != nil && toolCtx.Options.Cwd != "" {
		cmd.Dir = toolCtx.Options.Cwd
	} else if cwd, err := os.Getwd(); err == nil {
		cmd.Dir = cwd
	}
	cmd.Env = commandEnvironment(os.Environ())

	output, err := combinedOutputCapped(cmd, maxCommandOutputBytes)
	if err != nil {
		return &types.ToolResult{
			Output:    string(output),
			Error:     fmt.Errorf("PowerShell command failed: %w", err),
			ToolUseID: toolUseID,
		}, nil
	}

	return &types.ToolResult{
		Output:    string(output),
		ToolUseID: toolUseID,
	}, nil
}

func (t *PowerShellTool) IsConcurrencySafe(input json.RawMessage) bool { return false }

func (t *PowerShellTool) IsDestructive(input json.RawMessage) bool { return true }

// =============================================================================
// Tool Search Tool
// =============================================================================

// ToolSearchTool searches the registry for tools matching a query by name or
// description. It is useful when many tools (for example, dynamically loaded
// MCP tools) are registered and the agent needs to discover what is available.
type ToolSearchTool struct {
	*BaseTool
	registry *Registry
}

// NewToolSearchTool creates a new tool search tool bound to a registry.
func NewToolSearchTool(registry *Registry) *ToolSearchTool {
	return &ToolSearchTool{
		BaseTool: &BaseTool{
			name:        constants.ToolToolSearch,
			description: "Search the available tools by name or description. Returns matching tool names and descriptions. Useful for discovering tools when many are registered.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"query": {
						"type":        "string",
						"description": "Substring to match against tool names and descriptions",
					},
				},
				Required: []string{"query"},
			},
			isEnabled:  true,
			isReadOnly: true,
		},
		registry: registry,
	}
}

// Call searches the registry.
func (t *ToolSearchTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	toolUseID := ""
	if toolCtx != nil {
		toolUseID = toolCtx.ToolUseId
	}

	var input struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}
	if t.registry == nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("tool search is not configured"),
			ToolUseID: toolUseID,
		}, nil
	}

	query := strings.ToLower(strings.TrimSpace(input.Query))
	var results []string
	for _, tool := range t.registry.List() {
		name := tool.Name()
		desc, _ := tool.Description(ctx, nil, types.ToolOptions{})
		if query == "" || strings.Contains(strings.ToLower(name), query) || strings.Contains(strings.ToLower(desc), query) {
			summary := "- " + name
			if desc != "" {
				summary = fmt.Sprintf("- %s: %s", name, firstLine(desc))
			}
			results = append(results, summary)
		}
	}

	if len(results) == 0 {
		return &types.ToolResult{
			Output:    fmt.Sprintf("No tools found matching %q", input.Query),
			ToolUseID: toolUseID,
		}, nil
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Tools matching %q:\n%s", input.Query, strings.Join(results, "\n")),
		ToolUseID: toolUseID,
	}, nil
}

func (t *ToolSearchTool) IsConcurrencySafe(input json.RawMessage) bool { return true }

// firstLine returns the first non-empty line of s, trimmed.
func firstLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if trimmed := strings.TrimSpace(line); trimmed != "" {
			return trimmed
		}
	}
	return strings.TrimSpace(s)
}
