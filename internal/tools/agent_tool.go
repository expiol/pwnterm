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

// =============================================================================
// Agent Tool
// =============================================================================

// AgentRunner executes a sub-agent prompt to completion and returns the final
// assistant text. It is injected by the host CLI app so
// that the tools package does not need to know how to assemble an API client,
// settings, or a QueryEngine. The runner is responsible for building a filtered
// tool set for the sub-agent (typically via Registry.FilterToolsForAgent) so
// that sub-agents cannot recursively spawn further agents.
type AgentRunner func(ctx context.Context, agentType, prompt string) (string, error)

// AgentTool spawns and manages sub-agents. Foreground calls run synchronously
// and return the sub-agent's final output to the parent. Background calls are
// tracked through the tasks.Manager and return immediately with a task ID.
type AgentTool struct {
	*BaseTool
	manager *tasks.Manager
	runner  AgentRunner
	// baseCtx bounds background sub-agent execution. It is intentionally
	// separate from the spawning tool call's context (so a background agent is
	// not cancelled when that call returns) but is cancelled at app/session
	// shutdown. When nil, background agents run under context.Background().
	baseCtx context.Context
}

// SetBackgroundContext injects an app-lifetime context used as the parent for
// background sub-agent runs, so they can be cancelled at shutdown instead of
// outliving the process.
func (t *AgentTool) SetBackgroundContext(ctx context.Context) {
	t.baseCtx = ctx
}

func (t *AgentTool) backgroundContext() context.Context {
	if t.baseCtx != nil {
		return t.baseCtx
	}
	return context.Background()
}

// NewAgentTool creates a new Agent tool. The runner must be non-nil for the
// tool to execute; manager may be nil, in which case background execution is
// not tracked and falls back to synchronous execution.
func NewAgentTool(manager *tasks.Manager, runner AgentRunner) *AgentTool {
	return &AgentTool{
		BaseTool: &BaseTool{
			name:        constants.ToolAgent,
			description: "Spawn a sub-agent to handle a complex, multi-step task autonomously. The sub-agent has its own context window and access to read, search, and execution tools, and returns a single consolidated result. Use this to delegate focused investigation or work without consuming the main conversation's context.",
			inputSchema: types.ToolInputJSONSchema{
				Type: "object",
				Properties: map[string]map[string]any{
					"description": {
						"type":        "string",
						"description": "A short (3-5 word) description of the task",
					},
					"prompt": {
						"type":        "string",
						"description": "The task for the agent to perform",
					},
					"subagent_type": {
						"type":        "string",
						"description": "The type of specialized agent to use for this task",
					},
					"run_in_background": {
						"type":        "boolean",
						"description": "Set to true to run this agent in the background and return immediately with a task ID",
					},
				},
				Required: []string{"description", "prompt"},
			},
			isEnabled:  true,
			isReadOnly: false,
		},
		manager: manager,
		runner:  runner,
	}
}

type agentToolInput struct {
	Description     string `json:"description"`
	Prompt          string `json:"prompt"`
	SubagentType    string `json:"subagent_type,omitempty"`
	RunInBackground bool   `json:"run_in_background,omitempty"`
}

// Call spawns a sub-agent and (for foreground tasks) returns its final output.
func (t *AgentTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	var input agentToolInput
	if err := json.Unmarshal(args, &input); err != nil {
		return nil, fmt.Errorf("failed to parse input: %w", err)
	}

	input.Prompt = strings.TrimSpace(input.Prompt)
	if input.Prompt == "" {
		return &types.ToolResult{
			Error:     fmt.Errorf("prompt is required"),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}

	if t.runner == nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("agent execution is not configured in this environment"),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}

	agentType := strings.TrimSpace(input.SubagentType)
	if agentType == "" {
		agentType = "general-agent"
	}
	agentPrompt := buildSubAgentPrompt(input, agentType)

	// Background execution: track through the task manager and return the task
	// ID immediately so the parent can continue working.
	if input.RunInBackground && t.manager != nil {
		task, err := t.manager.SpawnLocalAgent(ctx, agentPrompt, agentType, input.Description, true)
		if err != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to spawn background agent: %w", err),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		task.ToolUseId = agentToolUseID(toolCtx)
		// Detach from the caller's context so the background task is not
		// cancelled when the triggering tool call returns, but stay bound to the
		// app-lifetime context so shutdown can cancel it.
		runner := t.runner
		prompt := agentPrompt
		if startErr := t.manager.StartExecutionWithNotification(t.backgroundContext(), task.ID, func(execCtx context.Context, _ *tasks.LocalAgentTaskState) (any, error) {
			result, runErr := runner(execCtx, agentType, prompt)
			if runErr != nil {
				return "", runErr
			}
			return validateAgentOutput(result)
		}); startErr != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to start background agent: %w", startErr),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Agent task %q started in background.\nTask ID: %s", input.Description, task.ID),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}

	// Foreground execution: run synchronously and return the sub-agent result.
	result, err := t.runner(ctx, agentType, agentPrompt)
	if err != nil {
		return &types.ToolResult{
			Error:     fmt.Errorf("agent execution failed: %w", err),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}
	result, err = validateAgentOutput(result)
	if err != nil {
		return &types.ToolResult{
			Error:     err,
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}
	return &types.ToolResult{
		Output:    result,
		ToolUseID: agentToolUseID(toolCtx),
	}, nil
}

// CheckPermissions allows agent spawning by default; the sub-agent's own tool
// calls are gated by the parent permission flow inside the runner.
func (t *AgentTool) CheckPermissions(ctx context.Context, input json.RawMessage, context *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{
		Behavior: types.PermissionBehaviorAllow,
	}, nil
}

// UserFacingName returns the task description when available.
func (t *AgentTool) UserFacingName(input json.RawMessage) string {
	var parsed agentToolInput
	if err := json.Unmarshal(input, &parsed); err == nil && strings.TrimSpace(parsed.Description) != "" {
		return parsed.Description
	}
	return "Agent"
}

func agentToolUseID(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}

func buildSubAgentPrompt(input agentToolInput, agentType string) string {
	var b strings.Builder
	description := strings.TrimSpace(input.Description)
	agentType = strings.TrimSpace(agentType)

	b.WriteString("You are a delegated sub-agent. Complete the task autonomously and return a substantive final report.\n")
	if description != "" {
		b.WriteString("\nTask: ")
		b.WriteString(description)
		b.WriteString("\n")
	}
	if agentType != "" {
		b.WriteString("Agent type: ")
		b.WriteString(agentType)
		b.WriteString("\n")
	}
	b.WriteString("\nOriginal request:\n")
	b.WriteString(strings.TrimSpace(input.Prompt))
	b.WriteString("\n\nFinal report requirements:\n")
	b.WriteString("- Include concrete findings, evidence, and the files, symbols, or resources you inspected.\n")
	b.WriteString("- For code review, cite file paths and line numbers when possible; if no issues are found, say what files you checked and why.\n")
	b.WriteString("- Do not answer with only a completion notice, an offer to continue, or a request for more direction.\n")
	b.WriteString("- If the task cannot be completed, explain the blocker and what you attempted.\n")
	return b.String()
}

func validateAgentOutput(output string) (string, error) {
	text := strings.TrimSpace(output)
	if text == "" {
		return "", fmt.Errorf("sub-agent returned no output")
	}
	if isNonSubstantiveAgentOutput(text) {
		return "", fmt.Errorf("sub-agent returned a non-substantive completion notice: %q", truncateAgentOutput(text, 160))
	}
	return text, nil
}

func isNonSubstantiveAgentOutput(text string) bool {
	normalized := strings.ToLower(strings.Join(strings.Fields(text), " "))
	if normalized == "" {
		return true
	}

	if (strings.Contains(normalized, "代码审查已完成") ||
		strings.Contains(normalized, "审查已完成") ||
		strings.Contains(normalized, "任务已完成")) &&
		(strings.Contains(normalized, "如需") ||
			strings.Contains(normalized, "如果") ||
			strings.Contains(normalized, "请告诉我")) {
		return true
	}

	genericPairs := [][2]string{
		{"review complete", "let me know"},
		{"review is complete", "let me know"},
		{"code review complete", "let me know"},
		{"task complete", "let me know"},
		{"task completed", "let me know"},
		{"analysis complete", "let me know"},
		{"completed the review", "let me know"},
		{"if you need", "let me know"},
	}
	for _, pair := range genericPairs {
		if strings.Contains(normalized, pair[0]) && strings.Contains(normalized, pair[1]) {
			return true
		}
	}

	if len([]rune(normalized)) < 120 &&
		!strings.Contains(normalized, "\n") &&
		!strings.Contains(normalized, ".go") &&
		!strings.Contains(normalized, "/") &&
		(strings.Contains(normalized, "完成") || strings.Contains(normalized, "complete")) &&
		(strings.Contains(normalized, "告诉我") || strings.Contains(normalized, "let me know")) {
		return true
	}

	return false
}

func truncateAgentOutput(text string, maxRunes int) string {
	runes := []rune(strings.TrimSpace(text))
	if len(runes) <= maxRunes {
		return string(runes)
	}
	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}
	return string(runes[:maxRunes-3]) + "..."
}
