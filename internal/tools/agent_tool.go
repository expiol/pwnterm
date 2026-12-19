package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/tasks"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/utils"
)

// =============================================================================
// Agent Tool
// =============================================================================

// AgentRunRequest identifies one delegated run. Every sub-agent is the same
// general-purpose agent; background/foreground and issue linkage are run
// parameters, not agent types. RuntimeID is the canonical runtime the run is
// attributed to; it is empty for local runs.
type AgentRunRequest struct {
	ID               string
	Description      string
	Background       bool
	TaskID           string
	RuntimeID        string
	Node             string
	Via              string
	ProxyProfile     string
	EngagementTaskID string
}

// AgentRunner executes a sub-agent prompt to completion and returns the final
// assistant text. It is injected by the host CLI app so
// that the tools package does not need to know how to assemble an API client,
// settings, or a QueryEngine. The runner is responsible for building a filtered
// tool set for the sub-agent (typically via Registry.FilterToolsForAgent) so
// that sub-agents cannot recursively spawn further agents.
type AgentRunner func(ctx context.Context, run AgentRunRequest, prompt string) (string, error)

// AgentTool spawns and manages sub-agents. Foreground calls run synchronously
// and return the sub-agent's final output to the parent. Background calls are
// tracked through the tasks.Manager and return immediately with a task ID.
type AgentTool struct {
	*BaseTool
	manager      *tasks.Manager
	runner       AgentRunner
	fleet        fleet.FleetExecutor
	activeTaskID func() string
	// baseCtx bounds background sub-agent execution. It is intentionally
	// separate from the spawning tool call's context (so a background agent is
	// not cancelled when that call returns) but is cancelled at app/session
	// shutdown. When nil, background agents run under context.Background().
	baseCtx context.Context

	// bgMu serializes the background concurrency check + task spawn so two
	// simultaneous Agent calls cannot both slip past the limit.
	bgMu sync.Mutex
}

// SetFleet wires multi-node resolution onto the Agent delegation tool so
// Agent(node=..., via=..., task_id=...) can fan out node-pinned workers.
func (t *AgentTool) SetFleet(exec fleet.FleetExecutor, activeTaskID func() string) {
	t.fleet = exec
	t.activeTaskID = activeTaskID
}

// backgroundLimits returns the wall-clock timeout and concurrency cap for
// background sub-agents. Environment overrides are bounded to safe ranges.
func (t *AgentTool) backgroundLimits() (time.Duration, int) {
	timeout := time.Duration(constants.DefaultBackgroundAgentTimeoutMs) * time.Millisecond
	maxConcurrent := constants.DefaultBackgroundAgentMaxConcurrent
	if raw := strings.TrimSpace(os.Getenv("PWNTERM_BG_AGENT_TIMEOUT_MS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Millisecond
			if maxTimeout := time.Duration(constants.MaxBackgroundAgentTimeoutMs) * time.Millisecond; timeout > maxTimeout {
				timeout = maxTimeout
			}
		}
	}
	if raw := strings.TrimSpace(os.Getenv("PWNTERM_BG_AGENT_MAX")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			maxConcurrent = n
			if maxConcurrent > 32 {
				maxConcurrent = 32
			}
		}
	}
	return timeout, maxConcurrent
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
			description: "Spawn a general-purpose sub-agent to handle a complex, multi-step task autonomously. The sub-agent has its own context window, shares the session's connected tools (including MCP), and returns a single consolidated result. Use this to delegate focused investigation or work without consuming the main conversation's context. Sub-agents cannot spawn further agents or ask the operator questions. For long independent investigations or parallel work you do not need to block on, set run_in_background=true and continue other work; retrieve the result with TaskGet (wait_ms) and stop it with TaskKill. Prefer foreground when you need the result before your next step.",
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
					"run_in_background": {
						"type":        "boolean",
						"description": "Set to true to run this agent in the background and return immediately with a task ID. Use for long independent research/implementation you can parallelize; continue other work and retrieve with TaskGet wait_ms when needed.",
					},
					"node": {
						"type":        "string",
						"description": "Fleet node ID, @name, or role to pin this worker's execution to.",
					},
					"via": {
						"type":        "string",
						"description": "Relay node ID or @name for outbound network traffic from this worker.",
					},
					"task_id": {
						"type":        "string",
						"description": "Optional engagement issue key (e.g. PWN-2) or task ID for parallel multi-task runs.",
					},
					"proxy_profile": {
						"type":        "string",
						"description": "Egress proxy profile id inherited by every network tool in this run (task allowlist; not with node/via).",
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
	RunInBackground bool   `json:"run_in_background,omitempty"`
	Node            string `json:"node,omitempty"`
	Via             string `json:"via,omitempty"`
	TaskID          string `json:"task_id,omitempty"`
	ProxyProfile    string `json:"proxy_profile,omitempty"`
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

	resolvedNodeID := fleet.CleanNodeRef(input.Node)
	resolvedNodeName := resolvedNodeID
	resolvedViaID := fleet.CleanNodeRef(input.Via)
	if !isLocalNodeRef(resolvedNodeID) && t.fleet != nil {
		node, ok := t.fleet.ResolveNode(ctx, resolvedNodeID)
		if !ok {
			return &types.ToolResult{
				Error:     fmt.Errorf("fleet node %q not found; inspect online nodes via configure_runtime(action='fleet', node_action='list')", resolvedNodeID),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		if node.Status != "online" && node.Status != "busy" {
			return &types.ToolResult{
				Error:     fmt.Errorf("fleet node %q (%s) is currently %s", node.Name, node.ID, node.Status),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		resolvedNodeID = node.ID
		if node.Name != "" {
			resolvedNodeName = node.Name
		}
		if resolvedViaID == "" && strings.TrimSpace(node.DefaultVia) != "" {
			resolvedViaID = strings.TrimSpace(node.DefaultVia)
		}
	} else if isLocalNodeRef(resolvedNodeID) {
		resolvedNodeID = ""
		resolvedNodeName = ""
	}
	if !isLocalNodeRef(resolvedViaID) && t.fleet != nil {
		viaNode, ok := t.fleet.ResolveNode(ctx, resolvedViaID)
		if !ok {
			return &types.ToolResult{
				Error:     fmt.Errorf("relay node %q not found", resolvedViaID),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		if viaNode.Status != "online" && viaNode.Status != "busy" {
			return &types.ToolResult{
				Error:     fmt.Errorf("relay node %q (%s) is currently %s", viaNode.Name, viaNode.ID, viaNode.Status),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		resolvedViaID = viaNode.ID
	} else if isLocalNodeRef(resolvedViaID) {
		resolvedViaID = ""
	}

	engTaskID := strings.TrimSpace(input.TaskID)
	if engTaskID == "" && resolvedNodeID != "" && t.activeTaskID != nil {
		engTaskID = strings.TrimSpace(t.activeTaskID())
	}
	if engTaskID != "" {
		ctx = WithProxyTaskScope(ctx, engTaskID)
	}
	proxyRoute, _, proxyErr := resolveProxyRouteForTool(ctx, constants.ToolAgent, input.ProxyProfile, engTaskID, resolvedNodeID != "" || resolvedViaID != "")
	if proxyErr != nil {
		return &types.ToolResult{
			Error:     proxyErr,
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}
	if !proxyRoute.IsDefault() && (resolvedNodeID != "" || resolvedViaID != "") {
		return &types.ToolResult{
			Error:     fmt.Errorf("proxy_profile %q cannot be combined with node/via (node=%q via=%q); remote Fleet/drone proxy profiles are not supported in this slice", proxyRoute.ProfileID, resolvedNodeID, resolvedViaID),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}

	agentPrompt := buildSubAgentPrompt(input)
	if resolvedNodeID != "" || resolvedViaID != "" {
		agentPrompt = buildNodePinnedPrompt(firstNonEmptyString(resolvedNodeName, "local"), firstNonEmptyString(resolvedNodeID, "local"), resolvedViaID, engTaskID, agentPrompt)
	}
	routeTag := formatFleetRouteTag(resolvedNodeName, resolvedViaID)
	runRequest := AgentRunRequest{
		ID:               utils.GeneratePrefixedID("arun_"),
		Description:      strings.TrimSpace(input.Description),
		Background:       input.RunInBackground,
		RuntimeID:        resolvedNodeID,
		Node:             resolvedNodeID,
		Via:              resolvedViaID,
		ProxyProfile:     proxyRoute.ProfileID,
		EngagementTaskID: engTaskID,
	}

	// Background execution: track through the task manager and return the task
	// ID immediately so the parent can continue working.
	if input.RunInBackground && t.manager != nil {
		timeout, maxConcurrent := t.backgroundLimits()
		t.bgMu.Lock()
		if running := t.manager.CountRunningBackgroundAgents(); running >= maxConcurrent {
			t.bgMu.Unlock()
			return &types.ToolResult{
				Error:     fmt.Errorf("background agent limit reached (%d running, max %d); wait for one to finish or stop one with /jobs kill or TaskKill", running, maxConcurrent),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		task, err := t.manager.SpawnLocalAgent(ctx, agentPrompt, "general-agent", input.Description, true)
		if err != nil {
			t.bgMu.Unlock()
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to spawn background agent: %w", err),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		t.manager.SetTaskToolUseID(task.ID, agentToolUseID(toolCtx))
		// Detach from the caller's context so the background task is not
		// cancelled when the triggering tool call returns, but stay bound to the
		// app-lifetime context so shutdown can cancel it.
		runner := t.runner
		prompt := agentPrompt
		runRequest.TaskID = task.ID
		startErr := t.manager.StartExecutionWithNotification(t.backgroundContext(), task.ID, func(execCtx context.Context, _ *tasks.LocalAgentTaskState) (any, error) {
			runCtx, cancel := context.WithTimeout(execCtx, timeout)
			defer cancel()
			result, runErr := runner(runCtx, runRequest, prompt)
			if runErr != nil {
				if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
					return "", fmt.Errorf("background agent exceeded its %s time limit", timeout)
				}
				return "", runErr
			}
			valOut, verr := ValidateAgentOutput(result)
			if verr != nil {
				return "", verr
			}
			return routeTag + valOut, nil
		})
		t.bgMu.Unlock()
		if startErr != nil {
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
	// The runner context is detached from the tool-call context but still
	// watches it until the operator either lets it finish (Esc cancels it) or
	// presses Ctrl+B to move this run into a managed background task.
	runCtx, cancelRun := context.WithCancel(context.WithoutCancel(ctx))
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			cancelRun()
		case <-t.backgroundContext().Done():
			cancelRun()
		case <-stopWatch:
		}
	}()
	type agentRunResult struct {
		output string
		err    error
	}
	resultCh := make(chan agentRunResult, 1)
	go func() {
		out, runErr := t.runner(runCtx, runRequest, agentPrompt)
		resultCh <- agentRunResult{output: out, err: runErr}
	}()

	var backgroundCh <-chan struct{}
	var releaseBackground func()
	if toolCtx != nil && toolCtx.Background != nil && t.manager != nil {
		backgroundCh, releaseBackground = toolCtx.Background.Arm()
		defer releaseBackground()
	}

	select {
	case res := <-resultCh:
		close(stopWatch)
		cancelRun()
		<-watchDone
		if res.err != nil {
			return &types.ToolResult{
				Error:     fmt.Errorf("agent execution failed: %w", res.err),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		result, err := ValidateAgentOutput(res.output)
		if err != nil {
			return &types.ToolResult{
				Error:     err,
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		return &types.ToolResult{
			Output:    routeTag + result,
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	case <-backgroundCh:
		close(stopWatch)
		timeout, maxConcurrent := t.backgroundLimits()
		t.bgMu.Lock()
		if running := t.manager.CountRunningBackgroundAgents(); running >= maxConcurrent {
			t.bgMu.Unlock()
			cancelRun()
			select {
			case <-resultCh:
			case <-time.After(2 * time.Second):
			}
			return &types.ToolResult{
				Error:     fmt.Errorf("background agent limit reached (%d running, max %d); wait for one to finish or stop one with /jobs kill or TaskKill", running, maxConcurrent),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		// The runner keeps running under runCtx; hand it to the task manager.
		task, err := t.manager.SpawnLocalAgent(t.backgroundContext(), agentPrompt, "general-agent", input.Description, true)
		if err != nil {
			t.bgMu.Unlock()
			cancelRun()
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to move agent to background: %w", err),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		t.manager.SetTaskToolUseID(task.ID, agentToolUseID(toolCtx))
		handler := func(execCtx context.Context, _ *tasks.LocalAgentTaskState) (any, error) {
			runCtx, cancel := context.WithTimeout(execCtx, timeout)
			defer cancel()
			stopCancel := make(chan struct{})
			go func() {
				select {
				case <-runCtx.Done():
					cancelRun()
				case <-stopCancel:
				}
			}()
			defer close(stopCancel)
			select {
			case res := <-resultCh:
				cancelRun()
				if res.err != nil {
					return "", res.err
				}
				return ValidateAgentOutput(res.output)
			case <-runCtx.Done():
				cancelRun()
				select {
				case <-resultCh:
				case <-time.After(2 * time.Second):
				}
				if errors.Is(runCtx.Err(), context.DeadlineExceeded) && execCtx.Err() == nil {
					return "", fmt.Errorf("background agent exceeded its %s time limit", timeout)
				}
				return "", runCtx.Err()
			}
		}
		startErr := t.manager.StartExecutionWithNotification(t.backgroundContext(), task.ID, handler)
		t.bgMu.Unlock()
		if startErr != nil {
			cancelRun()
			_ = t.manager.KillTask(task.ID)
			return &types.ToolResult{
				Error:     fmt.Errorf("failed to start background agent: %w", startErr),
				ToolUseID: agentToolUseID(toolCtx),
			}, nil
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Agent task %q moved to background with Ctrl+B.\nTask ID: %s\nThe sub-agent keeps working; use TaskGet/TaskList to check it and TaskKill to stop it. The operator can run /jobs.", input.Description, task.ID),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	case <-ctx.Done():
		close(stopWatch)
		cancelRun()
		<-watchDone
		select {
		case <-resultCh:
		case <-time.After(2 * time.Second):
		}
		return &types.ToolResult{
			Error:     fmt.Errorf("agent execution interrupted: %w", ctx.Err()),
			ToolUseID: agentToolUseID(toolCtx),
		}, nil
	}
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

func buildSubAgentPrompt(input agentToolInput) string {
	var b strings.Builder
	description := strings.TrimSpace(input.Description)

	b.WriteString("You are a delegated sub-agent. Complete the task autonomously and return a substantive final report.\n")
	if description != "" {
		b.WriteString("\nTask: ")
		b.WriteString(description)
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

// ValidateAgentOutput rejects empty and boilerplate-only sub-agent results so
// they cannot masquerade as a completed delegated run.
func ValidateAgentOutput(output string) (string, error) {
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
