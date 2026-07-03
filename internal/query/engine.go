package query

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/hooks"
	"autopentest-go/internal/services"
	"autopentest-go/internal/state"
	"autopentest-go/internal/types"
	"autopentest-go/pkg/api"
)

// QueryEngineConfig contains configuration for the QueryEngine.
type QueryEngineConfig struct {
	Cwd                string
	Tools              []types.Tool
	Commands           []types.Command
	CanUseTool         types.CanUseToolFunc
	OnToolCall         func(ToolCallEvent)
	GetAppState        func() *types.AppState
	InitialMessages    []types.Message
	ReadFileCache      types.FileStateCache
	CustomSystemPrompt string
	AppendSystemPrompt string
	UserSpecifiedModel string
	ThinkingConfig     *types.ThinkingConfig
	MaxTurns           int
	AbortController    *types.AbortController
	APIClient          *api.Client // API client for Claude API calls
	APIProvider        string
	HookRegistry       *hooks.Registry
	DrainMessages      func() []string
	AgentID            types.AgentId
}

// QueryEngine owns the query lifecycle and session state for a conversation.
// It extracts the core logic from ask() into a standalone class that can be
// used by both the headless/SDK path and the REPL.
type QueryEngine struct {
	config             QueryEngineConfig
	mutableMessages    []types.Message
	abortController    *types.AbortController
	totalUsage         Usage
	hasHandledOrphaned bool
	readFileState      types.FileStateCache
	mu                 sync.RWMutex
	sessionID          string
	startTime          time.Time
}

// Usage tracks API usage.
type Usage struct {
	InputTokens              int
	OutputTokens             int
	CacheCreationInputTokens int
	CacheReadInputTokens     int
}

// SDKMessage represents a message sent to SDK consumers.
type SDKMessage struct {
	Type      string `json:"type"`
	Message   any    `json:"message,omitempty"`
	SessionID string `json:"session_id"`
	UUID      string `json:"uuid"`
	Timestamp int64  `json:"timestamp"`
}

// ResultMessage represents the final result of a query.
type ResultMessage struct {
	Type          string  `json:"type"`
	Subtype       string  `json:"subtype"`
	IsError       bool    `json:"is_error"`
	DurationMs    int64   `json:"duration_ms"`
	DurationApiMs int64   `json:"duration_api_ms"`
	NumTurns      int     `json:"num_turns"`
	Result        string  `json:"result"`
	StopReason    string  `json:"stop_reason"`
	SessionID     string  `json:"session_id"`
	TotalCostUsd  float64 `json:"total_cost_usd"`
	Usage         Usage   `json:"usage"`
	FastModeState string  `json:"fast_mode_state"`
	UUID          string  `json:"uuid"`
}

// ToolCallEvent captures an executed or skipped tool call for audit consumers.
type ToolCallEvent struct {
	ToolUseID  string
	ToolName   string
	ToolInput  string
	Decision   string
	DurationMs int64
	Error      string
}

// NewQueryEngine creates a new query engine.
func NewQueryEngine(config QueryEngineConfig) *QueryEngine {
	abortController := config.AbortController
	if abortController == nil {
		abortController = types.NewAbortController()
	}

	return &QueryEngine{
		config:          config,
		mutableMessages: config.InitialMessages,
		abortController: abortController,
		totalUsage:      Usage{},
		readFileState:   config.ReadFileCache,
		sessionID:       generateSessionID(),
	}
}

// SubmitMessage submits a message to the query engine and yields responses.
func (e *QueryEngine) SubmitMessage(ctx context.Context, prompt string) (<-chan any, error) {
	e.startTime = time.Now()
	e.mu.Lock()
	defer e.mu.Unlock()

	// Create output channel
	output := make(chan any, 100)

	go func() {
		defer close(output)

		// Process user input and get messages
		userMessages := e.processUserInput(prompt)
		e.mutableMessages = append(e.mutableMessages, userMessages...)

		// Yield user message
		for _, msg := range userMessages {
			output <- SDKMessage{
				Type:      "user",
				Message:   msg,
				SessionID: e.sessionID,
				UUID:      generateUUID(),
				Timestamp: time.Now().UnixMilli(),
			}
		}

		// Check if we should query the API
		shouldQuery := e.shouldQueryAPI(prompt)
		if !shouldQuery {
			// Return early for slash commands that don't need API
			output <- e.createResultMessage(0, "")
			return
		}

		// Execute the query loop
		e.executeQueryLoop(ctx, output)
	}()

	return output, nil
}

// executeQueryLoop runs the main query loop.
func (e *QueryEngine) executeQueryLoop(ctx context.Context, output chan<- any) {
	turnCount := 0
	maxTurns := e.config.MaxTurns
	if maxTurns == 0 {
		maxTurns = 100 // Default max turns
	}

	for turnCount < maxTurns {
		e.drainExternalMessages(output)

		// Check for abort
		if e.abortController.IsAborted() {
			output <- SDKMessage{
				Type:      "system",
				Message:   map[string]string{"subtype": "interrupted"},
				SessionID: e.sessionID,
				UUID:      generateUUID(),
			}
			return
		}

		// Build system prompt
		systemPrompt := e.buildSystemPrompt()

		// Get the model to use
		model := e.getModel()

		// Create API request
		req := api.MessageRequest{
			Model:     model,
			MaxTokens: 4096,
			Messages:  e.convertMessagesForAPI(),
			System:    systemPrompt,
			Tools:     e.convertToolsForAPI(),
		}

		// Configure thinking if enabled
		if e.config.ThinkingConfig != nil && e.config.ThinkingConfig.Enabled {
			req.Thinking = &api.ThinkingConfig{
				Type:        e.config.ThinkingConfig.Type,
				BudgetToken: e.config.ThinkingConfig.BudgetToken,
			}
		}

		// Call the API
		response, err := e.callAPI(ctx, req)
		if err != nil {
			output <- SDKMessage{
				Type:      "system",
				Message:   map[string]string{"subtype": "error", "error": err.Error()},
				SessionID: e.sessionID,
				UUID:      generateUUID(),
			}
			return
		}

		// Update usage
		e.totalUsage.InputTokens += response.Usage.InputTokens
		e.totalUsage.OutputTokens += response.Usage.OutputTokens
		e.totalUsage.CacheCreationInputTokens += response.Usage.CacheCreationInputTokens
		e.totalUsage.CacheReadInputTokens += response.Usage.CacheReadInputTokens

		// Create assistant message
		assistantMsg := types.Message{
			Role:    "assistant",
			Content: mustMarshalJSON(response.Content),
		}
		e.mutableMessages = append(e.mutableMessages, assistantMsg)

		// Yield assistant message
		output <- SDKMessage{
			Type:      "assistant",
			Message:   response,
			SessionID: e.sessionID,
			UUID:      generateUUID(),
			Timestamp: time.Now().UnixMilli(),
		}

		// Check for max_output_tokens error
		// Note: The full recovery logic for max_output_tokens is handled at a higher level
		// (similar to TypeScript's query.ts recovery loop). Here we just detect and signal.
		// TODO: Implement full recovery loop if needed for SDK consumers.

		// Check for tool use
		toolUseBlocks := e.extractToolUseBlocks(response)
		if len(toolUseBlocks) == 0 {
			if e.shouldContinueForStopHook(ctx, output) {
				turnCount++
				continue
			}
			// No tool use, we're done
			output <- e.createResultMessage(turnCount, response.StopReason)
			return
		}

		// Execute tools
		toolResults := e.runToolUseBatch(ctx, toolUseBlocks, output)

		// Add tool results to messages
		for _, result := range toolResults {
			e.mutableMessages = append(e.mutableMessages, result)
		}

		turnCount++
	}

	// Max turns reached
	output <- ResultMessage{
		Type:          "result",
		Subtype:       "max_turns_reached",
		IsError:       true,
		DurationMs:    time.Since(e.startTime).Milliseconds(),
		NumTurns:      turnCount,
		SessionID:     e.sessionID,
		TotalCostUsd:  e.calculateCost(),
		Usage:         e.totalUsage,
		FastModeState: "disabled",
		UUID:          generateUUID(),
	}
}

func (e *QueryEngine) drainExternalMessages(output chan<- any) {
	if e.config.DrainMessages == nil {
		return
	}
	messages := e.config.DrainMessages()
	for _, text := range messages {
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		msg := e.processUserInput(text)[0]
		e.mutableMessages = append(e.mutableMessages, msg)
		output <- SDKMessage{
			Type:      "user",
			Message:   msg,
			SessionID: e.sessionID,
			UUID:      generateUUID(),
			Timestamp: time.Now().UnixMilli(),
		}
	}
}

func (e *QueryEngine) shouldContinueForStopHook(ctx context.Context, output chan<- any) bool {
	if e.config.HookRegistry == nil {
		return false
	}
	outputs, err := e.config.HookRegistry.Execute(ctx, hooks.HookInput{
		EventName: hooks.HookEventStop,
		SessionID: e.sessionID,
		AgentID:   string(e.config.AgentID),
		Message:   e.transcriptText(),
		Cwd:       e.config.Cwd,
	})
	if err != nil {
		output <- SDKMessage{
			Type:      "system",
			Message:   map[string]string{"subtype": "error", "error": err.Error()},
			SessionID: e.sessionID,
			UUID:      generateUUID(),
		}
		return false
	}
	for _, hookOutput := range outputs {
		if hookOutput.Decision != "block" {
			continue
		}
		prompt := strings.TrimSpace(hookOutput.SystemMessage)
		if prompt == "" {
			prompt = "Stop hook blocked completion. Continue working until the stop condition is satisfied."
		}
		msg := e.processUserInput(prompt)[0]
		e.mutableMessages = append(e.mutableMessages, msg)
		output <- SDKMessage{
			Type:      "system",
			Message:   map[string]string{"subtype": "stop_blocked", "reason": hookOutput.Reason},
			SessionID: e.sessionID,
			UUID:      generateUUID(),
			Timestamp: time.Now().UnixMilli(),
		}
		return true
	}
	return false
}

func (e *QueryEngine) transcriptText() string {
	raw := make([]json.RawMessage, 0, len(e.mutableMessages))
	for _, msg := range e.mutableMessages {
		if msg.Role != "assistant" && !messageContainsToolResult(msg.Content) {
			continue
		}
		raw = append(raw, msg.Content)
	}
	return state.TranscriptFromJSONMessages(raw)
}

func messageContainsToolResult(raw json.RawMessage) bool {
	var blocks []map[string]any
	if err := json.Unmarshal(raw, &blocks); err != nil {
		return false
	}
	for _, block := range blocks {
		if block["type"] == "tool_result" {
			return true
		}
	}
	return false
}

// processUserInput processes user input and returns messages.
func (e *QueryEngine) processUserInput(prompt string) []types.Message {
	return []types.Message{
		{
			Role:    "user",
			Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": prompt}}),
		},
	}
}

// shouldQueryAPI determines if we should query the API.
func (e *QueryEngine) shouldQueryAPI(prompt string) bool {
	// Check for slash commands
	if len(prompt) > 0 && prompt[0] == '/' {
		// Some slash commands don't need API
		cmd := e.findCommand(prompt)
		if cmd != nil && cmd.Immediate {
			return false
		}
	}
	return true
}

// findCommand finds a command by name.
func (e *QueryEngine) findCommand(prompt string) *types.Command {
	for _, cmd := range e.config.Commands {
		if cmd.Name == prompt[1:] {
			return &cmd
		}
	}
	return nil
}

// buildSystemPrompt builds the system prompt.
func (e *QueryEngine) buildSystemPrompt() string {
	var prompt string

	if e.config.CustomSystemPrompt != "" {
		prompt = e.config.CustomSystemPrompt
	} else {
		// Build complete system prompt using the constants package
		cwd := e.config.Cwd
		if cwd == "" {
			cwd, _ = os.Getwd()
		}

		// Check if we're in a git repo
		isGit := e.isGitRepo(cwd)

		// Get shell info
		shell := os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/sh"
		}

		// Get model ID
		modelId := e.getModel()

		// Build the complete system prompt
		prompt = constants.BuildSystemPrompt(
			cwd,
			isGit,
			runtime.GOOS,
			shell,
			getOSVersion(),
			modelId,
			nil, // additional working directories
			"",  // language preference
			"",  // scratchpad dir
		)
	}

	if e.config.AppendSystemPrompt != "" {
		prompt += "\n\n" + e.config.AppendSystemPrompt
	}
	if runtimePrompt := e.runtimeModePrompt(); runtimePrompt != "" {
		prompt += "\n\n" + runtimePrompt
	}

	return prompt
}

func (e *QueryEngine) runtimeModePrompt() string {
	if e.config.GetAppState == nil {
		return ""
	}
	appState := e.config.GetAppState()
	if appState == nil {
		return ""
	}
	var sections []string
	if appState.ToolPermissionContext.Mode == types.PermissionModePlan {
		sections = append(sections, constants.GetPlanModeRuntimeSection())
	}
	return strings.Join(sections, "\n\n")
}

// isGitRepo checks if a directory is a git repository.
func (e *QueryEngine) isGitRepo(dir string) bool {
	gitDir := dir + "/.git"
	if _, err := os.Stat(gitDir); err == nil {
		return true
	}
	// Check parent directories
	for dir != "/" {
		dir = dir[:len(dir)-1]
		if idx := len(dir) - 1; idx >= 0 {
			for idx >= 0 && dir[idx] != '/' {
				idx--
			}
			if idx > 0 {
				dir = dir[:idx]
			}
		}
		gitDir = dir + "/.git"
		if _, err := os.Stat(gitDir); err == nil {
			return true
		}
	}
	return false
}

// getOSVersion returns the OS version string.
func getOSVersion() string {
	switch runtime.GOOS {
	case "darwin":
		return "macOS"
	case "linux":
		return "Linux"
	case "windows":
		return "Windows"
	default:
		return runtime.GOOS
	}
}

// getModel returns the model to use.
func (e *QueryEngine) getModel() string {
	if e.config.UserSpecifiedModel != "" {
		return e.config.UserSpecifiedModel
	}

	appState := e.config.GetAppState()
	if appState != nil && appState.MainLoopModel != "" {
		return appState.MainLoopModel
	}

	return api.DefaultModelForProvider(e.config.APIProvider)
}

// convertMessagesForAPI converts internal messages to API format.
func (e *QueryEngine) convertMessagesForAPI() []api.Message {
	messages := make([]api.Message, len(e.mutableMessages))
	for i, msg := range e.mutableMessages {
		var content []api.ContentBlock
		if err := json.Unmarshal(msg.Content, &content); err != nil {
			// Fallback to text content
			content = []api.ContentBlock{{
				Type: "text",
				Text: string(msg.Content),
			}}
		}
		messages[i] = api.Message{
			Role:    msg.Role,
			Content: content,
		}
	}
	return messages
}

// convertToolsForAPI converts internal tools to API format.
func (e *QueryEngine) convertToolsForAPI() []api.ToolDefinition {
	tools := make([]api.ToolDefinition, 0, len(e.config.Tools))
	for _, tool := range e.config.Tools {
		schema := tool.InputSchema()
		description, err := tool.Description(context.Background(), nil, types.ToolOptions{Cwd: e.config.Cwd})
		if err != nil {
			description = tool.Name() // Fallback to tool name
		}
		inputSchema := map[string]any{
			"type": "object",
		}
		if schema.Type != "" {
			inputSchema["type"] = schema.Type
		}
		if schema.Properties != nil {
			inputSchema["properties"] = schema.Properties
		}
		if len(schema.Required) > 0 {
			inputSchema["required"] = schema.Required
		}
		tools = append(tools, api.ToolDefinition{
			Name:        tool.Name(),
			Description: description,
			InputSchema: inputSchema,
		})
	}
	return tools
}

// callAPI calls the Anthropic API using the configured client.
func (e *QueryEngine) callAPI(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	if e.config.APIClient == nil {
		return nil, fmt.Errorf("API client not configured")
	}
	return e.config.APIClient.CreateMessage(ctx, req)
}

// extractToolUseBlocks extracts tool use blocks from a response.
func (e *QueryEngine) extractToolUseBlocks(response *api.MessageResponse) []api.ContentBlock {
	var blocks []api.ContentBlock
	for _, block := range response.Content {
		if block.Type == "tool_use" {
			blocks = append(blocks, block)
		}
	}
	return blocks
}

// runToolUseBatch delegates tool calls to the shared services executor.
func (e *QueryEngine) runToolUseBatch(ctx context.Context, blocks []api.ContentBlock, output chan<- any) []types.Message {
	toolBlocks := make([]services.ToolUseBlock, 0, len(blocks))
	for _, block := range blocks {
		toolBlocks = append(toolBlocks, services.ToolUseBlock{
			ID:    block.ID,
			Name:  block.Name,
			Input: block.Input,
		})
	}
	return services.NewToolExecutionService().RunToolUseBatchForTypes(ctx, toolBlocks, services.ToolExecutionOptions{
		Cwd:           e.config.Cwd,
		Tools:         e.config.Tools,
		CanUseTool:    e.config.CanUseTool,
		ReadFileState: e.readFileState,
		Messages:      e.mutableMessages,
		GetAppState: func() any {
			if e.config.GetAppState == nil {
				return nil
			}
			return e.config.GetAppState()
		},
		OnResult: func(result services.ToolExecutionResult) {
			e.emitToolCallEvent(ToolCallEvent{
				ToolUseID:  result.ToolUseID,
				ToolName:   result.ToolName,
				ToolInput:  string(result.ToolInput),
				Decision:   result.Decision,
				DurationMs: result.DurationMs,
				Error:      result.Error,
			})
			output <- SDKMessage{
				Type: "tool_result",
				Message: map[string]any{
					"tool_name":   result.ToolName,
					"tool_use_id": result.ToolUseID,
					"content":     result.DisplayContent(),
				},
				SessionID: e.sessionID,
				UUID:      generateUUID(),
			}
		},
	})
}

func (e *QueryEngine) emitToolCallEvent(event ToolCallEvent) {
	if e.config.OnToolCall != nil {
		e.config.OnToolCall(event)
	}
}

// createResultMessage creates a result message.
func (e *QueryEngine) createResultMessage(turnCount int, stopReason string) ResultMessage {
	return ResultMessage{
		Type:          "result",
		Subtype:       "success",
		IsError:       false,
		DurationMs:    time.Since(e.startTime).Milliseconds(),
		NumTurns:      turnCount,
		SessionID:     e.sessionID,
		TotalCostUsd:  e.calculateCost(),
		Usage:         e.totalUsage,
		FastModeState: "disabled",
		UUID:          generateUUID(),
		StopReason:    stopReason,
	}
}

// calculateCost calculates the cost of the API calls.
func (e *QueryEngine) calculateCost() float64 {
	// Simplified cost calculation
	// Real implementation would use model-specific pricing
	inputCost := float64(e.totalUsage.InputTokens) * 0.000003
	outputCost := float64(e.totalUsage.OutputTokens) * 0.000015
	cacheReadCost := float64(e.totalUsage.CacheReadInputTokens) * 0.0000003
	cacheWriteCost := float64(e.totalUsage.CacheCreationInputTokens) * 0.00000375

	return inputCost + outputCost + cacheReadCost + cacheWriteCost
}

// Interrupt interrupts the current query.
func (e *QueryEngine) Interrupt() {
	e.abortController.Abort()
}

// RunToCompletion submits a prompt, drains the query loop, and returns the
// final assistant text. It is intended for non-interactive consumers such as
// sub-agents, where only the consolidated result matters. A system "error"
// message or an errored ResultMessage is surfaced as an error.
func (e *QueryEngine) RunToCompletion(ctx context.Context, prompt string) (string, error) {
	output, err := e.SubmitMessage(ctx, prompt)
	if err != nil {
		return "", err
	}

	var finalText string
	for event := range output {
		switch msg := event.(type) {
		case SDKMessage:
			if msg.Type == "assistant" {
				if response, ok := msg.Message.(*api.MessageResponse); ok {
					if text := assistantText(response); text != "" {
						finalText = text
					}
				}
			}
			if msg.Type == "system" {
				if systemErr := sdkSystemErrorText(msg.Message); systemErr != "" {
					return finalText, fmt.Errorf("%s", systemErr)
				}
			}
		case ResultMessage:
			if msg.IsError {
				if strings.TrimSpace(msg.Result) != "" {
					return finalText, fmt.Errorf("%s", msg.Result)
				}
				return finalText, fmt.Errorf("sub-agent stopped before completion (%s)", msg.Subtype)
			}
		}
	}
	return finalText, nil
}

// assistantText extracts the concatenated text blocks from a response.
func assistantText(response *api.MessageResponse) string {
	if response == nil {
		return ""
	}
	var parts []string
	for _, block := range response.Content {
		if block.Type == "text" && strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

// sdkSystemErrorText extracts an error string from a system SDK message payload.
func sdkSystemErrorText(message any) string {
	data, err := json.Marshal(message)
	if err != nil {
		return ""
	}
	var payload map[string]string
	if err := json.Unmarshal(data, &payload); err != nil {
		return ""
	}
	if payload["subtype"] == "error" {
		return payload["error"]
	}
	return ""
}

// GetMessages returns the current messages.
func (e *QueryEngine) GetMessages() []types.Message {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.mutableMessages
}

// GetSessionID returns the session ID.
func (e *QueryEngine) GetSessionID() string {
	return e.sessionID
}

// SetCwd updates the working directory used by subsequent tool calls and
// system prompts.
func (e *QueryEngine) SetCwd(cwd string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.config.Cwd = cwd
}

// Helper functions

func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40 // Version 4
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func generateSessionID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "session_" + hex.EncodeToString(b)
}

func mustMarshalJSON(v any) json.RawMessage {
	data, _ := json.Marshal(v)
	return data
}
