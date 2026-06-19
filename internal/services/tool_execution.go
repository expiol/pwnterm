package services

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"autopentest-go/internal/types"
)

// ToolUseBlock is the provider-neutral tool call shape consumed by the shared
// execution service.
type ToolUseBlock struct {
	ID    string
	Name  string
	Input json.RawMessage
}

// ToolExecutionOptions carries the host-specific pieces needed to execute
// canonical internal/types tools.
type ToolExecutionOptions struct {
	Cwd             string
	Tools           []types.Tool
	CanUseTool      types.CanUseToolFunc
	CheckPermission func(ctx context.Context, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error)
	GetAppState     func() interface{}
	SetAppState     types.SetAppStateFunc
	ReadFileState   types.FileStateCache
	Messages        []types.Message
	ParentMessage   *types.Message
	OnProgress      func(progress interface{})
	OnResult        func(ToolExecutionResult)
}

// ToolExecutionResult is emitted once per tool_use block.
type ToolExecutionResult struct {
	ToolUseID  string
	ToolName   string
	ToolInput  json.RawMessage
	Content    string
	IsError    bool
	Decision   string
	Error      string
	DurationMs int64
}

// ToolResultMessage is the package-neutral tool_result message returned by the
// shared executor.
type ToolResultMessage struct {
	Role      string
	ToolUseID string
	Content   string
	IsError   bool
}

// ToolExecutionService is the single execution path for provider tool_use
// blocks in desktop, query, and future shared callers.
type ToolExecutionService struct{}

// NewToolExecutionService creates a shared tool execution service.
func NewToolExecutionService() *ToolExecutionService {
	return &ToolExecutionService{}
}

// RunToolUseBatch executes tool calls sequentially and returns API/user
// messages ready to append to conversation history.
func (s *ToolExecutionService) RunToolUseBatch(ctx context.Context, blocks []ToolUseBlock, options ToolExecutionOptions) []ToolResultMessage {
	results := make([]ToolResultMessage, 0, len(blocks))
	for _, block := range blocks {
		result := s.runToolUse(ctx, block, options)
		if options.OnResult != nil {
			options.OnResult(result)
		}
		results = append(results, ToolResultMessage{
			Role:      "user",
			ToolUseID: block.ID,
			Content:   result.Content,
			IsError:   result.IsError,
		})
	}
	return results
}

// RunToolUseBatchForTypes executes tool calls and returns internal/types
// messages for the SDK/query path.
func (s *ToolExecutionService) RunToolUseBatchForTypes(ctx context.Context, blocks []ToolUseBlock, options ToolExecutionOptions) []types.Message {
	resultMessages := s.RunToolUseBatch(ctx, blocks, options)
	out := make([]types.Message, 0, len(resultMessages))
	for _, message := range resultMessages {
		out = append(out, types.Message{
			Role:    message.Role,
			Content: mustMarshalJSONForToolExecution([]map[string]interface{}{toolResultMap(message)}),
		})
	}
	return out
}

func toolResultMap(message ToolResultMessage) map[string]interface{} {
	block := map[string]interface{}{
		"type":        "tool_result",
		"tool_use_id": message.ToolUseID,
		"content":     message.Content,
	}
	if message.IsError {
		block["is_error"] = true
	}
	return block
}

func (s *ToolExecutionService) runToolUse(ctx context.Context, block ToolUseBlock, options ToolExecutionOptions) ToolExecutionResult {
	start := time.Now()
	result := ToolExecutionResult{
		ToolUseID: block.ID,
		ToolName:  block.Name,
		ToolInput: block.Input,
		Decision:  "executed",
	}

	tool := findCanonicalTool(options.Tools, block.Name)
	if tool == nil {
		result.Content = TruncateToolResultContent(fmt.Sprintf("Unknown tool: %s", block.Name), 0)
		result.IsError = true
		result.Decision = "skipped"
		result.Error = fmt.Sprintf("Unknown tool: %s", block.Name)
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}

	toolCtx := &types.ToolContext{
		ToolUseId: block.ID,
		Options: types.ToolOptions{
			Cwd:          options.Cwd,
			Tools:        options.Tools,
			QuerySource:  "tool_execution",
			RefreshTools: func() []types.Tool { return options.Tools },
		},
		ReadFileState: options.ReadFileState,
		GetAppState:   options.GetAppState,
		SetAppState:   options.SetAppState,
		Messages:      options.Messages,
	}

	if options.CheckPermission != nil || options.CanUseTool != nil {
		var decision *types.PermissionDecision
		var err error
		if options.CheckPermission != nil {
			decision, err = options.CheckPermission(ctx, block.ID, block.Name, block.Input)
		} else {
			decision, err = options.CanUseTool(ctx, block.Name, block.Input)
		}
		if err != nil {
			result.Content = TruncateToolResultContent(err.Error(), tool.MaxResultSizeChars())
			result.IsError = true
			result.Decision = "skipped"
			result.Error = err.Error()
			result.DurationMs = time.Since(start).Milliseconds()
			return result
		}
		if decision != nil && decision.Behavior == types.PermissionBehaviorDeny {
			message := decision.Message
			if message == "" {
				message = fmt.Sprintf("Permission denied for %s", block.Name)
			}
			result.Content = TruncateToolResultContent(message, tool.MaxResultSizeChars())
			result.IsError = true
			result.Decision = "skipped"
			result.Error = message
			result.DurationMs = time.Since(start).Milliseconds()
			return result
		}
	}

	onProgress := options.OnProgress
	if onProgress == nil {
		onProgress = func(interface{}) {}
	}

	toolResult, err := tool.Call(ctx, block.Input, toolCtx, options.CanUseTool, options.ParentMessage, onProgress)
	if err != nil {
		result.Content = TruncateToolResultContent(err.Error(), tool.MaxResultSizeChars())
		result.IsError = true
		result.Error = err.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	if toolResult != nil && toolResult.Error != nil {
		result.Content = TruncateToolResultContent(toolResult.Error.Error(), tool.MaxResultSizeChars())
		result.IsError = true
		result.Error = toolResult.Error.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	if toolResult != nil {
		result.Content = TruncateToolResultContent(fmt.Sprintf("%v", toolResult.Output), tool.MaxResultSizeChars())
	}
	result.DurationMs = time.Since(start).Milliseconds()
	return result
}

func findCanonicalTool(tools []types.Tool, name string) types.Tool {
	for _, tool := range tools {
		if tool.Name() == name {
			return tool
		}
		for _, alias := range tool.Aliases() {
			if alias == name {
				return tool
			}
		}
	}
	return nil
}

func mustMarshalJSONForToolExecution(value interface{}) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return data
}
