package services

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"autopentest-go/internal/types"
)

// ToolResultImage is a base64 image extracted from a tool's output, ready to be
// rendered as an Anthropic image content block in a tool_result.
type ToolResultImage struct {
	MediaType string
	Data      string
}

// dataImageURIPattern matches a full-string base64 image data URI.
var dataImageURIPattern = regexp.MustCompile(`^data:(image/[a-zA-Z0-9.+_-]+);base64,([A-Za-z0-9+/=\s]+)$`)

// extractToolResultImage returns an image when output is exactly a base64 image
// data URI (for example, a screenshot tool emitting `data:image/png;base64,...`).
// The second return reports whether an image was found.
func extractToolResultImage(output string) (ToolResultImage, bool) {
	trimmed := strings.TrimSpace(output)
	matches := dataImageURIPattern.FindStringSubmatch(trimmed)
	if len(matches) != 3 {
		return ToolResultImage{}, false
	}
	data := strings.Join(strings.Fields(matches[2]), "")
	if data == "" {
		return ToolResultImage{}, false
	}
	return ToolResultImage{MediaType: matches[1], Data: data}, true
}

// ToolUseBlock is the provider-neutral tool call shape consumed by the shared
// execution service.
type ToolUseBlock struct {
	ID         string
	Name       string
	Input      json.RawMessage
	InputError string
}

// ToolExecutionOptions carries the host-specific pieces needed to execute
// canonical internal/types tools.
type ToolExecutionOptions struct {
	Cwd             string
	Tools           []types.Tool
	CanUseTool      types.CanUseToolFunc
	CheckPermission func(ctx context.Context, toolUseID, toolName string, input json.RawMessage) (*types.PermissionDecision, error)
	GetAppState     func() any
	SetAppState     types.SetAppStateFunc
	ReadFileState   types.FileStateCache
	Messages        []types.Message
	ParentMessage   *types.Message
	OnProgress      func(progress any)
	OnResult        func(ToolExecutionResult)
}

// ToolExecutionResult is emitted once per tool_use block.
type ToolExecutionResult struct {
	ToolUseID  string
	ToolName   string
	ToolInput  json.RawMessage
	Content    string
	Images     []ToolResultImage
	IsError    bool
	Decision   string
	Error      string
	DurationMs int64
}

// DisplayContent is the human-readable projection of a tool result. It keeps
// structured payloads representable in UI, logs, and SDK events without
// requiring callers to inspect image/content-block internals.
func (r ToolExecutionResult) DisplayContent() string {
	return toolResultDisplayContent(r.Content, r.Images)
}

// EvidenceContent is the text projection used by memory and evidence paths.
func (r ToolExecutionResult) EvidenceContent() string {
	return r.DisplayContent()
}

// ToolResultMessage is the package-neutral tool_result message returned by the
// shared executor.
type ToolResultMessage struct {
	Role      string
	ToolUseID string
	Content   string
	Images    []ToolResultImage
	IsError   bool
}

// APIContent returns the provider-facing projection of the tool_result content.
func (m ToolResultMessage) APIContent() any {
	if len(m.Images) == 0 {
		return m.Content
	}
	return toolResultContentBlocks(m)
}

// DisplayContent is the human-readable projection of the tool_result content.
func (m ToolResultMessage) DisplayContent() string {
	return toolResultDisplayContent(m.Content, m.Images)
}

// EvidenceContent is the text projection used by memory and evidence paths.
func (m ToolResultMessage) EvidenceContent() string {
	return m.DisplayContent()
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
			Images:    result.Images,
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
			Content: mustMarshalJSONForToolExecution([]map[string]any{toolResultMap(message)}),
		})
	}
	return out
}

func toolResultMap(message ToolResultMessage) map[string]any {
	block := map[string]any{
		"type":        "tool_result",
		"tool_use_id": message.ToolUseID,
	}
	if len(message.Images) > 0 {
		block["content"] = toolResultContentBlocks(message)
	} else {
		block["content"] = message.Content
	}
	if message.IsError {
		block["is_error"] = true
	}
	return block
}

// ToolResultAPIContent returns the value to place in a tool_result content
// field: a plain string when there are no images, or an Anthropic content-block
// array (text + image blocks) when the tool emitted one or more images.
func ToolResultAPIContent(message ToolResultMessage) any {
	return message.APIContent()
}

// toolResultContentBlocks builds an Anthropic content-block array combining the
// text content (when present) with one image block per extracted image.
func toolResultContentBlocks(message ToolResultMessage) []map[string]any {
	blocks := make([]map[string]any, 0, len(message.Images)+1)
	if text := strings.TrimSpace(message.Content); text != "" {
		blocks = append(blocks, map[string]any{"type": "text", "text": message.Content})
	}
	for _, image := range message.Images {
		blocks = append(blocks, map[string]any{
			"type": "image",
			"source": map[string]any{
				"type":       "base64",
				"media_type": image.MediaType,
				"data":       image.Data,
			},
		})
	}
	return blocks
}

func toolResultDisplayContent(content string, images []ToolResultImage) string {
	if len(images) == 0 {
		return content
	}
	types := make([]string, 0, len(images))
	for _, image := range images {
		mediaType := strings.TrimSpace(image.MediaType)
		if mediaType == "" {
			mediaType = "image"
		}
		types = append(types, mediaType)
	}
	if text := strings.TrimSpace(content); text != "" && text != "[image output]" {
		return text + "\n[image output: " + strings.Join(types, ", ") + "]"
	}
	return "[image output: " + strings.Join(types, ", ") + "]"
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
	if block.InputError != "" {
		result.Content = TruncateToolResultContent(block.InputError, tool.MaxResultSizeChars())
		result.IsError = true
		result.Decision = "skipped"
		result.Error = block.InputError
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
		onProgress = func(any) {}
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
		result.Content = FormatFailedToolResultContent(toolResult.Output, toolResult.Error, tool.MaxResultSizeChars())
		result.IsError = true
		result.Error = toolResult.Error.Error()
		result.DurationMs = time.Since(start).Milliseconds()
		return result
	}
	if toolResult != nil {
		outputText := fmt.Sprintf("%v", toolResult.Output)
		if image, ok := extractToolResultImage(outputText); ok {
			result.Images = []ToolResultImage{image}
			result.Content = "[image output]"
		} else {
			result.Content = TruncateToolResultContent(outputText, tool.MaxResultSizeChars())
		}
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

func mustMarshalJSONForToolExecution(value any) json.RawMessage {
	data, err := json.Marshal(value)
	if err != nil {
		return json.RawMessage(`null`)
	}
	return data
}
