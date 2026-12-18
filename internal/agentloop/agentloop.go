// Package agentloop holds the shared mechanics of the agent turn loop used by
// the CLI/sub-agent path (internal/query) and future embedding hosts. It
// centralizes tool -> API schema conversion, tool_use extraction, single-turn
// model execution (streaming and non-streaming), and stop-hook evaluation.
package agentloop

import (
	"context"
	"strings"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/hooks"
	"github.com/expiol/pwnterm/internal/types"
)

// ToolsForAPI converts canonical internal tools into provider-neutral tool
// definitions. It is the single source of truth for the schema/description
// projection shared by every host loop.
func ToolsForAPI(ctx context.Context, toolList []types.Tool, cwd string) []api.ToolDefinition {
	if ctx == nil {
		ctx = context.Background()
	}
	definitions := make([]api.ToolDefinition, 0, len(toolList))
	for _, tool := range toolList {
		schema := tool.InputSchema()
		inputSchema := map[string]any{"type": "object"}
		if schema.Type != "" {
			inputSchema["type"] = schema.Type
		}
		if schema.Properties != nil {
			inputSchema["properties"] = schema.Properties
		}
		if len(schema.Required) > 0 {
			inputSchema["required"] = schema.Required
		}
		description, err := tool.Description(ctx, nil, types.ToolOptions{Cwd: cwd})
		if err != nil {
			description = tool.Name()
		}
		definitions = append(definitions, api.ToolDefinition{
			Name:        tool.Name(),
			Description: description,
			InputSchema: inputSchema,
		})
	}
	return definitions
}

// ExtractToolUseBlocks returns the tool_use content blocks from a response.
func ExtractToolUseBlocks(response *api.MessageResponse) []api.ContentBlock {
	if response == nil {
		return nil
	}
	var blocks []api.ContentBlock
	for _, block := range response.Content {
		if block.Type == "tool_use" {
			blocks = append(blocks, block)
		}
	}
	return blocks
}

// ModelCaller is the subset of *api.Client needed to run a model turn. It keeps
// this package decoupled from client construction and testable with fakes.
type ModelCaller interface {
	CreateMessage(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error)
	StreamChunks(ctx context.Context, req api.MessageRequest, onChunk func(chunk api.StreamChunk) error) error
}

// TurnSink receives incremental events during a model turn. Any callback may be
// nil. Hosts use it to stream text deltas to a UI and to observe/announce tool
// calls as they arrive.
type TurnSink struct {
	OnThinking func(text string)
	OnText     func(text string)
	OnToolCall func(block api.ContentBlock)
}

// TurnResult is the accumulated output of a single model turn.
type TurnResult struct {
	Thinking   string
	Text       string
	ToolBlocks []api.ContentBlock
	StopReason string
	// Response carries the assembled MessageResponse for both streaming and non-streaming turns.
	Response *api.MessageResponse
}

// RunModelTurn executes exactly one model call and accumulates its output.
// When streaming is true it uses StreamChunks and emits sink callbacks as
// chunks arrive; otherwise it uses CreateMessage and emits sink callbacks once
// the full response is available. This is the single place both hosts call to
// "ask the model" within their loop.
func RunModelTurn(ctx context.Context, caller ModelCaller, req api.MessageRequest, streaming bool, sink TurnSink) (TurnResult, error) {
	if streaming {
		return runStreamingTurn(ctx, caller, req, sink)
	}
	return runBlockingTurn(ctx, caller, req, sink)
}

func runStreamingTurn(ctx context.Context, caller ModelCaller, req api.MessageRequest, sink TurnSink) (TurnResult, error) {
	var thinking strings.Builder
	var thinkingSig strings.Builder
	var text strings.Builder
	var toolBlocks []api.ContentBlock
	var usage api.Usage
	emittedAny := false
	stopReason := ""
	err := caller.StreamChunks(ctx, req, func(chunk api.StreamChunk) error {
		switch chunk.Type {
		case "thinking_delta":
			if chunk.Text == "" {
				return nil
			}
			emittedAny = true
			thinking.WriteString(chunk.Text)
			if sink.OnThinking != nil {
				sink.OnThinking(chunk.Text)
			}
		case "thinking_signature":
			if chunk.Text != "" {
				thinkingSig.WriteString(chunk.Text)
			}
		case "text_delta":
			if chunk.Text == "" {
				return nil
			}
			emittedAny = true
			text.WriteString(chunk.Text)
			if sink.OnText != nil {
				sink.OnText(chunk.Text)
			}
		case "tool_use":
			emittedAny = true
			block := api.ContentBlock{
				Type:       "tool_use",
				ID:         chunk.ToolID,
				Name:       chunk.ToolName,
				Input:      chunk.ToolInput,
				InputError: chunk.ToolInputError,
			}
			toolBlocks = append(toolBlocks, block)
			if sink.OnToolCall != nil {
				sink.OnToolCall(block)
			}
		case "usage":
			if chunk.Usage != nil {
				if chunk.Usage.InputTokens > 0 {
					usage.InputTokens = chunk.Usage.InputTokens
				}
				if chunk.Usage.OutputTokens > 0 {
					usage.OutputTokens = chunk.Usage.OutputTokens
				}
				if chunk.Usage.CacheCreationInputTokens > 0 {
					usage.CacheCreationInputTokens = chunk.Usage.CacheCreationInputTokens
				}
				if chunk.Usage.CacheReadInputTokens > 0 {
					usage.CacheReadInputTokens = chunk.Usage.CacheReadInputTokens
				}
				if chunk.Usage.PromptTokens > 0 {
					usage.PromptTokens = chunk.Usage.PromptTokens
				}
				if chunk.Usage.ReasoningTokens > 0 {
					usage.ReasoningTokens = chunk.Usage.ReasoningTokens
				}
			}
		case "stop":
			if chunk.StopReason != "" {
				stopReason = chunk.StopReason
			}
		}
		return nil
	})
	if err != nil {
		if !emittedAny && isStreamingUnsupportedError(err) {
			return runBlockingTurn(ctx, caller, req, sink)
		}
		return TurnResult{}, err
	}
	thinkingStr := thinking.String()
	textStr := text.String()
	var content []api.ContentBlock
	if thinkingStr != "" {
		content = append(content, api.ContentBlock{
			Type:      "thinking",
			Thinking:  thinkingStr,
			Signature: thinkingSig.String(),
		})
	}
	if textStr != "" {
		content = append(content, api.ContentBlock{Type: "text", Text: textStr})
	}
	content = append(content, toolBlocks...)
	if stopReason == "" {
		if len(toolBlocks) > 0 {
			stopReason = "tool_use"
		} else {
			stopReason = "end_turn"
		}
	}
	if usage.OutputTokens == 0 && (len(thinkingStr) > 0 || len(textStr) > 0) {
		usage.OutputTokens = (len(thinkingStr)+len(textStr))/4 + 1
	}
	resp := &api.MessageResponse{
		Role:       "assistant",
		Model:      req.Model,
		Content:    content,
		StopReason: stopReason,
		Usage:      usage,
	}
	return TurnResult{
		Thinking:   thinkingStr,
		Text:       textStr,
		ToolBlocks: toolBlocks,
		StopReason: stopReason,
		Response:   resp,
	}, nil
}

func runBlockingTurn(ctx context.Context, caller ModelCaller, req api.MessageRequest, sink TurnSink) (TurnResult, error) {
	response, err := caller.CreateMessage(ctx, req)
	if err != nil {
		return TurnResult{}, err
	}
	result := TurnResult{Response: response}
	if response != nil {
		result.StopReason = response.StopReason
		var thinking strings.Builder
		var text strings.Builder
		for _, block := range response.Content {
			switch block.Type {
			case "thinking":
				if block.Thinking == "" {
					continue
				}
				thinking.WriteString(block.Thinking)
				if sink.OnThinking != nil {
					sink.OnThinking(block.Thinking)
				}
			case "text":
				if block.Text == "" {
					continue
				}
				text.WriteString(block.Text)
				if sink.OnText != nil {
					sink.OnText(block.Text)
				}
			case "tool_use":
				result.ToolBlocks = append(result.ToolBlocks, block)
				if sink.OnToolCall != nil {
					sink.OnToolCall(block)
				}
			}
		}
		result.Thinking = thinking.String()
		result.Text = text.String()
	}
	return result, nil
}

func isStreamingUnsupportedError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "stream") {
		return false
	}
	for _, marker := range []string{
		"not supported",
		"unsupported",
		"disabled",
		"must be false",
		"not allowed",
		"verify organization",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// DefaultStopContinuationPrompt is injected when a stop hook blocks completion
// without supplying its own system message.
const DefaultStopContinuationPrompt = "Stop hook blocked completion. Continue working until the stop condition is satisfied."

// StopDecision is the outcome of evaluating stop hooks at the end of a turn.
type StopDecision struct {
	Block  bool
	Prompt string
	Reason string
}

// EvaluateStopHook runs the registry's Stop hooks and reports whether
// completion should be blocked. The caller is responsible for emitting UI
// events and appending the continuation prompt to its own message history; this
// function only owns the shared decision logic. A nil registry never blocks.
func EvaluateStopHook(ctx context.Context, registry *hooks.Registry, input hooks.HookInput) (StopDecision, error) {
	if registry == nil {
		return StopDecision{}, nil
	}
	input.EventName = hooks.HookEventStop
	outputs, err := registry.Execute(ctx, input)
	if err != nil {
		return StopDecision{}, err
	}
	for _, output := range outputs {
		if output.Decision != "block" {
			continue
		}
		prompt := strings.TrimSpace(output.SystemMessage)
		if prompt == "" {
			prompt = DefaultStopContinuationPrompt
		}
		return StopDecision{Block: true, Prompt: prompt, Reason: output.Reason}, nil
	}
	return StopDecision{}, nil
}
