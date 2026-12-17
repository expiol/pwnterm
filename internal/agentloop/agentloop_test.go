package agentloop

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/hooks"
	"github.com/expiol/pwnterm/internal/types"
)

// fakeCaller is a scripted ModelCaller for exercising RunModelTurn.
type fakeCaller struct {
	chunks    []api.StreamChunk
	streamErr error
	response  *api.MessageResponse
	createErr error
}

func (f *fakeCaller) CreateMessage(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	return f.response, f.createErr
}

func (f *fakeCaller) StreamChunks(ctx context.Context, req api.MessageRequest, onChunk func(chunk api.StreamChunk) error) error {
	for _, chunk := range f.chunks {
		if err := onChunk(chunk); err != nil {
			return err
		}
	}
	return f.streamErr
}

// fakeTool is a minimal types.Tool for ToolsForAPI tests.
type fakeTool struct {
	name    string
	descErr error
	schema  types.ToolInputJSONSchema
}

func (t fakeTool) Name() string      { return t.name }
func (t fakeTool) Aliases() []string { return nil }
func (t fakeTool) Description(context.Context, json.RawMessage, types.ToolOptions) (string, error) {
	if t.descErr != nil {
		return "", t.descErr
	}
	return "desc:" + t.name, nil
}
func (t fakeTool) InputSchema() types.ToolInputJSONSchema { return t.schema }
func (t fakeTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(any)) (*types.ToolResult, error) {
	return &types.ToolResult{}, nil
}
func (t fakeTool) IsEnabled() bool                        { return true }
func (t fakeTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (t fakeTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t fakeTool) IsDestructive(json.RawMessage) bool     { return false }
func (t fakeTool) CheckPermissions(context.Context, json.RawMessage, *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{Behavior: types.PermissionBehaviorAllow}, nil
}
func (t fakeTool) UserFacingName(json.RawMessage) string { return t.name }
func (t fakeTool) MapToolResultToAPI(content any, toolUseID string) (any, error) {
	return content, nil
}
func (t fakeTool) RenderToolUseMessage(json.RawMessage, types.ToolRenderOptions) string {
	return t.name
}
func (t fakeTool) MaxResultSizeChars() int { return 0 }

func TestRunModelTurnStreamingAccumulatesTextToolsAndStop(t *testing.T) {
	caller := &fakeCaller{chunks: []api.StreamChunk{
		{Type: "text_delta", Text: "Hello "},
		{Type: "text_delta", Text: "world"},
		{Type: "text_delta", Text: ""}, // empty deltas are ignored
		{
			Type:           "tool_use",
			ToolID:         "t1",
			ToolName:       "Bash",
			ToolInput:      json.RawMessage(`{}`),
			ToolInputError: "invalid streamed input for tool \"Bash\"",
		},
		{Type: "stop", StopReason: "end_turn"},
	}}

	var gotText string
	var toolCalls []api.ContentBlock
	sink := TurnSink{
		OnText:     func(s string) { gotText += s },
		OnToolCall: func(b api.ContentBlock) { toolCalls = append(toolCalls, b) },
	}

	result, err := RunModelTurn(context.Background(), caller, api.MessageRequest{}, true, sink)
	if err != nil {
		t.Fatalf("RunModelTurn err = %v", err)
	}
	if result.Text != "Hello world" {
		t.Fatalf("Text = %q, want %q", result.Text, "Hello world")
	}
	if gotText != "Hello world" {
		t.Fatalf("sink OnText accumulated %q, want %q", gotText, "Hello world")
	}
	if len(result.ToolBlocks) != 1 || result.ToolBlocks[0].Name != "Bash" || result.ToolBlocks[0].ID != "t1" {
		t.Fatalf("ToolBlocks = %+v, want single Bash/t1", result.ToolBlocks)
	}
	if result.ToolBlocks[0].InputError != "invalid streamed input for tool \"Bash\"" {
		t.Fatalf("InputError = %q, want streamed input error", result.ToolBlocks[0].InputError)
	}
	if len(toolCalls) != 1 || toolCalls[0].Name != "Bash" {
		t.Fatalf("sink OnToolCall = %+v, want single Bash", toolCalls)
	}
	if result.StopReason != "end_turn" {
		t.Fatalf("StopReason = %q, want end_turn", result.StopReason)
	}
	if result.Response == nil || len(result.Response.Content) != 2 {
		t.Fatalf("streaming Response should carry text + tool_use blocks, got %+v", result.Response)
	}
}

func TestRunModelTurnStreamingAccumulatesThinkingAndUsage(t *testing.T) {
	caller := &fakeCaller{chunks: []api.StreamChunk{
		{Type: "thinking_delta", Text: "step 1 "},
		{Type: "thinking_delta", Text: "step 2"},
		{Type: "text_delta", Text: "final answer"},
		{Type: "usage", Usage: &api.Usage{InputTokens: 42, OutputTokens: 19}},
		{Type: "stop", StopReason: "end_turn"},
	}}
	var gotThinking, gotText string
	result, err := RunModelTurn(context.Background(), caller, api.MessageRequest{Model: "deepseek-flash"}, true, TurnSink{
		OnThinking: func(s string) { gotThinking += s },
		OnText:     func(s string) { gotText += s },
	})
	if err != nil {
		t.Fatalf("RunModelTurn err = %v", err)
	}
	if gotThinking != "step 1 step 2" || result.Thinking != "step 1 step 2" {
		t.Fatalf("thinking = %q / %q", gotThinking, result.Thinking)
	}
	if gotText != "final answer" || result.Text != "final answer" {
		t.Fatalf("text = %q / %q", gotText, result.Text)
	}
	if result.Response == nil || result.Response.Usage.InputTokens != 42 || result.Response.Usage.OutputTokens != 19 {
		t.Fatalf("response usage = %+v", result.Response)
	}
	if len(result.Response.Content) != 2 || result.Response.Content[0].Type != "thinking" {
		t.Fatalf("response content = %+v", result.Response.Content)
	}
}

func TestRunModelTurnStreamingPropagatesError(t *testing.T) {
	wantErr := errors.New("boom")
	caller := &fakeCaller{streamErr: wantErr}
	_, err := RunModelTurn(context.Background(), caller, api.MessageRequest{}, true, TurnSink{})
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
}

func TestRunModelTurnBlockingAccumulatesFromResponse(t *testing.T) {
	caller := &fakeCaller{response: &api.MessageResponse{
		StopReason: "tool_use",
		Content: []api.ContentBlock{
			{Type: "text", Text: "part1"},
			{Type: "text", Text: "part2"},
			{Type: "tool_use", ID: "c1", Name: "Read", Input: json.RawMessage(`{}`)},
		},
	}}

	var textDeltas []string
	var toolCalls int
	sink := TurnSink{
		OnText:     func(s string) { textDeltas = append(textDeltas, s) },
		OnToolCall: func(api.ContentBlock) { toolCalls++ },
	}

	result, err := RunModelTurn(context.Background(), caller, api.MessageRequest{}, false, sink)
	if err != nil {
		t.Fatalf("RunModelTurn err = %v", err)
	}
	if result.Text != "part1part2" {
		t.Fatalf("Text = %q, want part1part2", result.Text)
	}
	if len(textDeltas) != 2 {
		t.Fatalf("OnText called %d times, want 2", len(textDeltas))
	}
	if len(result.ToolBlocks) != 1 || toolCalls != 1 {
		t.Fatalf("ToolBlocks=%d toolCalls=%d, want 1/1", len(result.ToolBlocks), toolCalls)
	}
	if result.StopReason != "tool_use" {
		t.Fatalf("StopReason = %q, want tool_use", result.StopReason)
	}
	if result.Response == nil {
		t.Fatal("blocking Response should be set")
	}
}

func TestRunModelTurnBlockingPropagatesError(t *testing.T) {
	wantErr := errors.New("create failed")
	caller := &fakeCaller{createErr: wantErr}
	_, err := RunModelTurn(context.Background(), caller, api.MessageRequest{}, false, TurnSink{})
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
}

func TestToolsForAPIProjectsSchemaAndFallsBackToName(t *testing.T) {
	tools := []types.Tool{
		fakeTool{name: "Alpha", schema: types.ToolInputJSONSchema{
			Type:       "object",
			Properties: map[string]map[string]any{"x": {"type": "string"}},
			Required:   []string{"x"},
		}},
		fakeTool{name: "Beta", descErr: errors.New("no desc"), schema: types.ToolInputJSONSchema{}},
	}

	defs := ToolsForAPI(context.Background(), tools, "/tmp")
	if len(defs) != 2 {
		t.Fatalf("defs len = %d, want 2", len(defs))
	}
	if defs[0].Name != "Alpha" || defs[0].Description != "desc:Alpha" {
		t.Fatalf("defs[0] = %+v", defs[0])
	}
	if defs[0].InputSchema["type"] != "object" {
		t.Fatalf("defs[0] schema type = %v", defs[0].InputSchema["type"])
	}
	if defs[0].InputSchema["properties"] == nil || defs[0].InputSchema["required"] == nil {
		t.Fatalf("defs[0] schema missing properties/required: %+v", defs[0].InputSchema)
	}
	// Description error falls back to the tool name.
	if defs[1].Description != "Beta" {
		t.Fatalf("defs[1].Description = %q, want fallback Beta", defs[1].Description)
	}
}

func TestExtractToolUseBlocks(t *testing.T) {
	if blocks := ExtractToolUseBlocks(nil); blocks != nil {
		t.Fatalf("nil response should yield nil blocks, got %+v", blocks)
	}
	resp := &api.MessageResponse{Content: []api.ContentBlock{
		{Type: "text", Text: "hi"},
		{Type: "tool_use", ID: "a", Name: "One"},
		{Type: "tool_use", ID: "b", Name: "Two"},
	}}
	blocks := ExtractToolUseBlocks(resp)
	if len(blocks) != 2 || blocks[0].Name != "One" || blocks[1].Name != "Two" {
		t.Fatalf("blocks = %+v, want One/Two", blocks)
	}
}

func TestEvaluateStopHookNilRegistryNeverBlocks(t *testing.T) {
	decision, err := EvaluateStopHook(context.Background(), nil, hooks.HookInput{})
	if err != nil || decision.Block {
		t.Fatalf("nil registry: decision=%+v err=%v", decision, err)
	}
}

func TestEvaluateStopHookBlocksWithSystemMessage(t *testing.T) {
	reg := hooks.NewRegistry()
	reg.Register(hooks.HookEventStop, func(context.Context, hooks.HookInput) (hooks.HookOutput, error) {
		return hooks.HookOutput{Decision: "block", SystemMessage: "keep going", Reason: "goal unmet"}, nil
	})

	decision, err := EvaluateStopHook(context.Background(), reg, hooks.HookInput{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if !decision.Block || decision.Prompt != "keep going" || decision.Reason != "goal unmet" {
		t.Fatalf("decision = %+v", decision)
	}
}

func TestEvaluateStopHookBlockUsesDefaultPromptWhenEmpty(t *testing.T) {
	reg := hooks.NewRegistry()
	reg.Register(hooks.HookEventStop, func(context.Context, hooks.HookInput) (hooks.HookOutput, error) {
		return hooks.HookOutput{Decision: "block"}, nil
	})

	decision, err := EvaluateStopHook(context.Background(), reg, hooks.HookInput{})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if !decision.Block || decision.Prompt != DefaultStopContinuationPrompt {
		t.Fatalf("decision = %+v, want default prompt", decision)
	}
}

func TestEvaluateStopHookDoesNotBlockOnApprove(t *testing.T) {
	reg := hooks.NewRegistry()
	reg.Register(hooks.HookEventStop, func(context.Context, hooks.HookInput) (hooks.HookOutput, error) {
		return hooks.HookOutput{Decision: "approve"}, nil
	})

	decision, err := EvaluateStopHook(context.Background(), reg, hooks.HookInput{})
	if err != nil || decision.Block {
		t.Fatalf("approve should not block: decision=%+v err=%v", decision, err)
	}
}
