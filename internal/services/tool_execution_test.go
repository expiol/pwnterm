package services

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

type serviceFakeTool struct {
	name         string
	output       any
	err          error
	maxChars     int
	parentSeen   **types.Message
	progressSeen *bool
	called       *bool
}

type serviceResultErrorTool struct {
	serviceFakeTool
	result *types.ToolResult
}

func (t serviceResultErrorTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(any)) (*types.ToolResult, error) {
	return t.result, nil
}

func (t serviceFakeTool) Name() string { return t.name }
func (t serviceFakeTool) Aliases() []string {
	return nil
}
func (t serviceFakeTool) Description(context.Context, json.RawMessage, types.ToolOptions) (string, error) {
	return t.name, nil
}
func (t serviceFakeTool) InputSchema() types.ToolInputJSONSchema {
	return types.ToolInputJSONSchema{Type: "object"}
}
func (t serviceFakeTool) Call(_ context.Context, _ json.RawMessage, _ *types.ToolContext, _ types.CanUseToolFunc, parent *types.Message, onProgress func(any)) (*types.ToolResult, error) {
	if t.called != nil {
		*t.called = true
	}
	if t.parentSeen != nil {
		*t.parentSeen = parent
	}
	if onProgress != nil {
		onProgress("progress")
		if t.progressSeen != nil {
			*t.progressSeen = true
		}
	}
	if t.err != nil {
		return nil, t.err
	}
	return &types.ToolResult{Output: t.output}, nil
}
func (t serviceFakeTool) IsEnabled() bool                        { return true }
func (t serviceFakeTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (t serviceFakeTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t serviceFakeTool) IsDestructive(json.RawMessage) bool     { return false }
func (t serviceFakeTool) CheckPermissions(context.Context, json.RawMessage, *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{Behavior: types.PermissionBehaviorAllow}, nil
}
func (t serviceFakeTool) UserFacingName(json.RawMessage) string { return t.name }
func (t serviceFakeTool) MapToolResultToAPI(content any, toolUseID string) (any, error) {
	return map[string]any{"type": "tool_result", "tool_use_id": toolUseID, "content": content}, nil
}
func (t serviceFakeTool) RenderToolUseMessage(json.RawMessage, types.ToolRenderOptions) string {
	return t.name
}
func (t serviceFakeTool) MaxResultSizeChars() int { return t.maxChars }

func TestToolExecutionServiceTurnsStreamedInputErrorIntoToolResult(t *testing.T) {
	service := NewToolExecutionService()
	called := false
	permissionChecked := false
	tool := serviceFakeTool{name: "Write", output: "must not run", called: &called}
	var emitted ToolExecutionResult
	inputError := `invalid streamed input for tool "Write": stream ended with incomplete or invalid JSON`

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:         "call_bad",
		Name:       "Write",
		Input:      json.RawMessage(`{}`),
		InputError: inputError,
	}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
		CanUseTool: func(context.Context, string, json.RawMessage) (*types.PermissionDecision, error) {
			permissionChecked = true
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		},
		OnResult: func(result ToolExecutionResult) {
			emitted = result
		},
	})

	if called {
		t.Fatal("tool Call was invoked for malformed streamed input")
	}
	if permissionChecked {
		t.Fatal("permission was requested for malformed streamed input")
	}
	if len(messages) != 1 || !messages[0].IsError || messages[0].Content != inputError {
		t.Fatalf("messages = %#v, want one failed tool_result", messages)
	}
	if !emitted.IsError || emitted.Decision != "skipped" || emitted.Error != inputError {
		t.Fatalf("emitted = %#v, want skipped streamed-input error", emitted)
	}
}

func TestToolExecutionServiceTruncatesLargeToolResult(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{
		name:     "LargeTool",
		output:   strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000),
		maxChars: constants.DefaultMaxResultSizeChars,
	}
	var emitted ToolExecutionResult

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "LargeTool",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
		CanUseTool: func(context.Context, string, json.RawMessage) (*types.PermissionDecision, error) {
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		},
		OnResult: func(result ToolExecutionResult) {
			emitted = result
		},
	})

	if len(messages) != 1 {
		t.Fatalf("messages len = %d, want 1", len(messages))
	}
	content := messages[0].Content
	if len([]rune(content)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("content length = %d, want <= %d", len([]rune(content)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
	if emitted.Content != content {
		t.Fatalf("emitted content differs from API message")
	}
}

func TestToolExecutionServiceUsesToolSpecificLimit(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{
		name:     "SmallLimit",
		output:   strings.Repeat("x", 200),
		maxChars: 80,
	}

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "SmallLimit",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})

	content := messages[0].Content
	if len([]rune(content)) > 80 {
		t.Fatalf("content length = %d, want <= 80", len([]rune(content)))
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("content missing truncation notice")
	}
}

func TestToolExecutionServiceStringifiesNonStringOutput(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{name: "MapTool", output: map[string]int{"count": 3}}

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "MapTool",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})

	content := messages[0].Content
	if content != "map[count:3]" {
		t.Fatalf("content = %q, want stringified map", content)
	}
}

func TestToolExecutionServicePreservesFailedToolDiagnostics(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceResultErrorTool{
		serviceFakeTool: serviceFakeTool{name: "Bash"},
		result: &types.ToolResult{
			Output: "Traceback (most recent call last):\nNameError: name 's' is not defined\n",
			Error:  errors.New("command failed: exit status 1"),
		},
	}
	var emitted ToolExecutionResult

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "Bash",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
		OnResult: func(result ToolExecutionResult) {
			emitted = result
		},
	})

	if len(messages) != 1 {
		t.Fatalf("messages len = %d, want 1", len(messages))
	}
	for _, want := range []string{"NameError: name 's' is not defined", "[tool error] command failed: exit status 1"} {
		if !strings.Contains(messages[0].Content, want) {
			t.Fatalf("message content = %q, want diagnostic %q", messages[0].Content, want)
		}
		if !strings.Contains(emitted.Content, want) {
			t.Fatalf("emitted content = %q, want diagnostic %q", emitted.Content, want)
		}
	}
	if !emitted.IsError || emitted.Error != "command failed: exit status 1" {
		t.Fatalf("emitted error metadata = %#v", emitted)
	}
}

func TestToolExecutionServicePreservesFailedToolDiagnosticTailWhenTruncated(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceResultErrorTool{
		serviceFakeTool: serviceFakeTool{name: "Bash", maxChars: 320},
		result: &types.ToolResult{
			Output: "OUTPUT-HEAD\n" + strings.Repeat("x", 2000) + "\nNameError: diagnostic at output tail\n",
			Error:  errors.New("command failed: exit status 1"),
		},
	}

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "Bash",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})

	content := messages[0].Content
	if len([]rune(content)) > 320 {
		t.Fatalf("content length = %d, want <= 320", len([]rune(content)))
	}
	for _, want := range []string{"OUTPUT-HEAD", "NameError: diagnostic at output tail", "[tool error] command failed: exit status 1", "tool result truncated"} {
		if !strings.Contains(content, want) {
			t.Fatalf("truncated failure content = %q, want %q", content, want)
		}
	}
}

func TestToolExecutionServiceKeepsErrorOnlyFailureCompact(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceResultErrorTool{
		serviceFakeTool: serviceFakeTool{name: "Bash"},
		result: &types.ToolResult{
			Error: errors.New("permission denied"),
		},
	}

	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "Bash",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})

	if got := messages[0].Content; got != "permission denied" {
		t.Fatalf("error-only content = %q, want compact error", got)
	}
}

func TestToolExecutionServicePassesParentMessageAndProgress(t *testing.T) {
	service := NewToolExecutionService()
	parent := &types.Message{Role: "assistant", Content: json.RawMessage(`[]`)}
	var parentSeen *types.Message
	progressCalled := false
	tool := serviceFakeTool{
		name:       "ProgressTool",
		output:     "ok",
		parentSeen: &parentSeen,
	}

	service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID:    "call_1",
		Name:  "ProgressTool",
		Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{
		Tools:         []types.Tool{tool},
		ParentMessage: parent,
		OnProgress: func(progress any) {
			if progress == "progress" {
				progressCalled = true
			}
		},
	})

	if parentSeen != parent {
		t.Fatalf("parent message = %#v, want %#v", parentSeen, parent)
	}
	if !progressCalled {
		t.Fatal("progress callback was not invoked")
	}
}

type concurrentSafeTool struct {
	serviceFakeTool
	delayCh chan struct{}
	started chan struct{}
}

func (t concurrentSafeTool) IsConcurrencySafe(json.RawMessage) bool { return true }

func (t concurrentSafeTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUse types.CanUseToolFunc, parent *types.Message, onProgress func(any)) (*types.ToolResult, error) {
	if t.started != nil {
		select {
		case t.started <- struct{}{}:
		default:
		}
	}
	if t.delayCh != nil {
		select {
		case <-t.delayCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &types.ToolResult{Output: t.name + ":" + string(args), ToolUseID: toolCtx.ToolUseId}, nil
}

func TestToolExecutionServiceRunsConcurrencySafeBatchInParallelAndPreservesOrder(t *testing.T) {
	service := NewToolExecutionService()
	release := make(chan struct{})
	started := make(chan struct{}, 2)
	toolA := concurrentSafeTool{serviceFakeTool: serviceFakeTool{name: "ReadA"}, delayCh: release, started: started}
	toolB := concurrentSafeTool{serviceFakeTool: serviceFakeTool{name: "ReadB"}, delayCh: release, started: started}

	done := make(chan []ToolResultMessage, 1)
	go func() {
		done <- service.RunToolUseBatch(context.Background(), []ToolUseBlock{
			{ID: "a", Name: "ReadA", Input: json.RawMessage(`{"x":1}`)},
			{ID: "b", Name: "ReadB", Input: json.RawMessage(`{"x":2}`)},
		}, ToolExecutionOptions{Tools: []types.Tool{toolA, toolB}})
	}()

	// Both calls must have started before either is released; sequential
	// execution would deadlock on the first call.
	for i := 0; i < 2; i++ {
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("concurrency-safe tools did not start in parallel")
		}
	}
	close(release)
	messages := <-done
	if len(messages) != 2 {
		t.Fatalf("messages = %d, want 2", len(messages))
	}
	if messages[0].ToolUseID != "a" || !strings.Contains(messages[0].Content, "ReadA") {
		t.Fatalf("result order/content wrong: %#v", messages[0])
	}
	if messages[1].ToolUseID != "b" || !strings.Contains(messages[1].Content, "ReadB") {
		t.Fatalf("result order/content wrong: %#v", messages[1])
	}
}

func TestToolExecutionServiceHandlesNilOutput(t *testing.T) {
	service := NewToolExecutionService()
	tool := serviceFakeTool{name: "NilTool", output: nil}
	messages := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID: "nil", Name: "NilTool", Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{Tools: []types.Tool{tool}})
	if len(messages) != 1 || messages[0].Content != "" {
		t.Fatalf("nil output content = %q, want empty", messages[0].Content)
	}
}

type panickingTool struct {
	serviceFakeTool
}

func (p panickingTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(any)) (*types.ToolResult, error) {
	panic("boom inside tool Call")
}

func TestToolExecutionServiceRecoversPanicsInPrepareAndCall(t *testing.T) {
	service := NewToolExecutionService()
	tool := panickingTool{serviceFakeTool: serviceFakeTool{name: "PanicTool"}}

	// 1. Panic inside CanUseTool (prepareToolUse)
	prepMsgs := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID: "prep_panic", Name: "PanicTool", Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
		CanUseTool: func(context.Context, string, json.RawMessage) (*types.PermissionDecision, error) {
			panic("boom inside CanUseTool")
		},
	})
	if len(prepMsgs) != 1 || !prepMsgs[0].IsError || !strings.Contains(prepMsgs[0].Content, "boom inside CanUseTool") {
		t.Fatalf("prepare panic not recovered cleanly: %#v", prepMsgs)
	}

	// 2. Panic inside tool.Call (executePreparedToolUse)
	execMsgs := service.RunToolUseBatch(context.Background(), []ToolUseBlock{{
		ID: "exec_panic", Name: "PanicTool", Input: json.RawMessage(`{}`),
	}}, ToolExecutionOptions{
		Tools: []types.Tool{tool},
	})
	if len(execMsgs) != 1 || !execMsgs[0].IsError || !strings.Contains(execMsgs[0].Content, "boom inside tool Call") {
		t.Fatalf("execution panic not recovered cleanly: %#v", execMsgs)
	}
}
