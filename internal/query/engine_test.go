package query

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"autopentest-go/internal/constants"
	"autopentest-go/internal/hooks"
	"autopentest-go/internal/state"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
	"autopentest-go/pkg/api"
)

type queryFakeTool struct {
	name     string
	output   string
	maxChars int
}

func TestQueryEngineStopHookTranscriptIgnoresInjectedUserGoalText(t *testing.T) {
	manager := state.NewGoalManager()
	manager.Set(state.Goal{Text: "DONE", Mode: state.GoalModeKeyword, Pattern: "DONE", MaxBlocks: 2})
	registry := hooks.NewRegistry()
	registry.Register(hooks.HookEventStop, state.NewGoalStopHook(manager))
	engine := NewQueryEngine(QueryEngineConfig{HookRegistry: registry})
	engine.mutableMessages = []types.Message{
		{
			Role:    "assistant",
			Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": "not finished"}}),
		},
		{
			Role:    "user",
			Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": "Goal: DONE"}}),
		},
	}

	output := make(chan any, 1)
	if !engine.shouldContinueForStopHook(context.Background(), output) {
		t.Fatal("stop hook should block when only user text contains the goal")
	}
}

func TestQueryEngineSystemPromptIncludesPlanRuntimeGuidance(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		GetAppState: func() *types.AppState {
			appState := &types.AppState{MainLoopModel: "test-model"}
			appState.ToolPermissionContext = types.GetEmptyToolPermissionContext()
			appState.ToolPermissionContext.Mode = types.PermissionModePlan
			return appState
		},
	})

	got := engine.buildSystemPrompt()
	for _, want := range []string{
		"# Plan Mode",
		"produce a concrete implementation plan",
		"Use TodoWrite to maintain the planning checklist",
		"call ExitPlanMode with a user-visible plan_summary",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("system prompt missing %q: %s", want, got)
		}
	}
}

func (t queryFakeTool) Name() string { return t.name }
func (t queryFakeTool) Aliases() []string {
	return nil
}
func (t queryFakeTool) Description(context.Context, json.RawMessage, types.ToolOptions) (string, error) {
	return t.name, nil
}
func (t queryFakeTool) InputSchema() types.ToolInputJSONSchema {
	return types.ToolInputJSONSchema{Type: "object"}
}
func (t queryFakeTool) Call(context.Context, json.RawMessage, *types.ToolContext, types.CanUseToolFunc, *types.Message, func(any)) (*types.ToolResult, error) {
	return &types.ToolResult{Output: t.output}, nil
}
func (t queryFakeTool) IsEnabled() bool                        { return true }
func (t queryFakeTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (t queryFakeTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t queryFakeTool) IsDestructive(json.RawMessage) bool     { return false }
func (t queryFakeTool) CheckPermissions(context.Context, json.RawMessage, *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{Behavior: types.PermissionBehaviorAllow}, nil
}
func (t queryFakeTool) UserFacingName(json.RawMessage) string { return t.name }
func (t queryFakeTool) MapToolResultToAPI(content any, toolUseID string) (any, error) {
	return map[string]any{"type": "tool_result", "tool_use_id": toolUseID, "content": content}, nil
}
func (t queryFakeTool) RenderToolUseMessage(json.RawMessage, types.ToolRenderOptions) string {
	return t.name
}
func (t queryFakeTool) MaxResultSizeChars() int { return t.maxChars }

func TestQueryEngineRunToolUseBatchTruncatesLargeOutput(t *testing.T) {
	tool := queryFakeTool{
		name:     "LargeTool",
		output:   strings.Repeat("x", constants.DefaultMaxResultSizeChars+1000),
		maxChars: constants.DefaultMaxResultSizeChars,
	}
	engine := NewQueryEngine(QueryEngineConfig{Tools: []types.Tool{tool}})
	output := make(chan any, 1)

	messages := engine.runToolUseBatch(context.Background(), []api.ContentBlock{{
		Type:  "tool_use",
		ID:    "call_1",
		Name:  "LargeTool",
		Input: json.RawMessage(`{}`),
	}}, output)

	if len(messages) != 1 {
		t.Fatalf("messages len = %d, want 1", len(messages))
	}
	var blocks []map[string]any
	if err := json.Unmarshal(messages[0].Content, &blocks); err != nil {
		t.Fatalf("unmarshal tool result: %v", err)
	}
	content, _ := blocks[0]["content"].(string)
	if len([]rune(content)) > constants.DefaultMaxResultSizeChars {
		t.Fatalf("message content length = %d, want <= %d", len([]rune(content)), constants.DefaultMaxResultSizeChars)
	}
	if !strings.Contains(content, "tool result truncated") {
		t.Fatalf("message content missing truncation notice")
	}

	event := (<-output).(SDKMessage)
	eventMessage := event.Message.(map[string]any)
	eventContent, _ := eventMessage["content"].(string)
	if eventContent != content {
		t.Fatalf("SDK content differs from message content")
	}
}

func TestQueryEngineConvertToolsForAPIExcludesRemovedDefaultTools(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		Tools: tools.NewToolRegistry().List(),
		Cwd:   t.TempDir(),
	})

	definitions := engine.convertToolsForAPI()
	got := make(map[string]bool, len(definitions))
	for _, definition := range definitions {
		got[definition.Name] = true
	}

	for _, removed := range []string{
		"WebSearch",
		"Task",
		"TaskList",
		"TaskStop",
		"TaskUpdate",
		"ListMcpResources",
		"ReadMcpResource",
		"NotebookEdit",
		"Config",
	} {
		if got[removed] {
			t.Fatalf("unexpected removed tool %q in query API definitions", removed)
		}
	}
}
