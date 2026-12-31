package query

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/hooks"
	"github.com/expiol/pwnterm/internal/state"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

type queryFakeTool struct {
	name     string
	output   string
	maxChars int
}

// scriptedCaller returns queued responses in order, tracking how many model
// calls the loop made. It lets loop-level tests run without any network.
type scriptedCaller struct {
	mu        sync.Mutex
	responses []*api.MessageResponse
	calls     int
	lastReq   api.MessageRequest
}

type cancelingCaller struct{}

func (cancelingCaller) CreateMessage(ctx context.Context, _ api.MessageRequest) (*api.MessageResponse, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

type interruptibleCaller struct {
	started chan struct{}
}

func (c interruptibleCaller) CreateMessage(ctx context.Context, _ api.MessageRequest) (*api.MessageResponse, error) {
	close(c.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

func (interruptibleCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func (cancelingCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func (c *scriptedCaller) CreateMessage(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lastReq = req
	idx := c.calls
	c.calls++
	if idx < len(c.responses) {
		return c.responses[idx], nil
	}
	// After the script is exhausted, keep returning a terminal response.
	return &api.MessageResponse{StopReason: "end_turn"}, nil
}

func (c *scriptedCaller) StreamChunks(ctx context.Context, req api.MessageRequest, onChunk func(chunk api.StreamChunk) error) error {
	return nil
}

func textResponse(text string) *api.MessageResponse {
	return &api.MessageResponse{
		StopReason: "end_turn",
		Content:    []api.ContentBlock{{Type: "text", Text: text}},
	}
}

func toolUseResponse(id, name, input string) *api.MessageResponse {
	return &api.MessageResponse{
		StopReason: "tool_use",
		Content:    []api.ContentBlock{{Type: "tool_use", ID: id, Name: name, Input: json.RawMessage(input)}},
	}
}

// drain consumes the engine output channel and returns the terminal result.
func drainForResult(t *testing.T, output <-chan any) ResultMessage {
	t.Helper()
	var result ResultMessage
	found := false
	for event := range output {
		if r, ok := event.(ResultMessage); ok {
			result = r
			found = true
		}
	}
	if !found {
		t.Fatal("no ResultMessage produced")
	}
	return result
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

func TestQueryEngineSystemPromptIncludesManagedScratchpadAndBoundedOutputGuidance(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)

	engine := NewQueryEngine(QueryEngineConfig{Cwd: t.TempDir()})
	got := engine.buildSystemPrompt()
	for _, want := range []string{
		filepath.Join(filepath.Dir(home), filepath.Base(home)+"-scratchpad"),
		"instead of /tmp",
		"do not suppress stderr",
		"head -c",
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

func TestQueryEngineLoopStopsWhenNoToolUse(t *testing.T) {
	caller := &scriptedCaller{responses: []*api.MessageResponse{textResponse("all done")}}
	engine := NewQueryEngine(QueryEngineConfig{})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "hello")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	result := drainForResult(t, output)
	if result.IsError {
		t.Fatalf("unexpected error result: %+v", result)
	}
	if result.Subtype != "success" {
		t.Fatalf("Subtype = %q, want success", result.Subtype)
	}
	if caller.calls != 1 {
		t.Fatalf("model calls = %d, want 1", caller.calls)
	}
	if result.NumTurns != 0 {
		t.Fatalf("NumTurns = %d, want 0", result.NumTurns)
	}
}

func TestQueryEngineSkillSectionsUseLatestPrompt(t *testing.T) {
	caller := &scriptedCaller{responses: []*api.MessageResponse{textResponse("done")}}
	var seen string
	engine := NewQueryEngine(QueryEngineConfig{
		SkillSections: func(userText string) []string {
			seen = userText
			return []string{"# Auto-loaded skill: test-skill"}
		},
	})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "帮我重新编译最新的remote的local")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	drainForResult(t, output)
	if seen != "帮我重新编译最新的remote的local" {
		t.Fatalf("SkillSections userText = %q", seen)
	}
	system, _ := caller.lastReq.System.(string)
	if !strings.Contains(system, "# Auto-loaded skill: test-skill") {
		t.Fatalf("system prompt missing skill section: %q", system)
	}
}

func TestQueryEngineCancellationDuringModelCallIsInterrupted(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{})
	engine.caller = cancelingCaller{}
	ctx, cancel := context.WithCancel(context.Background())

	output, err := engine.SubmitMessage(ctx, "wait")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	cancel()

	result := drainForResult(t, output)
	if result.Subtype != "interrupted" || !result.IsError {
		t.Fatalf("result = %+v, want interrupted error result", result)
	}
}

func TestQueryEngineInterruptCancelsActiveModelCall(t *testing.T) {
	caller := interruptibleCaller{started: make(chan struct{})}
	engine := NewQueryEngine(QueryEngineConfig{})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "wait")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	<-caller.started
	engine.Interrupt()

	result := drainForResult(t, output)
	if result.Subtype != "interrupted" || !result.IsError {
		t.Fatalf("result = %+v, want interrupted error result", result)
	}
}

func TestQueryEngineLoopExecutesToolThenCompletes(t *testing.T) {
	caller := &scriptedCaller{responses: []*api.MessageResponse{
		toolUseResponse("call_1", "Echo", `{}`),
		textResponse("finished"),
	}}
	engine := NewQueryEngine(QueryEngineConfig{
		Tools: []types.Tool{queryFakeTool{name: "Echo", output: "ok", maxChars: constants.DefaultMaxResultSizeChars}},
	})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "run tool")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	result := drainForResult(t, output)
	if result.IsError {
		t.Fatalf("unexpected error result: %+v", result)
	}
	if caller.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (tool turn + final)", caller.calls)
	}
	if result.NumTurns != 1 {
		t.Fatalf("NumTurns = %d, want 1", result.NumTurns)
	}
}

func TestQueryEngineLoopReachesMaxTurns(t *testing.T) {
	// Always ask for a tool so the loop never naturally completes.
	caller := &scriptedCaller{responses: []*api.MessageResponse{
		toolUseResponse("c1", "Echo", `{}`),
		toolUseResponse("c2", "Echo", `{}`),
		toolUseResponse("c3", "Echo", `{}`),
	}}
	engine := NewQueryEngine(QueryEngineConfig{
		MaxTurns: 2,
		Tools:    []types.Tool{queryFakeTool{name: "Echo", output: "ok", maxChars: constants.DefaultMaxResultSizeChars}},
	})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "loop forever")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	result := drainForResult(t, output)
	if !result.IsError || result.Subtype != "max_turns_reached" {
		t.Fatalf("result = %+v, want max_turns_reached error", result)
	}
	if caller.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (bounded by MaxTurns)", caller.calls)
	}
}

func TestQueryEngineLoopStopHookBlocksThenContinues(t *testing.T) {
	manager := state.NewGoalManager()
	manager.Set(state.Goal{Text: "DONE", Mode: state.GoalModeKeyword, Pattern: "DONE", MaxBlocks: 2})
	registry := hooks.NewRegistry()
	registry.Register(hooks.HookEventStop, state.NewGoalStopHook(manager))

	// First reply lacks the goal keyword (stop hook blocks); second contains it.
	caller := &scriptedCaller{responses: []*api.MessageResponse{
		textResponse("still working"),
		textResponse("DONE now"),
	}}
	engine := NewQueryEngine(QueryEngineConfig{HookRegistry: registry})
	engine.caller = caller

	output, err := engine.SubmitMessage(context.Background(), "achieve goal")
	if err != nil {
		t.Fatalf("SubmitMessage err = %v", err)
	}
	result := drainForResult(t, output)
	if result.IsError {
		t.Fatalf("unexpected error result: %+v", result)
	}
	if caller.calls != 2 {
		t.Fatalf("model calls = %d, want 2 (blocked once then continued)", caller.calls)
	}
}

func TestQueryEngineConvertToolsForAPIExcludesRemovedDefaultTools(t *testing.T) {
	engine := NewQueryEngine(QueryEngineConfig{
		Tools: tools.NewToolRegistry().List(),
		Cwd:   t.TempDir(),
	})

	definitions := engine.convertToolsForAPI(context.Background())
	got := make(map[string]bool, len(definitions))
	for _, definition := range definitions {
		got[definition.Name] = true
	}

	for _, removed := range []string{
		"WebSearch",
		"Task",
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

func TestQueryEngineRecoversFromMaxTokensContinuation(t *testing.T) {
	partial := &api.MessageResponse{
		StopReason: "max_tokens",
		Content:    []api.ContentBlock{{Type: "text", Text: "first half"}},
	}
	final := textResponse(" second half")
	caller := &scriptedCaller{responses: []*api.MessageResponse{partial, final}}
	engine := NewQueryEngine(QueryEngineConfig{Cwd: t.TempDir(), APIClient: nil})
	engine.caller = caller
	output := make(chan any, 32)
	go func() {
		defer close(output)
		engine.executeQueryLoop(context.Background(), output)
	}()
	recovered := false
	for event := range output {
		if msg, ok := event.(SDKMessage); ok && msg.Type == "system" {
			if m, ok := msg.Message.(map[string]string); ok && m["subtype"] == "output_token_recovery" {
				recovered = true
			}
		}
	}
	if !recovered {
		t.Fatal("missing output_token_recovery system event")
	}
	if caller.calls != 2 {
		t.Fatalf("model calls = %d, want 2", caller.calls)
	}
	foundContinuation := false
	for _, msg := range engine.mutableMessages {
		if msg.Role == "user" && strings.Contains(string(msg.Content), "Continue exactly where you left off") {
			foundContinuation = true
		}
	}
	if !foundContinuation {
		t.Fatal("continuation prompt not appended to history")
	}
}

func TestQueryEngineReasoningOnlyMaxTokensRecoveryDemandsAction(t *testing.T) {
	partial := &api.MessageResponse{
		StopReason: "max_tokens",
		Content:    []api.ContentBlock{{Type: "thinking", Thinking: "long internal reasoning only"}},
	}
	final := textResponse("done")
	caller := &scriptedCaller{responses: []*api.MessageResponse{partial, final}}
	engine := NewQueryEngine(QueryEngineConfig{Cwd: t.TempDir()})
	engine.caller = caller
	output := make(chan any, 32)
	go func() {
		defer close(output)
		engine.executeQueryLoop(context.Background(), output)
	}()
	for range output {
	}
	if caller.calls != 2 {
		t.Fatalf("model calls = %d, want 2", caller.calls)
	}
	foundActionDemand := false
	for _, msg := range engine.mutableMessages {
		content := string(msg.Content)
		if msg.Role != "user" {
			continue
		}
		if strings.Contains(content, "Stop reasoning now") && strings.Contains(content, "issue the next concrete tool call") {
			foundActionDemand = true
		}
		if strings.Contains(content, "Continue exactly where you left off") {
			t.Fatalf("reasoning-only truncation still invited more continuation reasoning: %s", content)
		}
	}
	if !foundActionDemand {
		t.Fatal("reasoning-only max_tokens recovery did not demand an action or final answer")
	}
}

func TestQueryEngineStopsMaxTokensRecoveryAfterLimit(t *testing.T) {
	truncated := func() *api.MessageResponse {
		return &api.MessageResponse{
			StopReason: "max_tokens",
			Content:    []api.ContentBlock{{Type: "text", Text: "part"}},
		}
	}
	caller := &scriptedCaller{responses: []*api.MessageResponse{truncated(), truncated(), truncated(), textResponse("done")}}
	engine := NewQueryEngine(QueryEngineConfig{Cwd: t.TempDir()})
	engine.caller = caller
	output := make(chan any, 32)
	go func() {
		defer close(output)
		engine.executeQueryLoop(context.Background(), output)
	}()
	drainForResult(t, output)
	// 1 turn + 2 recoveries, then the third max_tokens exits normally.
	if caller.calls != 3 {
		t.Fatalf("model calls = %d, want 3", caller.calls)
	}
}

func TestRunClockNoticeIsVisibleButNotAHiddenCap(t *testing.T) {
	if got := runClockNotice(4 * time.Minute); got != "" {
		t.Fatalf("run clock should stay quiet before 5 minutes, got %q", got)
	}
	got := runClockNotice(12*time.Minute + 34*time.Second)
	for _, want := range []string{"12m34s", "no harness deadline", "honor any operator-stated time box", "avoid draining prior traffic histories"} {
		if !strings.Contains(got, want) {
			t.Fatalf("run clock missing %q: %q", want, got)
		}
	}
}

type stepBudgetRecordingCaller struct {
	mu        sync.Mutex
	requests  []api.MessageRequest
	responses []*api.MessageResponse
}

func (c *stepBudgetRecordingCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	idx := len(c.requests)
	c.requests = append(c.requests, req)
	if idx < len(c.responses) {
		return c.responses[idx], nil
	}
	return textResponse("done"), nil
}

func (c *stepBudgetRecordingCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func TestQueryEngineStepBudgetWarningAndConcludeOnMaxTurns(t *testing.T) {
	// MaxTurns=5, ConcludeOnMaxTurns=true:
	// Turns 0..3 have no step-budget warning; turn 4 (>= int(0.8*5)=4) receives
	// `[STEP BUDGET: 1 turn(s) remaining ...]`, and after turn 4's tool call hits
	// MaxTurns=5, one final toolless (Tools == nil) synthesis call runs!
	caller := &stepBudgetRecordingCaller{
		responses: []*api.MessageResponse{
			toolUseResponse("c0", "Echo", `{"n":0}`),
			toolUseResponse("c1", "Echo", `{"n":1}`),
			toolUseResponse("c2", "Echo", `{"n":2}`),
			toolUseResponse("c3", "Echo", `{"n":3}`),
			toolUseResponse("c4", "Echo", `{"n":4}`),
			textResponse("Synthesized conclusion: verified /api/v2/export (art_123)"),
		},
	}
	engine := NewQueryEngine(QueryEngineConfig{
		MaxTurns:           5,
		ConcludeOnMaxTurns: true,
		Tools:              []types.Tool{queryFakeTool{name: "Echo", output: "ok", maxChars: constants.DefaultMaxResultSizeChars}},
	})
	engine.caller = caller

	gotText, err := engine.RunToCompletion(context.Background(), "investigate target")
	if err != nil {
		t.Fatalf("RunToCompletion with ConcludeOnMaxTurns: %v", err)
	}
	if !strings.Contains(gotText, "Synthesized conclusion: verified /api/v2/export (art_123)") {
		t.Fatalf("RunToCompletion salvaged text = %q", gotText)
	}

	caller.mu.Lock()
	reqs := append([]api.MessageRequest(nil), caller.requests...)
	caller.mu.Unlock()
	if len(reqs) != 6 {
		t.Fatalf("total model calls = %d, want 6 (5 tool turns + 1 toolless conclude)", len(reqs))
	}
	for i := 0; i < 4; i++ {
		raw, _ := json.Marshal(reqs[i].Messages)
		if strings.Contains(string(raw), "[STEP BUDGET:") {
			t.Fatalf("turn %d unexpectedly contained step-budget warning: %s", i, raw)
		}
		if len(reqs[i].Tools) == 0 {
			t.Fatalf("turn %d unexpectedly had empty tools", i)
		}
	}
	turn4Raw, _ := json.Marshal(reqs[4].Messages)
	if !strings.Contains(string(turn4Raw), "[STEP BUDGET: 1 turn(s) remaining — consolidate conclusions and IDs]") {
		t.Fatalf("turn 4 missing 80%% step-budget tail notice: %s", turn4Raw)
	}
	// Verify step-budget notice was NOT persisted into engine history.
	for _, msg := range engine.GetMessages() {
		if strings.Contains(string(msg.Content), "[STEP BUDGET:") {
			t.Fatalf("step-budget notice leaked into persisted history: %s", msg.Content)
		}
	}
	// Final synthesis call (index 5) must have Tools == nil!
	if reqs[5].Tools != nil {
		t.Fatalf("conclude synthesis call Tools = %+v, want nil", reqs[5].Tools)
	}
}
