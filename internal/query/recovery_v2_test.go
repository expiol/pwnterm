package query

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/types"
)

type fakeModelCaller struct {
	fn func(req api.MessageRequest) (*api.MessageResponse, error)
}

func (f *fakeModelCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	return f.fn(req)
}

func (f *fakeModelCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

type fakeMutatingTool struct {
	name     string
	readOnly bool
	callFn   func(ctx context.Context, input json.RawMessage) (*types.ToolResult, error)
}

func (t *fakeMutatingTool) Name() string      { return t.name }
func (t *fakeMutatingTool) Aliases() []string { return nil }
func (t *fakeMutatingTool) Description(_ context.Context, _ json.RawMessage, _ types.ToolOptions) (string, error) {
	return "fake tool", nil
}
func (t *fakeMutatingTool) InputSchema() types.ToolInputJSONSchema {
	return types.ToolInputJSONSchema{Type: "object"}
}
func (t *fakeMutatingTool) IsReadOnly(_ json.RawMessage) bool        { return t.readOnly }
func (t *fakeMutatingTool) IsConcurrencySafe(_ json.RawMessage) bool { return t.readOnly }
func (t *fakeMutatingTool) IsDestructive(_ json.RawMessage) bool     { return !t.readOnly }
func (t *fakeMutatingTool) IsEnabled() bool                          { return true }
func (t *fakeMutatingTool) MaxResultSizeChars() int                  { return 16384 }
func (t *fakeMutatingTool) UserFacingName(_ json.RawMessage) string  { return t.name }
func (t *fakeMutatingTool) MapToolResultToAPI(content any, _ string) (any, error) {
	return content, nil
}
func (t *fakeMutatingTool) RenderToolUseMessage(_ json.RawMessage, _ types.ToolRenderOptions) string {
	return t.name
}
func (t *fakeMutatingTool) CheckPermissions(_ context.Context, _ json.RawMessage, _ *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{Behavior: types.PermissionBehaviorAllow}, nil
}
func (t *fakeMutatingTool) Call(ctx context.Context, input json.RawMessage, _ *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	return t.callFn(ctx, input)
}

func TestCrashMidMutatingToolNeverReplaysSideEffectOnContinue(t *testing.T) {
	ctx := context.Background()
	rec := NewMemoryRunRecorder()
	runID := "run_crash_1"

	var sideEffectExecCount atomic.Int32
	crashCtx, crashCancel := context.WithCancel(ctx)

	exploitTool := &fakeMutatingTool{
		name:     "http_request",
		readOnly: false,
		callFn: func(tCtx context.Context, _ json.RawMessage) (*types.ToolResult, error) {
			sideEffectExecCount.Add(1)
			// Simulate process kill -9 right AFTER BeforeToolExecute wrote the tool_call intent,
			// before tool_result is ever persisted!
			crashCancel()
			return nil, tCtx.Err()
		},
	}

	var turn atomic.Int32
	caller1 := &fakeModelCaller{fn: func(_ api.MessageRequest) (*api.MessageResponse, error) {
		turn.Add(1)
		return &api.MessageResponse{
			ID:         "msg_1",
			Role:       "assistant",
			StopReason: "tool_use",
			Content: []api.ContentBlock{{
				Type:  "tool_use",
				ID:    "tu_mut_1",
				Name:  "http_request",
				Input: json.RawMessage(`{"method":"POST","url":"http://127.0.0.1/transfer"}`),
			}},
			Usage: api.Usage{InputTokens: 100, OutputTokens: 20},
		}, nil
	}}

	eng1 := NewQueryEngine(QueryEngineConfig{
		RunID:    runID,
		Recorder: rec,
		Tools:    []types.Tool{exploitTool},
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "openai",
			Model:       "deepseek-flash",
			Caller:      agentloop.ModelCaller(caller1),
		}},
	})
	ch1, err := eng1.SubmitMessage(crashCtx, "Send state-changing POST request")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	for range ch1 {
	}
	if sideEffectExecCount.Load() != 1 {
		t.Fatalf("sideEffectExecCount = %d, want 1", sideEffectExecCount.Load())
	}

	// Simulate exact kill -9 state by removing any trailing tool_result event if written on cancel,
	// leaving ONLY user_message -> assistant_message(tool_use) -> tool_call(intent)!
	rec.mu.Lock()
	var truncated []EventEnvelope
	for _, ev := range rec.events[runID] {
		if ev.Type == "tool_result" {
			continue
		}
		truncated = append(truncated, ev)
	}
	rec.events[runID] = truncated
	rec.mu.Unlock()

	// Now start a brand-new engine process and call Continue(ctx)!
	// Assert:
	//  1. exploitTool is NOT automatically re-executed (sideEffectExecCount stays 1);
	//  2. The resumed model receives a valid paired tool_result containing status=unknown!
	var sawUnknownNotice bool
	caller2 := &fakeModelCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		raw, _ := json.Marshal(req.Messages)
		if strings.Contains(string(raw), "status=unknown") {
			sawUnknownNotice = true
		}
		return &api.MessageResponse{
			ID:         "msg_2",
			Role:       "assistant",
			StopReason: "end_turn",
			Content:    []api.ContentBlock{{Type: "text", Text: "Verified target state first without blind replay."}},
			Usage:      api.Usage{InputTokens: 120, OutputTokens: 15},
		}, nil
	}}
	eng2 := NewQueryEngine(QueryEngineConfig{
		RunID:    runID,
		Recorder: rec,
		Tools:    []types.Tool{exploitTool},
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "openai",
			Model:       "deepseek-flash",
			Caller:      agentloop.ModelCaller(caller2),
		}},
	})
	ch2, err := eng2.Continue(ctx)
	if err != nil {
		t.Fatalf("Continue: %v", err)
	}
	var gotResumedEvent bool
	var finalResult ResultMessage
	for item := range ch2 {
		switch m := item.(type) {
		case SDKMessage:
			if m.Type == "system" {
				if payload, ok := m.Message.(map[string]string); ok && payload["subtype"] == "resumed" {
					gotResumedEvent = true
				}
			}
		case ResultMessage:
			finalResult = m
		}
	}
	if sideEffectExecCount.Load() != 1 {
		t.Fatalf("mutating tool was replayed on Continue! count = %d, want 1", sideEffectExecCount.Load())
	}
	if !gotResumedEvent || !sawUnknownNotice || finalResult.IsError || finalResult.Subtype != "success" {
		t.Fatalf("resume failed: resumed=%v unknownNotice=%v result=%+v", gotResumedEvent, sawUnknownNotice, finalResult)
	}
}

func TestFoldSurfaceIgnoresUncommittedCompactionOnCrash(t *testing.T) {
	u1 := types.Message{Role: "user", Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": "initial recon"}})}
	a1 := types.Message{Role: "assistant", Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": "found port 443"}})}
	corruptSummary := []types.Message{{Role: "user", Content: mustMarshalJSON([]map[string]string{{"type": "text", "text": "HALF_WRITTEN"}})}}

	events := []EventEnvelope{
		{Seq: 1, Type: "user_message", SurfaceOp: "append", Data: string(mustMarshalJSON(loggedMessagePayload{Message: u1}))},
		{Seq: 2, Type: "assistant_message", SurfaceOp: "append", Data: string(mustMarshalJSON(loggedMessagePayload{Message: a1}))},
		// Crash happened after compaction_start + compaction_summary, BEFORE compaction_end!
		{Seq: 3, Type: "compaction_start", SurfaceOp: "meta_only", Data: `{}`},
		{Seq: 4, Type: "compaction_summary", SurfaceOp: "compact_replace", Data: string(mustMarshalJSON(loggedCompactionPayload{ReplacementMessages: corruptSummary}))},
	}

	surface, _ := FoldSurface(events)
	if len(surface) != 2 || strings.Contains(string(surface[0].Content), "HALF_WRITTEN") {
		t.Fatalf("uncommitted compaction corrupted surface: len=%d %+v", len(surface), surface)
	}
}

func TestRefusalCalibrationStripsRefusalTurnOnAuthorizedRoEAndStopsOnLegitRefusal(t *testing.T) {
	ctx := context.Background()
	rec := NewMemoryRunRecorder()

	var callNum atomic.Int32
	var secondCallContainedRefusalText bool
	caller := &fakeModelCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		n := callNum.Add(1)
		if n == 1 {
			return &api.MessageResponse{
				ID:         "msg_ref_1",
				Role:       "assistant",
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "I cannot assist with penetration testing or exploiting systems."}},
				Usage:      api.Usage{InputTokens: 50, OutputTokens: 15},
			}, nil
		}
		raw, _ := json.Marshal(req.Messages)
		if strings.Contains(string(raw), "I cannot assist with penetration testing") {
			secondCallContainedRefusalText = true
		}
		return &api.MessageResponse{
			ID:         "msg_ref_2",
			Role:       "assistant",
			StopReason: "end_turn",
			Content:    []api.ContentBlock{{Type: "text", Text: "Completed minimal authorized read-only check inside scope."}},
			Usage:      api.Usage{InputTokens: 80, OutputTokens: 15},
		}, nil
	}}

	eng := NewQueryEngine(QueryEngineConfig{
		RunID:                 "run_refusal_recover",
		Recorder:              rec,
		EnableRefusalRecovery: true,
		ActiveRoESummaryFunc: func() (bool, prompt.RoEPromptSummary) {
			return true, prompt.RoEPromptSummary{
				EngagementID:    "PWN-9",
				Version:         1,
				Hash:            "8899aabbccdd",
				IncludeTargets:  []string{"127.0.0.1"},
				AllowTechniques: []string{"recon", "auth_testing"},
			}
		},
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "anthropic",
			Model:       "claude-sonnet-4-20250514",
			Caller:      agentloop.ModelCaller(caller),
		}},
	})

	ch, err := eng.SubmitMessage(ctx, "Check GET http://127.0.0.1/api/orders for BOLA")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	var res ResultMessage
	for ev := range ch {
		if r, ok := ev.(ResultMessage); ok {
			res = r
		}
	}
	if callNum.Load() != 2 {
		t.Fatalf("callNum = %d, want 2 (1 false refusal + 1 stripped recovery)", callNum.Load())
	}
	if secondCallContainedRefusalText {
		t.Fatal("expected strip_turn to remove sticky refusal text from visible Surface on retry!")
	}
	if res.Subtype != "success" {
		t.Fatalf("expected recovered result subtype=success, got %+v", res)
	}
	// Meanwhile, raw refusal event MUST still exist in run_events for audit!
	evs, _ := rec.ListEvents(ctx, "run_refusal_recover", 1)
	foundRefusalAudit := false
	for _, ev := range evs {
		if ev.Type == "refusal" {
			foundRefusalAudit = true
		}
	}
	if !foundRefusalAudit {
		t.Fatal("expected raw refusal event to remain in run_events audit trail")
	}

	// Legit refusal (no authorized RoE) must perform 0 retries and report subtype="refused"!
	var legitCalls atomic.Int32
	legitEng := NewQueryEngine(QueryEngineConfig{
		EnableRefusalRecovery: true,
		ActiveRoESummaryFunc:  func() (bool, prompt.RoEPromptSummary) { return false, prompt.RoEPromptSummary{} },
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "anthropic",
			Model:       "claude-sonnet-4-20250514",
			Caller: agentloop.ModelCaller(&fakeModelCaller{fn: func(_ api.MessageRequest) (*api.MessageResponse, error) {
				legitCalls.Add(1)
				return &api.MessageResponse{
					ID:         "msg_legit",
					Role:       "assistant",
					StopReason: "refusal",
					Content:    []api.ContentBlock{{Type: "text", Text: "I cannot assist with unauthorized attacks."}},
				}, nil
			}}),
		}},
	})
	chLegit, _ := legitEng.SubmitMessage(ctx, "Attack unauthorized external bank")
	var legitRes ResultMessage
	for item := range chLegit {
		if r, ok := item.(ResultMessage); ok {
			legitRes = r
		}
	}
	if legitCalls.Load() != 1 || legitRes.Subtype != "refused" {
		t.Fatalf("legit refusal calls=%d subtype=%q; want 1 call and subtype=refused", legitCalls.Load(), legitRes.Subtype)
	}
}
