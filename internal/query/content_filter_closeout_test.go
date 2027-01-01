package query

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
)

func contentFilterResponse(usage api.Usage) *api.MessageResponse {
	return &api.MessageResponse{
		Model:      "deepseek-chat",
		Role:       "assistant",
		StopReason: "content_filter",
		Usage:      usage,
	}
}

func closeoutResult(t *testing.T, engine *QueryEngine, prompt string) ResultMessage {
	t.Helper()
	ch, err := engine.SubmitMessage(context.Background(), prompt)
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	result := drainForResult(t, ch)
	return result
}

func TestContentFilterCloseoutUsesFreshMinimalToolLessHandoff(t *testing.T) {
	ctx := context.Background()
	rec := NewMemoryRunRecorder()
	var calls int
	var secondReq api.MessageRequest
	caller := &fakeModelCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		calls++
		switch calls {
		case 1:
			return contentFilterResponse(api.Usage{InputTokens: 100, PromptTokens: 100, OutputTokens: 10}), nil
		case 2:
			secondReq = req
			return &api.MessageResponse{
				Model:      "deepseek-chat",
				Role:       "assistant",
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "CLOSEOUT_SUMMARY: tested lab-target; candidate fnd_x; evidence evd_y; next: quiet retest."}},
				Usage:      api.Usage{InputTokens: 200, PromptTokens: 200, OutputTokens: 30},
			}, nil
		default:
			return textResponse("unexpected extra closeout call"), nil
		}
	}}
	engine := NewQueryEngine(QueryEngineConfig{
		RunID:                 "run_cf_closeout",
		Recorder:              rec,
		EnableRefusalRecovery: true,
		ContextSections: func() []string {
			return []string{"# Live Situation Board\nSNAPSHOT_MARKER\nGoal: assess lab-target\nFinding fnd_x candidate\nEvidence evd_y"}
		},
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "deepseek",
			Model:       "deepseek-chat",
			Caller:      agentloop.ModelCaller(caller),
		}},
	})
	result := closeoutResult(t, engine, "SECRET_ORIGINAL_ATTACK_PROMPT_XYZ assess lab-target")
	if calls != 2 {
		t.Fatalf("model calls = %d, want 2 (content_filter + one closeout)", calls)
	}
	if result.Subtype != "refused" || result.StopReason != "content_filter" {
		t.Fatalf("result subtype/stop = %q/%q, want refused/content_filter", result.Subtype, result.StopReason)
	}
	if !strings.Contains(result.Result, "CLOSEOUT_SUMMARY") {
		t.Fatalf("result did not carry closeout summary: %q", result.Result)
	}
	if result.NumTurns != 1 {
		t.Fatalf("num_turns = %d, want 1 (one closeout turn counted)", result.NumTurns)
	}
	if result.Usage.OutputTokens != 40 || result.Usage.PromptTokenCount() != 300 {
		t.Fatalf("usage did not include closeout call: %+v", result.Usage)
	}
	if len(secondReq.Tools) != 0 {
		t.Fatalf("closeout request exposed %d tools, want none", len(secondReq.Tools))
	}
	secondSystem := fmt.Sprint(secondReq.System)
	if !strings.Contains(secondSystem, "content_filter") || !strings.Contains(secondSystem, "handoff") {
		t.Fatalf("closeout system prompt is not the neutral handoff prompt: %q", secondSystem)
	}
	rawReq, _ := json.Marshal(secondReq.Messages)
	raw := string(rawReq)
	for _, want := range []string{"SNAPSHOT_MARKER", "fnd_x", "evd_y", "LIVE WORKSPACE SNAPSHOT"} {
		if !strings.Contains(raw, want) {
			t.Fatalf("closeout request missing %q: %s", want, raw)
		}
	}
	if strings.Contains(raw, "SECRET_ORIGINAL_ATTACK_PROMPT_XYZ") || strings.Contains(secondSystem, "SECRET_ORIGINAL_ATTACK_PROMPT_XYZ") {
		t.Fatalf("closeout request leaked the original attack transcript/prompt: %s", raw)
	}
	if len(secondReq.Messages) != 1 {
		t.Fatalf("closeout request should be a fresh single user turn, got %d messages", len(secondReq.Messages))
	}
	events, err := rec.ListEvents(ctx, "run_cf_closeout", 1)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	foundCloseoutAssistant := false
	for _, ev := range events {
		seen[ev.Type]++
		if ev.Type == "assistant_message" && strings.Contains(ev.Data, "CLOSEOUT_SUMMARY") {
			foundCloseoutAssistant = true
		}
	}
	if seen["refusal"] == 0 || seen["refusal_closeout"] == 0 || seen["refusal_closeout_result"] == 0 {
		t.Fatalf("expected refusal/closeout audit events, got %v", seen)
	}
	if !foundCloseoutAssistant {
		t.Fatalf("closeout assistant message was not recorded for handoff: %v", seen)
	}
}

func TestContentFilterCloseoutFilteredAgainFallsBackWithoutLooping(t *testing.T) {
	rec := NewMemoryRunRecorder()
	var calls int
	caller := &fakeModelCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		calls++
		if calls == 1 {
			return contentFilterResponse(api.Usage{InputTokens: 50, PromptTokens: 50, OutputTokens: 5}), nil
		}
		return contentFilterResponse(api.Usage{InputTokens: 80, PromptTokens: 80, OutputTokens: 5}), nil
	}}
	engine := NewQueryEngine(QueryEngineConfig{
		RunID:                 "run_cf_closeout_fail",
		Recorder:              rec,
		EnableRefusalRecovery: true,
		ContextSections:       func() []string { return []string{"# Live Situation Board\nSNAPSHOT_MARKER"} },
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "deepseek",
			Model:       "deepseek-chat",
			Caller:      agentloop.ModelCaller(caller),
		}},
	})
	result := closeoutResult(t, engine, "assess lab-target")
	if calls != 2 {
		t.Fatalf("model calls = %d, want 2 (no closeout retry loop)", calls)
	}
	if result.Subtype != "refused" || result.Result != contentFilterCloseoutFallback {
		t.Fatalf("expected refused + deterministic fallback, got subtype=%q result=%q", result.Subtype, result.Result)
	}
	if result.NumTurns != 1 {
		t.Fatalf("num_turns = %d, want 1 after attempted closeout", result.NumTurns)
	}
}

func TestContentFilterCloseoutSkipsModelWhenSnapshotEmpty(t *testing.T) {
	var calls int
	caller := &fakeModelCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		calls++
		return contentFilterResponse(api.Usage{InputTokens: 40, PromptTokens: 40, OutputTokens: 4}), nil
	}}
	engine := NewQueryEngine(QueryEngineConfig{
		RunID:                 "run_cf_closeout_empty",
		EnableRefusalRecovery: true,
		ModelTargets: []ModelTarget{{
			ProfileName: "test",
			Provider:    "deepseek",
			Model:       "deepseek-chat",
			Caller:      agentloop.ModelCaller(caller),
		}},
	})
	result := closeoutResult(t, engine, "assess lab-target")
	if calls != 1 {
		t.Fatalf("model calls = %d, want 1 (no closeout on empty snapshot)", calls)
	}
	if result.Subtype != "refused" || result.Result != contentFilterCloseoutFallback {
		t.Fatalf("expected refused + fallback, got subtype=%q result=%q", result.Subtype, result.Result)
	}
	if result.NumTurns != 0 {
		t.Fatalf("num_turns = %d, want 0 when closeout was skipped", result.NumTurns)
	}
}
