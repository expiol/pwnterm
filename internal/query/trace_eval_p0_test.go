package query

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/agentloop"
	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func TestTraceCorrelationDecisionContextDeniedToolsAndChildUsageRollup(t *testing.T) {
	ctx := context.Background()
	rec := NewMemoryRunRecorder()

	bigOutput := strings.Repeat("RESPONSE_LINE_DATA_0123456789\n", 1500) // ~45 KB -> triggers truncation
	echoTool := &fakeMutatingTool{
		name:     "http_request",
		readOnly: true,
		callFn: func(_ context.Context, _ json.RawMessage) (*types.ToolResult, error) {
			return &types.ToolResult{Output: bigOutput}, nil
		},
	}
	blockedTool := &fakeMutatingTool{
		name:     "Bash",
		readOnly: false,
		callFn: func(_ context.Context, _ json.RawMessage) (*types.ToolResult, error) {
			t.Fatal("blockedTool must not execute when denied by CanUseTool")
			return nil, nil
		},
	}
	skillTool := tools.NewSkillTool()
	deferredNote := &fakeMutatingTool{
		name:     "memory_note",
		readOnly: false,
		callFn: func(_ context.Context, _ json.RawMessage) (*types.ToolResult, error) {
			return &types.ToolResult{Output: "ok"}, nil
		},
	}
	loader := tools.NewToolLoader(map[string]bool{"http_request": true, "Bash": true, "Skill": true}, func() []types.Tool {
		return []types.Tool{echoTool, blockedTool, skillTool, deferredNote}
	})
	toolSearch := tools.NewToolSearchTool(loader)
	visibleTools := func() []types.Tool {
		return append(loader.Visible(), toolSearch)
	}

	var mu sync.Mutex
	var traces []TraceEvent
	turn := 0
	caller := &fakeModelCaller{fn: func(_ api.MessageRequest) (*api.MessageResponse, error) {
		mu.Lock()
		turn++
		cur := turn
		mu.Unlock()
		switch cur {
		case 1:
			return &api.MessageResponse{
				ID:         "msg_t1",
				Model:      "deepseek-chat",
				Role:       "assistant",
				StopReason: "tool_use",
				Content: []api.ContentBlock{
					{
						Type:  "tool_use",
						ID:    "tu_search",
						Name:  "ToolSearch",
						Input: json.RawMessage(`{"query":"memory_note"}`),
					},
					{
						Type:  "tool_use",
						ID:    "tu_skill",
						Name:  "Skill",
						Input: json.RawMessage(`{"skill_name":"pwnterm-tradecraft"}`),
					},
					{
						Type:  "tool_use",
						ID:    "tu_http",
						Name:  "http_request",
						Input: json.RawMessage(`{"method":"GET","url":"http://127.0.0.1:8080/api/v1/invoices/1001"}`),
					},
					{
						Type:  "tool_use",
						ID:    "tu_roe_deny",
						Name:  "Bash",
						Input: json.RawMessage(`{"command":"nmap -p 1-65535 10.0.0.9"}`),
					},
				},
				Usage: api.Usage{
					InputTokens:          400,
					CacheReadInputTokens: 1600,
					PromptTokens:         2000,
					OutputTokens:         120,
				},
			}, nil
		default:
			return &api.MessageResponse{
				ID:         "msg_t2",
				Model:      "deepseek-chat",
				Role:       "assistant",
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "Verified BOLA invoice exposure cleanly."}},
				Usage: api.Usage{
					InputTokens:          300,
					CacheReadInputTokens: 2200,
					PromptTokens:         2500,
					OutputTokens:         60,
				},
			}, nil
		}
	}}

	eng := NewQueryEngine(QueryEngineConfig{
		Cwd:          t.TempDir(),
		RunID:        "run_eval_main_1",
		ParentRunID:  "run_parent_0",
		AgentRole:    "worker",
		HypothesisID: "hyp_bola_1",
		SessionID:    "ses_eval_1",
		Recorder:     rec,
		ToolsFunc:    visibleTools,
		TaskContext: PromptTaskContext{
			TaskID: "tsk_eval_1",
			Goal:   "Test /api/v1/invoices/{id} for BOLA across roles",
			Scope:  []string{"127.0.0.1:8080"},
		},
		SkillSections: tools.SkillPromptSections,
		CanUseTool: func(_ context.Context, toolName string, _ json.RawMessage) (*types.PermissionDecision, error) {
			if toolName == "Bash" {
				return &types.PermissionDecision{
					Behavior: types.PermissionBehaviorDeny,
					Message:  "RoE scope denied full-range port scan outside authorized ports",
				}, nil
			}
			return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
		},
		OnTrace: func(ev TraceEvent) {
			mu.Lock()
			traces = append(traces, ev)
			mu.Unlock()
		},
		ModelTargets: []ModelTarget{{
			ProfileName: "eval",
			Provider:    "openai",
			Model:       "deepseek-chat",
			Caller:      agentloop.ModelCaller(caller),
		}},
	})

	// Fold a simulated child sub-agent usage + cost into eng before completion to verify rollup.
	eng.RecordChildRunUsage(
		Usage{InputTokens: 500, CacheReadInputTokens: 1000, PromptTokens: 1500, OutputTokens: 200},
		CostState{Tracked: true, HasUSD: true, TotalUSD: 0.0125},
		340,
	)

	_, res, err := eng.RunToCompletionResult(ctx, "Audit /api/v1/invoices/1001 for BOLA authorization bypass")
	if err != nil {
		t.Fatalf("RunToCompletionResult: %v", err)
	}
	if res.RunID != "run_eval_main_1" || res.ChildRuns != 1 {
		t.Fatalf("ResultMessage missing run_id or child_runs: %+v", res)
	}
	if res.OwnUsage == nil || res.ChildrenUsage == nil {
		t.Fatalf("expected OwnUsage and ChildrenUsage on ResultMessage, got %+v", res)
	}
	if res.OwnUsage.PromptTokens != 4500 || res.ChildrenUsage.PromptTokens != 1500 || res.Usage.PromptTokens != 6000 {
		t.Fatalf("unexpected rolled-up PromptTokens: own=%+v child=%+v total=%+v", *res.OwnUsage, *res.ChildrenUsage, res.Usage)
	}
	if res.ChildrenCostUsd != 0.0125 || res.TotalCostUsd <= res.ChildrenCostUsd {
		t.Fatalf("expected TotalCostUsd (%f) > ChildrenCostUsd (%f)", res.TotalCostUsd, res.ChildrenCostUsd)
	}

	// Verify paired TraceEvents carry 1:1 TraceCallID, role, run/task/hypothesis IDs, and active skills.
	if len(traces) != 4 {
		t.Fatalf("traces count = %d, want 4 (2 req + 2 resp)", len(traces))
	}
	req1, resp1, req2, resp2 := traces[0], traces[1], traces[2], traces[3]
	if req1.TraceCallID == "" || req1.TraceCallID != resp1.TraceCallID {
		t.Fatalf("turn 1 TraceCallID mismatch: req=%q resp=%q", req1.TraceCallID, resp1.TraceCallID)
	}
	if req1.RunID != "run_eval_main_1" || req1.ParentRunID != "run_parent_0" || req1.TaskID != "tsk_eval_1" ||
		req1.AgentRole != "worker" || req1.HypothesisID != "hyp_bola_1" || req1.TurnIndex != 1 {
		t.Fatalf("turn 1 request TraceEvent metadata incomplete: %+v", req1)
	}
	if len(req1.ActiveSkills) == 0 || req1.ActiveSkills[0] != "bughunt-bola" {
		t.Fatalf("expected auto-loaded bughunt-bola in turn 1 ActiveSkills, got %v", req1.ActiveSkills)
	}
	if resp1.ToolUseCount != 4 || resp1.CacheHitRate < 79.0 {
		t.Fatalf("turn 1 response TraceEvent tool_use/cache metrics unexpected: %+v", resp1)
	}
	// Turn 2 must reflect both the sticky auto-loaded skill AND manually loaded pwnterm-tradecraft!
	skillSetT2 := map[string]bool{}
	for _, s := range req2.ActiveSkills {
		skillSetT2[s] = true
	}
	if !skillSetT2["bughunt-bola"] || !skillSetT2["pwnterm-tradecraft"] {
		t.Fatalf("turn 2 ActiveSkills = %v, want bughunt-bola + pwnterm-tradecraft", req2.ActiveSkills)
	}
	if req2.TraceCallID == req1.TraceCallID || req2.TraceCallID != resp2.TraceCallID {
		t.Fatalf("turn 2 TraceCallID invalid: req1=%q req2=%q resp2=%q", req1.TraceCallID, req2.TraceCallID, resp2.TraceCallID)
	}

	// Verify RunRecorder events carry non-empty structured DecisionContext AND include the denied Bash tool_result!
	events, err := rec.ListEvents(ctx, "run_eval_main_1", 1)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	var sawSearchCtx, sawSkillCtx, sawTruncatedCtx, sawDeniedBashCtx, sawAssistantCtx bool
	for _, ev := range events {
		if ev.Type == "assistant_message" && ev.DecisionContext != "" && ev.DecisionContext != "{}" {
			var dc map[string]any
			if json.Unmarshal([]byte(ev.DecisionContext), &dc) == nil && dc["trace_call_id"] == req1.TraceCallID {
				sawAssistantCtx = true
			}
		}
		if ev.Type == "tool_result" {
			var dc map[string]any
			if err := json.Unmarshal([]byte(ev.DecisionContext), &dc); err != nil {
				t.Fatalf("unmarshal tool_result DecisionContext (%s): %v", ev.DecisionContext, err)
			}
			switch ev.Tool {
			case "ToolSearch":
				if dc["search_query"] == "memory_note" {
					if unlocked, ok := dc["unlocked_tools"].([]any); ok && len(unlocked) == 1 && unlocked[0] == "memory_note" {
						sawSearchCtx = true
					}
				}
			case "Skill":
				if dc["loaded_skill"] == "pwnterm-tradecraft" {
					sawSkillCtx = true
				}
			case "http_request":
				if dc["was_truncated"] == true {
					sawTruncatedCtx = true
				}
			case "Bash":
				if dc["decision"] == "skipped" && dc["deny_category"] == "roe_or_scope_denied" {
					sawDeniedBashCtx = true
				}
			}
		}
	}
	if !sawAssistantCtx || !sawSearchCtx || !sawSkillCtx || !sawTruncatedCtx || !sawDeniedBashCtx {
		t.Fatalf("missing DecisionContext signals: assistant=%v search=%v skill=%v truncated=%v deniedBash=%v",
			sawAssistantCtx, sawSearchCtx, sawTruncatedCtx, sawTruncatedCtx, sawDeniedBashCtx)
	}

	// Verify FoldSurface preserves all 4 tool_results (including the skipped Bash denial) so --resume never breaks tool pairing.
	surface, unclosed := FoldSurface(events)
	if len(unclosed) != 0 {
		t.Fatalf("unexpected unclosed intents: %+v", unclosed)
	}
	rawSurface, _ := json.Marshal(surface)
	if !strings.Contains(string(rawSurface), "tu_roe_deny") {
		t.Fatalf("FoldSurface dropped skipped tool_result tu_roe_deny from reconstructed surface")
	}
}
