package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/storage"
)

func TestEvalP0UnboundToBoundAdoptionSubAgentRunTreeAndCostRollup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, key := range []string{
		"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PWNTERM_MODEL", "OPENAI_MODEL",
	} {
		t.Setenv(key, "")
	}
	tracePath := filepath.Join(t.TempDir(), "eval-trace.jsonl")
	t.Setenv("PWNTERM_TRACE_FILE", tracePath)

	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	mainTurn := 0
	subTurn := 0
	mockSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var body struct {
			Messages []map[string]any `json:"messages"`
		}
		_ = json.Unmarshal(raw, &body)
		sysText := ""
		for _, m := range body.Messages {
			if m["role"] == "system" {
				sysText, _ = m["content"].(string)
				break
			}
		}
		isSubAgent := strings.Contains(sysText, "focused security sub-agent") || strings.Contains(sysText, "delegated sub-agent")

		mu.Lock()
		var resp map[string]any
		if isSubAgent {
			subTurn++
			switch subTurn {
			case 1:
				resp = map[string]any{
					"id": "sub_1", "object": "chat.completion", "model": "deepseek-chat",
					"choices": []map[string]any{{
						"index": 0, "finish_reason": "tool_calls",
						"message": map[string]any{
							"role":              "assistant",
							"reasoning_content": "Sub-agent inspecting local workspace files for clues.",
							"content":           "",
							"tool_calls": []map[string]any{{
								"id": "call_sub_glob", "type": "function",
								"function": map[string]any{"name": "Glob", "arguments": `{"pattern":"*"}`},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 900, "completion_tokens": 80, "total_tokens": 980},
				}
			default:
				resp = map[string]any{
					"id": "sub_2", "object": "chat.completion", "model": "deepseek-chat",
					"choices": []map[string]any{{
						"index": 0, "finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": "### Scope Checked\n- Workspace files enumerated.\n\n### Observations\n- Found clean workspace.\n\n### Next Recommendation\n- Proceed with main verification.",
						},
					}},
					"usage": map[string]any{"prompt_tokens": 1100, "completion_tokens": 90, "total_tokens": 1190},
				}
			}
		} else {
			mainTurn++
			switch mainTurn {
			case 1:
				resp = map[string]any{
					"id": "main_1", "object": "chat.completion", "model": "deepseek-chat",
					"choices": []map[string]any{{
						"index": 0, "finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant", "content": "",
							"tool_calls": []map[string]any{{
								"id": "call_cfg_eng", "type": "function",
								"function": map[string]any{
									"name":      "configure_engagement",
									"arguments": `{"action":"create","name":"Eval RunTree Lab","goal":"Audit 127.0.0.1:18080 for BOLA","scope":["127.0.0.1:18080"]}`,
								},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 1200, "completion_tokens": 60, "total_tokens": 1260},
				}
			case 2:
				resp = map[string]any{
					"id": "main_2", "object": "chat.completion", "model": "deepseek-chat",
					"choices": []map[string]any{{
						"index": 0, "finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant", "content": "",
							"tool_calls": []map[string]any{{
								"id": "call_sub", "type": "function",
								"function": map[string]any{
									"name":      "Agent",
									"arguments": `{"description":"Enumerate workspace recon notes","prompt":"Check workspace files for BOLA endpoints and summarize."}`,
								},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 1500, "completion_tokens": 70, "total_tokens": 1570},
				}
			default:
				resp = map[string]any{
					"id": "main_3", "object": "chat.completion", "model": "deepseek-chat",
					"choices": []map[string]any{{
						"index": 0, "finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": "Completed main + delegated sub-agent BOLA recon.",
						},
					}},
					"usage": map[string]any{"prompt_tokens": 1800, "completion_tokens": 50, "total_tokens": 1850},
				}
			}
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mockSrv.Close()

	// Start UNBOUND (TaskID == "") to prove Turn-1 configure_engagement adopts the main run!
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mockSrv.URL,
		APIKey:      "sk-eval",
		Model:       "deepseek-chat",
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "ses_p0_e2e",
		MaxTurns:    8,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	ch, err := app.queryEngine.SubmitMessage(context.Background(), "Create an engagement for 127.0.0.1:18080 BOLA testing and delegate workspace enumeration to a sub-agent.")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	var finalRes query.ResultMessage
	for ev := range ch {
		if r, ok := ev.(query.ResultMessage); ok {
			finalRes = r
		}
	}
	app.finalizeRunResult(&finalRes)

	if finalRes.IsError || finalRes.Subtype != "success" {
		t.Fatalf("unexpected ResultMessage: %+v", finalRes)
	}
	if finalRes.ChildRuns != 1 || finalRes.OwnUsage == nil || finalRes.ChildrenUsage == nil {
		t.Fatalf("expected child_runs=1 with OwnUsage and ChildrenUsage, got %+v", finalRes)
	}
	// Main prompt tokens = 1200+1500+1800 = 4500; Subagent prompt tokens = 900+1100 = 2000; Total = 6500!
	if finalRes.OwnUsage.PromptTokens != 4500 || finalRes.ChildrenUsage.PromptTokens != 2000 || finalRes.Usage.PromptTokens != 6500 {
		t.Fatalf("rolled-up prompt tokens mismatch: own=%+v child=%+v total=%+v", *finalRes.OwnUsage, *finalRes.ChildrenUsage, finalRes.Usage)
	}
	if finalRes.ChildrenCostUsd <= 0 || finalRes.TotalCostUsd <= finalRes.OwnCostUsd {
		t.Fatalf("expected sub-agent cost rolled into TotalCostUsd: total=%f own=%f child=%f",
			finalRes.TotalCostUsd, finalRes.OwnCostUsd, finalRes.ChildrenCostUsd)
	}

	taskID := app.activeTaskID()
	if taskID == "" {
		t.Fatal("expected engagement task bound mid-run via configure_engagement")
	}
	store := app.platform.Store()
	ctx := context.Background()

	// 1. Main run must have been adopted onto taskID and LatestRun(taskID) must return main (not subagent)!
	latest, err := store.LatestRun(ctx, taskID)
	if err != nil {
		t.Fatalf("LatestRun: %v", err)
	}
	if latest.ID != finalRes.RunID || latest.Kind != platform.RunKindMain || latest.TaskID != taskID {
		t.Fatalf("LatestRun = %+v, want adopted main run %s on task %s", latest, finalRes.RunID, taskID)
	}

	// 2. Child subagent run must link ParentRunID == mainRun.ID and persist its full multi-turn JSONL rollout!
	children, err := store.ListChildRuns(ctx, latest.ID)
	if err != nil || len(children) != 1 {
		t.Fatalf("ListChildRuns(%s) = %+v err=%v, want 1 subagent child run", latest.ID, children, err)
	}
	subRun := children[0]
	if subRun.Kind != platform.RunKindSubagent || subRun.Status != platform.RunStatusCompleted || subRun.TaskID != taskID {
		t.Fatalf("unexpected subagent run row: %+v", subRun)
	}
	subEvents, err := store.ListRunEvents(ctx, subRun.ID, 1, 100)
	if err != nil || len(subEvents) < 5 {
		t.Fatalf("subagent ListRunEvents = %d (err=%v), want full rollout", len(subEvents), err)
	}
	var sawSubReasoning, sawSubToolResult, sawSubFinished bool
	for _, ev := range subEvents {
		if ev.Type == platform.RunEventAssistantMessage && strings.Contains(ev.Data, "Sub-agent inspecting local workspace files") {
			sawSubReasoning = true
		}
		if ev.Type == platform.RunEventToolResult && ev.Tool == "Glob" && ev.DecisionContext != "{}" {
			sawSubToolResult = true
		}
		if ev.Type == platform.RunEventFinished {
			sawSubFinished = true
		}
	}
	if !sawSubReasoning || !sawSubToolResult || !sawSubFinished {
		t.Fatalf("subagent rollout incomplete: reasoning=%v toolResult=%v finished=%v", sawSubReasoning, sawSubToolResult, sawSubFinished)
	}

	// 3. Adopted main run JSONL must live under engagements/<PWN-N>/sessions/ (not orphaned in GlobalRunsDir).
	mainEvents, err := store.ListRunEvents(ctx, latest.ID, 1, 100)
	if err != nil || len(mainEvents) < 6 {
		t.Fatalf("main ListRunEvents = %d (err=%v), want full adopted rollout", len(mainEvents), err)
	}
	globalOrphan := filepath.Join(store.GlobalRunsDir(), "run_"+latest.ID+".events.jsonl")
	if _, statErr := os.Stat(globalOrphan); !os.IsNotExist(statErr) {
		t.Fatalf("expected global unbound run file %s to be migrated into engagement sessions/", globalOrphan)
	}

	// 4. PWNTERM_TRACE_FILE must carry correlated main + subagent TraceEvents with matching parent_run_id.
	tf, err := os.Open(tracePath)
	if err != nil {
		t.Fatalf("open trace file: %v", err)
	}
	defer tf.Close()
	var sawMainTrace, sawSubTrace bool
	sc := bufio.NewScanner(tf)
	for sc.Scan() {
		var tev query.TraceEvent
		if err := json.Unmarshal(sc.Bytes(), &tev); err != nil {
			t.Fatalf("unmarshal TraceEvent: %v", err)
		}
		if tev.AgentRole == "main" && tev.RunID == latest.ID {
			sawMainTrace = true
		}
		if tev.AgentRole == "subagent" && tev.RunID == subRun.ID && tev.ParentRunID == latest.ID && tev.TaskID == taskID {
			sawSubTrace = true
		}
	}
	if !sawMainTrace || !sawSubTrace {
		t.Fatalf("trace file missing correlated roles: main=%v subagent=%v", sawMainTrace, sawSubTrace)
	}
}
