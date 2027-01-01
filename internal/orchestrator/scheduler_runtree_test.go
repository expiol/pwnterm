package orchestrator

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

func TestSchedulerPersistsDurablePlannerAndWorkerRunTreesAndTraceFile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()

	tmp := t.TempDir()
	traceFile := filepath.Join(tmp, "scheduler-trace.jsonl")
	t.Setenv("PWNTERM_TRACE_FILE", traceFile)

	store, err := platform.Open(filepath.Join(tmp, "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","role":"public"}`))
	}))
	defer targetSrv.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Scheduler RunTree Audit",
		Goal:  "Audit BOLA and public health endpoint",
		Scope: []string{"127.0.0.1"},
		Budget: &platform.TaskBudget{
			MaxTotalTurns:      20,
			MaxBranchTurns:     4,
			MaxStagnantTurns:   3,
			MaxParallelWorkers: 1,
		},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	hyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: targetSrv.URL + "/health",
		Title:       "Verify BOLA / health endpoint behavior",
		Priority:    80,
		RiskLevel:   platform.RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create hypothesis: %v", err)
	}

	workerStep := 0
	caller := &fakeCaller{
		fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
			sys := fmt.Sprint(req.System)
			lastRaw, _ := json.Marshal(req.Messages[len(req.Messages)-1])
			if strings.Contains(sys, "Autonomous Engagement Planner") {
				if strings.Contains(string(lastRaw), "Task marked done") {
					return &api.MessageResponse{
						Model:      "deepseek-chat",
						StopReason: "end_turn",
						Content:    []api.ContentBlock{{Type: "text", Text: "Planner completed all checks."}},
						Usage:      api.Usage{InputTokens: 200, PromptTokens: 200, OutputTokens: 30},
					}, nil
				}
				in, _ := json.Marshal(map[string]any{"summary": "verified branch"})
				return &api.MessageResponse{
					Model:      "deepseek-chat",
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type:  "tool_use",
						ID:    "tu_plan_goal",
						Name:  "goal_met",
						Input: in,
					}},
					Usage: api.Usage{InputTokens: 250, PromptTokens: 250, OutputTokens: 40},
				}, nil
			}
			workerStep++
			switch workerStep {
			case 1:
				in, _ := json.Marshal(map[string]any{"method": "GET", "url": targetSrv.URL + "/health"})
				return &api.MessageResponse{
					Model:      "deepseek-chat",
					StopReason: "tool_use",
					Content: []api.ContentBlock{
						{Type: "thinking", Thinking: "Checking /health endpoint first."},
						{Type: "tool_use", ID: "tu_w_http", Name: "http_request", Input: in},
					},
					Usage: api.Usage{InputTokens: 300, PromptTokens: 300, OutputTokens: 50},
				}, nil
			case 2:
				in, _ := json.Marshal(map[string]any{
					"id":         hyp.ID,
					"status":     "verified",
					"conclusion": "Health endpoint returned 200 JSON.",
				})
				return &api.MessageResponse{
					Model:      "deepseek-chat",
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type:  "tool_use",
						ID:    "tu_w_upd",
						Name:  "update_hypothesis",
						Input: in,
					}},
					Usage: api.Usage{InputTokens: 350, PromptTokens: 350, OutputTokens: 45},
				}, nil
			default:
				return &api.MessageResponse{
					Model:      "deepseek-chat",
					StopReason: "end_turn",
					Content:    []api.ContentBlock{{Type: "text", Text: "Hypothesis verified."}},
					Usage:      api.Usage{InputTokens: 380, PromptTokens: 380, OutputTokens: 25},
				}, nil
			}
		},
	}

	sched := New(Config{
		Cwd:      tmp,
		Platform: svc,
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{
				ProfileName: "test",
				Provider:    "openai",
				Model:       "deepseek-chat",
				Caller:      caller,
			}}
		},
	})
	if err := sched.StartTask(ctx, task.ID); err != nil {
		t.Fatalf("StartTask: %v", err)
	}

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		tk, err := store.GetTask(ctx, task.ID)
		if err == nil && tk.Status == platform.TaskDone && !sched.IsRunning(task.ID) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if sched.IsRunning(task.ID) {
		sched.StopTask(task.ID)
		t.Fatalf("scheduler task %s did not exit cleanly within deadline", task.ID)
	}

	runs, err := store.ListRuns(ctx, task.ID, 20)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	var plannerRun, workerRun *platform.Run
	for i := range runs {
		switch runs[i].Kind {
		case platform.RunKindPlanner:
			plannerRun = &runs[i]
		case platform.RunKindWorker:
			workerRun = &runs[i]
		}
	}
	if plannerRun == nil || workerRun == nil {
		t.Fatalf("expected durable planner and worker runs in platform.db, got %+v", runs)
	}
	if workerRun.Status != platform.RunStatusCompleted || !strings.Contains(workerRun.UsageJSON, hyp.ID) {
		t.Fatalf("workerRun status/usageJSON unexpected: %+v", *workerRun)
	}

	workerEvents, err := store.ListRunEvents(ctx, workerRun.ID, 1, 100)
	if err != nil || len(workerEvents) < 5 {
		t.Fatalf("worker ListRunEvents = %d events (err=%v), want full rollout", len(workerEvents), err)
	}
	var sawThinking, sawFinished bool
	for _, ev := range workerEvents {
		if ev.Type == platform.RunEventAssistantMessage && strings.Contains(ev.Data, "Checking /health endpoint first.") {
			sawThinking = true
		}
		if ev.Type == platform.RunEventFinished {
			sawFinished = true
		}
	}
	if !sawThinking || !sawFinished {
		t.Fatalf("worker rollout missing full assistant thinking (%v) or run_finished (%v)", sawThinking, sawFinished)
	}

	f, err := os.Open(traceFile)
	if err != nil {
		t.Fatalf("open scheduler trace file: %v", err)
	}
	defer f.Close()
	rolesSeen := map[string]bool{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var ev query.TraceEvent
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			t.Fatalf("unmarshal TraceEvent: %v", err)
		}
		rolesSeen[ev.AgentRole] = true
		if ev.AgentRole == RoleWorker && ev.HypothesisID != hyp.ID {
			t.Fatalf("worker TraceEvent HypothesisID = %q, want %q", ev.HypothesisID, hyp.ID)
		}
	}
	if !rolesSeen[RolePlanner] || !rolesSeen[RoleWorker] {
		t.Fatalf("scheduler trace file rolesSeen = %v, want planner and worker", rolesSeen)
	}
}
