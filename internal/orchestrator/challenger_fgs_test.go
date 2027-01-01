package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/prompt"
	"github.com/expiol/pwnterm/internal/types"
)

func newFGSTestScheduler(t *testing.T) (*platform.Store, *platform.Service, platform.Task, *Scheduler) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "FGS Causal Review Test",
		Goal:  "Verify auth bypass on internal gateway",
		Scope: []string{"127.0.0.1"},
		Budget: &platform.TaskBudget{
			MaxTotalTurns:      80,
			MaxBranchTurns:     6,
			MaxStagnantTurns:   2,
			MaxParallelWorkers: 1,
		},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	sched := New(Config{
		Cwd:            t.TempDir(),
		Platform:       svc,
		PluginRegistry: plugin.NewRegistry(""),
	})
	return store, svc, task, sched
}

func findToolByName(list []types.Tool, name string) types.Tool {
	for _, tl := range list {
		if tl != nil && tl.Name() == name {
			return tl
		}
	}
	return nil
}

func TestBuildPlannerToolsRemovesUnboundedReadAndKeepsBoundedPrimitives(t *testing.T) {
	_, _, task, sched := newFGSTestScheduler(t)
	plannerTools := sched.buildPlannerTools("planner_sess_1", task.ID)

	if findToolByName(plannerTools, "Read") != nil {
		t.Fatal("buildPlannerTools must NOT expose unbounded Read")
	}
	for _, want := range []string{
		"Glob", "Grep", "read_artifact_slice", "search_worker_traces",
		"list_hypotheses", "list_assets", "list_findings", "traffic_search",
		"propose_hypothesis", "update_hypothesis", "goal_met",
	} {
		if findToolByName(plannerTools, want) == nil {
			t.Errorf("buildPlannerTools missing expected tool %q", want)
		}
	}
}

func TestPlannerAntiBlindCancelRequiresWorkerTraceInspection(t *testing.T) {
	ctx := context.Background()
	store, _, task, sched := newFGSTestScheduler(t)

	hypRunning, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: "http://127.0.0.1/api/orders",
		Title:       "Active worker testing order IDOR",
		Status:      platform.HypothesisRunning,
	})
	if err != nil {
		t.Fatalf("create running hypothesis: %v", err)
	}
	hypPending, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: "http://127.0.0.1/api/legacy",
		Title:       "Pending duplicate branch",
		Status:      platform.HypothesisPending,
	})
	if err != nil {
		t.Fatalf("create pending hypothesis: %v", err)
	}

	plannerTools := sched.buildPlannerTools("planner_anti_cancel", task.ID)
	updTool := findToolByName(plannerTools, "update_hypothesis")
	listTool := findToolByName(plannerTools, "list_hypotheses")
	searchTool := findToolByName(plannerTools, "search_worker_traces")
	if updTool == nil || listTool == nil || searchTool == nil {
		t.Fatal("missing planner hypothesis/trace tools")
	}

	// 1. Non-running (pending) branches can still be pruned by Planner without trace search.
	pendingArgs, _ := json.Marshal(map[string]any{
		"hypothesis_id": hypPending.ID,
		"status":        "falsified",
		"conclusion":    "superseded by primary branch",
	})
	if _, err := updTool.Call(ctx, pendingArgs, &types.ToolContext{ToolUseId: "tu_1"}, nil, nil, nil); err != nil {
		t.Fatalf("expected updating pending hypothesis to succeed, got: %v", err)
	}

	// 2. Blindly cancelling a RUNNING branch as falsified or stalled MUST fail with guidance.
	for _, status := range []string{"falsified", "stalled"} {
		cancelArgs, _ := json.Marshal(map[string]any{
			"hypothesis_id": hypRunning.ID,
			"status":        status,
			"conclusion":    "looks slow, cancelling blindly",
		})
		_, cerr := updTool.Call(ctx, cancelArgs, &types.ToolContext{ToolUseId: "tu_blind_" + status}, nil, nil, nil)
		if cerr == nil || !strings.Contains(cerr.Error(), "search_worker_traces") || !strings.Contains(cerr.Error(), hypRunning.ID) {
			t.Fatalf("blind cancel (%s) err = %v, want guidance mentioning search_worker_traces and %s", status, cerr, hypRunning.ID)
		}
	}

	// 3. Calling list_hypotheses populates listed metadata, NOT worker trace inspection;
	// cancelling a running branch must STILL ask for search_worker_traces!
	if _, err := listTool.Call(ctx, json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "tu_list"}, nil, nil, nil); err != nil {
		t.Fatalf("list_hypotheses: %v", err)
	}
	cancelArgs, _ := json.Marshal(map[string]any{
		"hypothesis_id": hypRunning.ID,
		"status":        "falsified",
		"conclusion":    "only listed hypotheses, never checked worker traces",
	})
	if _, cerr := updTool.Call(ctx, cancelArgs, &types.ToolContext{ToolUseId: "tu_after_list"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "search_worker_traces") {
		t.Fatalf("cancel after list_hypotheses only should still require search_worker_traces, got: %v", cerr)
	}
	got, _ := store.GetHypothesis(ctx, hypRunning.ID)
	if got.Status != platform.HypothesisRunning {
		t.Fatalf("running hypothesis status changed prematurely to %s", got.Status)
	}

	// 4. Inspecting search_worker_traces for hypRunning unlocks update_hypothesis in this pass.
	searchArgs, _ := json.Marshal(map[string]any{"hypothesis_id": hypRunning.ID})
	if res, serr := searchTool.Call(ctx, searchArgs, &types.ToolContext{ToolUseId: "tu_search"}, nil, nil, nil); serr != nil || (res != nil && res.Error != nil) {
		t.Fatalf("search_worker_traces failed: err=%v res=%+v", serr, res)
	}
	if _, cerr := updTool.Call(ctx, cancelArgs, &types.ToolContext{ToolUseId: "tu_after_search"}, nil, nil, nil); cerr != nil {
		t.Fatalf("expected update_hypothesis to succeed after search_worker_traces, got: %v", cerr)
	}
	got, _ = store.GetHypothesis(ctx, hypRunning.ID)
	if got.Status != platform.HypothesisFalsified {
		t.Fatalf("hypothesis status = %s, want falsified", got.Status)
	}

	// 5. A new planner pass has isolated inspection state (prior pass does not carry over).
	hypRunning2, _ := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Domain: "web", Title: "Second running branch", Status: platform.HypothesisRunning,
	})
	pass2Tools := sched.buildPlannerTools("planner_pass_2", task.ID)
	updTool2 := findToolByName(pass2Tools, "update_hypothesis")
	cancel2, _ := json.Marshal(map[string]any{"hypothesis_id": hypRunning2.ID, "status": "stalled"})
	if _, cerr := updTool2.Call(ctx, cancel2, &types.ToolContext{ToolUseId: "tu_p2"}, nil, nil, nil); cerr == nil {
		t.Fatal("fresh planner pass must not inherit trace inspection from earlier passes")
	}
}

func TestStagnantAndUncommittedBranchesReceiveObservationOnlyPrefix(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(15*time.Second))
	defer cancel()
	store, _, task, sched := newFGSTestScheduler(t)
	rt := &runningTask{taskID: task.ID, wakeCh: make(chan struct{}, 1), done: make(chan struct{})}

	hStagnant, _ := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Domain: "web", Title: "Stagnant loop branch", Status: platform.HypothesisRunning, MaxTurns: 6,
	})
	hUncommitted, _ := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Domain: "web", Title: "Uncommitted narrative branch", Status: platform.HypothesisRunning, MaxTurns: 4,
	})
	hExplicit, _ := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Domain: "web", Title: "Explicitly falsified branch", Status: platform.HypothesisRunning, MaxTurns: 4,
	})

	var calls sync.Map
	setSchedulerModel(sched, &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		sys := fmt.Sprint(req.System)
		switch {
		case strings.Contains(sys, "Assigned Hypothesis ID: "+hStagnant.ID):
			// Repeatedly call list_assets without changing World Graph -> triggers errBranchStagnant after 2 turns!
			nAny, _ := calls.LoadOrStore(hStagnant.ID, new(atomic.Int32))
			n := nAny.(*atomic.Int32).Add(1)
			return &api.MessageResponse{
				StopReason: "tool_use",
				Content: []api.ContentBlock{{
					Type:  "tool_use",
					ID:    fmt.Sprintf("tu_stag_%d", n),
					Name:  "list_assets",
					Input: json.RawMessage(`{}`),
				}},
			}, nil

		case strings.Contains(sys, "Assigned Hypothesis ID: "+hUncommitted.ID):
			// Ends turn with an optimistic narrative without calling update_hypothesis!
			return &api.MessageResponse{
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "Target returned 403 so WAF probably blocks everything."}},
			}, nil

		default:
			nAny, _ := calls.LoadOrStore(hExplicit.ID, new(atomic.Int32))
			n := nAny.(*atomic.Int32).Add(1)
			if n == 1 {
				in, _ := json.Marshal(map[string]any{
					"hypothesis_id": hExplicit.ID,
					"status":        "falsified",
					"conclusion":    "Confirmed static 404 handler in source",
				})
				return &api.MessageResponse{
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type: "tool_use", ID: "tu_exp_1", Name: "update_hypothesis", Input: in,
					}},
				}, nil
			}
			return &api.MessageResponse{
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "Done."}},
			}, nil
		}
	}})

	sched.runBranchWorker(ctx, rt, task, hStagnant, 2)
	gotStag, err := store.GetHypothesis(ctx, hStagnant.ID)
	if err != nil {
		t.Fatalf("get stagnant hypothesis: %v", err)
	}
	if gotStag.Status != platform.HypothesisStalled {
		t.Fatalf("stagnant branch status = %s, want stalled", gotStag.Status)
	}
	if !strings.HasPrefix(gotStag.Conclusion, ObservationOnlyConclusionPrefix) {
		t.Fatalf("stagnant branch conclusion = %q, want prefix %q", gotStag.Conclusion, ObservationOnlyConclusionPrefix)
	}

	sched.runBranchWorker(ctx, rt, task, hUncommitted, 2)
	gotUnc, err := store.GetHypothesis(ctx, hUncommitted.ID)
	if err != nil {
		t.Fatalf("get uncommitted hypothesis: %v", err)
	}
	if gotUnc.Status != platform.HypothesisFalsified {
		t.Fatalf("uncommitted branch status = %s, want falsified", gotUnc.Status)
	}
	if !strings.HasPrefix(gotUnc.Conclusion, ObservationOnlyConclusionPrefix) {
		t.Fatalf("uncommitted branch conclusion = %q, want prefix %q", gotUnc.Conclusion, ObservationOnlyConclusionPrefix)
	}

	sched.runBranchWorker(ctx, rt, task, hExplicit, 2)
	gotExp, err := store.GetHypothesis(ctx, hExplicit.ID)
	if err != nil {
		t.Fatalf("get explicit hypothesis: %v", err)
	}
	if gotExp.Status != platform.HypothesisFalsified {
		t.Fatalf("explicit branch status = %s, want falsified", gotExp.Status)
	}
	if strings.HasPrefix(gotExp.Conclusion, ObservationOnlyConclusionPrefix) {
		t.Fatalf("explicit update_hypothesis conclusion should not get observation-only prefix: %q", gotExp.Conclusion)
	}
}

func TestChallengerToolsetIsolationAndCounterResetRules(t *testing.T) {
	_, _, task, sched := newFGSTestScheduler(t)
	challengerTools := sched.buildChallengerTools("challenger_sess", task.ID)

	for _, forbidden := range []string{
		"Bash", "http_request", "goal_met", "report_finding", "update_hypothesis",
		"Write", "Edit", "MultiEdit", "WebFetch", "browser", "Agent", "traffic_replay_matrix",
		"run_oracle", "session_open", "session_exec",
	} {
		if findToolByName(challengerTools, forbidden) != nil {
			t.Errorf("buildChallengerTools exposed forbidden tool %q", forbidden)
		}
		dec, err := sched.challengerCanUse(context.Background(), forbidden, json.RawMessage(`{}`))
		if err != nil || dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
			t.Errorf("challengerCanUse(%s) = (%+v, %v), want deny", forbidden, dec, err)
		}
	}
	for _, want := range []string{
		"search_worker_traces", "list_hypotheses", "traffic_search", "read_artifact_slice",
		"propose_hypothesis", "memory_note", "Glob", "Grep", "Read",
	} {
		if findToolByName(challengerTools, want) == nil {
			t.Errorf("buildChallengerTools missing %q", want)
		}
		dec, err := sched.challengerCanUse(context.Background(), want, json.RawMessage(`{}`))
		if err != nil || dec == nil || dec.Behavior != types.PermissionBehaviorAllow {
			t.Errorf("challengerCanUse(%s) = (%+v, %v), want allow", want, dec, err)
		}
	}

	// Verify fruitlessBranches increment, threshold spacing, verified reset, and findings reset.
	rt := &runningTask{taskID: task.ID}
	rt.initFindingsBaseline(0)
	for i := 1; i <= 5; i++ {
		rt.recordBranchOutcome(platform.HypothesisFalsified, 0)
		if rt.shouldRunChallenger() {
			t.Fatalf("shouldRunChallenger true after only %d fruitless branches", i)
		}
	}
	rt.recordBranchOutcome(platform.HypothesisStalled, 0) // 6th fruitless!
	if !rt.shouldRunChallenger() {
		t.Fatal("expected shouldRunChallenger true at 6 fruitless branches")
	}
	rt.markChallengerRan()
	if rt.shouldRunChallenger() {
		t.Fatal("shouldRunChallenger must be false immediately after markChallengerRan")
	}

	// Branches 7..11 (<6 since lastChallengerAtBranchCount) must NOT re-trigger Challenger.
	for i := 1; i <= 5; i++ {
		rt.recordBranchOutcome(platform.HypothesisFalsified, 0)
		if rt.shouldRunChallenger() {
			t.Fatalf("shouldRunChallenger fired after only %d branches since last Challenger pass", i)
		}
	}
	// Branch 12 (6 branches since last Challenger pass, fruitless >= 6) re-triggers!
	rt.recordBranchOutcome(platform.HypothesisFalsified, 0)
	if !rt.shouldRunChallenger() {
		t.Fatal("expected shouldRunChallenger true 6 fruitless branches after prior Challenger pass")
	}

	// Verified branch resets fruitlessBranches to 0.
	rt.recordBranchOutcome(platform.HypothesisVerified, 0)
	if got := rt.currentFruitlessBranches(); got != 0 || rt.shouldRunChallenger() {
		t.Fatalf("after verified branch fruitless=%d shouldRun=%v, want 0/false", got, rt.shouldRunChallenger())
	}

	// Increasing Stats.Findings also resets fruitlessBranches to 0.
	for i := 0; i < 5; i++ {
		rt.recordBranchOutcome(platform.HypothesisFalsified, 0)
	}
	rt.observeTaskFindings(1)
	if got := rt.currentFruitlessBranches(); got != 0 {
		t.Fatalf("expected Stats.Findings increase to reset fruitlessBranches to 0, got %d", got)
	}
}

func TestSchedulerAutomaticallyRunsChallengerAfterSixFruitlessBranchesAndDispatchesCounterHypothesis(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(15*time.Second))
	defer cancel()
	store, svc, task, sched := newFGSTestScheduler(t)
	seedTrustedEvidenceForTask(t, ctx, svc, task.ID, "Operator-verified baseline FGS proof")

	// Seed 6 initial hypotheses that will all finish falsified (over-generalizing a 403 on /admin).
	for i := 1; i <= 6; i++ {
		if _, err := store.CreateHypothesis(ctx, platform.Hypothesis{
			TaskID:      task.ID,
			Domain:      "web",
			TargetValue: fmt.Sprintf("http://127.0.0.1/api/v1/item_%d", i),
			Title:       fmt.Sprintf("Initial fruitless probe %d", i),
			Priority:    50,
			RiskLevel:   platform.RiskL1LowActive,
		}); err != nil {
			t.Fatalf("seed hypothesis %d: %v", i, err)
		}
	}

	var challengerRuns atomic.Int32
	var challengerPromptChecked atomic.Bool
	var mu sync.Mutex
	steps := map[string]int{}

	setSchedulerModel(sched, &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		sys := fmt.Sprint(req.System)
		lastRaw, _ := json.Marshal(req.Messages[len(req.Messages)-1])
		lastStr := string(lastRaw)

		if strings.Contains(sys, "Read-Only Blindspot Challenger") {
			// Verify Challenger receives all 3 causal audit dimensions in its prompt!
			allMsgs, _ := json.Marshal(req.Messages)
			combined := sys + "\n" + string(allMsgs)
			if strings.Contains(combined, "search_worker_traces") &&
				strings.Contains(combined, "unverified") &&
				strings.Contains(combined, "contradictions") &&
				strings.Contains(combined, "over-generalized") {
				challengerPromptChecked.Store(true)
			}
			mu.Lock()
			steps["challenger"]++
			cStep := steps["challenger"]
			mu.Unlock()
			switch cStep {
			case 1:
				challengerRuns.Add(1)
				return &api.MessageResponse{
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type:  "tool_use",
						ID:    "tu_chal_traces",
						Name:  "search_worker_traces",
						Input: json.RawMessage(`{"worker_kind":"scheduler_worker"}`),
					}},
				}, nil
			case 2:
				in, _ := json.Marshal(map[string]any{
					"domain":       "web",
					"target_value": "http://127.0.0.1/api/v2/export",
					"title":        "Counter-hypothesis: single-variable Content-Type ablation on /api/v2/export",
					"rationale":    "Prior branches mistook reverse-proxy 403 for transport unreachability and ruled out JSON routes",
					"priority":     95,
					"risk_level":   platform.RiskL1LowActive,
				})
				return &api.MessageResponse{
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type:  "tool_use",
						ID:    "tu_chal_propose",
						Name:  "propose_hypothesis",
						Input: in,
					}},
				}, nil
			default:
				return &api.MessageResponse{
					StopReason: "end_turn",
					Content:    []api.ContentBlock{{Type: "text", Text: "Queued orthogonal counter-hypothesis."}},
				}, nil
			}
		}

		if strings.Contains(sys, "Autonomous Engagement Planner") {
			if strings.Contains(lastStr, "Task marked done") {
				return &api.MessageResponse{
					StopReason: "end_turn",
					Content:    []api.ContentBlock{{Type: "text", Text: "Assessment complete."}},
				}, nil
			}
			in, _ := json.Marshal(map[string]any{"summary": "Counter-hypothesis verified target surface"})
			return &api.MessageResponse{
				StopReason: "tool_use",
				Content: []api.ContentBlock{{
					Type: "tool_use", ID: "tu_plan_done", Name: "goal_met", Input: in,
				}},
			}, nil
		}

		// Scoped Domain Worker:
		// Extract assigned hypothesis ID from system prompt.
		var hypID string
		for _, line := range strings.Split(sys, "\n") {
			if idx := strings.Index(line, "Assigned Hypothesis ID: "); idx >= 0 {
				rest := line[idx+len("Assigned Hypothesis ID: "):]
				hypID, _, _ = strings.Cut(rest, " ")
				break
			}
		}
		if strings.Contains(lastStr, "Hypothesis "+hypID+" ->") {
			return &api.MessageResponse{
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "Branch closed."}},
			}, nil
		}
		isCounter := strings.Contains(sys, "Counter-hypothesis:")
		status := "falsified"
		conclusion := "HTTP 403 treated as unreachable"
		if isCounter {
			status = "verified"
			conclusion = "Orthogonal Content-Type ablation bypassed filter"
		}
		in, _ := json.Marshal(map[string]any{
			"hypothesis_id": hypID,
			"status":        status,
			"conclusion":    conclusion,
		})
		return &api.MessageResponse{
			StopReason: "tool_use",
			Content: []api.ContentBlock{{
				Type:  "tool_use",
				ID:    "tu_worker_" + hypID,
				Name:  "update_hypothesis",
				Input: in,
			}},
		}, nil
	}})

	doneCh := make(chan struct{}, 1)
	var sawChallengerEvent atomic.Bool
	sched.Subscribe(func(ev Event) {
		if ev.Kind == EventChallengerPass {
			sawChallengerEvent.Store(true)
		}
		if ev.Kind == EventTaskCompleted {
			select {
			case doneCh <- struct{}{}:
			default:
			}
		}
	})

	if err := sched.StartTask(ctx, task.ID); err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	select {
	case <-doneCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for autonomous task completion")
	}

	if challengerRuns.Load() != 1 {
		t.Fatalf("challengerRuns = %d, want 1", challengerRuns.Load())
	}
	if !sawChallengerEvent.Load() {
		t.Fatal("expected EventChallengerPass to be emitted")
	}
	if !challengerPromptChecked.Load() {
		t.Fatal("Challenger prompt did not include all required FGS causal audit dimensions")
	}

	verified, err := store.ListHypotheses(ctx, task.ID, platform.HypothesisVerified, 20)
	if err != nil {
		t.Fatalf("ListHypotheses verified: %v", err)
	}
	if len(verified) != 1 || !strings.Contains(verified[0].Title, "Counter-hypothesis") {
		t.Fatalf("expected Challenger counter-hypothesis to run and verify, got: %+v", verified)
	}
}

func TestEpistemicVerificationGuidelinesPresentInPrompts(t *testing.T) {
	base := prompt.Build(prompt.Options{Cwd: "/tmp", Style: prompt.StyleGuarded})
	worker := prompt.WorkerRoleSection("hyp_1", "web", "L1", "Check gateway", "http://127.0.0.1/", "", "", "", 6)
	planner := prompt.PlannerRoleSection(nil)
	challenger := prompt.ChallengerRoleSection(6)

	for label, text := range map[string]string{
		"base":   base,
		"worker": worker,
	} {
		for _, needle := range []string{"4xx/5xx", "script-backed computation", "single-variable ablation"} {
			if !strings.Contains(text, needle) {
				t.Errorf("%s prompt missing epistemic guideline %q", label, needle)
			}
		}
	}
	if !strings.Contains(planner, "search_worker_traces") || !strings.Contains(planner, "[observation-only: unverified before turn limit]") {
		t.Errorf("planner role section missing trace/observation-only discipline:\n%s", planner)
	}
	if !strings.Contains(challenger, "4xx/5xx") || !strings.Contains(challenger, "single-variable ablation") || !strings.Contains(challenger, "propose_hypothesis") {
		t.Errorf("challenger role section missing required audit rules:\n%s", challenger)
	}
	_ = errors.New // keep standard imports clean if extended
}
