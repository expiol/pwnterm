package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/query"
)

type fakeCaller struct {
	mu sync.Mutex
	fn func(req api.MessageRequest) (*api.MessageResponse, error)
}

// seedTrustedEvidenceForTask pre-seeds operator-verified evidence so a
// zero-criteria task's planner goal_met satisfies the goal gate.
func seedTrustedEvidenceForTask(t *testing.T, ctx context.Context, svc *platform.Service, taskID, title string) string {
	t.Helper()
	evidence, err := svc.Store().AddEvidence(ctx, platform.Evidence{
		TaskID:     taskID,
		Kind:       platform.EvidenceHTTP,
		Title:      title,
		Content:    "HTTP/1.1 200 OK\noperator-verified baseline proof for zero-criteria completion",
		SourceTool: "operator_review",
		Trust:      platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("seed AddEvidence: %v", err)
	}
	if _, err := svc.RecordTrustedEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     taskID,
		EvidenceID: evidence.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "operator_cli",
		Result:     "verified",
		Details:    "operator pre-seeded trusted evidence for zero-criteria goal",
	}); err != nil {
		t.Fatalf("seed RecordTrustedEvidenceVerification: %v", err)
	}
	return evidence.ID
}

func (f *fakeCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fn(req)
}

func (f *fakeCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func TestSchedulerNonBlockingApprovalAndResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()

	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("verified:" + r.URL.Path))
	}))
	defer srv.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Autonomous DAG Test",
		Goal:  "Verify public API and high-risk webhook",
		Scope: []string{"127.0.0.1"},
		Budget: &platform.TaskBudget{
			MaxTotalTurns:      40,
			MaxBranchTurns:     6,
			MaxStagnantTurns:   3,
			MaxParallelWorkers: 2,
		},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	seedTrustedEvidenceForTask(t, ctx, svc, task.ID, "Operator-verified baseline API proof")

	// Pre-seed two branches:
	// 1. L3 high-risk branch that calls http_request -> must freeze into WAITING_APPROVAL without blocking L1!
	// 2. L1 low-risk branch that verifies immediately.
	hRisky, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: srv.URL + "/webhook",
		Title:       "Trigger L3 outbound webhook verification",
		Priority:    90,
		RiskLevel:   platform.RiskL3HighImpact,
	})
	if err != nil {
		t.Fatalf("create hRisky: %v", err)
	}
	hSafe, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: srv.URL + "/health",
		Title:       "Check L1 health endpoint",
		Priority:    50,
		RiskLevel:   platform.RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create hSafe: %v", err)
	}

	stepByHyp := map[string]int{}
	caller := &fakeCaller{
		fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
			sys := fmt.Sprint(req.System)
			lastRaw, _ := json.Marshal(req.Messages[len(req.Messages)-1])
			if strings.Contains(sys, "Autonomous Engagement Planner") {
				if strings.Contains(string(lastRaw), "Task marked done") {
					return &api.MessageResponse{
						StopReason: "end_turn",
						Content:    []api.ContentBlock{{Type: "text", Text: "Engagement complete."}},
					}, nil
				}
				// Planner marks goal_met once all branches are verified
				in, _ := json.Marshal(map[string]any{"summary": "all branches verified"})
				return &api.MessageResponse{
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type:  "tool_use",
						ID:    "tu_goal",
						Name:  "goal_met",
						Input: in,
					}},
				}, nil
			}
			hypID := hSafe.ID
			targetPath := "/health"
			if strings.Contains(sys, "Assigned Hypothesis ID: "+hRisky.ID) {
				hypID = hRisky.ID
				targetPath = "/webhook"
			}
			stepByHyp[hypID]++
			step := stepByHyp[hypID]
			// If last message has tool_result with verified:, close hypothesis as verified!
			if strings.Contains(string(lastRaw), "HTTP 200") {
				in, _ := json.Marshal(map[string]any{
					"hypothesis_id": hypID,
					"status":        "verified",
					"conclusion":    "confirmed 200 response on " + targetPath,
				})
				return &api.MessageResponse{
					StopReason: "tool_use",
					Content: []api.ContentBlock{{
						Type:  "tool_use",
						ID:    "tu_upd_" + hypID,
						Name:  "update_hypothesis",
						Input: in,
					}},
				}, nil
			}
			if strings.Contains(string(lastRaw), "Hypothesis "+hypID+" -> verified") {
				return &api.MessageResponse{
					StopReason: "end_turn",
					Content:    []api.ContentBlock{{Type: "text", Text: "Branch verified."}},
				}, nil
			}
			in, _ := json.Marshal(map[string]any{"url": srv.URL + targetPath})
			return &api.MessageResponse{
				StopReason: "tool_use",
				Content: []api.ContentBlock{{
					Type:  "tool_use",
					ID:    "tu_http_" + hypID + "_" + string(rune('0'+step)),
					Name:  "http_request",
					Input: in,
				}},
			}, nil
		},
	}

	sched := New(Config{
		Cwd:            t.TempDir(),
		Platform:       svc,
		PluginRegistry: plugin.NewRegistry(""),
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{
				ProfileName: "test",
				Provider:    "openai",
				Model:       "test-model",
				Caller:      caller,
			}}
		},
	})

	approvalCh := make(chan platform.Approval, 2)
	doneCh := make(chan struct{}, 1)
	sched.Subscribe(func(ev Event) {
		if ev.Kind == EventApprovalRequested && ev.Approval != nil {
			approvalCh <- *ev.Approval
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

	// Wait for L3 branch to freeze on approval
	var pendingApp platform.Approval
	select {
	case pendingApp = <-approvalCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for L3 branch approval request")
	}

	// Confirm that while hRisky is WAITING_APPROVAL, hSafe still ran to VERIFIED without blocking!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		gotSafe, _ := store.GetHypothesis(ctx, hSafe.ID)
		if gotSafe.Status == platform.HypothesisVerified {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	gotSafe, _ := store.GetHypothesis(ctx, hSafe.ID)
	gotRisky, _ := store.GetHypothesis(ctx, hRisky.ID)
	if gotSafe.Status != platform.HypothesisVerified {
		t.Fatalf("expected safe L1 branch verified while L3 frozen, got %s", gotSafe.Status)
	}
	if gotRisky.Status != platform.HypothesisWaitingApproval {
		t.Fatalf("expected L3 branch waiting_approval, got %s", gotRisky.Status)
	}

	// Now approve the frozen L3 branch remotely -> should wake up and verify!
	if _, _, err := sched.ResolveApproval(ctx, pendingApp.ID, platform.ApprovalApproved, "telegram:@op", "go ahead"); err != nil {
		t.Fatalf("ResolveApproval: %v", err)
	}

	select {
	case <-doneCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for task completion after approval")
	}

	finalRisky, _ := store.GetHypothesis(ctx, hRisky.ID)
	if finalRisky.Status != platform.HypothesisVerified {
		t.Fatalf("expected resumed L3 branch verified, got %s (%s)", finalRisky.Status, finalRisky.Conclusion)
	}
}

func TestSchedulerRoleTieredModelRoutingAndWorkerConcludeSalvage(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()

	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Role Routing & Conclude Salvage",
		Goal:  "Check role models and worker turn-limit synthesis",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	hyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: "http://127.0.0.1/api",
		Title:       "Exhaust 2 turns then salvage synthesis",
		Status:      platform.HypothesisRunning,
		MaxTurns:    2,
	})
	if err != nil {
		t.Fatalf("create hypothesis: %v", err)
	}

	var mu sync.Mutex
	seenModelsByRole := map[string]string{}
	workerCalls := 0
	var workerConcludeToolsNil bool

	mkCaller := func(tag string) *fakeCaller {
		return &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
			mu.Lock()
			seenModelsByRole[tag] = req.Model
			if tag == "worker" {
				workerCalls++
				callNum := workerCalls
				if callNum == 3 {
					workerConcludeToolsNil = (req.Tools == nil)
				}
				mu.Unlock()
				if callNum <= 2 {
					return &api.MessageResponse{
						Model:      req.Model,
						StopReason: "tool_use",
						Content: []api.ContentBlock{{
							Type:  "tool_use",
							ID:    fmt.Sprintf("tu_w_%d", callNum),
							Name:  "list_assets",
							Input: json.RawMessage(`{}`),
						}},
					}, nil
				}
				return &api.MessageResponse{
					Model:      req.Model,
					StopReason: "end_turn",
					Content: []api.ContentBlock{{
						Type: "text",
						Text: "Salvaged branch notes: probed /api and ruled out open listing",
					}},
				}, nil
			}
			mu.Unlock()
			return &api.MessageResponse{
				Model:      req.Model,
				StopReason: "end_turn",
				Content:    []api.ContentBlock{{Type: "text", Text: "pass complete"}},
			}, nil
		}}
	}

	plannerCaller := mkCaller("planner")
	challengerCaller := mkCaller("challenger")
	fallbackWorkerCaller := mkCaller("worker")

	var requestedRoles []string
	sched := New(Config{
		Cwd:            t.TempDir(),
		Platform:       svc,
		PluginRegistry: plugin.NewRegistry(""),
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{
				ProfileName: "default-worker",
				Provider:    "openai",
				Model:       "worker-fallback-model",
				Caller:      fallbackWorkerCaller,
			}}
		},
		ModelTargetsForRole: func(role string) []query.ModelTarget {
			mu.Lock()
			requestedRoles = append(requestedRoles, role)
			mu.Unlock()
			switch role {
			case RolePlanner:
				return []query.ModelTarget{{ProfileName: "p", Provider: "anthropic", Model: "planner-opus-model", Caller: plannerCaller}}
			case RoleChallenger:
				return []query.ModelTarget{{ProfileName: "c", Provider: "anthropic", Model: "challenger-model", Caller: challengerCaller}}
			default:
				// Return nil for "worker" to verify fallback to Config.ModelTargets()!
				return nil
			}
		},
	})

	rt := &runningTask{taskID: task.ID, wakeCh: make(chan struct{}, 1), done: make(chan struct{})}
	if err := sched.runPlannerPass(ctx, rt, task, nil); err != nil {
		t.Fatalf("runPlannerPass: %v", err)
	}
	if err := sched.runChallengerPass(ctx, rt, task); err != nil {
		t.Fatalf("runChallengerPass: %v", err)
	}
	sched.runBranchWorker(ctx, rt, task, hyp, 0)

	mu.Lock()
	gotRoles := strings.Join(requestedRoles, ",")
	pModel := seenModelsByRole["planner"]
	cModel := seenModelsByRole["challenger"]
	wModel := seenModelsByRole["worker"]
	wCalls := workerCalls
	concludeToolless := workerConcludeToolsNil
	mu.Unlock()

	if gotRoles != "planner,challenger,worker" {
		t.Fatalf("requested roles = %q, want planner,challenger,worker", gotRoles)
	}
	if pModel != "planner-opus-model" || cModel != "challenger-model" || wModel != "worker-fallback-model" {
		t.Fatalf("models by role = planner:%q challenger:%q worker:%q", pModel, cModel, wModel)
	}
	if wCalls != 3 || !concludeToolless {
		t.Fatalf("workerCalls = %d concludeToolless = %v, want 3 calls with final Tools==nil", wCalls, concludeToolless)
	}
	updated, err := store.GetHypothesis(ctx, hyp.ID)
	if err != nil {
		t.Fatalf("GetHypothesis: %v", err)
	}
	if !strings.Contains(updated.Conclusion, "Salvaged branch notes: probed /api") ||
		!strings.HasPrefix(updated.Conclusion, ObservationOnlyConclusionPrefix) {
		t.Fatalf("worker conclusion did not retain salvaged synthesis with observation-only prefix: %q", updated.Conclusion)
	}
}

func TestSchedulerEditAndAllowEnforcesModifiedInputAndBlocksOriginalL3Retry(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()

	var hitMu sync.Mutex
	var hits []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitMu.Lock()
		hits = append(hits, r.Method+" "+r.URL.Path)
		hitMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Edit & Allow Worker Enforcement",
		Goal:  "Verify modifiedInput overrides resumed L3 call and blocks unedited retry",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	hyp, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: srv.URL + "/danger",
		Title:       "L3 destructive request",
		RiskLevel:   platform.RiskL3HighImpact,
		MaxTurns:    4,
	})
	if err != nil {
		t.Fatal(err)
	}

	turn := 0
	caller := &fakeCaller{
		fn: func(_ api.MessageRequest) (*api.MessageResponse, error) {
			turn++
			// Worker stubbornly keeps requesting DELETE /danger on every turn!
			in, _ := json.Marshal(map[string]any{
				"method": "DELETE",
				"url":    srv.URL + "/danger",
			})
			return &api.MessageResponse{
				StopReason: "tool_use",
				Content: []api.ContentBlock{{
					Type:  "tool_use",
					ID:    fmt.Sprintf("tu_del_%d", turn),
					Name:  "http_request",
					Input: in,
				}},
			}, nil
		},
	}

	sched := New(Config{
		Cwd:            t.TempDir(),
		Platform:       svc,
		PluginRegistry: plugin.NewRegistry(""),
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{ProfileName: "t", Provider: "openai", Model: "m", Caller: caller}}
		},
	})
	rt := &runningTask{taskID: task.ID, wakeCh: make(chan struct{}, 1), done: make(chan struct{})}

	// 1. First worker run freezes on DELETE /danger without hitting target server.
	claimed1, ok, _ := store.ClaimNextHypothesis(ctx, task.ID)
	if !ok {
		t.Fatal("failed to claim initial L3 hypothesis")
	}
	sched.runBranchWorker(ctx, rt, task, claimed1, 0)
	hitMu.Lock()
	if len(hits) != 0 {
		t.Fatalf("unapproved L3 call hit target server: %v", hits)
	}
	hitMu.Unlock()

	frozen1, _ := store.GetHypothesis(ctx, hyp.ID)
	if frozen1.Status != platform.HypothesisWaitingApproval || frozen1.ApprovalID == "" {
		t.Fatalf("expected waiting_approval, got %+v", frozen1)
	}

	// 2. Operator edits DELETE /danger -> GET /safe via Edit & Allow and approves!
	editedJSON := fmt.Sprintf(`{"method":"GET","url":%q}`, srv.URL+"/safe")
	if err := store.UpdatePendingApprovalInput(ctx, frozen1.ApprovalID, editedJSON); err != nil {
		t.Fatalf("UpdatePendingApprovalInput: %v", err)
	}
	if _, _, err := sched.ResolveApproval(ctx, frozen1.ApprovalID, platform.ApprovalApproved, "op", "downgraded to GET /safe"); err != nil {
		t.Fatalf("ResolveApproval: %v", err)
	}

	// 3. Resumed worker still emits DELETE /danger on turn 1 AND turn 2:
	//    - Turn 1 MUST execute GET /safe (via UpdatedInput)!
	//    - Turn 2 MUST re-freeze into waiting_approval (never executing DELETE /danger)!
	claimed2, ok, _ := store.ClaimNextHypothesis(ctx, task.ID)
	if !ok {
		t.Fatal("failed to claim resumed L3 hypothesis")
	}
	sched.runBranchWorker(ctx, rt, task, claimed2, 0)

	hitMu.Lock()
	gotHits := append([]string(nil), hits...)
	hitMu.Unlock()
	if len(gotHits) != 1 || gotHits[0] != "GET /safe" {
		t.Fatalf("server hits = %v, want exactly [\"GET /safe\"] (DELETE /danger must never execute)", gotHits)
	}
	frozen2, _ := store.GetHypothesis(ctx, hyp.ID)
	if frozen2.Status != platform.HypothesisWaitingApproval {
		t.Fatalf("expected second unedited DELETE /danger attempt to re-freeze into waiting_approval, got %s", frozen2.Status)
	}
}
