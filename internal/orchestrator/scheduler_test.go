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

func (f *fakeCaller) CreateMessage(_ context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fn(req)
}

func (f *fakeCaller) StreamChunks(context.Context, api.MessageRequest, func(api.StreamChunk) error) error {
	return nil
}

func TestSchedulerNonBlockingApprovalAndResume(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
