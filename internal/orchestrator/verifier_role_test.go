package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

func newVerifierTestFixture(t *testing.T) (*platform.Store, *platform.Service, platform.Task, platform.Finding, platform.Run) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "Verifier Role Slice",
		Goal:  "Independently verify candidate findings",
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
	finding, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:   task.ID,
		Title:    "Candidate BOLA on /api/orders",
		Severity: platform.SeverityHigh,
		Status:   platform.FindingCandidate,
		Target:   "http://127.0.0.1/api/orders",
	})
	if err != nil {
		t.Fatalf("create candidate finding: %v", err)
	}
	// Simulate the task's existing main run so the verifier's parent run tree
	// edge is exercised exactly as it is when a worker already produced a
	// candidate during a real assessment.
	mainRun, err := store.CreateRun(ctx, platform.Run{
		TaskID: task.ID,
		Kind:   platform.RunKindMain,
		Status: platform.RunStatusRunning,
	})
	if err != nil {
		t.Fatalf("create main run: %v", err)
	}
	return store, svc, task, finding, mainRun
}

func verifierTestTextResponse(req api.MessageRequest, text string) *api.MessageResponse {
	return &api.MessageResponse{
		Model:      req.Model,
		StopReason: "end_turn",
		Content:    []api.ContentBlock{{Type: "text", Text: text}},
	}
}

func waitForVerifierTaskDone(t *testing.T, sched *Scheduler, store *platform.Store, taskID string) {
	t.Helper()
	ctx := context.Background()
	deadline := time.Now().Add(scaledTestTimeout(8 * time.Second))
	for time.Now().Before(deadline) {
		tk, err := store.GetTask(ctx, taskID)
		if err == nil && tk.Status == platform.TaskDone && !sched.IsRunning(taskID) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	if sched.IsRunning(taskID) {
		sched.StopTask(taskID)
	}
	t.Fatalf("scheduler task %s did not finish within deadline", taskID)
}

func listVerifierRuns(t *testing.T, store *platform.Store, taskID string) []platform.Run {
	t.Helper()
	runs, err := store.ListRuns(context.Background(), taskID, 50)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	var out []platform.Run
	for _, run := range runs {
		if run.Kind == platform.RunKindVerifier {
			out = append(out, run)
		}
	}
	return out
}

// TestSchedulerVerifierPassDisabledByDefault proves the verifier pass is
// strictly opt-in: with no explicit switch, a candidate finding never triggers
// a verifier run and the candidate's verification state is untouched.
func TestSchedulerVerifierPassDisabledByDefault(t *testing.T) {
	t.Setenv(verifierPassEnv, "")
	store, svc, task, finding, _ := newVerifierTestFixture(t)
	ctx := context.Background()

	var verifierCalls atomic.Int32
	caller := &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		sys := fmt.Sprint(req.System)
		if strings.Contains(sys, "Independent Read-Only Verifier") {
			verifierCalls.Add(1)
		}
		return verifierTestTextResponse(req, "planner pass complete; no further hypotheses"), nil
	}}
	sched := New(Config{
		Cwd:      t.TempDir(),
		Platform: svc,
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{ProfileName: "test", Provider: "openai", Model: "deepseek-chat", Caller: caller}}
		},
	})

	if err := sched.StartTask(ctx, task.ID); err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	waitForVerifierTaskDone(t, sched, store, task.ID)

	if got := verifierCalls.Load(); got != 0 {
		t.Fatalf("verifier model calls = %d, want 0 when %s is unset", got, verifierPassEnv)
	}
	if runs := listVerifierRuns(t, store, task.ID); len(runs) != 0 {
		t.Fatalf("verifier runs = %d, want 0 by default", len(runs))
	}
	after, err := store.GetFinding(ctx, finding.ID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if after.Status != platform.FindingCandidate {
		t.Fatalf("finding status = %q, want candidate", after.Status)
	}
}

// TestSchedulerVerifierPassEnabledCreatesRunAndDoesNotPromoteCandidate proves
// that the explicit switch creates exactly one verifier run with the right
// kind/role/parent, exposes only the restricted verification toolset, and
// leaves the candidate finding's status and verification authority unchanged.
func TestSchedulerVerifierPassEnabledCreatesRunAndDoesNotPromoteCandidate(t *testing.T) {
	t.Setenv(verifierPassEnv, "1")
	store, svc, task, finding, mainRun := newVerifierTestFixture(t)
	ctx := context.Background()

	var (
		verifierCalls  atomic.Int32
		mu             sync.Mutex
		verifierTools  []string
		verifierSystem string
	)
	caller := &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		sys := fmt.Sprint(req.System)
		if strings.Contains(sys, "Independent Read-Only Verifier") {
			verifierCalls.Add(1)
			names := make([]string, 0, len(req.Tools))
			for _, tool := range req.Tools {
				names = append(names, tool.Name)
			}
			mu.Lock()
			verifierTools = names
			verifierSystem = sys
			mu.Unlock()
			return verifierTestTextResponse(req, "Verdict: inconclusive. Narrative is unverified; no deterministic oracle support was available."), nil
		}
		return verifierTestTextResponse(req, "planner pass complete; no further hypotheses"), nil
	}}
	sched := New(Config{
		Cwd:      t.TempDir(),
		Platform: svc,
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{ProfileName: "test", Provider: "openai", Model: "deepseek-chat", Caller: caller}}
		},
	})

	before, err := store.EvaluateFindingVerification(ctx, finding)
	if err != nil {
		t.Fatalf("EvaluateFindingVerification before: %v", err)
	}
	if err := sched.StartTask(ctx, task.ID); err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	waitForVerifierTaskDone(t, sched, store, task.ID)

	if got := verifierCalls.Load(); got != 1 {
		t.Fatalf("verifier model calls = %d, want 1", got)
	}
	runs := listVerifierRuns(t, store, task.ID)
	if len(runs) != 1 {
		t.Fatalf("verifier runs = %d, want 1", len(runs))
	}
	run := runs[0]
	if run.Status != platform.RunStatusCompleted {
		t.Fatalf("verifier run status = %q, want completed", run.Status)
	}
	if run.ParentRunID != mainRun.ID {
		t.Fatalf("verifier parent run = %q, want main run %q", run.ParentRunID, mainRun.ID)
	}
	if !strings.Contains(run.UsageJSON, `"agent_role":"verifier"`) {
		t.Fatalf("verifier usage JSON missing agent_role=verifier: %s", run.UsageJSON)
	}
	events, err := store.ListRunEvents(ctx, run.ID, 1, 100)
	if err != nil {
		t.Fatalf("ListRunEvents: %v", err)
	}
	sawStarted := false
	for _, ev := range events {
		if ev.Type == platform.RunEventStarted {
			sawStarted = true
			if !strings.Contains(ev.Data, `"agent_role":"verifier"`) || !strings.Contains(ev.Data, `"kind":"verifier"`) {
				t.Fatalf("verifier run_started event missing role/kind: %s", ev.Data)
			}
		}
	}
	if !sawStarted {
		t.Fatal("verifier run has no run_started audit event")
	}

	mu.Lock()
	toolsSeen := append([]string(nil), verifierTools...)
	systemPrompt := verifierSystem
	mu.Unlock()
	toolSet := make(map[string]bool, len(toolsSeen))
	for _, name := range toolsSeen {
		toolSet[name] = true
	}
	for _, want := range []string{"list_findings", "traffic_search", "run_oracle", "record_evidence"} {
		if !toolSet[want] {
			t.Errorf("verifier toolset missing %q (got %v)", want, toolsSeen)
		}
	}
	for _, forbidden := range []string{
		"Bash", "Write", "Edit", "Read", "Glob", "Grep",
		"report_finding", "update_hypothesis", "record_retest", "goal_met",
		"add_task_scope", "manage_criteria", "propose_hypothesis", "http_request", "session_open",
	} {
		if toolSet[forbidden] {
			t.Errorf("verifier toolset exposed forbidden tool %q", forbidden)
		}
	}
	if !strings.Contains(systemPrompt, "untrusted claim") || !strings.Contains(systemPrompt, "Only a deterministic oracle") {
		t.Fatalf("verifier system prompt missing independence/authority rules: %s", systemPrompt)
	}

	after, err := store.GetFinding(ctx, finding.ID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if after.Status != platform.FindingCandidate {
		t.Fatalf("verifier changed finding status to %q, want candidate", after.Status)
	}
	afterVerification, err := store.EvaluateFindingVerification(ctx, after)
	if err != nil {
		t.Fatalf("EvaluateFindingVerification after: %v", err)
	}
	if afterVerification.Level != before.Level || afterVerification.Verified != before.Verified {
		t.Fatalf("verifier changed finding verification from %+v to %+v", before, afterVerification)
	}
}

// TestSchedulerVerifierPassRunsOncePerTask proves the loop-side guard is
// one-shot per runningTask even if the task loop revisits the hook.
func TestSchedulerVerifierPassRunsOncePerTask(t *testing.T) {
	t.Setenv(verifierPassEnv, "1")
	store, svc, task, _, mainRun := newVerifierTestFixture(t)
	ctx := context.Background()

	var verifierCalls atomic.Int32
	caller := &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		if strings.Contains(fmt.Sprint(req.System), "Independent Read-Only Verifier") {
			verifierCalls.Add(1)
		}
		return verifierTestTextResponse(req, "Verdict: inconclusive."), nil
	}}
	sched := New(Config{
		Cwd:      t.TempDir(),
		Platform: svc,
		ModelTargets: func() []query.ModelTarget {
			return []query.ModelTarget{{ProfileName: "test", Provider: "openai", Model: "deepseek-chat", Caller: caller}}
		},
	})
	rt := &runningTask{taskID: task.ID, wakeCh: make(chan struct{}, 1), done: make(chan struct{})}
	rt.setRootRunID(mainRun.ID)

	for i := 0; i < 3; i++ {
		sched.maybeRunVerifierPass(ctx, rt, task)
	}
	if got := verifierCalls.Load(); got != 1 {
		t.Fatalf("verifier model calls after 3 loop hooks = %d, want 1", got)
	}
	runs := listVerifierRuns(t, store, task.ID)
	if len(runs) != 1 {
		t.Fatalf("verifier runs after 3 loop hooks = %d, want 1", len(runs))
	}
	if runs[0].ParentRunID != mainRun.ID {
		t.Fatalf("verifier parent run = %q, want %q", runs[0].ParentRunID, mainRun.ID)
	}
}

// TestVerifierCanUseDeniesMutatingAndShellTools proves the permission callback
// enforces the restricted toolset independently of tool registration.
func TestVerifierCanUseDeniesMutatingAndShellTools(t *testing.T) {
	store, svc, _, _, _ := newVerifierTestFixture(t)
	_ = store
	ctx := context.Background()
	sched := New(Config{Platform: svc})

	for _, allowed := range []string{"list_findings", "traffic_search", "run_oracle", "record_evidence", "read_artifact_slice"} {
		dec, err := sched.verifierCanUse(ctx, allowed, json.RawMessage(`{}`))
		if err != nil || dec == nil || dec.Behavior != "allow" {
			t.Fatalf("verifierCanUse(%q) = (%+v, %v), want allow", allowed, dec, err)
		}
	}
	for _, denied := range []string{"Bash", "Write", "Edit", "report_finding", "update_hypothesis", "record_retest", "goal_met", "add_task_scope", "manage_criteria"} {
		dec, err := sched.verifierCanUse(ctx, denied, json.RawMessage(`{}`))
		if err != nil || dec == nil || dec.Behavior != "deny" {
			t.Fatalf("verifierCanUse(%q) = (%+v, %v), want deny", denied, dec, err)
		}
	}
}
