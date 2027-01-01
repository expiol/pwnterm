package orchestrator

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// p1SchedulerStore opens a platform store/service pair for scheduler P1 tests.
func p1SchedulerStore(t *testing.T) (*platform.Store, *platform.Service) {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, platform.NewService(store)
}

// waitForSchedulerEvent subscribes to the scheduler and returns a channel of
// task-paused-waiting events.
func waitForSchedulerEvent(sched *Scheduler) <-chan Event {
	ch := make(chan Event, 8)
	sched.Subscribe(func(ev Event) {
		if ev.Kind == EventTaskPausedWaiting {
			select {
			case ch <- ev:
			default:
			}
		}
	})
	return ch
}

// TestSchedulerRequeuesRunningAfterRestart: StartTask resets leftover "running"
// hypotheses to pending (no worker survives a restart), and the claim gate then
// refuses to dispatch them while their target host is pending operator
// approval. The task must stay running (waiting), never done.
func TestSchedulerRequeuesRunningAfterRestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()
	store, svc := p1SchedulerStore(t)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "restart recovery", Scope: []string{"*.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "api.example.test"}); err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	leftover, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Title: "leftover running with pending target",
		Status: platform.HypothesisRunning, TargetValue: "https://api.example.test/",
	})
	if err != nil {
		t.Fatalf("CreateHypothesis: %v", err)
	}

	sched := New(Config{Cwd: t.TempDir(), Platform: svc})
	waitCh := waitForSchedulerEvent(sched)
	if err := sched.StartTask(ctx, task.ID); err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	var ev Event
	select {
	case ev = <-waitCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for scheduler wait event")
	}
	if !strings.Contains(ev.Detail, "pending") || !strings.Contains(ev.Detail, "api.example.test") {
		t.Fatalf("wait event should report the pending target gate blocker: %+v", ev)
	}
	got, err := store.GetHypothesis(ctx, leftover.ID)
	if err != nil {
		t.Fatalf("GetHypothesis: %v", err)
	}
	if got.Status != platform.HypothesisPending {
		t.Fatalf("leftover running status after restart = %s, want pending (requeued, then not claimed)", got.Status)
	}
	if got.Attempts != 0 {
		t.Fatalf("blocked hypothesis attempts = %d, want 0 (never dispatched)", got.Attempts)
	}
	fresh, _ := store.GetTask(ctx, task.ID)
	if fresh.Status == platform.TaskDone {
		t.Fatalf("task marked done while a target was pending approval")
	}
	sched.StopTask(task.ID)
}

// TestSchedulerWaitsForModelOnlyDependency: a dependency with status=verified
// but only a model claim (no trusted evidence) keeps its dependent pending and
// unclaimed; the loop waits instead of dispatching, cascading or marking done.
func TestSchedulerWaitsForModelOnlyDependency(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(10*time.Second))
	defer cancel()
	store, svc := p1SchedulerStore(t)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "model-only dependency", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	prereq, err := store.CreateHypothesis(ctx, platform.Hypothesis{TaskID: task.ID, Title: "model claimed prerequisite"})
	if err != nil {
		t.Fatalf("CreateHypothesis prereq: %v", err)
	}
	prereq.Status = platform.HypothesisVerified
	prereq.Conclusion = "model says verified"
	if _, err := store.UpdateHypothesis(ctx, prereq); err != nil {
		t.Fatalf("UpdateHypothesis prereq: %v", err)
	}
	dependent, err := store.CreateHypothesis(ctx, platform.Hypothesis{TaskID: task.ID, Title: "depends on model claim", DependsOn: []string{prereq.ID}})
	if err != nil {
		t.Fatalf("CreateHypothesis dependent: %v", err)
	}

	sched := New(Config{Cwd: t.TempDir(), Platform: svc})
	waitCh := waitForSchedulerEvent(sched)
	if err := sched.StartTask(ctx, task.ID); err != nil {
		t.Fatalf("StartTask: %v", err)
	}
	var ev Event
	select {
	case ev = <-waitCh:
	case <-ctx.Done():
		t.Fatal("timed out waiting for scheduler wait event")
	}
	if !strings.Contains(ev.Detail, "no trusted evidence") {
		t.Fatalf("wait event detail = %q, want no-trusted-evidence blocker", ev.Detail)
	}
	got, err := store.GetHypothesis(ctx, dependent.ID)
	if err != nil {
		t.Fatalf("GetHypothesis dependent: %v", err)
	}
	if got.Status != platform.HypothesisPending || got.Attempts != 0 {
		t.Fatalf("dependent after model-only prereq = status=%s attempts=%d, want pending/0 (not dispatched)", got.Status, got.Attempts)
	}
	fresh, _ := store.GetTask(ctx, task.ID)
	if fresh.Status == platform.TaskDone {
		t.Fatalf("task marked done while dependency lacked trusted evidence")
	}
	sched.StopTask(task.ID)
}
