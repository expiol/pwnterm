package tasks

import (
	"context"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/types"
)

func TestCleanupRemovesTerminalTasksFromRegistryAndStore(t *testing.T) {
	store := types.NewAppStateStore()
	m := NewManager(store)

	completedID := mustSpawnAgent(t, m, "old-completed")
	if err := m.StartExecutionWithNotification(context.Background(), completedID, func(ctx context.Context, task *LocalAgentTaskState) (any, error) {
		return "done", nil
	}); err != nil {
		t.Fatalf("start completed task: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		task := m.GetTask(completedID)
		if task != nil && task.GetBase().Status == TaskStatusCompleted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("task did not complete: %+v", m.GetTask(completedID))
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Keep a running task to make sure cleanup does not remove active work.
	runningID := mustSpawnAgent(t, m, "running")
	if err := m.StartExecutionWithNotification(context.Background(), runningID, func(ctx context.Context, task *LocalAgentTaskState) (any, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}); err != nil {
		t.Fatalf("start running task: %v", err)
	}

	// A negative retention makes every terminal task older than the cutoff.
	removed := m.Cleanup(-time.Second)
	if removed != 1 {
		t.Fatalf("Cleanup removed %d tasks, want 1", removed)
	}
	if m.GetTask(completedID) != nil {
		t.Fatalf("completed task %s still in registry after cleanup", completedID)
	}
	if m.GetTask(runningID) == nil {
		t.Fatalf("running task %s was removed by cleanup", runningID)
	}
	state := store.Get()
	if _, exists := state.Tasks[completedID]; exists {
		t.Fatalf("completed task %s still in app state after cleanup", completedID)
	}
	if _, exists := state.Tasks[runningID]; !exists {
		t.Fatalf("running task %s missing from app state after cleanup", runningID)
	}
	_ = m.KillTask(runningID)
}

func mustSpawnAgent(t *testing.T, m *Manager, desc string) string {
	t.Helper()
	task, err := m.SpawnLocalAgent(context.Background(), "prompt", "general-agent", desc, true)
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	return task.ID
}
