package tasks

import (
	"context"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/types"
)

func TestRegistryRegisterGetUpdateUnregister(t *testing.T) {
	reg := NewRegistry()
	task := CreateLocalAgentTask("a1234567", "do work", "explore", "explore task")

	if err := reg.Register(task); err != nil {
		t.Fatalf("Register err: %v", err)
	}
	if err := reg.Register(task); err == nil {
		t.Fatal("duplicate Register should error")
	}

	got := reg.Get("a1234567")
	if got == nil || got.GetBase().ID != "a1234567" {
		t.Fatalf("Get = %+v, want task a1234567", got)
	}

	if err := reg.Update("a1234567", func(ts TaskState) TaskState {
		ts.GetBase().Status = TaskStatusCompleted
		return ts
	}); err != nil {
		t.Fatalf("Update err: %v", err)
	}
	if reg.Get("a1234567").GetBase().Status != TaskStatusCompleted {
		t.Fatal("Update did not persist status")
	}

	if err := reg.Update("missing", func(ts TaskState) TaskState { return ts }); err == nil {
		t.Fatal("Update on missing task should error")
	}

	if len(reg.GetAll()) != 1 {
		t.Fatalf("GetAll len = %d, want 1", len(reg.GetAll()))
	}

	reg.Unregister("a1234567")
	if reg.Get("a1234567") != nil {
		t.Fatal("task should be gone after Unregister")
	}
}

func TestTaskNotificationToJSON(t *testing.T) {
	n := TaskNotification{TaskID: "a1", Status: "completed", Result: "ok"}
	s, err := n.ToJSON()
	if err != nil {
		t.Fatalf("ToJSON err: %v", err)
	}
	if s == "" {
		t.Fatal("ToJSON should produce output")
	}
}

func TestManagerKillTaskPreservesKilledStateAndNotification(t *testing.T) {
	manager := NewManager(types.NewAppStateStore())
	task, err := manager.SpawnLocalAgent(context.Background(), "work", "general", "kill test", true)
	if err != nil {
		t.Fatalf("SpawnLocalAgent err: %v", err)
	}
	// Discard the creation notification so the next event is terminal.
	<-manager.Notifications()

	started := make(chan struct{})
	handlerDone := make(chan struct{})
	if err := manager.StartExecution(context.Background(), task.ID, func(ctx context.Context, _ *LocalAgentTaskState) (any, error) {
		close(started)
		<-ctx.Done()
		close(handlerDone)
		return nil, ctx.Err()
	}); err != nil {
		t.Fatalf("StartExecution err: %v", err)
	}
	<-started

	if err := manager.KillTask(task.ID); err != nil {
		t.Fatalf("KillTask err: %v", err)
	}
	<-handlerDone

	select {
	case notification := <-manager.Notifications():
		if notification.Status != string(TaskStatusKilled) {
			t.Fatalf("notification status = %q, want %q", notification.Status, TaskStatusKilled)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for killed notification")
	}

	deadline := time.Now().Add(time.Second)
	for {
		got := manager.GetTask(task.ID)
		if got != nil && got.GetBase().Status == TaskStatusKilled {
			break
		}
		if time.Now().After(deadline) {
			if got == nil {
				t.Fatal("task disappeared while waiting for killed state")
			}
			t.Fatalf("task status = %v, want %v", got.GetBase().Status, TaskStatusKilled)
		}
		time.Sleep(time.Millisecond)
	}
}
