package agentruns

import (
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

func TestRegistryEmitsUpdatesAndKeepsTerminalState(t *testing.T) {
	reg := New()
	var events []types.AgentRunStatus
	unsub := reg.Subscribe(func(run types.AgentRun) {
		events = append(events, run.Status)
	})
	defer unsub()

	reg.Upsert(types.AgentRun{ID: "arun_1", Title: "inspect", Status: types.AgentRunRunning})
	if _, ok := reg.Update("arun_1", func(run *types.AgentRun) {
		run.ToolUseCount = 2
		run.Status = types.AgentRunCompleted
	}); !ok {
		t.Fatal("Update should find the registered run")
	}
	got, ok := reg.Get("arun_1")
	if !ok || got.Status != types.AgentRunCompleted || got.ToolUseCount != 2 {
		t.Fatalf("run = %+v, ok=%v", got, ok)
	}
	if len(events) != 2 || events[1] != types.AgentRunCompleted {
		t.Fatalf("events = %v, want running then completed", events)
	}
}
