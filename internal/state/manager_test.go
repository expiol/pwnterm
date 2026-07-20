package state

import (
	"testing"
)

func newInitializedManager(t *testing.T) *StateManager {
	t.Helper()
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	t.Setenv("AUTOPENTEST_CACHE_HOME", "")
	sm := NewStateManager()
	if err := sm.Initialize(); err != nil {
		t.Fatalf("Initialize err: %v", err)
	}
	return sm
}

func TestStateManagerInitializeAssignsSessionID(t *testing.T) {
	sm := newInitializedManager(t)
	if sm.GetSessionID() == "" {
		t.Fatal("Initialize should assign a session ID")
	}
}

func TestStateManagerSettersAndGetters(t *testing.T) {
	sm := newInitializedManager(t)

	if err := sm.SetCurrentModel("claude-sonnet-4"); err != nil {
		t.Fatalf("SetCurrentModel err: %v", err)
	}
	if sm.GetCurrentModel() != "claude-sonnet-4" {
		t.Fatalf("GetCurrentModel = %q", sm.GetCurrentModel())
	}

	if err := sm.SetCwd("/tmp/work"); err != nil {
		t.Fatalf("SetCwd err: %v", err)
	}
	if sm.GetCwd() != "/tmp/work" {
		t.Fatalf("GetCwd = %q", sm.GetCwd())
	}

	if err := sm.SetFeature("beta", true); err != nil {
		t.Fatalf("SetFeature err: %v", err)
	}
	if !sm.GetFeature("beta") {
		t.Fatal("GetFeature(beta) = false, want true")
	}

	if err := sm.SetCustom("k", "v"); err != nil {
		t.Fatalf("SetCustom err: %v", err)
	}
	if v, ok := sm.GetCustom("k"); !ok || v != "v" {
		t.Fatalf("GetCustom(k) = (%v,%v), want (v,true)", v, ok)
	}
}

func TestStateManagerSnapshotRestore(t *testing.T) {
	sm := newInitializedManager(t)
	if err := sm.SetCurrentModel("model-a"); err != nil {
		t.Fatalf("SetCurrentModel err: %v", err)
	}
	snap, err := sm.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot err: %v", err)
	}

	if err := sm.SetCurrentModel("model-b"); err != nil {
		t.Fatalf("SetCurrentModel err: %v", err)
	}
	if err := sm.Restore(snap); err != nil {
		t.Fatalf("Restore err: %v", err)
	}
	if sm.GetCurrentModel() != "model-a" {
		t.Fatalf("after Restore GetCurrentModel = %q, want model-a", sm.GetCurrentModel())
	}
}

func TestStateManagerIncrementMessageCount(t *testing.T) {
	sm := newInitializedManager(t)
	before := sm.GetState().MessageCount
	if err := sm.IncrementMessageCount(); err != nil {
		t.Fatalf("IncrementMessageCount err: %v", err)
	}
	if sm.GetState().MessageCount != before+1 {
		t.Fatalf("MessageCount = %d, want %d", sm.GetState().MessageCount, before+1)
	}
}
