package platform

import (
	"context"
	"testing"
)

func TestTargetGateDefaultDenyUnregistered(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "target gate default deny", Scope: []string{"*.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	dec, err := store.CheckTargetGate(ctx, task.ID, "https://api.example.test/")
	if err != nil {
		t.Fatal(err)
	}
	if dec.Allowed || dec.State != TargetGateUnregistered {
		t.Fatalf("unregistered wildcard target = %+v, want blocked/unregistered", dec)
	}

	exact, err := store.CreateTask(ctx, CreateTaskInput{Goal: "target gate explicit host", Scope: []string{"https://api.example.test/v1"}})
	if err != nil {
		t.Fatal(err)
	}
	dec, err = store.CheckTargetGate(ctx, exact.ID, "https://api.example.test/v1/items")
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed || dec.State != TargetStateApproved || dec.Source != TargetSourceScopeInclude {
		t.Fatalf("explicitly enumerated target = %+v, want allowed/approved/scope_include", dec)
	}
}
