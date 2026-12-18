package platform

import (
	"context"
	"path/filepath"
	"testing"
)

func TestHubRuntimeTokenBindingIsPersistentAndUnique(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	bound, _, err := store.CreateHubRuntimeToken(ctx, "rt-a", "rt_a")
	if err != nil {
		t.Fatalf("create bound token: %v", err)
	}
	if bound.RuntimeID != "rt_a" {
		t.Fatalf("runtime id = %q, want rt_a", bound.RuntimeID)
	}
	if _, _, err := store.CreateHubRuntimeToken(ctx, "duplicate", "rt_a"); err == nil {
		t.Fatal("expected duplicate active runtime id to be rejected")
	}

	legacy, legacyPlain, err := store.CreateHubRuntimeToken(ctx, "legacy", "")
	if err != nil {
		t.Fatalf("create legacy token: %v", err)
	}
	if legacy.RuntimeID != "" {
		t.Fatalf("legacy token unexpectedly bound: %q", legacy.RuntimeID)
	}
	if err := store.BindHubRuntimeTokenRuntimeID(ctx, legacy.ID, "rt_b"); err != nil {
		t.Fatalf("bind legacy token: %v", err)
	}
	verified, ok := store.VerifyHubRuntimeToken(ctx, legacyPlain)
	if !ok || verified.RuntimeID != "rt_b" {
		t.Fatalf("verified token = %+v ok=%v, want bound rt_b", verified, ok)
	}
	if err := store.BindHubRuntimeTokenRuntimeID(ctx, legacy.ID, "rt_c"); err == nil {
		t.Fatal("expected token identity switch to be rejected")
	}

	other, _, err := store.CreateHubRuntimeToken(ctx, "other", "")
	if err != nil {
		t.Fatalf("create other token: %v", err)
	}
	if err := store.BindHubRuntimeTokenRuntimeID(ctx, other.ID, "rt_b"); err == nil {
		t.Fatal("expected second token for an active runtime id to be rejected")
	}

	// A revoked token frees its active runtime id for a replacement token.
	if err := store.RevokeHubRuntimeToken(ctx, legacy.ID); err != nil {
		t.Fatalf("revoke legacy token: %v", err)
	}
	if _, _, err := store.CreateHubRuntimeToken(ctx, "replacement", "rt_b"); err != nil {
		t.Fatalf("expected revoked runtime id to be reusable: %v", err)
	}
}

func TestImportTaskSyncBundleForRuntimeRequiresOwnership(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	owned, err := store.CreateTask(ctx, CreateTaskInput{Name: "owned", Goal: "g", AssigneeRuntime: "rt_a"})
	if err != nil {
		t.Fatalf("create owned task: %v", err)
	}
	unowned, err := store.CreateTask(ctx, CreateTaskInput{Name: "unowned", Goal: "g"})
	if err != nil {
		t.Fatalf("create unowned task: %v", err)
	}
	other, err := store.CreateTask(ctx, CreateTaskInput{Name: "other", Goal: "g", AssigneeRuntime: "rt_b"})
	if err != nil {
		t.Fatalf("create other task: %v", err)
	}

	rename := func(tk Task, name string) Task {
		tk.Name = name
		return tk
	}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", TaskSyncBundle{Task: rename(owned, "owned-renamed")}); err != nil {
		t.Fatalf("owned task import failed: %v", err)
	}
	if got, _ := store.GetTask(ctx, owned.ID); got.Name != "owned-renamed" {
		t.Fatalf("owned task update lost: name=%q", got.Name)
	}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", TaskSyncBundle{Task: rename(unowned, "tampered")}); err == nil {
		t.Fatal("runtime A modified an unowned task")
	}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", TaskSyncBundle{Task: rename(other, "tampered")}); err == nil {
		t.Fatal("runtime A modified a task assigned to runtime B")
	}

	// New tasks from a runtime become owned by that runtime, which makes later
	// legitimate updates possible.
	newTask := Task{ID: "tsk_new_from_runtime", Name: "new", Goal: "g"}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", TaskSyncBundle{Task: newTask}); err != nil {
		t.Fatalf("new runtime task import failed: %v", err)
	}
	got, err := store.GetTask(ctx, "tsk_new_from_runtime")
	if err != nil {
		t.Fatalf("get new task: %v", err)
	}
	if got.AssigneeRuntime != "rt_a" {
		t.Fatalf("new task owner = %q, want rt_a", got.AssigneeRuntime)
	}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", TaskSyncBundle{Task: Task{ID: "tsk_claimed", Name: "claimed", Goal: "g", AssigneeRuntime: "rt_b"}}); err == nil {
		t.Fatal("runtime A created a task assigned to runtime B")
	}

	// A nested record belonging to another task must not be mutable through a
	// runtime bundle even when the outer task is owned by the runtime.
	foreign := Finding{ID: "fnd_foreign", TaskID: other.ID, Title: "foreign", Severity: SeverityLow, Confidence: 0.5, Status: FindingConfirmed}
	if _, err := store.CreateFinding(ctx, foreign); err != nil {
		t.Fatalf("create foreign finding: %v", err)
	}
	malicious := TaskSyncBundle{Task: rename(owned, "owned-again"), Findings: []Finding{foreign}}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", malicious); err == nil {
		t.Fatal("runtime A overwrote a finding belonging to runtime B")
	}
	if got, _ := store.GetFinding(ctx, foreign.ID); got.Title != "foreign" {
		t.Fatalf("foreign finding was mutated: %+v", got)
	}
}
