package platform

import (
	"context"
	"testing"
)

func TestListRunsFilteredByStatus(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "run filter test"})
	if err != nil {
		t.Fatal(err)
	}
	interrupted, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain})
	if err != nil {
		t.Fatal(err)
	}
	completed, err := store.CreateRun(ctx, Run{TaskID: task.ID, Kind: RunKindMain})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateRunStatus(ctx, interrupted.ID, RunStatusInterrupted, "interrupted", "interrupted", "", nil); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateRunStatus(ctx, completed.ID, RunStatusCompleted, "verified", "", "", nil); err != nil {
		t.Fatal(err)
	}

	runs, err := store.ListRunsFiltered(ctx, task.ID, RunStatusInterrupted, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || runs[0].ID != interrupted.ID {
		t.Fatalf("interrupted runs = %+v, want only %s", runs, interrupted.ID)
	}
	all, err := store.ListRunsFiltered(ctx, task.ID, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("unfiltered runs = %d, want 2", len(all))
	}
}

func TestIsValidRunStatus(t *testing.T) {
	for _, status := range RunStatuses() {
		if !IsValidRunStatus(status) {
			t.Fatalf("known status %q rejected", status)
		}
	}
	for _, status := range []string{"", "interrupt", "done"} {
		if IsValidRunStatus(status) {
			t.Fatalf("unknown status %q accepted", status)
		}
	}
}
