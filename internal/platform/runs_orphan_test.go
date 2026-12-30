package platform

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestReconcileOrphanRunsMarksOnlyUnleasedRunningRuns(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	orphan, err := store.CreateRun(ctx, Run{Status: RunStatusRunning, Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun orphan: %v", err)
	}
	leased, err := store.CreateRun(ctx, Run{Status: RunStatusRunning, Kind: RunKindMain})
	if err != nil {
		t.Fatalf("CreateRun leased: %v", err)
	}
	if _, err := store.AcquireLease(ctx, "run:"+leased.ID, "pid:12345:session:test", leased.ID, time.Hour, time.Now().UTC()); err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	n, err := store.ReconcileOrphanRuns(ctx, time.Now().UTC())
	if err != nil {
		t.Fatalf("ReconcileOrphanRuns: %v", err)
	}
	if n != 1 {
		t.Fatalf("reconciled = %d, want 1", n)
	}
	gotOrphan, _ := store.GetRun(ctx, orphan.ID)
	if gotOrphan.Status != RunStatusInterrupted || gotOrphan.ResultSubtype != "interrupted" {
		t.Fatalf("orphan run = %+v, want interrupted", gotOrphan)
	}
	gotLeased, _ := store.GetRun(ctx, leased.ID)
	if gotLeased.Status != RunStatusRunning {
		t.Fatalf("leased run = %+v, want still running", gotLeased)
	}
}
