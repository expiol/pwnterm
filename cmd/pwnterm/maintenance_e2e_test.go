package main_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestBackupAndPruneCommands(t *testing.T) {
	home := t.TempDir()
	dbPath := filepath.Join(home, "platform.db")
	store, err := platform.Open(dbPath)
	if err != nil {
		t.Fatalf("open workspace db: %v", err)
	}
	ctx := context.Background()
	if _, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "active"}); err != nil {
		t.Fatal(err)
	}
	oldTask, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "old finished"})
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-96 * time.Hour).UnixMilli()
	if _, err := store.DB().Exec(`UPDATE tasks SET status='done', completed_at=?, updated_at=? WHERE id=?`, old, old, oldTask.ID); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	backupPath := filepath.Join(t.TempDir(), "snapshot.db")
	res := runCLI(t, home, nil, "backup", "--output", backupPath)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "integrity_check: ok") {
		t.Fatalf("backup exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("backup missing: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v, want 0600", info.Mode().Perm())
	}
	restored, err := platform.Open(backupPath)
	if err != nil {
		t.Fatalf("open backup: %v", err)
	}
	tasks, err := restored.ListTasks(ctx, platform.TaskFilter{})
	_ = restored.Close()
	if err != nil || len(tasks) != 2 {
		t.Fatalf("restored tasks = %d (err=%v), want 2", len(tasks), err)
	}

	// Default prune is a dry run; --yes deletes old terminal tasks only.
	res = runCLI(t, home, nil, "prune", "--older-than", "24h")
	if res.exitCode != 0 || !strings.Contains(res.stdout, oldTask.ID) || !strings.Contains(res.stdout, "Dry run") {
		t.Fatalf("dry-run prune exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	store, err = platform.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetTask(ctx, oldTask.ID); err != nil {
		t.Fatalf("dry run deleted task: %v", err)
	}
	_ = store.Close()

	res = runCLI(t, home, nil, "prune", "--older-than", "24h", "--yes")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Pruned 1") {
		t.Fatalf("prune --yes exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	store, err = platform.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if _, err := store.GetTask(ctx, oldTask.ID); err == nil {
		t.Fatal("old terminal task still exists after prune --yes")
	}
	if tasks, err := store.ListTasks(ctx, platform.TaskFilter{}); err != nil || len(tasks) != 1 {
		t.Fatalf("tasks after prune = %d (err=%v), want 1", len(tasks), err)
	}
}
