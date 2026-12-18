package platform

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3/driver"
)

func rawPlatformDB(t *testing.T, path string) *sql.DB {
	t.Helper()
	db, err := driver.Open("file:" + filepath.ToSlash(path) + "?_txlock=immediate&_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatalf("raw open: %v", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS platform_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatalf("create migrations table: %v", err)
	}
	return db
}

func migrationByVersion(t *testing.T, version int) migration {
	t.Helper()
	for _, m := range migrations {
		if m.version == version {
			return m
		}
	}
	t.Fatalf("migration %d not found", version)
	return migration{}
}

func tableExists(t *testing.T, db *sql.DB, name string) bool {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?`, name).Scan(&count); err != nil {
		t.Fatalf("sqlite_master: %v", err)
	}
	return count > 0
}

func columnExists(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		t.Fatalf("table_info %s: %v", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatal(err)
		}
		if name == column {
			return true
		}
	}
	return false
}

// A database left at version 7 by the old declaration-order migrator must apply
// the skipped v4/v5/v6 migrations on next open instead of trusting MAX(version).
func TestMigrationsRepairLegacyOutOfOrderState(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "legacy.db")
	raw := rawPlatformDB(t, path)
	for _, version := range []int{1, 2, 3, 7} {
		if err := applyMigration(ctx, raw, migrationByVersion(t, version)); err != nil {
			t.Fatalf("seed migration %d: %v", version, err)
		}
	}
	if tableExists(t, raw, "llm_profiles") || tableExists(t, raw, "capture_rules") || tableExists(t, raw, "finding_retests") {
		t.Fatal("legacy fixture unexpectedly has v4/v5/v6 objects")
	}
	_ = raw.Close()

	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy DB: %v", err)
	}
	defer store.Close()
	db := store.DB()
	for _, table := range []string{"llm_profiles", "capture_rules", "finding_retests"} {
		if !tableExists(t, db, table) {
			t.Fatalf("migration repair did not create %s", table)
		}
	}
	for _, col := range []string{"merged_into", "retest_count", "last_retested_at"} {
		if !columnExists(t, db, "findings", col) {
			t.Fatalf("migration repair did not add findings.%s", col)
		}
	}
	var versions int
	if err := db.QueryRow(`SELECT COUNT(*) FROM platform_migrations`).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != len(migrations) {
		t.Fatalf("recorded migrations = %d, want %d", versions, len(migrations))
	}
}

// A migration whose column was already added (crash between ALTER and version
// insert in the old code) must self-heal instead of failing with duplicate column.
func TestMigrationsHealPartiallyAppliedAddColumn(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "partial.db")
	raw := rawPlatformDB(t, path)
	if err := applyMigration(ctx, raw, migrationByVersion(t, 1)); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	if _, err := raw.Exec(`ALTER TABLE approvals ADD COLUMN feedback TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatalf("simulate partial v2: %v", err)
	}
	_ = raw.Close()

	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open partial DB: %v", err)
	}
	defer store.Close()
	var v2 int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM platform_migrations WHERE version=2`).Scan(&v2); err != nil {
		t.Fatal(err)
	}
	if v2 != 1 {
		t.Fatalf("v2 not recorded after healing: %d", v2)
	}
	if !columnExists(t, store.DB(), "approvals", "feedback") {
		t.Fatal("approvals.feedback missing")
	}
}

func TestMigrationsAreAtomicPerVersion(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "atomic.db")
	raw := rawPlatformDB(t, path)
	defer raw.Close()
	bad := []migration{
		{version: 1, stmts: []string{`CREATE TABLE first_table (id INTEGER PRIMARY KEY)`}},
		{version: 2, stmts: []string{`CREATE TABLE second_table (id INTEGER PRIMARY KEY)`, `THIS IS NOT SQL`}},
	}
	if err := applyMigrations(ctx, raw, bad); err == nil {
		t.Fatal("applyMigrations unexpectedly succeeded with invalid SQL")
	}
	if !tableExists(t, raw, "first_table") {
		t.Fatal("v1 should have been committed")
	}
	if tableExists(t, raw, "second_table") {
		t.Fatal("v2 partial DDL was not rolled back")
	}
	var v2 int
	if err := raw.QueryRow(`SELECT COUNT(*) FROM platform_migrations WHERE version=2`).Scan(&v2); err != nil {
		t.Fatal(err)
	}
	if v2 != 0 {
		t.Fatalf("failed v2 recorded as applied: %d", v2)
	}
	// Fixing the migration should now apply cleanly.
	fixed := []migration{
		{version: 1, stmts: bad[0].stmts},
		{version: 2, stmts: []string{`CREATE TABLE second_table (id INTEGER PRIMARY KEY)`}},
	}
	if err := applyMigrations(ctx, raw, fixed); err != nil {
		t.Fatalf("apply fixed migrations: %v", err)
	}
	if !tableExists(t, raw, "second_table") {
		t.Fatal("v2 missing after retry")
	}
}

func TestPlatformFilePermissionsAndBackup(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(dir, "platform.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("db dir mode = %v (err %v), want 0700", info.Mode().Perm(), err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("db file mode = %v (err %v), want 0600", info.Mode().Perm(), err)
	}
	_, err = store.CreateTask(ctx, CreateTaskInput{Goal: "backup me"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if err := store.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}
	dest := filepath.Join(t.TempDir(), "backups", "snapshot.db")
	if err := store.Backup(ctx, dest); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if info, err := os.Stat(dest); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup file mode = %v (err %v), want 0600", info.Mode().Perm(), err)
	}
	if err := store.Backup(ctx, dest); err == nil {
		t.Fatal("Backup overwrote an existing destination")
	}
	restored, err := Open(dest)
	if err != nil {
		t.Fatalf("open restored backup: %v", err)
	}
	defer restored.Close()
	tasks, err := restored.ListTasks(ctx, TaskFilter{})
	if err != nil || len(tasks) != 1 || tasks[0].Goal != "backup me" {
		t.Fatalf("restored tasks = %+v (err=%v), want one task", tasks, err)
	}
}

func countRows(t *testing.T, db *sql.DB, table, where string, args ...any) int {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE `+where, args...).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func TestDeleteTaskCascadesDependentsBlobsAndRuntimeBinding(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "delete me"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.CreateTask(ctx, CreateTaskInput{Goal: "survivor"})
	if err != nil {
		t.Fatal(err)
	}
	child, err := store.CreateTask(ctx, CreateTaskInput{Goal: "child", ParentID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	now := ms(time.Now())
	db := store.DB()
	mustExec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.Exec(query, args...); err != nil {
			t.Fatalf("exec %q: %v", query, err)
		}
	}
	mustExec(`INSERT INTO evidence (id, task_id, kind, title, created_at) VALUES ('ev1', ?, 'note', 'evidence', ?)`, task.ID, now)
	mustExec(`INSERT INTO approvals (id, task_id, status, created_at) VALUES ('ap1', ?, 'pending', ?)`, task.ID, now)
	mustExec(`INSERT INTO traffic (id, task_id, method, url, status_code, created_at) VALUES ('tr1', ?, 'GET', 'http://x/', 200, ?)`, task.ID, now)
	mustExec(`INSERT INTO reports (id, task_id, title, created_at) VALUES ('rp1', ?, 'report', ?)`, task.ID, now)
	mustExec(`INSERT INTO activities (task_id, kind, title, created_at) VALUES (?, 'note', 'activity', ?)`, task.ID, now)
	mustExec(`INSERT INTO graph_nodes (id, task_id, kind, created_at, updated_at) VALUES ('gn1', ?, 'host', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO graph_edges (task_id, src, dst, rel, created_at) VALUES (?, 'a', 'b', 'r', ?)`, task.ID, now)
	mustExec(`INSERT INTO identities (id, task_id, role_name, created_at, updated_at) VALUES ('id1', ?, 'admin', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO hypotheses (id, task_id, title, created_at, updated_at) VALUES ('hy1', ?, 'hyp', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO steering_inbox (task_id, instruction, created_at) VALUES (?, 'steer', ?)`, task.ID, now)
	mustExec(`INSERT INTO task_comments (id, task_id, body, created_at, updated_at) VALUES ('cm1', ?, 'comment', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO runtimes (id, name, active_task_id, created_at) VALUES ('rt1', 'runtime', ?, ?)`, task.ID, now)
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "delete.example.test"}); err != nil {
		t.Fatal(err)
	}
	finding, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "finding", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	mustExec(`INSERT INTO finding_retests (id, finding_id, status, created_at) VALUES ('fr1', ?, 'passed', ?)`, finding.ID, now)
	sharedRaw := []byte("shared artifact blob content")
	art1, err := store.SaveArtifact(ctx, Artifact{TaskID: task.ID, ToolName: "Bash"}, sharedRaw)
	if err != nil {
		t.Fatal(err)
	}
	art2, err := store.SaveArtifact(ctx, Artifact{TaskID: other.ID, ToolName: "Bash"}, sharedRaw)
	if err != nil {
		t.Fatal(err)
	}
	if art1.BlobPath != art2.BlobPath {
		t.Fatalf("expected content-addressed blobs to be shared: %q vs %q", art1.BlobPath, art2.BlobPath)
	}

	if err := store.DeleteTask(ctx, task.ID); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	for _, table := range []string{"assets", "findings", "evidence", "approvals", "traffic", "reports", "activities", "graph_nodes", "graph_edges", "identities", "hypotheses", "artifacts", "steering_inbox", "task_comments"} {
		if n := countRows(t, db, table, "task_id = ?", task.ID); n != 0 {
			t.Errorf("%s still has %d rows for deleted task", table, n)
		}
	}
	if n := countRows(t, db, "finding_retests", "finding_id = ?", finding.ID); n != 0 {
		t.Errorf("finding_retests still has %d rows for deleted task finding", n)
	}
	if n := countRows(t, db, "tasks", "id = ?", task.ID); n != 0 {
		t.Error("task row still exists")
	}
	if _, err := os.Stat(art1.BlobPath); err != nil {
		t.Fatalf("blob should remain while another task references it: %v", err)
	}
	if parent := countRows(t, db, "tasks", "id = ? AND parent_id = ''", child.ID); parent != 1 {
		t.Error("child task parent_id was not cleared")
	}
	if n := countRows(t, db, "runtimes", "id = 'rt1' AND active_task_id = ''"); n != 1 {
		t.Error("runtime active_task_id was not cleared")
	}
	// Deleting the last referencing task must remove the shared blob.
	if err := store.DeleteTask(ctx, other.ID); err != nil {
		t.Fatalf("delete survivor: %v", err)
	}
	if _, err := os.Stat(art2.BlobPath); !os.IsNotExist(err) {
		t.Fatalf("orphaned blob still exists after last task delete: %v", err)
	}
	if err := store.DeleteTask(ctx, "PWN-does-not-exist"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown delete error = %v, want ErrNotFound", err)
	}
}

func TestPruneTerminalTasksRetention(t *testing.T) {
	ctx := context.Background()
	store, err := Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	old := time.Now().Add(-72 * time.Hour)
	makeTask := func(goal, status string, completedAt time.Time) string {
		t.Helper()
		task, err := store.CreateTask(ctx, CreateTaskInput{Goal: goal})
		if err != nil {
			t.Fatal(err)
		}
		if status != "" {
			if _, err := store.DB().Exec(`UPDATE tasks SET status=?, completed_at=?, updated_at=? WHERE id=?`,
				status, ms(completedAt), ms(completedAt), task.ID); err != nil {
				t.Fatal(err)
			}
		}
		return task.ID
	}
	doneID := makeTask("old done", "done", old)
	failedID := makeTask("old failed", "failed", old)
	stoppedID := makeTask("old stopped", "stopped", old)
	runningID := makeTask("old running", "running", old)
	recentID := makeTask("recent done", "done", time.Now())

	cutoff := time.Now().Add(-24 * time.Hour)
	dry, err := store.PruneTerminalTasks(ctx, cutoff, true)
	if err != nil {
		t.Fatalf("dry-run prune: %v", err)
	}
	if len(dry) != 3 {
		t.Fatalf("dry-run prune = %v, want 3 terminal tasks", dry)
	}
	for _, id := range dry {
		if id == runningID || id == recentID {
			t.Fatalf("dry-run included %s", id)
		}
	}
	if _, err := store.GetTask(ctx, doneID); err != nil {
		t.Fatal("dry-run deleted a task")
	}

	removed, err := store.PruneTerminalTasks(ctx, cutoff, false)
	if err != nil {
		t.Fatalf("prune: %v", err)
	}
	if len(removed) != 3 {
		t.Fatalf("prune removed %v, want 3", removed)
	}
	for _, id := range []string{doneID, failedID, stoppedID} {
		if _, err := store.GetTask(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("pruned task %s still exists (err=%v)", id, err)
		}
	}
	for _, id := range []string{runningID, recentID} {
		if _, err := store.GetTask(ctx, id); err != nil {
			t.Errorf("prune removed non-eligible task %s: %v", id, err)
		}
	}
}
