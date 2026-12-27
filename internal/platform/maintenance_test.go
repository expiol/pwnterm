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
	for _, version := range []int{4, 5, 6, 22} {
		var recorded int
		if err := db.QueryRow(`SELECT COUNT(*) FROM platform_migrations WHERE version = ?`, version).Scan(&recorded); err != nil {
			t.Fatal(err)
		}
		if recorded != 1 {
			t.Fatalf("migration v%d recorded count = %d, want 1", version, recorded)
		}
	}
	for _, col := range []string{"merged_into", "retest_count", "last_retested_at"} {
		if !columnExists(t, db, "findings", col) {
			t.Fatalf("migration repair did not add findings.%s", col)
		}
	}
	for _, table := range []string{"llm_profiles", "capture_rules", "finding_retests"} {
		if tableExists(t, db, table) {
			t.Fatalf("retired table %s should have been dropped by v22", table)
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
	taskEngDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	otherEngDir, err := store.EngagementDir(ctx, other.ID)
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
	mustExec(`INSERT INTO graph_nodes (id, task_id, kind, created_at, updated_at) VALUES ('gn1', ?, 'host', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO graph_edges (task_id, src, dst, rel, created_at) VALUES (?, 'a', 'b', 'r', ?)`, task.ID, now)
	mustExec(`INSERT INTO identities (id, task_id, role_name, created_at, updated_at) VALUES ('id1', ?, 'admin', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO hypotheses (id, task_id, title, created_at, updated_at) VALUES ('hy1', ?, 'hyp', ?, ?)`, task.ID, now, now)
	mustExec(`INSERT INTO runtimes (id, name, active_task_id, created_at) VALUES ('rt1', 'runtime', ?, ?)`, task.ID, now)

	if _, err := store.AddReport(ctx, Report{ID: "rp1", TaskID: task.ID, Title: "report", Content: "# report"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(ctx, Activity{TaskID: task.ID, Kind: "note", Title: "activity"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PushSteering(ctx, task.ID, "cli", "operator", "steer"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddTaskComment(ctx, TaskComment{ID: "cm1", TaskID: task.ID, Body: "comment"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SaveMemoryNote(ctx, MemoryNote{TaskID: task.ID, Kind: "fact", Text: "durable memory"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "delete.example.test"}); err != nil {
		t.Fatal(err)
	}
	finding, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "finding", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.AddRetest(ctx, finding.ID, "still_vulnerable", "reproduced", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(taskEngDir); err != nil {
		t.Fatalf("expected engagement directory %s to exist before delete: %v", taskEngDir, err)
	}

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

	sharedPayload := []byte("shared payload cas blob")
	pay1, err := store.SavePayload(ctx, task.ID, "exploit", sharedPayload, "p1")
	if err != nil {
		t.Fatal(err)
	}
	pay2, err := store.SavePayload(ctx, other.ID, "exploit", sharedPayload, "p2")
	if err != nil {
		t.Fatal(err)
	}
	payBlobPath, err := store.blobFilePath(pay1.BlobRef)
	if err != nil || pay1.BlobRef != pay2.BlobRef {
		t.Fatalf("expected shared payload blob ref: %v (%s vs %s)", err, pay1.BlobRef, pay2.BlobRef)
	}

	if err := store.DeleteTask(ctx, task.ID); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	for _, table := range []string{"assets", "findings", "evidence", "approvals", "traffic", "graph_nodes", "graph_edges", "identities", "hypotheses", "artifacts"} {
		if n := countRows(t, db, table, "task_id = ?", task.ID); n != 0 {
			t.Errorf("%s still has %d rows for deleted task", table, n)
		}
	}
	if n := countRows(t, db, "tasks", "id = ?", task.ID); n != 0 {
		t.Error("task row still exists")
	}
	if _, err := os.Stat(taskEngDir); !os.IsNotExist(err) {
		t.Fatalf("deleted task engagement directory %s still exists (err=%v)", taskEngDir, err)
	}
	if _, err := os.Stat(otherEngDir); err != nil {
		t.Fatalf("survivor engagement directory %s missing: %v", otherEngDir, err)
	}
	if rpts, err := store.ListReports(ctx, task.ID, 10); err != nil || len(rpts) != 0 {
		t.Fatalf("deleted task reports still listed: %+v (err=%v)", rpts, err)
	}
	if acts, err := store.ListActivity(ctx, task.ID, 0, 10); err != nil || len(acts) != 0 {
		t.Fatalf("deleted task activities still listed: %+v (err=%v)", acts, err)
	}
	if retests, err := store.ListRetests(ctx, finding.ID, 10); err != nil || len(retests) != 0 {
		t.Fatalf("deleted task retests still listed: %+v (err=%v)", retests, err)
	}
	if _, err := os.Stat(art1.BlobPath); err != nil {
		t.Fatalf("blob should remain while another task references it: %v", err)
	}
	if _, err := os.Stat(payBlobPath); err != nil {
		t.Fatalf("payload blob should remain while another engagement manifest references it: %v", err)
	}
	if parent := countRows(t, db, "tasks", "id = ? AND parent_id = ''", child.ID); parent != 1 {
		t.Error("child task parent_id was not cleared")
	}
	if n := countRows(t, db, "runtimes", "id = 'rt1' AND active_task_id = ''"); n != 1 {
		t.Error("runtime active_task_id was not cleared")
	}
	// Deleting the last referencing task must remove the shared artifact & payload blobs.
	if err := store.DeleteTask(ctx, other.ID); err != nil {
		t.Fatalf("delete survivor: %v", err)
	}
	if _, err := os.Stat(art2.BlobPath); !os.IsNotExist(err) {
		t.Fatalf("orphaned blob still exists after last task delete: %v", err)
	}
	if _, err := os.Stat(payBlobPath); !os.IsNotExist(err) {
		t.Fatalf("orphaned payload blob still exists after last task delete: %v", err)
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

func TestMigrationV22DrainsLegacyV21DatabaseAndDrops21Tables(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "platform.db")

	var preV22 []migration
	for _, m := range migrations {
		if m.version < 22 {
			preV22 = append(preV22, m)
		}
	}
	raw := rawPlatformDB(t, path)
	if err := applyMigrations(ctx, raw, preV22); err != nil {
		t.Fatalf("apply v1..v21: %v", err)
	}
	for _, tbl := range retiredTablesV22 {
		if !tableExists(t, raw, tbl) {
			t.Fatalf("expected legacy v21 table %s to exist before v22", tbl)
		}
	}

	now := ms(time.Now().UTC())
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("seed legacy v21 (%q): %v", q, err)
		}
	}
	mustExec(`INSERT INTO tasks (id, name, goal, created_at, updated_at) VALUES ('tsk_legacy1', 'Legacy Task', 'Audit legacy surface', ?, ?)`, now, now)
	mustExec(`INSERT INTO task_comments (id, task_id, author_type, author_name, kind, body, created_at, updated_at)
		VALUES ('cmt_leg1', 'tsk_legacy1', 'operator', 'alice', 'comment', 'Initial scope confirmed', ?, ?)`, now, now)
	mustExec(`INSERT INTO task_comments (id, task_id, author_type, author_name, kind, body, created_at, updated_at)
		VALUES ('cmt_leg2', 'tsk_legacy1', 'agent', 'pwnterm', 'milestone', 'Enumeration complete', ?, ?)`, now+1000, now+1000)
	mustExec(`INSERT INTO objectives (id, task_id, statement, authorization_ref, created_at, updated_at)
		VALUES ('obj_leg1', 'tsk_legacy1', 'Verify admin tenant isolation', 'AUTH-2026-01', ?, ?)`, now, now)
	mustExec(`INSERT INTO llm_profiles (id, name, provider, base_url, api_key, model, is_default, created_at, updated_at)
		VALUES ('llm_leg1', 'Legacy Claude', 'anthropic', 'https://api.anthropic.test', 'sk-test', 'claude-sonnet-4-6', 1, ?, ?)`, now, now)
	mustExec(`INSERT INTO runs (id, task_id, kind, status, created_at, updated_at)
		VALUES ('run_leg1', 'tsk_legacy1', 'main', 'completed', ?, ?)`, now, now)
	mustExec(`INSERT INTO run_events (run_id, seq, type, time, trust, surface_op, prev_event_hash, data)
		VALUES ('run_leg1', 1, 'run_started', ?, 'system', 'append', 'genesis', '{"legacy":true}')`, now)
	mustExec(`INSERT INTO sessions (id, task_id, backend, target_scope, name, command, status, last_seq, last_seen, created_at)
		VALUES ('ses_leg1', 'tsk_legacy1', 'pipe', 'local', 'shell', '/bin/sh', 'exited', 1, ?, ?)`, now, now)
	mustExec(`INSERT INTO session_chunks (session_id, seq, start_offset, end_offset, sha256, stripped_text, events_json, created_at)
		VALUES ('ses_leg1', 1, 0, 11, 'deadbeef', 'uid=0(root)', '[]', ?)`, now)
	mustExec(`INSERT INTO worker_traces (id, task_id, worker_kind, worker_ref, worker_label, tool_name, input_summary, output_summary, is_error, duration_ms, created_at)
		VALUES ('wtr_leg1', 'tsk_legacy1', 'subagent', 'sub-1', 'recon', 'http_probe', 'GET /admin', '200 OK', 0, 42, ?)`, now)
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw v21 db: %v", err)
	}

	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open(path) running v22 migration: %v", err)
	}
	defer store.Close()

	for _, tbl := range retiredTablesV22 {
		if tableExists(t, store.DB(), tbl) {
			t.Errorf("retired table %s still exists in sqlite_master after v22", tbl)
		}
	}

	migratedTask, err := store.GetTask(ctx, "tsk_legacy1")
	if err != nil {
		t.Fatalf("GetTask migrated: %v", err)
	}
	if migratedTask.IssueKey != "PWN-1" {
		t.Fatalf("migrated task IssueKey = %q, want PWN-1", migratedTask.IssueKey)
	}
	if migratedTask.Stats.Comments != 2 {
		t.Fatalf("migrated task Stats.Comments = %d, want 2", migratedTask.Stats.Comments)
	}

	comments, err := store.ListTaskComments(ctx, "tsk_legacy1", 10)
	if err != nil || len(comments) != 2 || comments[0].Body != "Initial scope confirmed" || comments[1].Body != "Enumeration complete" {
		t.Fatalf("ListTaskComments migrated = %+v (err=%v)", comments, err)
	}

	obj, err := store.GetObjective(ctx, "tsk_legacy1")
	if err != nil || obj.Statement != "Verify admin tenant isolation" || obj.AuthorizationRef != "AUTH-2026-01" {
		t.Fatalf("GetObjective migrated = %+v (err=%v)", obj, err)
	}

	profiles, err := store.ListLLMProfiles(ctx)
	if err != nil || len(profiles) != 1 || profiles[0].Name != "Legacy Claude" || !profiles[0].IsDefault {
		t.Fatalf("ListLLMProfiles migrated = %+v (err=%v)", profiles, err)
	}

	events, err := store.ListRunEvents(ctx, "run_leg1", 1, 10)
	if err != nil || len(events) != 1 || events[0].Seq != 1 || events[0].Type != "run_started" {
		t.Fatalf("ListRunEvents migrated = %+v (err=%v)", events, err)
	}

	chunks, err := store.ReadStoredSessionChunks(ctx, "ses_leg1", 0, 10)
	if err != nil || len(chunks) != 1 || chunks[0].StrippedText != "uid=0(root)" {
		t.Fatalf("ReadStoredSessionChunks migrated = %+v (err=%v)", chunks, err)
	}

	traces, err := store.ListWorkerTraces(ctx, "tsk_legacy1", 10)
	if err != nil || len(traces) != 1 || traces[0].ToolName != "http_probe" || traces[0].OutputSummary != "200 OK" {
		t.Fatalf("ListWorkerTraces migrated = %+v (err=%v)", traces, err)
	}
}
