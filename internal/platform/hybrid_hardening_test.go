package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func unzipBytesToMap(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	out := make(map[string][]byte, len(zr.File))
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", zf.Name, err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", zf.Name, err)
		}
		out[zf.Name] = raw
	}
	return out
}

// TestHybridHardeningEvidenceIDZipSlipAndCrossTaskSync (F-01) ensures unsafe
// Evidence.ID values and cross-task runtime sync collisions are rejected at
// every entry point before writing to SQLite or ZIP bundles.
func TestHybridHardeningEvidenceIDZipSlipAndCrossTaskSync(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)

	taskA, err := store.CreateTask(ctx, CreateTaskInput{
		Goal: "Task A", Scope: []string{"a.acme.test"}, AssigneeRuntime: "rt_a",
	})
	if err != nil {
		t.Fatalf("CreateTask A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, CreateTaskInput{
		Goal: "Task B", Scope: []string{"b.acme.test"}, AssigneeRuntime: "rt_b",
	})
	if err != nil {
		t.Fatalf("CreateTask B: %v", err)
	}

	badIDs := []string{
		"../../.ssh/authorized_keys",
		"../escape",
		"evd/sub/1",
		`evd\sub\1`,
		".",
		"..",
		"evd..double",
	}
	for _, bad := range badIDs {
		if _, err := store.AddEvidence(ctx, Evidence{ID: bad, TaskID: taskA.ID, Title: "bad"}); err == nil {
			t.Fatalf("AddEvidence accepted unsafe id %q", bad)
		}
		if _, err := store.UpsertOracleEvidence(ctx, Evidence{ID: bad, TaskID: taskA.ID, Title: "bad"}); err == nil {
			t.Fatalf("UpsertOracleEvidence accepted unsafe id %q", bad)
		}
		if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_a", TaskSyncBundle{
			Task:     taskA,
			Evidence: []Evidence{{ID: bad, TaskID: taskA.ID, Title: "bad"}},
		}); err == nil {
			t.Fatalf("ImportTaskSyncBundleForRuntime accepted unsafe evidence id %q", bad)
		}
	}

	// Cross-task evidence ID collision must also be rejected in ImportTaskSyncBundleForRuntime.
	evA, err := store.AddEvidence(ctx, Evidence{TaskID: taskA.ID, Title: "Task A evidence"})
	if err != nil {
		t.Fatalf("AddEvidence A: %v", err)
	}
	if _, err := store.ImportTaskSyncBundleForRuntime(ctx, "rt_b", TaskSyncBundle{
		Task:     taskB,
		Evidence: []Evidence{{ID: evA.ID, TaskID: taskB.ID, Title: "Hijack attempt"}},
	}); err == nil || !strings.Contains(err.Error(), "not part of task") {
		t.Fatalf("expected cross-task evidence ID rejection, got %v", err)
	}
}

// TestHybridHardeningVerifyBundleDetectsForgedEvidenceAndTopologyAuthority (F-02)
// ensures VerifyBundle rejects tampered verified:true claims inside
// evidence/<id>.json or topology.json even after resealing manifest & sha256sums.
func TestHybridHardeningVerifyBundleDetectsForgedEvidenceAndTopologyAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	svc := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal: "Bundle authority check", Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	fnd, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Unverified candidate finding", Severity: SeverityHigh, Target: "api.acme.test",
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, FindingID: fnd.ID, Kind: EvidenceHTTP, Title: "Unverified HTTP trace", Content: "GET / HTTP/1.1",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}

	_, zipRaw, err := svc.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}

	// Case 1: Tamper evidence/<ev.ID>.json to claim verified:true and reseal hashes.
	files1 := unzipBytesToMap(t, zipRaw)
	evEntry := "evidence/" + ev.ID + ".json"
	var doc GraphEvidenceDocument
	if err := json.Unmarshal(files1[evEntry], &doc); err != nil {
		t.Fatalf("unmarshal %s: %v", evEntry, err)
	}
	doc.Verification.Truth.Verified = true
	doc.Verification.Truth.VerifiedBy = "operator"
	files1[evEntry] = mustIndentForTest(t, doc)
	resealBundleForTest(t, files1)
	writeZipFileAndVerifyInvalid(t, files1, "verification.truth")

	// Case 2: Tamper topology.json finding node & summary to claim verified:true and reseal hashes.
	files2 := unzipBytesToMap(t, zipRaw)
	var snap TopologySnapshot
	if err := json.Unmarshal(files2["topology.json"], &snap); err != nil {
		t.Fatalf("unmarshal topology.json: %v", err)
	}
	snap.Summary.VerifiedFindings = 1
	snap.Summary.CandidateFindings = 0
	for i := range snap.Nodes {
		if snap.Nodes[i].Kind == "finding" {
			snap.Nodes[i].Verified = true
			snap.Nodes[i].VerificationLevel = VerificationVerified
		}
	}
	files2["topology.json"] = mustIndentForTest(t, snap)
	resealBundleForTest(t, files2)
	writeZipFileAndVerifyInvalid(t, files2, "topology.json")
}

// TestHybridHardeningMigrationV22CastAndColonIDs (F-03) verifies that upgrading
// a legacy v21 database materializes .cast recordings from session_chunks + CAS
// blobs and succeeds cleanly on orphan colon-bearing task/run/session IDs.
func TestHybridHardeningMigrationV22CastAndColonIDs(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "platform.db")

	// Seed a raw v21 database before v22 runs.
	rawDB, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	for _, m := range migrations {
		if m.version >= 22 {
			continue
		}
		for _, stmt := range m.stmts {
			if _, err := rawDB.ExecContext(ctx, stmt); err != nil {
				t.Fatalf("apply v%d stmt: %v", m.version, err)
			}
		}
		if _, err := rawDB.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS platform_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
			t.Fatalf("create platform_migrations: %v", err)
		}
		if _, err := rawDB.ExecContext(ctx, `INSERT OR REPLACE INTO platform_migrations(version, applied_at) VALUES(?, 1700000000000)`, m.version); err != nil {
			t.Fatalf("record v%d: %v", m.version, err)
		}
	}

	// Write a CAS blob for a legacy session chunk via Store.PutBlob layout.
	rawTermBytes := []byte("\x1b[32mroot@pivot:~# id\x1b[0m\r\nuid=0(root)\r\n")
	blobRef, shaHex, err := (&Store{path: dbPath}).PutBlob(ctx, rawTermBytes)
	if err != nil {
		t.Fatalf("PutBlob: %v", err)
	}

	// Insert colon-bearing task/run/session + orphan colon-bearing task activity & run_events.
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO tasks (id, issue_number, issue_key, name, goal, status, created_at, updated_at)
		VALUES('tsk:colon:1', 1, 'PWN-1', 'Colon Task', 'Verify v22', 'running', 1700000001000, 1700000001000)`); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO activities (seq, task_id, session_id, kind, title, detail, payload_json, created_at)
		VALUES(42, 'tsk:orphan:deleted', '', 'info', 'Orphan activity', 'detail', '{}', 1700000001500)`); err != nil {
		t.Fatalf("insert orphan activity: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO runs (id, task_id, kind, status, created_at, updated_at)
		VALUES('run:colon:9', 'tsk:colon:1', 'root', 'running', 1700000002000, 1700000002000)`); err != nil {
		t.Fatalf("insert run: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO run_events (run_id, seq, type, time, trust, surface_op, prev_event_hash, data)
		VALUES('run:colon:9', 1, 'run_started', 1700000002100, 'system', 'append', 'GENESIS', '{"ok":true}')`); err != nil {
		t.Fatalf("insert run_event: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO sessions (id, task_id, backend, target_scope, name, command, rows, cols, status, last_seq, last_seen, created_at)
		VALUES('ses:colon:7', 'tsk:colon:1', 'pty', 'local', 'root-pty', '/bin/sh', 30, 100, 'running', 1, 1700000003000, 1700000003000)`); err != nil {
		t.Fatalf("insert session: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx, `INSERT INTO session_chunks (session_id, seq, start_offset, end_offset, raw_blob_ref, sha256, stripped_text, events_json, created_at)
		VALUES('ses:colon:7', 1, 0, ?, ?, ?, 'root@pivot:~# id\nuid=0(root)\n', '[]', 1700000003500)`,
		len(rawTermBytes), blobRef, shaHex); err != nil {
		t.Fatalf("insert session_chunk: %v", err)
	}
	_ = rawDB.Close()

	// Opening platform.db runs Migration v22.
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(v21->v22): %v", err)
	}
	defer store.Close()

	// 1. Migrated colon-bearing session must have its .cast file materialized with ANSI raw bytes!
	castPath, err := store.SessionCastFilePath(ctx, "ses:colon:7")
	if err != nil {
		t.Fatalf("SessionCastFilePath: %v", err)
	}
	castRaw, err := os.ReadFile(castPath)
	if err != nil {
		t.Fatalf("read migrated .cast: %v", err)
	}
	if !strings.Contains(string(castRaw), `"version":2`) || !strings.Contains(string(castRaw), "uid=0(root)") || !strings.Contains(string(castRaw), `\u001b[32m`) {
		t.Fatalf("migrated .cast missing expected ANSI content:\n%s", string(castRaw))
	}

	// 2. Migrated colon-bearing run events must NOT have been dropped!
	evs, err := store.ListRunEvents(ctx, "run:colon:9", 0, 10)
	if err != nil || len(evs) != 1 || evs[0].Type != "run_started" {
		t.Fatalf("ListRunEvents(run:colon:9) = (%+v, %v), want 1 event", evs, err)
	}

	// 3. Activity counter must continue past migrated seq=42!
	nextSeq, err := store.AppendActivity(ctx, Activity{TaskID: "tsk:colon:1", Kind: "test", Title: "post-migration"})
	if err != nil || nextSeq <= 42 {
		t.Fatalf("AppendActivity after v22 migration seq = %d (err=%v), want > 42", nextSeq, err)
	}
}

// TestHybridHardeningSessionListenerBindDeleteTombstoneCacheAndMultiProcSeq
// covers F-04 (unbound->bound session & listener adoption), F-05 (post-DeleteTask
// tombstone), F-06 (live ReadEvidenceDocument after late UpsertAsset & MergeFindings),
// F-07 (cross-process Activity.Seq monotonicity), and F-08 (Backup companion tree + redaction).
func TestHybridHardeningSessionListenerBindDeleteTombstoneCacheAndMultiProcSeq(t *testing.T) {
	ctx := context.Background()
	wsDir := t.TempDir()
	dbPath := filepath.Join(wsDir, "platform.db")

	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open store: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal: "Hardening checks", Scope: []string{"app.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// F-04: Unbound session + chunk -> bound to task.ID updates sessions.task_id & adopts .cast!
	if err := store.UpsertStoredSession(ctx, StoredSession{ID: "ses_adopt_1", Backend: "pty", Name: "unbound-sh"}); err != nil {
		t.Fatalf("UpsertStoredSession unbound: %v", err)
	}
	if _, err := store.AppendStoredSessionChunk(ctx, StoredSessionChunk{
		SessionID: "ses_adopt_1", RawText: "hello unbound\r\n", StrippedText: "hello unbound\n", SHA256: "abc",
	}); err != nil {
		t.Fatalf("AppendStoredSessionChunk unbound: %v", err)
	}
	if err := store.UpsertStoredSession(ctx, StoredSession{ID: "ses_adopt_1", TaskID: task.ID, Status: "running"}); err != nil {
		t.Fatalf("UpsertStoredSession bind: %v", err)
	}
	gotSes, err := store.GetStoredSession(ctx, "ses_adopt_1")
	if err != nil || gotSes.TaskID != task.ID {
		t.Fatalf("bound session TaskID = %q (err=%v), want %q", gotSes.TaskID, err, task.ID)
	}
	if _, err := store.AppendStoredSessionChunk(ctx, StoredSessionChunk{
		SessionID: "ses_adopt_1", RawText: "hello bound\r\n", StrippedText: "hello bound\n", SHA256: "def",
	}); err != nil {
		t.Fatalf("AppendStoredSessionChunk bound: %v", err)
	}
	castPath, err := store.SessionCastFilePath(ctx, "ses_adopt_1")
	if err != nil {
		t.Fatalf("SessionCastFilePath: %v", err)
	}
	castData, err := os.ReadFile(castPath)
	if err != nil || !strings.Contains(string(castData), "hello unbound") || !strings.Contains(string(castData), "hello bound") {
		t.Fatalf("adopted .cast missing pre/post bind frames:\n%s", string(castData))
	}

	// F-04: Unbound listener -> bound to task.ID leaves zero duplicate in global listeners.json.
	if err := store.UpsertStoredListener(ctx, StoredListener{ID: "lst_adopt_1", Protocol: "tcp", BindAddr: "127.0.0.1", Port: 4444}); err != nil {
		t.Fatalf("UpsertStoredListener unbound: %v", err)
	}
	if err := store.UpsertStoredListener(ctx, StoredListener{ID: "lst_adopt_1", TaskID: task.ID, Status: "closed"}); err != nil {
		t.Fatalf("UpsertStoredListener bind: %v", err)
	}
	allListeners, err := store.ListStoredListeners(ctx, "")
	if err != nil || len(allListeners) != 1 || allListeners[0].TaskID != task.ID || allListeners[0].Port != 4444 {
		t.Fatalf("ListStoredListeners after bind = %+v (err=%v), want 1 merged record", allListeners, err)
	}

	// F-06 & F-08: Evidence added BEFORE asset discovery & BEFORE MergeFindings refreshes live and redacts secrets.
	fPrimary, _ := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "Primary BOLA", Severity: SeverityCritical, Target: "app.acme.test"})
	fDup, _ := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "Dup BOLA", Severity: SeverityMedium, Target: "app.acme.test"})
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID:    task.ID,
		FindingID: fDup.ID,
		Kind:      EvidenceHTTP,
		Title:     "GET /admin?api_key=RAW_TITLE_SECRET_111",
		ReproCmd:  "curl -H 'Authorization: Bearer RAW_REPRO_SECRET_222' https://app.acme.test/admin",
		Host:      "app.acme.test",
		Path:      "/admin?token=RAW_PATH_SECRET_333",
		Content:   "HTTP/1.1 200 OK",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	asset, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "app.acme.test"})
	if err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	if _, _, err := store.MergeFindings(ctx, fPrimary.ID, []string{fDup.ID}); err != nil {
		t.Fatalf("MergeFindings: %v", err)
	}
	doc, err := store.ReadEvidenceDocument(ctx, ev.ID)
	if err != nil {
		t.Fatalf("ReadEvidenceDocument: %v", err)
	}
	if doc.FindingID != fPrimary.ID || doc.Graph.TargetAssetID != asset.ID {
		t.Fatalf("ReadEvidenceDocument stale: findingId=%q (want %q), targetAssetId=%q (want %q)",
			doc.FindingID, fPrimary.ID, doc.Graph.TargetAssetID, asset.ID)
	}
	rawDocJSON, _ := json.Marshal(doc)
	for _, secret := range []string{"RAW_TITLE_SECRET_111", "RAW_REPRO_SECRET_222", "RAW_PATH_SECRET_333"} {
		if strings.Contains(string(rawDocJSON), secret) {
			t.Fatalf("unredacted secret %q leaked in GraphEvidenceDocument:\n%s", secret, string(rawDocJSON))
		}
	}

	// F-07: Second Store handle on the same platform.db (simulating CLI + Daemon) allocates strictly monotonic Activity.Seq.
	store2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open second store handle: %v", err)
	}
	defer store2.Close()

	s1, err := store.AppendActivity(ctx, Activity{TaskID: task.ID, Kind: "a", Title: "from-proc-1"})
	if err != nil {
		t.Fatalf("store1 AppendActivity: %v", err)
	}
	s2, err := store2.AppendActivity(ctx, Activity{TaskID: task.ID, Kind: "b", Title: "from-proc-2"})
	if err != nil {
		t.Fatalf("store2 AppendActivity: %v", err)
	}
	s3, err := store.AppendActivity(ctx, Activity{TaskID: task.ID, Kind: "c", Title: "from-proc-1-again"})
	if err != nil {
		t.Fatalf("store1 AppendActivity 2: %v", err)
	}
	if !(s1 < s2 && s2 < s3) {
		t.Fatalf("expected strictly increasing cross-handle Activity.Seq, got s1=%d s2=%d s3=%d", s1, s2, s3)
	}

	// F-08: Store.Backup snapshots both platform.db and <dest>.workspace/engagements/PWN-1.
	backupDB := filepath.Join(t.TempDir(), "backup-platform.db")
	if err := store.Backup(ctx, backupDB); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupDB+".workspace", "engagements", task.IssueKey, "evidence", ev.ID+".json")); err != nil {
		t.Fatalf("Backup missing companion hybrid evidence file: %v", err)
	}

	// F-05: DeleteTask tombstones task.ID so late EnsureEngagementDir calls fail with ErrNotFound and leave no zombie folder.
	if err := store.DeleteTask(ctx, task.ID); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if _, err := store.EnsureEngagementDir(ctx, task.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("EnsureEngagementDir after DeleteTask = %v, want ErrNotFound", err)
	}
	if dirs, _ := store.ListEngagementDirs(); len(dirs) != 0 {
		t.Fatalf("expected 0 engagement dirs after DeleteTask + late EnsureEngagementDir, got %v", dirs)
	}
}
