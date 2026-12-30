package main_test

import (
	"archive/zip"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

// TestHybridStorageAsciinemaEvidenceTopologyDaemonAndBundleE2E drives the
// compiled pwnterm binary end-to-end across:
//  1. real LLM agent loop opening a PTY session, running shell commands,
//     capturing HTTP traffic, inserting external + internal assets, and
//     reporting a traffic-backed finding;
//  2. on-disk verification of the v22 hybrid workspace layout:
//     - SQLite holds <=32 core tables and 0 of the 21 retired tables;
//     - engagements/PWN-1/ (0700) holds sessions/*.cast (asciinema v2, 0600),
//     sessions/run_*.events.jsonl, topology.jsonl, and evidence/evd_*.json
//     (pwnterm.evidence/1, 0600) with zero 250ms CAS .blob spam;
//  3. CLI operator verification (`pwnterm evidence verify`) auto-updating the
//     Graph-Native Evidence JSON packet;
//  4. real `pwnterm daemon` HTTP endpoints (/api/v1/topology,
//     /api/v1/tasks/PWN-1/topology, /api/v1/evidence/{id},
//     /api/v1/sessions/{id}/cast);
//  5. CLI `pwnterm report bundle` + `pwnterm verify-bundle` cryptographic
//     verification including topology.json & evidence/*.json;
//  6. `scripts/eval/native_score.py` compatibility against the v22 database.
func TestHybridStorageAsciinemaEvidenceTopologyDaemonAndBundleE2E(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX PTY + permissions E2E")
	}

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"users":["admin"],"internal_redis":"10.24.0.8:6379"}`))
	}))
	defer targetSrv.Close()

	targetHost, _, err := net.SplitHostPort(strings.TrimPrefix(targetSrv.URL, "http://"))
	if err != nil {
		t.Fatalf("split target host: %v", err)
	}
	targetURL := targetSrv.URL + "/api/v1/backup/users.json"

	home := t.TempDir()
	resCreate := runCLI(t, home, nil,
		"task", "create",
		"--name", "Hybrid E2E Assessment",
		"--goal", "Verify hybrid JSONL, asciinema cast, graph evidence, and 4-zone topology",
		"--scope", targetHost,
		"--scope", "portal.acme.test",
		"--scope", "10.24.0.0/24",
	)
	if resCreate.exitCode != 0 {
		t.Fatalf("task create exit=%d\nstdout:\n%s\nstderr:\n%s", resCreate.exitCode, resCreate.stdout, resCreate.stderr)
	}
	taskIDMatch := regexp.MustCompile(`tsk_[a-zA-Z0-9_]+`).FindString(resCreate.stdout)
	if taskIDMatch == "" {
		t.Fatalf("could not extract task id from:\n%s", resCreate.stdout)
	}
	taskID := taskIDMatch

	sesRe := regexp.MustCompile(`ses_[a-zA-Z0-9_]+`)
	trfRe := regexp.MustCompile(`trf_[a-zA-Z0-9_]+`)
	var capturedSesID, capturedTrfID string

	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		rawReq := paRequestJSON(t, body)
		if capturedSesID == "" {
			if m := sesRe.FindString(rawReq); m != "" {
				capturedSesID = m
			}
		}
		if capturedTrfID == "" {
			if m := trfRe.FindString(rawReq); m != "" {
				capturedTrfID = m
			}
		}

		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{
				{name: "ToolSearch", arguments: `{"query":"select:session_open,session_send,session_close"}`},
				{name: "ToolSearch", arguments: `{"query":"select:insert_assets,http_request,report_finding"}`},
			}}
		case 2:
			assetsArg := `{"assets":[{"type":"domain","value":"portal.acme.test","ip":"203.0.113.55"},{"type":"service","value":"10.24.0.8:6379","ip":"10.24.0.8","port":6379}]}`
			httpArg := fmt.Sprintf(`{"method":"GET","url":%q}`, targetURL)
			return mockReply{toolCalls: []mockToolCall{
				{name: "session_open", arguments: `{"backend":"pty","name":"pivot-pty","command":"/bin/sh"}`},
				{name: "insert_assets", arguments: assetsArg},
				{name: "http_request", arguments: httpArg},
			}}
		case 3:
			sendArg := fmt.Sprintf(`{"session_id":%q,"input":"echo HYBRID_CAST_MARKER_2026","wait_ms":1500}`, capturedSesID)
			findingArg := fmt.Sprintf(`{"title":"Unauthenticated backup users exposure","severity":"critical","target":%q,"url":%q,"evidence_ids":[%q]}`,
				targetHost, targetURL, capturedTrfID)
			return mockReply{toolCalls: []mockToolCall{
				{name: "session_send", arguments: sendArg},
				{name: "report_finding", arguments: findingArg},
			}}
		case 4:
			closeArg := fmt.Sprintf(`{"session_id":%q}`, capturedSesID)
			return mockReply{toolCalls: []mockToolCall{
				{name: "session_close", arguments: closeArg},
			}}
		default:
			return mockReply{text: "Completed hybrid E2E run."}
		}
	})

	env := paAgentEnv(model.server.URL + "/v1")
	resRun := runCLI(t, home, env,
		"--task", taskID, "--max-turns", "8", "--cwd", home, "-p", "--json", "--yes",
		"Run hybrid assessment checks.",
	)
	if resRun.exitCode != 0 {
		t.Fatalf("agent run exit=%d\nstdout:\n%s\nstderr:\n%s", resRun.exitCode, resRun.stdout, resRun.stderr)
	}
	if capturedSesID == "" || capturedTrfID == "" {
		t.Fatalf("expected captured ses_* (%q) and trf_* (%q)\nstdout:\n%s", capturedSesID, capturedTrfID, resRun.stdout)
	}

	evdRe := regexp.MustCompile(`evd_[a-zA-Z0-9_]+`)
	evdID := evdRe.FindString(resRun.stdout)

	// 1. Inspect platform.db directly: 0 of the 21 retired tables may exist, and <= 32 core tables remain.
	dbPath := filepath.Join(home, "platform.db")
	db, err := sql.Open("sqlite3", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	retiredTables := map[string]bool{
		"run_events": true, "run_checkpoints": true, "session_chunks": true, "worker_traces": true,
		"objectives": true, "memory_notes": true, "cleanup_items": true, "steering_inbox": true,
		"payloads": true, "attempts": true, "detection_signals": true, "task_comments": true,
		"relay_audit": true, "activities": true, "reports": true, "finding_retests": true,
		"listeners": true, "notify_channels": true, "notify_deliveries": true, "llm_profiles": true,
		"capture_rules": true,
	}
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'traffic_fts_%'`)
	if err != nil {
		t.Fatalf("query tables: %v", err)
	}
	var activeTables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan table: %v", err)
		}
		if retiredTables[name] {
			t.Fatalf("retired table %q still exists in v22 platform.db", name)
		}
		activeTables = append(activeTables, name)
	}
	_ = rows.Close()
	if len(activeTables) > 34 {
		t.Fatalf("expected slimmed v22 schema (<=34 logical tables including platform_migrations and conversations), got %d: %v", len(activeTables), activeTables)
	}
	if evdID == "" {
		if err := db.QueryRow(`SELECT id FROM evidence WHERE task_id = ? LIMIT 1`, taskID).Scan(&evdID); err != nil {
			t.Fatalf("lookup evidence id: %v", err)
		}
	}
	_ = db.Close()

	// 2. Verify on-disk engagement directory permissions & files.
	engDir := filepath.Join(home, "engagements", "PWN-1")
	engInfo, err := os.Stat(engDir)
	if err != nil {
		t.Fatalf("stat %s: %v", engDir, err)
	}
	if perm := engInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("engagements/PWN-1 perm = %04o, want 0700", perm)
	}

	castPath := filepath.Join(engDir, "sessions", capturedSesID+".cast")
	chunksPath := filepath.Join(engDir, "sessions", capturedSesID+".chunks.jsonl")
	topoEventsPath := filepath.Join(engDir, "topology.jsonl")
	evdDocPath := filepath.Join(engDir, "evidence", evdID+".json")

	for _, p := range []string{castPath, chunksPath, topoEventsPath, evdDocPath} {
		fi, serr := os.Stat(p)
		if serr != nil {
			t.Fatalf("expected hybrid file %s to exist: %v", p, serr)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("file %s perm = %04o, want 0600", p, perm)
		}
	}

	castRaw, err := os.ReadFile(castPath)
	if err != nil {
		t.Fatalf("read cast: %v", err)
	}
	castLines := strings.Split(strings.TrimSpace(string(castRaw)), "\n")
	if len(castLines) < 2 || !strings.Contains(castLines[0], `"version":2`) || !strings.Contains(string(castRaw), "HYBRID_CAST_MARKER_2026") {
		t.Fatalf("unexpected asciinema v2 .cast content:\n%s", string(castRaw))
	}

	// Verify InlineSessionChunks() prevented 250ms CAS .blob spam for PTY chunks.
	chunksRaw, err := os.ReadFile(chunksPath)
	if err != nil {
		t.Fatalf("read chunks.jsonl: %v", err)
	}
	if strings.Contains(string(chunksRaw), `"rawBlobRef":"sha256:`) {
		t.Fatalf("expected inline session chunks without CAS rawBlobRef spam, got:\n%s", string(chunksRaw))
	}

	// 3. Operator verifies the evidence via CLI and checks GraphEvidenceDocument refresh.
	resVerifyEv := runCLI(t, home, nil,
		"evidence", "verify",
		"--task", "PWN-1",
		"--evidence", evdID,
		"--result", "verified",
		"--note", "Confirmed backup exposure in compiled E2E",
	)
	if resVerifyEv.exitCode != 0 {
		t.Fatalf("evidence verify exit=%d\nstdout:\n%s\nstderr:\n%s", resVerifyEv.exitCode, resVerifyEv.stdout, resVerifyEv.stderr)
	}

	// 4. Launch real `pwnterm daemon` subprocess and exercise the new REST APIs.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	daemonAddr := ln.Addr().String()
	_ = ln.Close()

	const daemonToken = "pwn_e2e_daemon_hybrid_token_987654"
	daemonCmd := exec.Command(cliBinary,
		"daemon",
		"--listen", daemonAddr,
		"--token", daemonToken,
		"--disable-web-update",
	)
	daemonCmd.Env = append(os.Environ(), "PWNTERM_HOME="+home, "PWNTERM_WEB_UPDATE=0")
	if err := daemonCmd.Start(); err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		_ = daemonCmd.Process.Kill()
		_, _ = daemonCmd.Process.Wait()
	}()

	baseURL := "http://" + daemonAddr
	httpClient := &http.Client{Timeout: 3 * time.Second}
	paWait(t, 10*time.Second, "daemon /api/v1/health ready", func() bool {
		resp, gerr := httpClient.Get(baseURL + "/api/v1/health")
		if gerr != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	authGet := func(path string) (int, http.Header, []byte) {
		t.Helper()
		req, rerr := http.NewRequest(http.MethodGet, baseURL+path, nil)
		if rerr != nil {
			t.Fatalf("new request %s: %v", path, rerr)
		}
		req.Header.Set("Authorization", "Bearer "+daemonToken)
		resp, derr := httpClient.Do(req)
		if derr != nil {
			t.Fatalf("GET %s: %v", path, derr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header, raw
	}

	// GET /api/v1/tasks/PWN-1/topology
	code, _, topoBody := authGet("/api/v1/tasks/PWN-1/topology")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/tasks/PWN-1/topology = %d:\n%s", code, string(topoBody))
	}
	var topo struct {
		SchemaVersion string `json:"schemaVersion"`
		IssueKey      string `json:"issueKey"`
		Zones         []struct {
			ID string `json:"id"`
		} `json:"zones"`
		Summary struct {
			VerifiedFindings int `json:"verifiedFindings"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(topoBody, &topo); err != nil {
		t.Fatalf("decode topology JSON: %v\n%s", err, string(topoBody))
	}
	if topo.SchemaVersion != "pwnterm.topology/1" || topo.IssueKey != "PWN-1" || len(topo.Zones) != 4 || topo.Summary.VerifiedFindings != 1 {
		t.Fatalf("unexpected topology payload: %+v\nraw:\n%s", topo, string(topoBody))
	}

	// GET /api/v1/evidence/{id}
	code, _, evBody := authGet("/api/v1/evidence/" + evdID)
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/evidence/%s = %d:\n%s", evdID, code, string(evBody))
	}
	var evDoc struct {
		SchemaVersion string `json:"schemaVersion"`
		ID            string `json:"id"`
		Verification  struct {
			Truth struct {
				Verified bool `json:"verified"`
			} `json:"truth"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(evBody, &evDoc); err != nil {
		t.Fatalf("decode evidence doc: %v\n%s", err, string(evBody))
	}
	if evDoc.SchemaVersion != "pwnterm.evidence/1" || evDoc.ID != evdID || !evDoc.Verification.Truth.Verified {
		t.Fatalf("unexpected evidence doc: %+v\nraw:\n%s", evDoc, string(evBody))
	}

	// GET /api/v1/sessions/{id}/cast
	code, hdrs, castBody := authGet("/api/v1/sessions/" + capturedSesID + "/cast")
	if code != http.StatusOK {
		t.Fatalf("GET /api/v1/sessions/%s/cast = %d:\n%s", capturedSesID, code, string(castBody))
	}
	if !strings.Contains(hdrs.Get("Content-Type"), "application/x-asciicast") || !strings.Contains(string(castBody), "HYBRID_CAST_MARKER_2026") {
		t.Fatalf("unexpected cast response (ct=%q):\n%s", hdrs.Get("Content-Type"), string(castBody))
	}

	// Shut down daemon before CLI bundle & scorer inspection.
	_ = daemonCmd.Process.Signal(os.Interrupt)
	_, _ = daemonCmd.Process.Wait()

	// 5. Export & cryptographically verify evidence bundle ZIP via compiled CLI.
	bundleZip := filepath.Join(t.TempDir(), "PWN-1-bundle.zip")
	resBundle := runCLI(t, home, nil, "report", "bundle", "PWN-1", "--out", bundleZip)
	if resBundle.exitCode != 0 {
		t.Fatalf("report bundle exit=%d\nstdout:\n%s\nstderr:\n%s", resBundle.exitCode, resBundle.stdout, resBundle.stderr)
	}
	resVerifyBundle := runCLI(t, home, nil, "verify-bundle", "--json", bundleZip)
	if resVerifyBundle.exitCode != 0 || !strings.Contains(resVerifyBundle.stdout, `"valid": true`) {
		t.Fatalf("verify-bundle exit=%d\nstdout:\n%s\nstderr:\n%s", resVerifyBundle.exitCode, resVerifyBundle.stdout, resVerifyBundle.stderr)
	}

	zr, err := zip.OpenReader(bundleZip)
	if err != nil {
		t.Fatalf("open bundle zip: %v", err)
	}
	defer zr.Close()
	zipEntries := map[string]bool{}
	for _, zf := range zr.File {
		zipEntries[zf.Name] = true
	}
	for _, wantEntry := range []string{"topology.json", "evidence/" + evdID + ".json"} {
		if !zipEntries[wantEntry] {
			t.Fatalf("bundle zip missing %q; entries=%v", wantEntry, zipEntries)
		}
	}

	// 6. Verify external Python benchmark scorer `scripts/eval/native_score.py` compatibility.
	if pyPath, perr := exec.LookPath("python3"); perr == nil {
		scorerPath := filepath.Clean(filepath.Join("..", "..", "scripts", "eval", "native_score.py"))
		scoreCmd := exec.Command(pyPath, scorerPath, "--db", dbPath, "--task-id", taskID)
		scoreOut, serr := scoreCmd.CombinedOutput()
		if serr != nil {
			t.Fatalf("native_score.py failed on v22 platform.db: %v\noutput:\n%s", serr, string(scoreOut))
		}
		if !strings.Contains(string(scoreOut), `"schema": "pwnterm.kestrel-native-score/1"`) || !strings.Contains(string(scoreOut), `"backupExposureVerified": true`) {
			t.Fatalf("unexpected native_score.py output:\n%s", string(scoreOut))
		}
	}
}
