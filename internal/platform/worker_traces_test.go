package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

func TestScrubWorkerTraceTextRedactsCredentialShapes(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		secrets []string
		keep    []string
	}{
		{
			name: "header lines keep harmless headers",
			input: "GET /admin HTTP/1.1\nHost: target.test\nAuthorization: Bearer sk-live-AUTH-9f3a7c\n" +
				"Cookie: session=COOKIE-7c1b9d; prefs=dark\nX-API-Key: HEADERKEY-1b2c3d\n" +
				"X-Session-Token: SESSIONTOKEN-4f5a6b\nAccept: */*",
			secrets: []string{"sk-live-AUTH-9f3a7c", "COOKIE-7c1b9d", "HEADERKEY-1b2c3d", "SESSIONTOKEN-4f5a6b"},
			keep:    []string{"GET /admin HTTP/1.1", "Host: target.test", "Accept: */*", "<redacted>"},
		},
		{
			name: "json object nested headers and credentials",
			input: `{"url":"https://admin:URLPASS-4e5f6a@target.test/login?next=%2Fhome&token=QUERYTOKEN-3c4d5e",` +
				`"headers":{"Authorization":"Bearer sk-live-AUTH-9f3a7c","Cookie":"session=COOKIE-7c1b9d; prefs=dark","X-API-Key":"HEADERKEY-1b2c3d"},` +
				`"password":"JSONPASS-8a9b0c","api_key":"JSONAPIKEY-2b3c4d","token":"JSONTOKEN-5f6a7b",` +
				`"session_id":"JSONSESSION-6e7f8a","note":"login page for alice","page":2}`,
			secrets: []string{"URLPASS-4e5f6a", "QUERYTOKEN-3c4d5e", "sk-live-AUTH-9f3a7c", "COOKIE-7c1b9d", "HEADERKEY-1b2c3d",
				"JSONPASS-8a9b0c", "JSONAPIKEY-2b3c4d", "JSONTOKEN-5f6a7b", "JSONSESSION-6e7f8a"},
			keep: []string{`"note":"login page for alice"`, `"page":2`, "next=%2Fhome", `"url":"https://redacted:redacted@target.test/login`},
		},
		{
			name: "environment style assignments",
			input: "export AWS_SECRET_ACCESS_KEY=ENVSECRET-wJalrXUtnFEMI\nGITHUB_TOKEN=GHTOKEN-ghp_abc123def456\n" +
				"DB_PASSWORD=DBPASS-hunter2xyz\nexport API_KEY=\"ENVAPIKEY-123456\"\n" +
				"PWNTERM_HOME=/tmp/pwn\nNODE_ENV=production",
			secrets: []string{"ENVSECRET-wJalrXUtnFEMI", "GHTOKEN-ghp_abc123def456", "DBPASS-hunter2xyz", "ENVAPIKEY-123456"},
			keep:    []string{"PWNTERM_HOME=/tmp/pwn", "NODE_ENV=production"},
		},
		{
			name: "curl command with inline headers and url credentials",
			input: "curl -s -H 'Authorization: Bearer CURL-TOKEN-abc123' -H 'Cookie: session=CURL-COOKIE-def456' " +
				"'https://user:CURL-PASS-ghi789@target.test/api?api_key=CURL-APIKEY-jkl012&page=3' " +
				"-d 'username=alice&password=CURL-FORM-mno345'",
			secrets: []string{"CURL-TOKEN-abc123", "CURL-COOKIE-def456", "CURL-PASS-ghi789", "CURL-APIKEY-jkl012", "CURL-FORM-mno345"},
			keep:    []string{"curl -s", "username=alice", "page=3", "target.test/api"},
		},
		{
			name:    "form body password and access token",
			input:   "username=alice&password=FORMPASS-9z8y7x&remember=1&access_token=FORMTOKEN-8x7y6z",
			secrets: []string{"FORMPASS-9z8y7x", "FORMTOKEN-8x7y6z"},
			keep:    []string{"username=alice", "remember=1"},
		},
		{
			name:    "url userinfo and query token",
			input:   "connecting to postgres://BAREUSER:BAREPASS-6a5b4c@db.internal:5432/app and https://admin:URLPASS-4e5f6a@target.test/path?token=QUERYTOKEN-3c4d5e&page=2",
			secrets: []string{"BAREUSER", "BAREPASS-6a5b4c", "URLPASS-4e5f6a", "QUERYTOKEN-3c4d5e"},
			keep:    []string{"db.internal:5432/app", "target.test/path", "page=2"},
		},
		{
			name:    "bare userinfo credentials",
			input:   "proxy sock user=BAREUSER:BARE-PASS-7c8d9e@proxy.internal:8080 connected",
			secrets: []string{"BARE-PASS-7c8d9e"},
			keep:    []string{"connected", "proxy.internal:8080"},
		},
		{
			name:    "basic auth and bearer token without header",
			input:   "Authorization: Basic dXNlcjpwYXNzWORD-1a2b3c\nplus a bare Bearer sk-live-BARE-9c8b7a token",
			secrets: []string{"dXNlcjpwYXNzWORD-1a2b3c", "sk-live-BARE-9c8b7a"},
			keep:    []string{"plus a bare", "token"},
		},
		{
			name:    "pem private key block",
			input:   "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA-PEMSECRET-1234567890\n-----END RSA PRIVATE KEY-----\nnext line safe",
			secrets: []string{"PEMSECRET-1234567890"},
			keep:    []string{"[private key omitted]", "next line safe"},
		},
		{
			name:    "image data url and long base64 blobs",
			input:   "screenshot data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAA and raw " + strings.Repeat("QUJD", 100) + " end",
			secrets: []string{"iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAA", strings.Repeat("QUJD", 30)},
			keep:    []string{"screenshot", "and raw", "end"},
		},
		{
			name:    "json screenshot base64 key is redacted even when short",
			input:   `{"screenshot_base64":"iVBORw0KGgoSHORT","note":"page loaded"}`,
			secrets: []string{"iVBORw0KGgoSHORT"},
			keep:    []string{`"note":"page loaded"`},
		},
		{
			name: "cli flags with quoted values and user flags",
			input: "--token \"FLAGTOKEN-1a2b3c\" --password 'FLAGPASS-4d5e6f' --cookie \"sid=FLAGCOOKIE-7a8b9c\" " +
				"--user admin:CURLUSERPASS-9f8e7d --proxy-user proxy:PROXYUSERPASS-3c4d5e --url https://example.test/ok",
			secrets: []string{"FLAGTOKEN-1a2b3c", "FLAGPASS-4d5e6f", "FLAGCOOKIE-7a8b9c", "CURLUSERPASS-9f8e7d", "PROXYUSERPASS-3c4d5e"},
			keep:    []string{"--url https://example.test/ok"},
		},
		{
			name:    "aws signing headers query params and cookies",
			input:   "X-Amz-Signature: SIGNSECRET-1a2b3c\nX-Amz-Credential=CREDSECRET-4d5e6f\nX-Amz-Security-Token=AMZTOKEN-7a8b9c\nCookie: PHPSESSID=PHPSESS-3c4d5e; csrf=CSRFSECRET-9f8e7d\nnext=ok",
			secrets: []string{"SIGNSECRET-1a2b3c", "CREDSECRET-4d5e6f", "AMZTOKEN-7a8b9c", "PHPSESS-3c4d5e", "CSRFSECRET-9f8e7d"},
			keep:    []string{"next=ok"},
		},
		{
			name:    "csrf and signature json fields",
			input:   `{"csrf":"CSRFJSON-1a2b3c","signature":"SIGJSON-4d5e6f","csrf_token":"CSRFTOKEN-7a8b9c","status":"ok"}`,
			secrets: []string{"CSRFJSON-1a2b3c", "SIGJSON-4d5e6f", "CSRFTOKEN-7a8b9c"},
			keep:    []string{`"status":"ok"`},
		},
		{
			name:    "ordinary tool content stays useful",
			input:   `HTTP 200 OK; login failed for user alice (attempt 3); next token bucket refill in 5s; page=2; json={"status":"ok","count":42}`,
			secrets: nil,
			keep:    []string{"HTTP 200 OK", "login failed for user alice", "token bucket refill in 5s", "page=2", `"status":"ok"`, `"count":42`},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := scrubWorkerTraceText(tc.input)
			for _, secret := range tc.secrets {
				if strings.Contains(out, secret) {
					t.Fatalf("redacted output still contains secret %q:\n%s", secret, out)
				}
			}
			for _, keep := range tc.keep {
				if !strings.Contains(out, keep) {
					t.Fatalf("redacted output lost useful content %q:\n%s", keep, out)
				}
			}
		})
	}
}

func TestAddWorkerTraceRedactsAndBoundsBeforePersistence(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "trace redaction", Scope: []string{"target.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	secrets := []string{
		"sk-live-AUTH-9f3a7c", "COOKIE-7c1b9d", "URLPASS-4e5f6a", "QUERYTOKEN-3c4d5e",
		"JSONPASS-8a9b0c", "ENVSECRET-wJalrXUtnFEMI", "LABELSECRET-4d5e6f",
		"ERRSECRET-7a8b9c", "IMGSECRET-2b3c4d", "B64SECRET-9f8e7d",
	}
	padding := strings.Repeat("useful summary body line ", 220)
	input := "Authorization: Bearer sk-live-AUTH-9f3a7c\nCookie: session=COOKIE-7c1b9d\n" +
		"fetch https://admin:URLPASS-4e5f6a@target.test/login?token=QUERYTOKEN-3c4d5e&page=2\n" +
		`{"password":"JSONPASS-8a9b0c","note":"alice login form"}` + "\n" +
		"export AWS_SECRET_ACCESS_KEY=ENVSECRET-wJalrXUtnFEMI\n" + padding
	output := "HTTP 200 login page for alice; ordinary body marker\n" +
		"data:image/png;base64," + "iVBORw0KGgo" + strings.Repeat("QUJD", 80) + "\n" + padding
	label := "Check login token=LABELSECRET-4d5e6f"
	errText := "upstream failed: Authorization: Bearer ERRSECRET-7a8b9c; retry later"

	trace, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID: task.ID, WorkerKind: WorkerKindSchedulerWorker,
		WorkerRef: "hyp_redact_1", WorkerLabel: label, HypothesisID: "hyp_redact_1",
		ToolName: "http_request", ToolUseID: "tu_redact_1", Decision: "allow",
		ToolInput: input, ToolOutput: output, Error: errText, DurationMs: 42,
	})
	if err != nil {
		t.Fatalf("AddWorkerTrace: %v", err)
	}
	if trace.ID == "" || !strings.HasPrefix(trace.ID, "wtr_") {
		t.Fatalf("trace id = %q, want wtr_ prefix", trace.ID)
	}
	if !trace.IsError || trace.DurationMs != 42 || trace.Decision != "allow" {
		t.Fatalf("trace metadata = %+v, want is_error/duration/decision preserved", trace)
	}
	if trace.CreatedAt.IsZero() {
		t.Fatal("trace CreatedAt is zero")
	}

	// Read the raw persisted JSONL file on disk: no raw I/O field and no secret may exist.
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	tracesPath := filepath.Join(engDir, "sessions", "worker_traces.jsonl")
	rawBytes, err := os.ReadFile(tracesPath)
	if err != nil {
		t.Fatalf("read worker_traces.jsonl: %v", err)
	}
	for _, secret := range secrets {
		if strings.Contains(string(rawBytes), secret) {
			t.Fatalf("on-disk worker_traces.jsonl leaked secret %q:\n%s", secret, string(rawBytes))
		}
	}
	diskTraces, err := readJSONLines[WorkerTrace](store, tracesPath)
	if err != nil || len(diskTraces) != 1 {
		t.Fatalf("readJSONLines(worker_traces.jsonl) = %d items (err %v), want 1", len(diskTraces), err)
	}
	raw := diskTraces[0]
	allText := strings.Join([]string{raw.ID, raw.WorkerRef, raw.WorkerLabel, raw.ToolName, raw.ToolUseID, raw.Decision, raw.InputSummary, raw.OutputSummary, raw.ErrorSummary}, "\n")
	for _, secret := range secrets {
		if strings.Contains(allText, secret) {
			t.Fatalf("persisted worker trace leaked secret %q:\n%s", secret, allText)
		}
	}
	for _, keep := range []string{"alice login form", "login page for alice", "ordinary body marker", "retry later", "fetch "} {
		if !strings.Contains(allText, keep) {
			t.Fatalf("persisted worker trace lost useful content %q:\n%s", keep, allText)
		}
	}
	if !strings.Contains(raw.InputSummary, "<redacted>") || !strings.Contains(raw.OutputSummary, "[image data omitted]") || !strings.Contains(raw.ErrorSummary, "<redacted>") {
		t.Fatalf("expected <redacted> markers in input/output/error summaries: in=%q out=%q err=%q", raw.InputSummary, raw.OutputSummary, raw.ErrorSummary)
	}
	if !raw.IsError {
		t.Fatalf("raw is_error = false, want true")
	}
	if got := utf8.RuneCountInString(raw.InputSummary); got > MaxWorkerTraceInputChars || !strings.Contains(raw.InputSummary, "[truncated]") {
		t.Fatalf("input summary runes = %d (max %d), truncated marker present=%v", got, MaxWorkerTraceInputChars, strings.Contains(raw.InputSummary, "[truncated]"))
	}
	if got := utf8.RuneCountInString(raw.OutputSummary); got > MaxWorkerTraceOutputChars || !strings.Contains(raw.OutputSummary, "[truncated]") {
		t.Fatalf("output summary runes = %d (max %d), truncated marker present=%v", got, MaxWorkerTraceOutputChars, strings.Contains(raw.OutputSummary, "[truncated]"))
	}
	if got := utf8.RuneCountInString(raw.ErrorSummary); got > MaxWorkerTraceErrorChars {
		t.Fatalf("error summary runes = %d, max %d", got, MaxWorkerTraceErrorChars)
	}
	if strings.Contains(raw.OutputSummary, "iVBORw0KGgo") || strings.Contains(raw.OutputSummary, "data:image/") {
		t.Fatalf("raw image data persisted in output summary: %q", raw.OutputSummary)
	}

	// The search path returns the same scrubbed data and never the secrets.
	rows, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("SearchWorkerTraces = %d rows (err %v), want 1", len(rows), err)
	}
	encoded, _ := json.Marshal(rows)
	for _, secret := range secrets {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("search result leaked secret %q: %s", secret, encoded)
		}
	}
	if !strings.Contains(string(encoded), "login page for alice") {
		t.Fatalf("search result lost useful output content: %s", encoded)
	}
}

func TestAddWorkerTraceValidation(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "trace validation"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	valid := WorkerTraceInput{TaskID: task.ID, WorkerKind: WorkerKindSubagent, ToolName: "Bash"}

	cases := []struct {
		name string
		mut  func(*WorkerTraceInput)
	}{
		{"missing task", func(in *WorkerTraceInput) { in.TaskID = "  " }},
		{"missing kind", func(in *WorkerTraceInput) { in.WorkerKind = "" }},
		{"unknown kind", func(in *WorkerTraceInput) { in.WorkerKind = "oracle" }},
		{"missing tool", func(in *WorkerTraceInput) { in.ToolName = "  " }},
	}
	for _, tc := range cases {
		in := valid
		tc.mut(&in)
		if _, err := store.AddWorkerTrace(ctx, in); err == nil {
			t.Fatalf("%s: AddWorkerTrace succeeded, want error", tc.name)
		}
	}
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	tracesPath := filepath.Join(engDir, "sessions", "worker_traces.jsonl")
	if disk, err := readJSONLines[WorkerTrace](store, tracesPath); err != nil || len(disk) != 0 {
		t.Fatalf("invalid traces persisted = %d (err %v), want 0", len(disk), err)
	}

	// A trace for a task that does not exist is rejected and creates no engagement dir.
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{TaskID: "task_missing", WorkerKind: WorkerKindSubagent, ToolName: "Bash"}); err == nil {
		t.Fatal("AddWorkerTrace for missing task succeeded, want not-found error")
	}
	if _, err := os.Stat(filepath.Join(store.EngagementsRoot(), "task_missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected directory created for missing task: err=%v", err)
	}
}

func TestSearchWorkerTracesIsTaskScopedAndFilterable(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	taskA, err := store.CreateTask(ctx, CreateTaskInput{Goal: "task A"})
	if err != nil {
		t.Fatalf("create task A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, CreateTaskInput{Goal: "task B"})
	if err != nil {
		t.Fatalf("create task B: %v", err)
	}
	base := time.Now().UTC().Add(-4 * time.Hour)
	add := func(in WorkerTraceInput) WorkerTrace {
		t.Helper()
		tr, err := store.AddWorkerTrace(ctx, in)
		if err != nil {
			t.Fatalf("AddWorkerTrace(%s/%s): %v", in.TaskID, in.ToolName, err)
		}
		return tr
	}

	tr0 := add(WorkerTraceInput{TaskID: taskA.ID, WorkerKind: WorkerKindSchedulerWorker, WorkerRef: "hyp_a1", WorkerLabel: "Check order endpoint",
		HypothesisID: "hyp_a1", ToolName: "http_request", ToolInput: `{"url":"https://target.test/orders/1","note":"alice-order"}`,
		ToolOutput: "HTTP 200 order alice", CreatedAt: base})
	tr1 := add(WorkerTraceInput{TaskID: taskA.ID, WorkerKind: WorkerKindSchedulerWorker, WorkerRef: "hyp_a2", WorkerLabel: "Check login",
		HypothesisID: "hyp_a2", ToolName: "Bash", ToolInput: "curl -s https://target.test/login",
		ToolOutput: "login page ok 100% done", Error: "timeout", CreatedAt: base.Add(time.Hour)})
	tr2 := add(WorkerTraceInput{TaskID: taskA.ID, WorkerKind: WorkerKindSubagent, WorkerRef: "arun_a1", AgentRunID: "arun_a1",
		WorkerLabel: "Subagent recon", ToolName: "http_request", ToolInput: `{"url":"https://target.test/profile"}`,
		ToolOutput: "profile page for bob", CreatedAt: base.Add(2*time.Hour + 30*time.Minute)})
	tr3 := add(WorkerTraceInput{TaskID: taskA.ID, WorkerKind: WorkerKindPlanner, WorkerRef: "planner_a_1", WorkerLabel: "planner",
		ToolName: "list_hypotheses", ToolInput: "{}", ToolOutput: "2 hypotheses", CreatedAt: base.Add(3*time.Hour + 50*time.Minute)})
	_ = add(WorkerTraceInput{TaskID: taskB.ID, WorkerKind: WorkerKindSchedulerWorker, WorkerRef: "hyp_b1", WorkerLabel: "B check order endpoint",
		HypothesisID: "hyp_b1", ToolName: "http_request", ToolInput: `{"url":"https://other.test/orders/9"}`,
		ToolOutput: "HTTP 200 other-tenant-marker", CreatedAt: base.Add(3*time.Hour + 55*time.Minute)})
	_ = add(WorkerTraceInput{TaskID: taskB.ID, WorkerKind: WorkerKindSubagent, WorkerRef: "arun_b1", AgentRunID: "arun_b1",
		ToolName: "Bash", ToolOutput: "B-only-subagent-marker", CreatedAt: base.Add(3*time.Hour + 56*time.Minute)})

	ids := func(rows []WorkerTrace) []string {
		out := make([]string, 0, len(rows))
		for _, r := range rows {
			out = append(out, r.ID)
		}
		return out
	}
	sameIDs := func(got []WorkerTrace, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range want {
			if got[i].ID != want[i] {
				return false
			}
		}
		return true
	}
	search := func(filter WorkerTraceFilter) []WorkerTrace {
		t.Helper()
		rows, err := store.SearchWorkerTraces(ctx, filter)
		if err != nil {
			t.Fatalf("SearchWorkerTraces(%+v): %v", filter, err)
		}
		return rows
	}

	// Default ordering is newest first and strictly scoped to task A.
	gotA := search(WorkerTraceFilter{TaskID: taskA.ID})
	if !sameIDs(gotA, tr3.ID, tr2.ID, tr1.ID, tr0.ID) {
		t.Fatalf("task A default search ids = %v, want newest-first [%s %s %s %s]", ids(gotA), tr3.ID, tr2.ID, tr1.ID, tr0.ID)
	}
	for _, r := range gotA {
		if r.TaskID != taskA.ID {
			t.Fatalf("task A search returned row of task %q", r.TaskID)
		}
	}
	encodedA, _ := json.Marshal(gotA)
	for _, otherOnly := range []string{"other-tenant-marker", "B-only-subagent-marker", "hyp_b1", "arun_b1"} {
		if strings.Contains(string(encodedA), otherOnly) {
			t.Fatalf("task A search leaked task B content %q: %s", otherOnly, encodedA)
		}
	}
	// Task B sees only its own rows and none of task A's.
	gotB := search(WorkerTraceFilter{TaskID: taskB.ID})
	if len(gotB) != 2 {
		t.Fatalf("task B search rows = %d, want 2", len(gotB))
	}
	encodedB, _ := json.Marshal(gotB)
	for _, aOnly := range []string{"alice-order", "profile page for bob", "hyp_a1", "planner_a_1"} {
		if strings.Contains(string(encodedB), aOnly) {
			t.Fatalf("task B search leaked task A content %q: %s", aOnly, encodedB)
		}
	}
	// An empty task id is a hard error, never an implicit all-tasks query.
	if _, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{}); err == nil {
		t.Fatal("SearchWorkerTraces with empty task_id succeeded, want error")
	}

	// Filters.
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, WorkerKind: WorkerKindSchedulerWorker}); !sameIDs(rows, tr1.ID, tr0.ID) {
		t.Fatalf("worker_kind filter ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, ToolName: "http_request"}); !sameIDs(rows, tr2.ID, tr0.ID) {
		t.Fatalf("tool_name filter ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, WorkerRef: "hyp_a2"}); !sameIDs(rows, tr1.ID) {
		t.Fatalf("worker_ref filter ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, HypothesisID: "hyp_a1"}); !sameIDs(rows, tr0.ID) {
		t.Fatalf("hypothesis_id filter ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, AgentRunID: "arun_a1"}); !sameIDs(rows, tr2.ID) {
		t.Fatalf("agent_run_id filter ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "ALICE-ORDER"}); !sameIDs(rows, tr0.ID) {
		t.Fatalf("query input match (case-insensitive) ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "100%"}); !sameIDs(rows, tr1.ID) {
		t.Fatalf("query literal %% match ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "%"}); !sameIDs(rows, tr1.ID) {
		t.Fatalf("query '%%' should be escaped and match only rows containing a literal %%, ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "bob"}); !sameIDs(rows, tr2.ID) {
		t.Fatalf("query output match ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "check order"}); !sameIDs(rows, tr0.ID) {
		t.Fatalf("query worker label match ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "hyp_a2"}); !sameIDs(rows, tr1.ID) {
		t.Fatalf("query worker ref match ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "timeout"}); !sameIDs(rows, tr1.ID) {
		t.Fatalf("query error summary match ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Since: base.Add(3*time.Hour + 40*time.Minute)}); !sameIDs(rows, tr3.ID) {
		t.Fatalf("since filter ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Limit: 2}); !sameIDs(rows, tr3.ID, tr2.ID) {
		t.Fatalf("limit=2 ids = %v", ids(rows))
	}
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, Limit: -5}); len(rows) != 4 {
		t.Fatalf("negative limit rows = %d, want default (all 4 here)", len(rows))
	}
	// Combined filters are ANDed.
	if rows := search(WorkerTraceFilter{TaskID: taskA.ID, WorkerKind: WorkerKindSchedulerWorker, ToolName: "Bash"}); !sameIDs(rows, tr1.ID) {
		t.Fatalf("combined filter ids = %v", ids(rows))
	}

	// ListWorkerTraces convenience wrapper stays scoped too.
	list, err := store.ListWorkerTraces(ctx, taskB.ID, 10)
	if err != nil || len(list) != 2 {
		t.Fatalf("ListWorkerTraces(taskB) = %d rows (err %v), want 2", len(list), err)
	}
	for _, r := range list {
		if r.TaskID != taskB.ID {
			t.Fatalf("ListWorkerTraces(taskB) returned row of task %q", r.TaskID)
		}
	}
	if got := search(WorkerTraceFilter{TaskID: taskA.ID, Query: "no-such-marker-xyz"}); len(got) != 0 {
		t.Fatalf("non-matching query rows = %d, want 0", len(got))
	}
}

func TestWorkerTraceSearchLimitCappedAt50(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "limit cap"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 55; i++ {
		if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
			TaskID: task.ID, WorkerKind: WorkerKindSchedulerWorker, ToolName: "Bash",
			ToolOutput: fmt.Sprintf("row-%02d", i), CreatedAt: base.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("AddWorkerTrace %d: %v", i, err)
		}
	}
	rows, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, Limit: 500})
	if err != nil {
		t.Fatalf("SearchWorkerTraces: %v", err)
	}
	if len(rows) != 50 {
		t.Fatalf("limit=500 rows = %d, want capped 50", len(rows))
	}
	if rows[0].OutputSummary != "row-54" || rows[len(rows)-1].OutputSummary != "row-05" {
		t.Fatalf("limit-capped ordering = first %q last %q, want row-54..row-05", rows[0].OutputSummary, rows[len(rows)-1].OutputSummary)
	}
}

func TestWorkerTraceSearchEscapesLikeWildcards(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "like escaping"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	withUnderscore, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID: task.ID, WorkerKind: WorkerKindSchedulerWorker, ToolName: "Bash", ToolOutput: "abc_def match", CreatedAt: base,
	})
	if err != nil {
		t.Fatalf("add underscore row: %v", err)
	}
	withoutUnderscore, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID: task.ID, WorkerKind: WorkerKindSchedulerWorker, ToolName: "Bash", ToolOutput: "abcXdef match", CreatedAt: base.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("add non-underscore row: %v", err)
	}
	rows, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, Query: "abc_def"})
	if err != nil {
		t.Fatalf("search abc_def: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != withUnderscore.ID {
		t.Fatalf("query abc_def rows = %v, want only the literal underscore row %s (not %s)", rows, withUnderscore.ID, withoutUnderscore.ID)
	}
	rows, err = store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, Query: "_"})
	if err != nil {
		t.Fatalf("search _: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != withUnderscore.ID {
		t.Fatalf("query '_' matched %d rows, want only the literal underscore row", len(rows))
	}
}

func TestWorkerTraceRetentionPrunesOldestPerTask(t *testing.T) {
	if MaxWorkerTracesPerTask != 2000 {
		t.Fatalf("MaxWorkerTracesPerTask = %d, want 2000", MaxWorkerTracesPerTask)
	}
	oldCap := workerTraceRowCap
	workerTraceRowCap = 5
	defer func() { workerTraceRowCap = oldCap }()

	ctx := context.Background()
	store := newTestStore(t)
	taskA, err := store.CreateTask(ctx, CreateTaskInput{Goal: "retention A"})
	if err != nil {
		t.Fatalf("create task A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, CreateTaskInput{Goal: "retention B"})
	if err != nil {
		t.Fatalf("create task B: %v", err)
	}
	// A row for another task must survive A's pruning.
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{TaskID: taskB.ID, WorkerKind: WorkerKindSubagent, ToolName: "Bash", ToolOutput: "task-b-row"}); err != nil {
		t.Fatalf("add task B trace: %v", err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 8; i++ {
		if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
			TaskID: taskA.ID, WorkerKind: WorkerKindSchedulerWorker, ToolName: "Bash",
			ToolOutput: fmt.Sprintf("row-%d", i), CreatedAt: base.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatalf("add task A trace %d: %v", i, err)
		}
	}
	rows, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: taskA.ID, Limit: 50})
	if err != nil {
		t.Fatalf("SearchWorkerTraces: %v", err)
	}
	if len(rows) != 5 {
		t.Fatalf("task A rows after prune = %d, want 5", len(rows))
	}
	want := []string{"row-7", "row-6", "row-5", "row-4", "row-3"}
	for i, r := range rows {
		if r.OutputSummary != want[i] {
			t.Fatalf("retained row %d = %q, want %q (oldest 3 should be pruned)", i, r.OutputSummary, want[i])
		}
	}
	countJSONLLines := func(taskID string) int {
		t.Helper()
		dir, err := store.EngagementDir(ctx, taskID)
		if err != nil {
			t.Fatalf("EngagementDir(%s): %v", taskID, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, "sessions", "worker_traces.jsonl"))
		if err != nil {
			t.Fatalf("ReadFile worker_traces.jsonl(%s): %v", taskID, err)
		}
		lines := 0
		for _, line := range bytes.Split(raw, []byte{'\n'}) {
			if len(bytes.TrimSpace(line)) > 0 {
				lines++
			}
		}
		return lines
	}
	countA := countJSONLLines(taskA.ID)
	countB := countJSONLLines(taskB.ID)
	if countA != 5 || countB != 1 {
		t.Fatalf("on-disk JSONL line counts after prune: A=%d B=%d, want 5 and 1", countA, countB)
	}
	// Pruning while an older row is re-inserted later: the newest five by
	// created_at survive regardless of insertion order, and on-disk line count stays <= cap.
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID: taskA.ID, WorkerKind: WorkerKindSchedulerWorker, ToolName: "Bash", ToolOutput: "row-old", CreatedAt: base.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("add old out-of-order trace: %v", err)
	}
	if gotLines := countJSONLLines(taskA.ID); gotLines != 5 {
		t.Fatalf("on-disk JSONL line count after out-of-order insert = %d, want 5", gotLines)
	}
	rows, _ = store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: taskA.ID, Limit: 50})
	if len(rows) != 5 || rows[0].OutputSummary != "row-7" || rows[4].OutputSummary != "row-3" {
		t.Fatalf("re-insert old row changed retained set: len=%d first=%q last=%q", len(rows), rows[0].OutputSummary, rows[len(rows)-1].OutputSummary)
	}
}

func TestWorkerTraceConcurrentAdds(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "concurrent traces"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	const workers, perWorker = 6, 10
	var wg sync.WaitGroup
	errCh := make(chan error, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				_, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
					TaskID: task.ID, WorkerKind: WorkerKindSchedulerWorker, WorkerRef: fmt.Sprintf("hyp_%d", w),
					ToolName: "http_request", ToolOutput: fmt.Sprintf("worker-%d-call-%d", w, i), DurationMs: int64(i),
				})
				if err != nil {
					errCh <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent AddWorkerTrace: %v", err)
	}
	rows, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, Limit: 50})
	if err != nil {
		t.Fatalf("SearchWorkerTraces: %v", err)
	}
	if len(rows) != 50 {
		t.Fatalf("search rows = %d, want 50 (limit cap)", len(rows))
	}
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	tracesPath := filepath.Join(engDir, "sessions", "worker_traces.jsonl")
	diskItems, err := readJSONLines[WorkerTrace](store, tracesPath)
	if err != nil {
		t.Fatalf("readJSONLines worker_traces.jsonl: %v", err)
	}
	if len(diskItems) != workers*perWorker {
		t.Fatalf("concurrent on-disk JSONL entries = %d, want %d", len(diskItems), workers*perWorker)
	}
	if len(diskItems) > MaxWorkerTracesPerTask {
		t.Fatalf("on-disk JSONL entries %d exceeded MaxWorkerTracesPerTask %d", len(diskItems), MaxWorkerTracesPerTask)
	}
	seenDisk := map[string]bool{}
	for _, item := range diskItems {
		if seenDisk[item.ID] {
			t.Fatalf("duplicate trace id %q on disk from concurrent writes", item.ID)
		}
		seenDisk[item.ID] = true
	}
	// Search page of 50 must also have 50 distinct IDs.
	seen := map[string]bool{}
	for _, limit := range []int{50} {
		got, _ := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, Limit: limit})
		for _, r := range got {
			if seen[r.ID] {
				t.Fatalf("duplicate trace id %q from concurrent writes", r.ID)
			}
			seen[r.ID] = true
		}
	}
	if len(seen) != 50 {
		t.Fatalf("distinct ids = %d, want 50", len(seen))
	}
	for _, kind := range []string{WorkerKindSchedulerWorker} {
		byKind, _ := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, WorkerKind: kind, Limit: 50})
		_ = byKind
	}
}

func TestMigrationV17WorkerTraces(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "durable worker traces task", Scope: []string{"legacy.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	hyp, err := store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "legacy hypothesis"})
	if err != nil {
		t.Fatalf("CreateHypothesis: %v", err)
	}
	firstTrace, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID: task.ID, WorkerKind: WorkerKindSchedulerWorker, WorkerRef: hyp.ID, HypothesisID: hyp.ID,
		ToolName: "Bash", ToolOutput: "before reopen",
	})
	if err != nil {
		t.Fatalf("AddWorkerTrace before reopen: %v", err)
	}
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	tracesPath := filepath.Join(engDir, "sessions", "worker_traces.jsonl")
	if info, serr := os.Stat(tracesPath); serr != nil || info.Size() == 0 {
		t.Fatalf("worker_traces.jsonl missing before close: info=%v err=%v", info, serr)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer reopened.Close()

	var applied int
	if err := reopened.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM platform_migrations WHERE version = 17`).Scan(&applied); err != nil || applied != 1 {
		t.Fatalf("migration 17 recorded = %d (err %v), want 1", applied, err)
	}
	legacyTask, err := reopened.GetTask(ctx, task.ID)
	if err != nil || legacyTask.Goal != "durable worker traces task" {
		t.Fatalf("task after reopen = %+v (err %v)", legacyTask, err)
	}
	if _, err := reopened.GetHypothesis(ctx, hyp.ID); err != nil {
		t.Fatalf("hypothesis after reopen: %v", err)
	}

	ts := time.Now().UTC()
	secondTrace, err := reopened.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID: task.ID, WorkerKind: WorkerKindSubagent, WorkerRef: "arun_after", AgentRunID: "arun_after",
		ToolName: "Bash", ToolOutput: "after reopen", CreatedAt: ts,
	})
	if err != nil {
		t.Fatalf("AddWorkerTrace after reopen: %v", err)
	}
	rows, err := reopened.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID})
	if err != nil || len(rows) != 2 || rows[0].ID != secondTrace.ID || rows[1].ID != firstTrace.ID {
		t.Fatalf("SearchWorkerTraces after reopen = %+v (err %v)", rows, err)
	}
}

func TestDeleteTaskRemovesWorkerTraces(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "delete traces"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{TaskID: task.ID, WorkerKind: WorkerKindSubagent, ToolName: "Bash", ToolOutput: "bye"}); err != nil {
		t.Fatalf("AddWorkerTrace: %v", err)
	}
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	tracesPath := filepath.Join(engDir, "sessions", "worker_traces.jsonl")
	if _, err := os.Stat(tracesPath); err != nil {
		t.Fatalf("expected worker_traces.jsonl before DeleteTask: %v", err)
	}
	if err := store.DeleteTask(ctx, task.ID); err != nil {
		t.Fatalf("DeleteTask: %v", err)
	}
	if _, err := os.Stat(tracesPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected worker_traces.jsonl to be removed on DeleteTask, stat err = %v", err)
	}
	if _, err := os.Stat(engDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected engagement dir %s to be removed on DeleteTask, stat err = %v", engDir, err)
	}
	rows, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID})
	if err != nil || len(rows) != 0 {
		t.Fatalf("worker traces after DeleteTask = %d (err %v), want 0", len(rows), err)
	}
}

func TestWorkerTraceRedactsIdentityCustomHeadersRenewalRecipeAndMutatorVars(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "identity and mutator trace redaction"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// 1. upsert_identity with arbitrary custom non-standard auth headers.
	upsertIn := `{
		"role_name": "tenant_a_admin",
		"kind": "custom",
		"headers": {
			"X-Tenant-Principal": "CUSTOM-IDENTITY-HDR-SECRET-991",
			"X-Internal-Mesh-Assertion": "MESH-ASSERTION-SECRET-882",
			"Authorization": "Bearer LIVE-BEARER-773"
		},
		"cookies_raw": "sid=RAW-COOKIE-664",
		"note": "admin identity for tenant A"
	}`
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID:     task.ID,
		WorkerKind: WorkerKindSchedulerWorker,
		ToolName:   "upsert_identity",
		ToolInput:  upsertIn,
		ToolOutput: `{"status":"saved","role_name":"tenant_a_admin","headers":{"X-Tenant-Principal":"CUSTOM-IDENTITY-HDR-SECRET-991"}}`,
		Error:      `failed persisting "headers":{"X-Tenant-Principal":"CUSTOM-IDENTITY-HDR-SECRET-991"}`,
	}); err != nil {
		t.Fatalf("AddWorkerTrace upsert_identity: %v", err)
	}

	// 2. identity_session with renewal_recipe (nested body + custom headers) and renewal_recipe_json.
	sessionIn := `{
		"action": "configure_lifecycle",
		"role_name": "tenant_a_admin",
		"canary_url": "https://api.target.test/v1/me",
		"headers": {
			"X-Custom-SSO": "SSO-CUSTOM-HDR-551"
		},
		"renewal_recipe": {
			"method": "POST",
			"url": "https://api.target.test/auth/refresh",
			"headers": {"X-Refresh-Client": "REFRESH-HDR-SECRET-442"},
			"body": "{\"grant\":\"REFRESH-BODY-SECRET-331\"}"
		},
		"renewal_recipe_json": "{\"body\":\"RENEWAL-JSON-SECRET-220\"}"
	}`
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID:     task.ID,
		WorkerKind: WorkerKindSubagent,
		ToolName:   "identity_session",
		ToolInput:  sessionIn,
		ToolOutput: `configured lifecycle; "renewal_recipe":{"body":"INLINE-RENEWAL-SECRET-119"}`,
	}); err != nil {
		t.Fatalf("AddWorkerTrace identity_session: %v", err)
	}

	// 3. request_mutator with vars and test_run headers.
	mutatorIn := `{
		"action": "upsert",
		"name": "hmac_v2",
		"kind": "sandbox_python",
		"secret": "MUTATOR-HMAC-SECRET-701",
		"vars": {
			"pepper": "MUTATOR-VARS-PEPPER-602",
			"merchant_code": "MUTATOR-VARS-MERCHANT-603"
		},
		"sample_request": {
			"method": "POST",
			"path": "/v1/orders",
			"headers": {
				"Content-Type": "application/json",
				"Location": "https://api.target.test/cb?token=HDR-LOC-TOKEN-504",
				"Cookie": "sid=HDR-COOKIE-505",
				"X-Custom-Signature": "HDR-SIG-506"
			}
		}
	}`
	if _, err := store.AddWorkerTrace(ctx, WorkerTraceInput{
		TaskID:     task.ID,
		WorkerKind: WorkerKindSchedulerWorker,
		ToolName:   "request_mutator",
		ToolInput:  mutatorIn,
		ToolOutput: `{"mutator":"hmac_v2","vars":{"pepper":"MUTATOR-VARS-PEPPER-602"},"headers":{"X-Signature":"SIGNED-DIGEST-507","Content-Type":"application/json"}}`,
	}); err != nil {
		t.Fatalf("AddWorkerTrace request_mutator: %v", err)
	}

	traces, err := store.SearchWorkerTraces(ctx, WorkerTraceFilter{TaskID: task.ID, Limit: 20})
	if err != nil || len(traces) != 3 {
		t.Fatalf("SearchWorkerTraces = %d (err=%v), want 3", len(traces), err)
	}
	rawJSON, err := json.Marshal(traces)
	if err != nil {
		t.Fatalf("marshal traces: %v", err)
	}
	blob := string(rawJSON)

	forbidden := []string{
		"CUSTOM-IDENTITY-HDR-SECRET-991",
		"MESH-ASSERTION-SECRET-882",
		"LIVE-BEARER-773",
		"RAW-COOKIE-664",
		"SSO-CUSTOM-HDR-551",
		"REFRESH-HDR-SECRET-442",
		"REFRESH-BODY-SECRET-331",
		"RENEWAL-JSON-SECRET-220",
		"INLINE-RENEWAL-SECRET-119",
		"MUTATOR-HMAC-SECRET-701",
		"MUTATOR-VARS-PEPPER-602",
		"MUTATOR-VARS-MERCHANT-603",
		"HDR-LOC-TOKEN-504",
		"HDR-COOKIE-505",
		"HDR-SIG-506",
		"SIGNED-DIGEST-507",
	}
	engDir, err := store.EngagementDir(ctx, task.ID)
	if err != nil {
		t.Fatalf("EngagementDir: %v", err)
	}
	onDiskRaw, err := os.ReadFile(filepath.Join(engDir, "sessions", "worker_traces.jsonl"))
	if err != nil {
		t.Fatalf("read on-disk worker_traces.jsonl: %v", err)
	}
	for _, secret := range forbidden {
		if strings.Contains(blob, secret) {
			t.Fatalf("worker trace search leaked secret %q:\n%s", secret, blob)
		}
		if strings.Contains(string(onDiskRaw), secret) {
			t.Fatalf("on-disk worker_traces.jsonl leaked secret %q:\n%s", secret, string(onDiskRaw))
		}
	}

	for _, keep := range []string{
		"tenant_a_admin",
		"https://api.target.test/v1/me",
		"hmac_v2",
		"application/json",
	} {
		if !strings.Contains(blob, keep) {
			t.Fatalf("worker trace lost expected non-secret metadata %q:\n%s", keep, blob)
		}
	}
}
