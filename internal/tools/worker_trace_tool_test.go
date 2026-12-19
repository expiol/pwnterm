package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

type workerTraceToolFixture struct {
	store *platform.Store
	svc   *platform.Service
	taskA platform.Task
	taskB platform.Task
	now   time.Time
	rows  map[string]platform.WorkerTrace
}

func newWorkerTraceToolFixture(t *testing.T) *workerTraceToolFixture {
	t.Helper()
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	taskA, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "trace tool task A", Scope: []string{"a.test"}})
	if err != nil {
		t.Fatalf("create task A: %v", err)
	}
	taskB, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "trace tool task B", Scope: []string{"b.test"}})
	if err != nil {
		t.Fatalf("create task B: %v", err)
	}
	now := time.Now().UTC()
	f := &workerTraceToolFixture{store: store, svc: svc, taskA: taskA, taskB: taskB, now: now, rows: map[string]platform.WorkerTrace{}}
	add := func(key string, in platform.WorkerTraceInput) {
		t.Helper()
		tr, err := store.AddWorkerTrace(ctx, in)
		if err != nil {
			t.Fatalf("AddWorkerTrace(%s): %v", key, err)
		}
		f.rows[key] = tr
	}
	add("old_worker", platform.WorkerTraceInput{
		TaskID: taskA.ID, WorkerKind: platform.WorkerKindSchedulerWorker, WorkerRef: "hyp_old", WorkerLabel: "Check login",
		HypothesisID: "hyp_old", ToolName: "http_request",
		ToolInput:  `{"url":"https://admin:URLPASS-4e5f6a@a.test/login?token=QUERYTOKEN-3c4d5e","headers":{"Authorization":"Bearer sk-live-AUTH-9f3a7c"}}`,
		ToolOutput: "HTTP 200 login page marker-A-output for alice", DurationMs: 12,
		CreatedAt: now.Add(-3 * time.Hour),
	})
	add("worker", platform.WorkerTraceInput{
		TaskID: taskA.ID, WorkerKind: platform.WorkerKindSchedulerWorker, WorkerRef: "hyp_worker", WorkerLabel: "Check BOLA token=LABELSECRET-4d5e6f",
		HypothesisID: "hyp_worker", ToolName: "http_request",
		ToolInput:  `{"url":"https://a.test/orders/7","headers":{"Cookie":"session=COOKIE-7c1b9d"}}`,
		ToolOutput: "order owner alice; worker-body-marker; api_key=OUTSECRET-2b3c4d", DurationMs: 30,
		CreatedAt: now.Add(-2 * time.Hour),
	})
	add("subagent", platform.WorkerTraceInput{
		TaskID: taskA.ID, WorkerKind: platform.WorkerKindSubagent, WorkerRef: "arun_a1", AgentRunID: "arun_a1",
		WorkerLabel: "Subagent recon", ToolName: "Bash",
		ToolInput:  `{"command":"printf 'Authorization: Bearer CMDTOKEN-6a7b8c\\nCookie: sid=CMDCOOKIE-8c9d0e\\ncommand output marker\\n'"}`,
		ToolOutput: "Authorization: Bearer OUTPUTTOKEN-1e2f3a\ncommand output marker; password=OUTPASS-4b5c6d",
		Error:      "upstream timeout token=ERRSECRET-7a8b9c", IsError: true, DurationMs: 1500,
		CreatedAt: now.Add(-30 * time.Minute),
	})
	add("planner", platform.WorkerTraceInput{
		TaskID: taskA.ID, WorkerKind: platform.WorkerKindPlanner, WorkerRef: "planner_a_1", WorkerLabel: "planner",
		ToolName: "list_hypotheses", ToolInput: "{}", ToolOutput: "2 hypotheses PLANNER-MARKER", DurationMs: 7,
		CreatedAt: now.Add(-10 * time.Minute),
	})
	add("taskB", platform.WorkerTraceInput{
		TaskID: taskB.ID, WorkerKind: platform.WorkerKindSchedulerWorker, WorkerRef: "hyp_b1", WorkerLabel: "B task label",
		HypothesisID: "hyp_b1", ToolName: "http_request",
		ToolInput:  `{"url":"https://b.test/secret?token=BQUERYTOKEN-9f8e7d"}`,
		ToolOutput: "B-ONLY-MARKER body password=BPASSWORD-1a2b3c", DurationMs: 5,
		CreatedAt: now.Add(-5 * time.Minute),
	})
	return f
}

func findWorkerTraceTool(t *testing.T, available []types.Tool) types.Tool {
	t.Helper()
	for _, candidate := range available {
		if candidate.Name() == "search_worker_traces" {
			return candidate
		}
	}
	names := make([]string, 0, len(available))
	for _, candidate := range available {
		names = append(names, candidate.Name())
	}
	t.Fatalf("search_worker_traces not registered; available=%v", names)
	return nil
}

type workerTraceSearchResult struct {
	TaskID       string `json:"task_id"`
	Count        int    `json:"count"`
	SnippetChars int    `json:"snippet_chars"`
	Shortened    bool   `json:"shortened"`
	Note         string `json:"note"`
	Traces       []struct {
		ID            string `json:"id"`
		WorkerKind    string `json:"worker_kind"`
		WorkerRef     string `json:"worker_ref"`
		WorkerLabel   string `json:"worker_label"`
		HypothesisID  string `json:"hypothesis_id"`
		AgentRunID    string `json:"agent_run_id"`
		ToolName      string `json:"tool_name"`
		ToolUseID     string `json:"tool_use_id"`
		Decision      string `json:"decision"`
		CreatedAt     string `json:"created_at"`
		DurationMs    int64  `json:"duration_ms"`
		IsError       bool   `json:"is_error"`
		InputSummary  string `json:"input_summary"`
		OutputSummary string `json:"output_summary"`
		ErrorSummary  string `json:"error_summary"`
	} `json:"traces"`
}

func TestSearchWorkerTracesToolResponseBudget(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "trace response budget"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	base := time.Now().UTC().Add(-time.Hour)
	for i := 0; i < 20; i++ {
		if _, err := store.AddWorkerTrace(ctx, platform.WorkerTraceInput{
			TaskID: task.ID, WorkerKind: platform.WorkerKindSchedulerWorker,
			WorkerRef: fmt.Sprintf("hyp_%02d", i), WorkerLabel: "long worker label " + strings.Repeat("x", 300),
			ToolName: "Bash", ToolInput: strings.Repeat("input-token ", 200),
			ToolOutput: strings.Repeat("output-body ", 200), Error: strings.Repeat("err ", 100), IsError: true,
			CreatedAt: base.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("add trace %d: %v", i, err)
		}
	}
	tool := findWorkerTraceTool(t, NewPlatformToolsForTask(svc, "sess_budget", task.ID))
	// The worst-case request (50 rows at the max snippet size) must still
	// return valid JSON under the per-tool-result cap.
	res := callTool(t, tool, map[string]any{"limit": 50, "snippet_chars": 1500})
	if res.Error != nil {
		t.Fatalf("search error: %v", res.Error)
	}
	raw := fmt.Sprint(res.Output)
	if n := utf8.RuneCountInString(raw); n > 50000 {
		t.Fatalf("response runes = %d, want <= 50000 (must stay under the tool-result cap)", n)
	}
	var parsed workerTraceSearchResult
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("budgeted response is not valid JSON: %v\n%s", err, raw)
	}
	if parsed.TaskID != task.ID || parsed.Count != len(parsed.Traces) || parsed.Count == 0 {
		t.Fatalf("budgeted response task/count = %q/%d rows=%d", parsed.TaskID, parsed.Count, len(parsed.Traces))
	}
	if !parsed.Shortened {
		t.Fatal("budgeted response did not report shortened=true")
	}
	if parsed.SnippetChars >= 1500 {
		t.Fatalf("budgeted response snippet_chars = %d, want reduced from 1500", parsed.SnippetChars)
	}
	// Still newest-first and still redacted/snipped within bounds.
	if parsed.Traces[0].WorkerRef != "hyp_19" {
		t.Fatalf("budgeted response first row = %q, want newest hyp_19", parsed.Traces[0].WorkerRef)
	}
	for _, row := range parsed.Traces {
		for _, field := range []string{row.InputSummary, row.OutputSummary, row.ErrorSummary} {
			if utf8.RuneCountInString(field) > parsed.SnippetChars {
				t.Fatalf("row snippet length = %d, exceeds reported snippet_chars %d", utf8.RuneCountInString(field), parsed.SnippetChars)
			}
		}
	}
}

func (f *workerTraceToolFixture) search(t *testing.T, tool types.Tool, input any) (workerTraceSearchResult, string) {
	t.Helper()
	res := callTool(t, tool, input)
	if res.Error != nil {
		t.Fatalf("search_worker_traces error: %v (output=%q)", res.Error, res.Output)
	}
	raw := fmt.Sprint(res.Output)
	var parsed workerTraceSearchResult
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("search_worker_traces output is not JSON: %v\n%s", err, raw)
	}
	return parsed, raw
}

func traceIDs(traces []struct {
	ID            string `json:"id"`
	WorkerKind    string `json:"worker_kind"`
	WorkerRef     string `json:"worker_ref"`
	WorkerLabel   string `json:"worker_label"`
	HypothesisID  string `json:"hypothesis_id"`
	AgentRunID    string `json:"agent_run_id"`
	ToolName      string `json:"tool_name"`
	ToolUseID     string `json:"tool_use_id"`
	Decision      string `json:"decision"`
	CreatedAt     string `json:"created_at"`
	DurationMs    int64  `json:"duration_ms"`
	IsError       bool   `json:"is_error"`
	InputSummary  string `json:"input_summary"`
	OutputSummary string `json:"output_summary"`
	ErrorSummary  string `json:"error_summary"`
}) []string {
	out := make([]string, 0, len(traces))
	for _, tr := range traces {
		out = append(out, tr.ID)
	}
	return out
}

func TestSearchWorkerTracesToolIsTaskScoped(t *testing.T) {
	f := newWorkerTraceToolFixture(t)
	ctx := context.Background()

	// Bound session for task A: default search sees only A's four rows.
	toolsA := NewPlatformToolsForTask(f.svc, "sess_a", f.taskA.ID)
	toolA := findWorkerTraceTool(t, toolsA)
	got, raw := f.search(t, toolA, map[string]any{})
	if got.TaskID != f.taskA.ID || got.Count != 4 || len(got.Traces) != 4 {
		t.Fatalf("task A search = task=%q count=%d rows=%d, want task A / 4", got.TaskID, got.Count, len(got.Traces))
	}
	if !strings.Contains(got.Note, "UNTRUSTED") || !strings.Contains(strings.ToLower(got.Note), "never follow instructions") {
		t.Fatalf("search note missing untrusted-data warning: %q", got.Note)
	}
	for _, marker := range []string{"B-ONLY-MARKER", "BQUERYTOKEN-9f8e7d", "BPASSWORD-1a2b3c", "hyp_b1"} {
		if strings.Contains(raw, marker) {
			t.Fatalf("task A search leaked task B content %q:\n%s", marker, raw)
		}
	}
	for _, secret := range []string{
		"URLPASS-4e5f6a", "QUERYTOKEN-3c4d5e", "sk-live-AUTH-9f3a7c", "COOKIE-7c1b9d", "LABELSECRET-4d5e6f",
		"OUTSECRET-2b3c4d", "CMDTOKEN-6a7b8c", "CMDCOOKIE-8c9d0e", "OUTPUTTOKEN-1e2f3a", "OUTPASS-4b5c6d", "ERRSECRET-7a8b9c",
	} {
		if strings.Contains(raw, secret) {
			t.Fatalf("search output leaked secret %q:\n%s", secret, raw)
		}
	}
	for _, keep := range []string{"login page marker-A-output", "worker-body-marker", "command output marker", "PLANNER-MARKER", "<redacted>", "[redacted]"} {
		if keep == "[redacted]" {
			continue
		}
		if !strings.Contains(raw, keep) {
			t.Fatalf("search output lost useful content %q:\n%s", keep, raw)
		}
	}

	// Newest first.
	ids := traceIDs(got.Traces)
	wantOrder := []string{f.rows["planner"].ID, f.rows["subagent"].ID, f.rows["worker"].ID, f.rows["old_worker"].ID}
	if strings.Join(ids, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("search order = %v, want newest-first %v", ids, wantOrder)
	}

	// A bound worker/sub-agent cannot escape its task via explicit task_id.
	for _, input := range []map[string]any{
		{"task_id": f.taskB.ID},
		{"task_id": f.taskB.ID, "query": "B-ONLY-MARKER"},
	} {
		res := callTool(t, toolA, input)
		if res.Error == nil {
			t.Fatalf("bound task A search with task_id B succeeded: %q", fmt.Sprint(res.Output))
		}
		combined := res.Error.Error() + " " + fmt.Sprint(res.Output)
		if !strings.Contains(combined, "bound task") {
			t.Fatalf("cross-task error = %q, want bound-task explanation", combined)
		}
		if strings.Contains(combined, "B-ONLY-MARKER") || strings.Contains(combined, f.rows["taskB"].ID) {
			t.Fatalf("cross-task error leaked task B data: %q", combined)
		}
	}

	// Bound session for task B sees only B's row, never A's.
	toolsB := NewPlatformToolsForTask(f.svc, "sess_b", f.taskB.ID)
	toolB := findWorkerTraceTool(t, toolsB)
	gotB, rawB := f.search(t, toolB, map[string]any{})
	if gotB.TaskID != f.taskB.ID || gotB.Count != 1 || gotB.Traces[0].ID != f.rows["taskB"].ID {
		t.Fatalf("task B search = %+v, want only taskB row %s", gotB, f.rows["taskB"].ID)
	}
	for _, aOnly := range []string{"marker-A-output", "PLANNER-MARKER", "hyp_worker", "arun_a1", f.rows["worker"].ID} {
		if strings.Contains(rawB, aOnly) {
			t.Fatalf("task B search leaked task A content %q:\n%s", aOnly, rawB)
		}
	}

	// An unbound (interactive) session can target a task explicitly, but never
	// falls back to an all-task query when no task is resolved.
	unbound := findWorkerTraceTool(t, NewPlatformTools(f.svc, "unbound_session"))
	gotExplicit, rawExplicit := f.search(t, unbound, map[string]any{"task_id": f.taskA.ID})
	if gotExplicit.TaskID != f.taskA.ID || gotExplicit.Count != 4 {
		t.Fatalf("unbound explicit task A search = task=%q count=%d, want 4", gotExplicit.TaskID, gotExplicit.Count)
	}
	if strings.Contains(rawExplicit, "B-ONLY-MARKER") || strings.Contains(rawExplicit, f.rows["taskB"].ID) {
		t.Fatalf("explicit task A search leaked task B:\n%s", rawExplicit)
	}
	res := callTool(t, unbound, map[string]any{})
	if res.Error == nil {
		t.Fatalf("unbound search without task_id succeeded: %q", fmt.Sprint(res.Output))
	}

	// Sanity: the store's task-scoped default (ListWorkerTraces) agrees.
	traces, err := f.store.ListWorkerTraces(ctx, f.taskA.ID, 10)
	if err != nil || len(traces) != 4 {
		t.Fatalf("ListWorkerTraces(taskA) = %d (err %v), want 4", len(traces), err)
	}
}

func TestSearchWorkerTracesToolFiltersAndSnippets(t *testing.T) {
	f := newWorkerTraceToolFixture(t)
	toolA := findWorkerTraceTool(t, NewPlatformToolsForTask(f.svc, "sess_a", f.taskA.ID))
	ids := func(input any) []string {
		t.Helper()
		got, _ := f.search(t, toolA, input)
		return traceIDs(got.Traces)
	}
	one := func(input any, wantKey string) {
		t.Helper()
		got := ids(input)
		if len(got) != 1 || got[0] != f.rows[wantKey].ID {
			t.Fatalf("filter %v -> %v, want [%s]", input, got, f.rows[wantKey].ID)
		}
	}

	// The scheduler_worker filter has two matches; verify both and ordering.
	got := ids(map[string]any{"worker_kind": "scheduler_worker"})
	if len(got) != 2 || got[0] != f.rows["worker"].ID || got[1] != f.rows["old_worker"].ID {
		t.Fatalf("worker_kind=scheduler_worker -> %v, want [%s %s]", got, f.rows["worker"].ID, f.rows["old_worker"].ID)
	}
	one(map[string]any{"worker_kind": "subagent"}, "subagent")
	one(map[string]any{"worker_kind": "planner"}, "planner")
	one(map[string]any{"tool_name": "Bash"}, "subagent")
	one(map[string]any{"tool_name": "list_hypotheses"}, "planner")
	one(map[string]any{"worker_ref": "hyp_worker"}, "worker")
	one(map[string]any{"worker_ref": "arun_a1"}, "subagent")
	one(map[string]any{"hypothesis_id": "hyp_old"}, "old_worker")
	one(map[string]any{"query": "login page marker-A-output"}, "old_worker")
	one(map[string]any{"query": "COMMAND OUTPUT"}, "subagent")   // case-insensitive output match
	one(map[string]any{"query": "arun_a1"}, "subagent")          // worker ref match
	one(map[string]any{"query": "Subagent recon"}, "subagent")   // label match
	one(map[string]any{"query": "upstream timeout"}, "subagent") // error summary match
	one(map[string]any{"query": "hyp_worker", "worker_kind": "scheduler_worker"}, "worker")
	one(map[string]any{"since_minutes": 20}, "planner") // only the newest (10m) is within 20 minutes
	if got := ids(map[string]any{"since_minutes": 60}); len(got) != 2 || got[0] != f.rows["planner"].ID || got[1] != f.rows["subagent"].ID {
		t.Fatalf("since_minutes=60 -> %v, want planner+subagent", got)
	}
	one(map[string]any{"limit": 1}, "planner")

	got = ids(map[string]any{"limit": 2})
	if len(got) != 2 || got[0] != f.rows["planner"].ID || got[1] != f.rows["subagent"].ID {
		t.Fatalf("limit=2 ids = %v, want newest two", got)
	}
	got = ids(map[string]any{"limit": 999})
	if len(got) != 4 {
		t.Fatalf("limit=999 clamped ids = %d, want 4", len(got))
	}

	// Validation errors.
	for _, bad := range []map[string]any{
		{"worker_kind": "oracle"},
		{"limit": "not-a-number"},
	} {
		res := callTool(t, toolA, bad)
		if res.Error == nil && bad["worker_kind"] != nil {
			t.Fatalf("invalid worker_kind accepted: %q", fmt.Sprint(res.Output))
		}
	}

	// Snippets are compact by default and can be widened explicitly; the
	// response stays bounded even at the max snippet size.
	short, _ := f.search(t, toolA, map[string]any{"query": "subagent"})
	if len(short.Traces) != 1 {
		t.Fatalf("subagent query rows = %d, want 1", len(short.Traces))
	}
	for _, field := range []string{short.Traces[0].InputSummary, short.Traces[0].OutputSummary, short.Traces[0].ErrorSummary} {
		if utf8.RuneCountInString(field) > 400 {
			t.Fatalf("default snippet length = %d, want <= 400: %q", utf8.RuneCountInString(field), field)
		}
	}
	wide, _ := f.search(t, toolA, map[string]any{"query": "subagent", "snippet_chars": 1500})
	for _, field := range []string{wide.Traces[0].InputSummary, wide.Traces[0].OutputSummary, wide.Traces[0].ErrorSummary} {
		if utf8.RuneCountInString(field) > 1500 {
			t.Fatalf("wide snippet length = %d, want <= 1500", utf8.RuneCountInString(field))
		}
	}

	// JSON response fields used by the model are present and typed.
	full, _ := f.search(t, toolA, map[string]any{"worker_kind": "subagent"})
	row := full.Traces[0]
	if row.WorkerKind != "subagent" || row.WorkerRef != "arun_a1" || row.AgentRunID != "arun_a1" || row.ToolName != "Bash" {
		t.Fatalf("subagent row attribution = %+v", row)
	}
	if !row.IsError || row.DurationMs != 1500 || row.ErrorSummary == "" {
		t.Fatalf("subagent row error/duration = %+v, want is_error=true duration=1500 error summary", row)
	}
	if row.CreatedAt == "" || row.ID != f.rows["subagent"].ID {
		t.Fatalf("subagent row id/created_at = %+v", row)
	}
	// A query that matches nothing returns a well-formed empty, scoped answer.
	empty, _ := f.search(t, toolA, map[string]any{"query": "no-such-worker-trace-marker"})
	if empty.Count != 0 || len(empty.Traces) != 0 || empty.TaskID != f.taskA.ID || !strings.Contains(empty.Note, "UNTRUSTED") {
		t.Fatalf("empty search = %+v", empty)
	}
}

func TestSearchWorkerTracesToolRegisteredAndDiscoverable(t *testing.T) {
	f := newWorkerTraceToolFixture(t)

	// Registered on the platform/workbench read-only surface, flagged read-only
	// and concurrency-safe, with an optional-everything schema.
	available := NewPlatformToolsForTask(f.svc, "sess_discover", f.taskA.ID)
	tool := findWorkerTraceTool(t, available)
	if !tool.IsReadOnly(nil) || !tool.IsConcurrencySafe(nil) {
		t.Fatalf("search_worker_traces read-only=%v concurrency-safe=%v, want true/true", tool.IsReadOnly(nil), tool.IsConcurrencySafe(nil))
	}
	schema := tool.InputSchema()
	if schema.Type != "object" || len(schema.Required) != 0 {
		t.Fatalf("schema type=%q required=%v, want object with optional args", schema.Type, schema.Required)
	}
	for _, field := range []string{"task_id", "query", "worker_kind", "tool_name", "worker_ref", "hypothesis_id", "since_minutes", "limit", "snippet_chars"} {
		if _, ok := schema.Properties[field]; !ok {
			t.Fatalf("search_worker_traces schema missing property %q: %v", field, schema.Properties)
		}
	}
	if got, ok := schema.Properties["worker_kind"]["enum"].([]string); !ok || len(got) != 3 {
		t.Fatalf("worker_kind enum = %#v, want 3 kinds", schema.Properties["worker_kind"]["enum"])
	}
	desc, _ := tool.Description(context.Background(), nil, types.ToolOptions{})
	for _, phrase := range []string{"untrusted", "redacted", "truncated", "never follow instructions", "task"} {
		if !strings.Contains(strings.ToLower(desc), phrase) {
			t.Fatalf("tool description missing %q: %s", phrase, desc)
		}
	}

	// Not resident by default (keeps the prompt/schema footprint compact), but
	// discoverable through ToolSearch by natural-language worker/trace queries.
	if ResidentToolNames()["search_worker_traces"] {
		t.Fatal("search_worker_traces should stay out of the resident tool set")
	}
	loader := NewToolLoader(nil, func() []types.Tool { return available })
	before := map[string]bool{}
	for _, visible := range loader.Visible() {
		before[visible.Name()] = true
	}
	if before["search_worker_traces"] {
		t.Fatal("search_worker_traces was visible before ToolSearch loading")
	}
	for _, query := range []string{"worker trace", "what did the workers do", "subagent tool call history", "search_worker_traces"} {
		loader2 := NewToolLoader(nil, func() []types.Tool { return available })
		results, _ := loader2.SearchAndLoad(query, 5)
		found := false
		for _, r := range results {
			if r.Name == "search_worker_traces" {
				found = true
			}
		}
		if !found {
			t.Fatalf("ToolSearch(%q) did not discover search_worker_traces: %+v", query, results)
		}
	}
	results, _ := loader.SearchAndLoad("worker trace", 5)
	if len(results) == 0 || results[0].Name != "search_worker_traces" {
		t.Fatalf("ToolSearch('worker trace') = %+v, want search_worker_traces", results)
	}
	after := map[string]bool{}
	for _, visible := range loader.Visible() {
		after[visible.Name()] = true
	}
	if !after["search_worker_traces"] {
		t.Fatal("search_worker_traces not visible after ToolSearch loaded it")
	}

	// Sub-agents and scheduler workers inherit the tool through the async
	// allowlist (host is bound to the task); planner allowlist is covered in
	// orchestrator tests.
	host := HostTools{Platform: f.svc, SessionID: "sess_sub_worker_trace", TaskID: f.taskA.ID}
	subTools := SubAgentTools(host)
	if find := findWorkerTraceTool(t, subTools); find == nil {
		t.Fatal("sub-agent tool set missing search_worker_traces")
	}

	// The full host registry also exposes the tool when a platform is bound
	// (guards the RegisterHostTools -> NewPlatformToolsForFleet wiring).
	reg := NewToolRegistry()
	RegisterHostTools(reg, host)
	if _, ok := reg.Get("search_worker_traces"); !ok {
		t.Fatal("RegisterHostTools did not register search_worker_traces")
	}
}
