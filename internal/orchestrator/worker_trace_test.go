package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/api"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func newSchedulerTraceFixture(t *testing.T) (*platform.Store, *platform.Service, platform.Task, platform.Hypothesis, *Scheduler, *runningTask) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	svc := platform.NewService(store)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name: "Worker trace E2E", Goal: "Assess the login endpoint", Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	hyp, err := store.CreateHypothesis(context.Background(), platform.Hypothesis{
		TaskID: task.ID, Domain: "web", TargetValue: "/login",
		Title: "Trace login endpoint token=LABELSECRET-4d5e6f", Priority: 50, RiskLevel: platform.RiskL1LowActive,
	})
	if err != nil {
		t.Fatalf("create hypothesis: %v", err)
	}
	sched := New(Config{
		Cwd:            t.TempDir(),
		Platform:       svc,
		PluginRegistry: plugin.NewRegistry(""),
	})
	rt := &runningTask{taskID: task.ID, wakeCh: make(chan struct{}), done: make(chan struct{})}
	return store, svc, task, hyp, sched, rt
}

func setSchedulerModel(sched *Scheduler, caller *fakeCaller) {
	sched.cfg.ModelTargets = func() []query.ModelTarget {
		return []query.ModelTarget{{ProfileName: "test", Provider: "openai", Model: "test-model", Caller: caller}}
	}
}

func TestSchedulerWorkerRecordsRedactedTracesAndSearchTool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(15*time.Second))
	defer cancel()
	store, svc, task, hyp, sched, rt := newSchedulerTraceFixture(t)

	const (
		authSecret   = "sk-live-scheduler-SECRET-9f3a7c"
		cookieSecret = "SCHEDCOOKIE-7c1b9d"
		errorSecret  = "ERRSECRET-7a8b9c"
		labelSecret  = "LABELSECRET-4d5e6f"
	)
	bashCmd := fmt.Sprintf("printf 'Authorization: Bearer %s\\nCookie: sid=%s\\nlogin page served\\n'", authSecret, cookieSecret)

	var mu sync.Mutex
	var stage int
	var searchResultMsg string
	caller := &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		cur := stage
		stage++
		// Capture only the search_worker_traces tool_result message: the rest of
		// the worker's own conversation legitimately contains raw secrets from
		// the tools it called, which is not what the trace search returned.
		for _, msg := range req.Messages {
			if raw, err := json.Marshal(msg); err == nil && strings.Contains(string(raw), `"tool_use_id":"tu_search_trace_1"`) {
				searchResultMsg = string(raw)
			}
		}
		switch cur {
		case 0:
			// A missing Read makes the engine emit an errored ToolCallEvent whose
			// error text embeds a secret-shaped path component.
			in, _ := json.Marshal(map[string]any{"file_path": "/nonexistent/worker-trace/token=" + errorSecret})
			return &api.MessageResponse{StopReason: "tool_use", Content: []api.ContentBlock{{
				Type: "tool_use", ID: "tu_read_trace_1", Name: "Read", Input: in,
			}}}, nil
		case 1:
			in, _ := json.Marshal(map[string]any{"command": bashCmd})
			return &api.MessageResponse{StopReason: "tool_use", Content: []api.ContentBlock{{
				Type: "tool_use", ID: "tu_bash_trace_1", Name: "Bash", Input: in,
			}}}, nil
		case 2:
			// The worker can read its own shared traces through the read-only
			// search tool; this call must not itself create a trace row.
			in, _ := json.Marshal(map[string]any{"query": "login page served"})
			return &api.MessageResponse{StopReason: "tool_use", Content: []api.ContentBlock{{
				Type: "tool_use", ID: "tu_search_trace_1", Name: "search_worker_traces", Input: in,
			}}}, nil
		default:
			return &api.MessageResponse{StopReason: "end_turn", Content: []api.ContentBlock{{
				Type: "text", Text: "Worker finished after inspecting its trace.",
			}}}, nil
		}
	}}
	setSchedulerModel(sched, caller)

	sched.runBranchWorker(ctx, rt, task, hyp, 0)

	rows, err := store.SearchWorkerTraces(ctx, platform.WorkerTraceFilter{TaskID: task.ID})
	if err != nil {
		t.Fatalf("SearchWorkerTraces: %v", err)
	}
	// Read + Bash rows only: the search_worker_traces call must not be recorded.
	if len(rows) != 2 {
		encoded, _ := json.Marshal(rows)
		t.Fatalf("worker trace rows = %d, want 2 (Read + Bash; search excluded): %s", len(rows), encoded)
	}
	byTool := map[string]platform.WorkerTrace{}
	for _, row := range rows {
		byTool[row.ToolName] = row
	}
	bash, ok := byTool["Bash"]
	if !ok {
		t.Fatalf("no Bash worker trace recorded; rows=%+v", rows)
	}
	read, ok := byTool["Read"]
	if !ok {
		t.Fatalf("no Read worker trace recorded; rows=%+v", rows)
	}
	if _, exists := byTool["search_worker_traces"]; exists {
		t.Fatal("search_worker_traces call was itself recorded as a worker trace")
	}

	// Attribution: scheduler worker, hypothesis id/title, task.
	if bash.WorkerKind != platform.WorkerKindSchedulerWorker || bash.WorkerRef != hyp.ID || bash.HypothesisID != hyp.ID || bash.TaskID != task.ID {
		t.Fatalf("Bash trace attribution = %+v, want scheduler_worker/hyp=%s/task=%s", bash, hyp.ID, task.ID)
	}
	if bash.ToolUseID != "tu_bash_trace_1" || bash.DurationMs < 0 || bash.CreatedAt.IsZero() {
		t.Fatalf("Bash trace metadata = use_id:%q duration:%d created:%v", bash.ToolUseID, bash.DurationMs, bash.CreatedAt)
	}
	if !strings.Contains(bash.WorkerLabel, "<redacted>") || strings.Contains(bash.WorkerLabel, labelSecret) || !strings.Contains(bash.WorkerLabel, "Trace login endpoint") {
		t.Fatalf("Bash worker label was not scrubbed/bounded correctly: %q", bash.WorkerLabel)
	}
	if bash.IsError {
		t.Fatalf("successful Bash trace marked is_error: %+v", bash)
	}
	// Input and output summaries are scrubbed and still useful.
	if strings.Contains(bash.InputSummary, authSecret) || strings.Contains(bash.InputSummary, cookieSecret) || strings.Contains(bash.OutputSummary, authSecret) || strings.Contains(bash.OutputSummary, cookieSecret) {
		t.Fatalf("Bash trace leaked secrets: input=%q output=%q", bash.InputSummary, bash.OutputSummary)
	}
	if !strings.Contains(bash.InputSummary, "<redacted>") || !strings.Contains(bash.OutputSummary, "<redacted>") {
		t.Fatalf("Bash trace missing redaction markers: input=%q output=%q", bash.InputSummary, bash.OutputSummary)
	}
	if !strings.Contains(bash.OutputSummary, "login page served") {
		t.Fatalf("Bash trace lost ordinary output content: %q", bash.OutputSummary)
	}

	// Errored Read call: is_error + error summary recorded and scrubbed.
	if !read.IsError || strings.TrimSpace(read.ErrorSummary) == "" {
		t.Fatalf("Read trace is_error=%v error_summary=%q, want true + non-empty", read.IsError, read.ErrorSummary)
	}
	if strings.Contains(read.ErrorSummary, errorSecret) || strings.Contains(read.InputSummary, errorSecret) {
		t.Fatalf("Read trace leaked secret from errored path: input=%q error=%q", read.InputSummary, read.ErrorSummary)
	}

	// Nothing persisted anywhere in the task may contain a secret.
	encoded, _ := json.Marshal(rows)
	for _, secret := range []string{authSecret, cookieSecret, errorSecret, labelSecret} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("worker trace search leaked secret %q: %s", secret, encoded)
		}
	}

	// The worker's own search_worker_traces call saw the shared trace and the
	// untrusted-data note; only that tool_result is inspected for leakage.
	if !strings.Contains(searchResultMsg, bash.ID) || !strings.Contains(searchResultMsg, "UNTRUSTED DATA") {
		t.Fatalf("worker's search_worker_traces result missing trace id/note; result=%s", searchResultMsg)
	}
	for _, secret := range []string{authSecret, cookieSecret, errorSecret, labelSecret} {
		if strings.Contains(searchResultMsg, secret) {
			t.Fatalf("worker's search result exposed secret %q to the model: %s", secret, searchResultMsg)
		}
	}

	// The same read-only tool works from a task-bound session and stays scoped.
	taskTools := tools.NewPlatformToolsForTask(svc, "sess_worker_trace_e2e", task.ID)
	var searchTool types.Tool
	for _, candidate := range taskTools {
		if candidate.Name() == "search_worker_traces" {
			searchTool = candidate
		}
	}
	if searchTool == nil {
		t.Fatal("search_worker_traces not present in task-bound platform tools")
	}
	args, _ := json.Marshal(map[string]any{"query": "login page served"})
	res, err := searchTool.Call(ctx, args, &types.ToolContext{ToolUseId: "tu_search_tool_1"}, nil, nil, nil)
	if err != nil || res.Error != nil {
		t.Fatalf("search_worker_traces call err=%v resultErr=%v", err, res.Error)
	}
	out := fmt.Sprint(res.Output)
	if !strings.Contains(out, bash.ID) || !strings.Contains(out, "UNTRUSTED DATA") || strings.Contains(out, authSecret) || strings.Contains(out, cookieSecret) {
		t.Fatalf("search_worker_traces output = %s", out)
	}

	// Cross-task isolation: another task sees none of these rows, and the
	// bound session rejects an explicit other task_id.
	otherTask, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "other task"})
	if err != nil {
		t.Fatalf("create other task: %v", err)
	}
	otherRows, err := store.SearchWorkerTraces(ctx, platform.WorkerTraceFilter{TaskID: otherTask.ID})
	if err != nil || len(otherRows) != 0 {
		t.Fatalf("other task search rows = %d (err %v), want 0", len(otherRows), err)
	}
	crossArgs, _ := json.Marshal(map[string]any{"task_id": otherTask.ID})
	crossRes, err := searchTool.Call(ctx, crossArgs, &types.ToolContext{ToolUseId: "tu_search_tool_2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("cross-task search returned transport error: %v", err)
	}
	if crossRes.Error == nil {
		t.Fatalf("bound task search with another task_id succeeded: %q", fmt.Sprint(crossRes.Output))
	}
	if !strings.Contains(crossRes.Error.Error(), "bound task") || strings.Contains(fmt.Sprint(crossRes.Output), bash.ID) {
		t.Fatalf("cross-task search error = %v output=%q", crossRes.Error, fmt.Sprint(crossRes.Output))
	}
}

func TestSchedulerPlannerRecordsPlannerTrace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), scaledTestTimeout(15*time.Second))
	defer cancel()
	store, _, task, _, sched, rt := newSchedulerTraceFixture(t)

	var mu sync.Mutex
	var stage int
	var lastRequest string
	caller := &fakeCaller{fn: func(req api.MessageRequest) (*api.MessageResponse, error) {
		mu.Lock()
		defer mu.Unlock()
		cur := stage
		stage++
		if raw, err := json.Marshal(req.Messages); err == nil {
			lastRequest = string(raw)
		}
		switch cur {
		case 0:
			return &api.MessageResponse{StopReason: "tool_use", Content: []api.ContentBlock{{
				Type: "tool_use", ID: "tu_planner_list_1", Name: "list_hypotheses", Input: json.RawMessage(`{}`),
			}}}, nil
		case 1:
			in, _ := json.Marshal(map[string]any{"worker_kind": "scheduler_worker", "query": "login"})
			return &api.MessageResponse{StopReason: "tool_use", Content: []api.ContentBlock{{
				Type: "tool_use", ID: "tu_planner_search_1", Name: "search_worker_traces", Input: in,
			}}}, nil
		default:
			return &api.MessageResponse{StopReason: "end_turn", Content: []api.ContentBlock{{
				Type: "text", Text: "Planner pass complete.",
			}}}, nil
		}
	}}
	setSchedulerModel(sched, caller)

	if err := sched.runPlannerPass(ctx, rt, task, nil); err != nil {
		t.Fatalf("runPlannerPass: %v", err)
	}
	rows, err := store.SearchWorkerTraces(ctx, platform.WorkerTraceFilter{TaskID: task.ID})
	if err != nil {
		t.Fatalf("SearchWorkerTraces: %v", err)
	}
	if len(rows) != 1 {
		encoded, _ := json.Marshal(rows)
		t.Fatalf("planner trace rows = %d, want 1 (list_hypotheses; search excluded): %s", len(rows), encoded)
	}
	row := rows[0]
	if row.WorkerKind != platform.WorkerKindPlanner {
		t.Fatalf("planner trace worker_kind = %q, want planner", row.WorkerKind)
	}
	if !strings.HasPrefix(row.WorkerRef, "planner_"+task.ID+"_") {
		t.Fatalf("planner trace worker_ref = %q, want planner_<task>_<nano> pass id", row.WorkerRef)
	}
	if row.WorkerLabel != "planner" || row.HypothesisID != "" || row.TaskID != task.ID {
		t.Fatalf("planner trace attribution = %+v", row)
	}
	if row.ToolName != "list_hypotheses" || row.ToolUseID != "tu_planner_list_1" {
		t.Fatalf("planner trace tool = %q/%q, want list_hypotheses/tu_planner_list_1", row.ToolName, row.ToolUseID)
	}
	if !strings.Contains(lastRequest, "UNTRUSTED DATA") {
		t.Fatalf("planner's search_worker_traces call did not return the untrusted-data note: %s", lastRequest)
	}
	// The planner's search tool call is not itself recorded.
	for _, r := range rows {
		if r.ToolName == "search_worker_traces" {
			t.Fatal("planner search_worker_traces call was recorded as a trace")
		}
	}
}
