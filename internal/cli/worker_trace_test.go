package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// subAgentTraceServer is a minimal OpenAI-compatible mock: the first request
// returns a Bash tool call that echoes credential-shaped text, the second
// returns the final report.
type subAgentTraceServer struct {
	mu       sync.Mutex
	stage    int
	systems  []string
	commands []string
	server   *httptest.Server
}

func newSubAgentTraceServer(t *testing.T, command string) *subAgentTraceServer {
	t.Helper()
	m := &subAgentTraceServer{}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var body struct {
			Model    string           `json:"model"`
			Messages []map[string]any `json:"messages"`
		}
		if err := json.Unmarshal(rawBody, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		stage := m.stage
		m.stage++
		for _, msg := range body.Messages {
			if msg["role"] == "system" {
				if text, ok := msg["content"].(string); ok {
					m.systems = append(m.systems, text)
				}
			}
		}
		m.mu.Unlock()

		message := map[string]any{"role": "assistant"}
		finish := "stop"
		if stage == 0 {
			args, _ := json.Marshal(map[string]any{"command": command})
			m.mu.Lock()
			m.commands = append(m.commands, string(args))
			m.mu.Unlock()
			finish = "tool_calls"
			message["content"] = ""
			message["tool_calls"] = []map[string]any{{
				"id":   "call_bash_trace_1",
				"type": "function",
				"function": map[string]any{
					"name":      "Bash",
					"arguments": string(args),
				},
			}}
		} else {
			message["content"] = "Delegated report: ran the harmless printf command and inspected its output."
		}
		promptTokens := len(rawBody) / 4
		if promptTokens < 100 {
			promptTokens = 100
		}
		resp := map[string]any{
			"id":      "chatcmpl-subagent-trace",
			"object":  "chat.completion",
			"created": 1,
			"model":   body.Model,
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
			"usage":   map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *subAgentTraceServer) requestCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.stage
}

func findCLISearchTraceTool(t *testing.T, available []types.Tool) types.Tool {
	t.Helper()
	for _, candidate := range available {
		if candidate.Name() == "search_worker_traces" {
			return candidate
		}
	}
	t.Fatalf("search_worker_traces not found in %d platform tools", len(available))
	return nil
}

func TestSubAgentRecordsRedactedTraceForResolvedTask(t *testing.T) {
	setupEvalWorkspace(t)
	activeTaskID := createPlaybookCLITask(t, "Assess example.com externally")
	explicitTaskID := createPlaybookCLITask(t, "Audit /api/orders for IDOR/BOLA cross-tenant object access")

	const (
		authSecret   = "sk-live-subagent-SECRET-5e6f7a"
		cookieSecret = "SUBCOOKIE-8b9c0d"
	)
	cmd := fmt.Sprintf("printf 'Authorization: Bearer %s\\nCookie: sid=%s\\nsubagent output marker\\n'", authSecret, cookieSecret)
	mock := newSubAgentTraceServer(t, cmd)

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mock.server.URL + "/v1",
		APIKey:      "sk-subagent-trace-test",
		Model:       "eval-local-model",
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "session_subagent_trace",
		TaskID:      activeTaskID, // UI-active task A
		MaxTurns:    4,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	// Explicit EngagementTaskID B differs from the active task A: the trace
	// must follow the run's resolved task (B), not the active task.
	result, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		ID:               "arun_cli_trace_1",
		Description:      "Trace subagent run",
		EngagementTaskID: explicitTaskID,
	}, "Run a harmless printf command and report what it printed.")
	if err != nil {
		t.Fatalf("runSubAgent: %v", err)
	}
	if !strings.Contains(result, "Delegated report") {
		t.Fatalf("unexpected sub-agent result: %q", result)
	}
	if got := mock.requestCount(); got != 2 {
		t.Fatalf("sub-agent model requests = %d, want 2 (Bash call + final)", got)
	}
	store := app.platform.Store()
	if store == nil {
		t.Fatal("app platform store is nil")
	}

	rowsB, err := store.SearchWorkerTraces(context.Background(), platform.WorkerTraceFilter{TaskID: explicitTaskID})
	if err != nil {
		t.Fatalf("SearchWorkerTraces(task B): %v", err)
	}
	if len(rowsB) != 1 {
		encoded, _ := json.Marshal(rowsB)
		t.Fatalf("subagent trace rows for explicit task B = %d, want 1: %s", len(rowsB), encoded)
	}
	row := rowsB[0]
	if row.TaskID != explicitTaskID {
		t.Fatalf("subagent trace task_id = %q, want resolved task %q (active task is %q)", row.TaskID, explicitTaskID, activeTaskID)
	}
	if row.WorkerKind != platform.WorkerKindSubagent || row.WorkerRef != "arun_cli_trace_1" || row.AgentRunID != "arun_cli_trace_1" {
		t.Fatalf("subagent trace attribution = %+v", row)
	}
	if row.WorkerLabel != "Trace subagent run" || row.HypothesisID != "" {
		t.Fatalf("subagent trace label/hypothesis = %q/%q", row.WorkerLabel, row.HypothesisID)
	}
	if row.ToolName != "Bash" || row.ToolUseID != "call_bash_trace_1" || row.IsError {
		t.Fatalf("subagent trace tool/error = %+v", row)
	}
	if !strings.Contains(row.OutputSummary, "subagent output marker") || !strings.Contains(row.OutputSummary, "<redacted>") {
		t.Fatalf("subagent trace output summary lost content or marker: %q", row.OutputSummary)
	}
	if !strings.Contains(row.InputSummary, "<redacted>") {
		t.Fatalf("subagent trace input summary not redacted: %q", row.InputSummary)
	}
	encoded, _ := json.Marshal(rowsB)
	for _, secret := range []string{authSecret, cookieSecret} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("subagent trace leaked secret %q: %s", secret, encoded)
		}
	}

	// The trace belongs to B only: the active task A sees nothing.
	rowsA, err := store.SearchWorkerTraces(context.Background(), platform.WorkerTraceFilter{TaskID: activeTaskID})
	if err != nil || len(rowsA) != 0 {
		t.Fatalf("active task A trace rows = %d (err %v), want 0", len(rowsA), err)
	}

	// The read-only tool finds it for a task-B-bound session and not for A.
	toolB := findCLISearchTraceTool(t, tools.NewPlatformToolsForTask(app.platform, "sess_sub_trace_b", explicitTaskID))
	args, _ := json.Marshal(map[string]any{"query": "subagent output marker"})
	resB, err := toolB.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu_cli_search_b"}, nil, nil, nil)
	if err != nil || resB.Error != nil {
		t.Fatalf("search_worker_traces(task B) err=%v resultErr=%v", err, resB.Error)
	}
	outB := fmt.Sprint(resB.Output)
	if !strings.Contains(outB, row.ID) || !strings.Contains(outB, "UNTRUSTED DATA") {
		t.Fatalf("task B search output missing row id/untrusted note: %s", outB)
	}
	for _, secret := range []string{authSecret, cookieSecret, activeTaskID} {
		if secret == activeTaskID {
			// Task id is not in the output unless a row belongs to it; ensure no A row.
			continue
		}
		if strings.Contains(outB, secret) {
			t.Fatalf("task B search output leaked secret %q: %s", secret, outB)
		}
	}
	if strings.Contains(outB, activeTaskID) {
		t.Fatalf("task B search output references active task A: %s", outB)
	}

	toolA := findCLISearchTraceTool(t, tools.NewPlatformToolsForTask(app.platform, "sess_sub_trace_a", activeTaskID))
	resA, err := toolA.Call(context.Background(), args, &types.ToolContext{ToolUseId: "tu_cli_search_a"}, nil, nil, nil)
	if err != nil || resA.Error != nil {
		t.Fatalf("search_worker_traces(task A) err=%v resultErr=%v", err, resA.Error)
	}
	if strings.Contains(fmt.Sprint(resA.Output), row.ID) || strings.Contains(fmt.Sprint(resA.Output), "subagent output marker") {
		t.Fatalf("task A search leaked task B trace: %s", fmt.Sprint(resA.Output))
	}
	// Bound task B cannot search task A explicitly.
	crossArgs, _ := json.Marshal(map[string]any{"task_id": activeTaskID})
	crossRes, err := toolB.Call(context.Background(), crossArgs, &types.ToolContext{ToolUseId: "tu_cli_search_cross"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("cross-task search returned transport error: %v", err)
	}
	if crossRes.Error == nil {
		t.Fatalf("task-B-bound session searched task A: %s", fmt.Sprint(crossRes.Output))
	}
}
