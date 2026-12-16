package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"autopentest-go/internal/platform"
	"autopentest-go/internal/query"
	"autopentest-go/internal/storage"
)

// evalMockServer imitates an OpenAI-compatible model for end-to-end UX eval
// runs. It records every system prompt it receives and drives a two-tool
// workspace workflow (insert_assets -> report_finding -> final answer).
type evalMockServer struct {
	t            *testing.T
	mu           sync.Mutex
	systemSeen   []string
	requestSizes []int
	calls        int
	server       *httptest.Server
}

func newEvalMockServer(t *testing.T) *evalMockServer {
	m := &evalMockServer{t: t}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *evalMockServer) handle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Model    string           `json:"model"`
		Messages []map[string]any `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.calls++
	call := m.calls
	m.requestSizes = append(m.requestSizes, len(body.Messages))
	for _, msg := range body.Messages {
		if msg["role"] == "system" {
			if text, ok := msg["content"].(string); ok {
				m.systemSeen = append(m.systemSeen, text)
			}
		}
	}
	m.mu.Unlock()

	message := map[string]any{"role": "assistant"}
	finish := "stop"
	switch call {
	case 1:
		finish = "tool_calls"
		message["content"] = ""
		message["tool_calls"] = []map[string]any{{
			"id":   "call_assets",
			"type": "function",
			"function": map[string]any{
				"name":      "insert_assets",
				"arguments": `{"assets":[{"type":"domain","value":"example.com","title":"example"}]}`,
			},
		}}
	case 2:
		finish = "tool_calls"
		message["content"] = ""
		message["tool_calls"] = []map[string]any{{
			"id":   "call_finding",
			"type": "function",
			"function": map[string]any{
				"name":      "report_finding",
				"arguments": `{"title":"Exposed admin panel","severity":"high","target":"example.com","description":"mock finding","reproduction":"GET /admin","remediation":"Require auth"}`,
			},
		}}
	default:
		message["content"] = "Engagement complete: recorded assets and one high-severity finding."
	}
	resp := map[string]any{
		"id":      "chatcmpl-eval",
		"object":  "chat.completion",
		"created": 1,
		"model":   body.Model,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *evalMockServer) systems() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.systemSeen...)
}

func setupEvalWorkspace(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	for _, key := range []string{
		"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "AUTOPENTEST_MODEL", "OPENAI_MODEL",
		"AUTOPENTEST_PROMPT_STYLE", "AUTOPENTEST_CONTEXT_CHARS",
	} {
		t.Setenv(key, "")
	}
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		t.Fatal(err)
	}
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Goal:  "Assess example.com externally",
		Scope: []string{"example.com"},
	})
	if err != nil {
		store.Close()
		t.Fatal(err)
	}
	store.Close()
	return task.ID
}

func TestEvalEndToEndPromptTemplatesWorkspaceLoopAndOutput(t *testing.T) {
	cases := []struct {
		name        string
		promptStyle string
		wantHeading string
		forbid      string
		wantProtect bool
	}{
		{
			name:        "aggressive-local-auto",
			promptStyle: "",
			wantHeading: "# Operating posture (aggressive template)",
			forbid:      "Protective measures to apply by default",
			wantProtect: false,
		},
		{
			name:        "guarded-explicit",
			promptStyle: "guarded",
			wantHeading: "# Operating posture (guarded template for online models)",
			wantProtect: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			taskID := setupEvalWorkspace(t)
			mock := newEvalMockServer(t)
			app := NewApp(&Config{
				Cwd:         t.TempDir(),
				Provider:    "openai",
				BaseURL:     mock.server.URL + "/v1",
				APIKey:      "sk-eval",
				Model:       "eval-local-model",
				PromptStyle: tc.promptStyle,
				TaskID:      taskID,
				AutoApprove: true,
				PrintMode:   true,
				SessionID:   "session_eval_" + tc.name,
				MaxTurns:    8,
			}, "eval")
			if err := app.Initialize(); err != nil {
				t.Fatalf("Initialize: %v", err)
			}
			defer app.Shutdown()

			output, err := app.queryEngine.SubmitMessage(context.Background(), "Start with asset discovery and record any finding.")
			if err != nil {
				t.Fatalf("SubmitMessage: %v", err)
			}
			var finalText string
			var resultSubtype string
			for event := range output {
				switch msg := event.(type) {
				case query.SDKMessage:
					if msg.Type == "assistant" {
						if text := assistantTextFromAny(msg.Message); text != "" {
							finalText = text
						}
					}
				case query.ResultMessage:
					resultSubtype = msg.Subtype
				}
			}
			if resultSubtype != "success" {
				t.Fatalf("result subtype = %q, want success", resultSubtype)
			}
			if !strings.Contains(finalText, "Engagement complete") {
				t.Fatalf("final assistant text = %q", finalText)
			}

			systems := mock.systems()
			if len(systems) == 0 {
				t.Fatal("model requests did not carry a system prompt")
			}
			sys := systems[0]
			if !strings.Contains(sys, tc.wantHeading) {
				t.Fatalf("system prompt missing %q", tc.wantHeading)
			}
			if tc.wantProtect && !strings.Contains(sys, "Protective measures to apply by default") {
				t.Fatal("guarded prompt missing protective measures section")
			}
			if tc.forbid != "" && strings.Contains(sys, tc.forbid) {
				t.Fatal("aggressive prompt unexpectedly contains guarded protective measures")
			}
			if !strings.Contains(sys, "Goal: Assess example.com externally") {
				t.Fatal("system prompt missing bound task goal")
			}
			if !strings.Contains(sys, "Authorized scope: example.com") {
				t.Fatal("system prompt missing authorized scope")
			}
			if !strings.Contains(sys, "list_tool_catalog") {
				t.Fatal("system prompt missing catalog tool guidance")
			}

			ctx := context.Background()
			assets, err := app.platform.Store().ListAssets(ctx, taskID, "", 10)
			if err != nil || len(assets) != 1 {
				t.Fatalf("assets = %d, err=%v; want 1", len(assets), err)
			}
			findings, err := app.platform.Store().ListFindings(ctx, platform.FindingFilter{TaskID: taskID, Limit: 10})
			if err != nil || len(findings) != 1 {
				t.Fatalf("findings = %d, err=%v; want 1", len(findings), err)
			}
			if findings[0].Severity != "high" || findings[0].Title != "Exposed admin panel" {
				t.Fatalf("unexpected finding: %+v", findings[0])
			}
			report, err := app.platform.GenerateReport(ctx, taskID, "markdown")
			if err != nil {
				t.Fatalf("GenerateReport: %v", err)
			}
			if !strings.Contains(report.Content, "Exposed admin panel") || report.FindingCount != 1 {
				t.Fatalf("report missing finding: count=%d", report.FindingCount)
			}
		})
	}
}

func TestEvalContextCompactionKeepsLongEngagementWithinBudget(t *testing.T) {
	taskID := setupEvalWorkspace(t)
	t.Setenv("AUTOPENTEST_CONTEXT_CHARS", "2500")
	mock := newEvalMockServer(t)
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mock.server.URL + "/v1",
		APIKey:      "sk-eval",
		Model:       "eval-local-model",
		TaskID:      taskID,
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "session_eval_compact",
		MaxTurns:    8,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	drain := func(prompt string) bool {
		output, err := app.queryEngine.SubmitMessage(context.Background(), prompt)
		if err != nil {
			t.Fatalf("SubmitMessage: %v", err)
		}
		compacted := false
		for event := range output {
			if msg, ok := event.(query.SDKMessage); ok && msg.Type == "system" {
				if payload, ok := msg.Message.(map[string]string); ok && payload["subtype"] == "compacted" {
					compacted = true
				}
			}
		}
		return compacted
	}
	// Run the workspace loop first, then a follow-up prompt in the same session.
	drain("Start asset discovery and record a finding.")
	compacted := drain("Continue the assessment with a long follow-up prompt " + strings.Repeat("detail ", 300))
	if !compacted {
		t.Fatal("expected automatic compaction event in long engagement")
	}
	status := app.queryEngine.ContextStatus()
	if status.Compactions == 0 {
		t.Fatalf("context compaction count = 0: %+v", status)
	}
	if !status.LastCompaction.Compacted || status.LastCompaction.AfterChars >= status.LastCompaction.BeforeChars {
		t.Fatalf("compaction did not reduce context: %+v", status.LastCompaction)
	}
}
