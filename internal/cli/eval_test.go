package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/storage"
)

// evalMockServer imitates an OpenAI-compatible model for end-to-end UX eval
// runs. It records every system prompt/tool surface it receives and drives a
// progressive workflow: ToolSearch -> insert_assets -> ToolSearch/report_finding
// -> final answer. The server deliberately only calls tools that are present in
// the request, so it also proves deferred schemas are activated for later turns.
type evalMockServer struct {
	t               *testing.T
	mu              sync.Mutex
	systemSeen      []string
	requestSizes    []int
	toolNamesSeen   [][]string
	toolSchemaSeen  []int
	calls           int
	insertedAssets  bool
	reportedFinding bool
	server          *httptest.Server
}

func newEvalMockServer(t *testing.T) *evalMockServer {
	m := &evalMockServer{t: t}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *evalMockServer) handle(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var body struct {
		Model    string            `json:"model"`
		Messages []map[string]any  `json:"messages"`
		Tools    []json.RawMessage `json:"tools"`
	}
	if err := json.Unmarshal(rawBody, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	toolNames := make([]string, 0, len(body.Tools))
	toolSchemaBytes := 0
	for _, rawTool := range body.Tools {
		var def struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if err := json.Unmarshal(rawTool, &def); err == nil && def.Function.Name != "" {
			toolNames = append(toolNames, def.Function.Name)
		}
		toolSchemaBytes += len(rawTool)
	}
	m.mu.Lock()
	m.calls++
	m.requestSizes = append(m.requestSizes, len(body.Messages))
	m.toolNamesSeen = append(m.toolNamesSeen, toolNames)
	m.toolSchemaSeen = append(m.toolSchemaSeen, toolSchemaBytes)
	for _, msg := range body.Messages {
		if msg["role"] == "system" {
			if text, ok := msg["content"].(string); ok {
				m.systemSeen = append(m.systemSeen, text)
			}
		}
	}
	toolSet := make(map[string]bool, len(toolNames))
	for _, name := range toolNames {
		toolSet[name] = true
	}

	m.mu.Unlock()
	message := map[string]any{"role": "assistant"}
	finish := "stop"
	m.mu.Lock()
	switch {
	case !toolSet["insert_assets"] && toolSet["ToolSearch"]:
		finish = "tool_calls"
		message["content"] = ""
		message["tool_calls"] = []map[string]any{{
			"id":   "call_search_assets",
			"type": "function",
			"function": map[string]any{
				"name":      "ToolSearch",
				"arguments": `{"query":"asset finding","max_results":8}`,
			},
		}}
	case !m.insertedAssets && toolSet["insert_assets"]:
		m.insertedAssets = true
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
	case !toolSet["report_finding"] && toolSet["ToolSearch"]:
		finish = "tool_calls"
		message["content"] = ""
		message["tool_calls"] = []map[string]any{{
			"id":   "call_search_finding",
			"type": "function",
			"function": map[string]any{
				"name":      "ToolSearch",
				"arguments": `{"query":"report_finding","max_results":3}`,
			},
		}}
	case !m.reportedFinding && toolSet["report_finding"]:
		m.reportedFinding = true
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
	m.mu.Unlock()
	// Return usage proportional to the actual request size so token-budget
	// compaction tests behave like a real provider (100/20 fixed tokens would
	// make a huge mocked conversation look tiny under provider-usage accounting).
	promptTokens := len(rawBody) / 4
	if promptTokens < 100 {
		promptTokens = 100
	}
	resp := map[string]any{
		"id":      "chatcmpl-eval",
		"object":  "chat.completion",
		"created": 1,
		"model":   body.Model,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *evalMockServer) systems() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.systemSeen...)
}

func (m *evalMockServer) toolSurfaces() [][]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]string, 0, len(m.toolNamesSeen))
	for _, names := range m.toolNamesSeen {
		out = append(out, append([]string(nil), names...))
	}
	return out
}

func setupEvalWorkspace(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, key := range []string{
		"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PWNTERM_MODEL", "OPENAI_MODEL",
		"PWNTERM_PROMPT_STYLE", "PWNTERM_CONTEXT_CHARS", "PWNTERM_CONTEXT_WINDOW", "PWNTERM_CONTEXT_TOKENS",
		"PWNTERM_CONTEXT_RESERVE_TOKENS", "PWNTERM_KEEP_RECENT_TOKENS", "PWNTERM_NO_ANIMATION",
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
			tracePath := filepath.Join(t.TempDir(), "trace.jsonl")
			t.Setenv("PWNTERM_TRACE_FILE", tracePath)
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
			if !strings.Contains(sys, "tool_catalog") {
				t.Fatal("system prompt missing catalog tool guidance")
			}
			// Progressive tool loading eval: the initial request must stay small
			// (core resident set + ToolSearch), while specialized schemas appear
			// only after the model asks for them.
			surfaces := mock.toolSurfaces()
			if len(surfaces) == 0 {
				t.Fatal("no model requests captured")
			}
			containsTool := func(names []string, want string) bool {
				for _, name := range names {
					if name == want {
						return true
					}
				}
				return false
			}
			// v3.5.1 adds the resident plugin_search tool (15 = 14 core incl.
			// plugin_search + ToolSearch). plugin_install stays ToolSearch-deferred.
			if len(surfaces[0]) > 16 {
				t.Fatalf("initial resident tool count = %d (%v), want <=16", len(surfaces[0]), surfaces[0])
			}
			if !containsTool(surfaces[0], "ToolSearch") {
				t.Fatalf("initial tool surface missing ToolSearch: %v", surfaces[0])
			}
			if containsTool(surfaces[0], "insert_assets") || containsTool(surfaces[0], "report_finding") {
				t.Fatalf("specialized workbench tools leaked into initial resident set: %v", surfaces[0])
			}
			loadedWorkbench := false
			for _, names := range surfaces[1:] {
				if containsTool(names, "insert_assets") && containsTool(names, "report_finding") {
					loadedWorkbench = true
					break
				}
			}
			if !loadedWorkbench {
				t.Fatalf("ToolSearch did not activate workbench schemas for a later turn: %v", surfaces)
			}
			// The opt-in request trace must expose enough metrics for eval and
			// cache analysis without recording prompts or credentials.
			traceBytes, err := os.ReadFile(tracePath)
			if err != nil {
				t.Fatalf("read trace file: %v", err)
			}
			var tracedRequests, tracedResponses int
			var firstRequest *query.TraceEvent
			for _, line := range strings.Split(strings.TrimSpace(string(traceBytes)), "\n") {
				if strings.TrimSpace(line) == "" {
					continue
				}
				var ev query.TraceEvent
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatalf("decode trace line %q: %v", line, err)
				}
				switch ev.Phase {
				case "request":
					tracedRequests++
					if firstRequest == nil {
						first := ev
						firstRequest = &first
					}
					if ev.ToolCount == 0 || ev.ToolSchemaBytes == 0 || ev.SystemChars == 0 || ev.PrefixSHA256 == "" || ev.ToolsSHA256 == "" {
						t.Fatalf("incomplete request trace: %+v", ev)
					}
					if ev.EstimatedPromptTokens <= 0 || ev.SystemTokens <= 0 || ev.ToolTokens <= 0 ||
						ev.TokenProfile == "" || ev.ContextWindowTokens <= 0 || ev.ContextLimitTokens <= 0 {
						t.Fatalf("request trace missing token accounting: %+v", ev)
					}
				case "response":
					tracedResponses++
					if ev.InputTokens <= 0 || ev.OutputTokens != 20 || ev.PromptTokens <= 0 || ev.ContextTokens != ev.PromptTokens+ev.OutputTokens {
						t.Fatalf("response trace usage = %+v, want positive prompt/context tokens and 20 output tokens", ev)
					}
				}
			}
			if tracedRequests == 0 || tracedResponses == 0 || firstRequest == nil {
				t.Fatalf("trace missing request/response events: requests=%d responses=%d", tracedRequests, tracedResponses)
			}
			// v3.5.1: the resident plugin_search schema adds ~1.9KB, so the
			// schema gate moves from 30000 to 34000 bytes (measured ~31.9KB).
			// v3.13 adds trace-driven WAF timebox, bounded-pass close-out,
			// read-only batching and ledger rules (~1.8KB); the system ceiling
			// moves to 13500 while tool-count/schema gates stay tight.
			if firstRequest.ToolCount > 16 || firstRequest.ToolSchemaBytes >= 34000 || firstRequest.SystemChars >= 13500 {
				t.Fatalf("initial prompt/tool footprint not compact: tools=%d schema_bytes=%d system_chars=%d",
					firstRequest.ToolCount, firstRequest.ToolSchemaBytes, firstRequest.SystemChars)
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
			// The mock agent only supplies inline model text: it is an unverified
			// candidate in the appendix and must NOT count as a verified finding.
			if !strings.Contains(report.Content, "Exposed admin panel") ||
				!strings.Contains(report.Content, "附录：未验证候选") || report.FindingCount != 0 {
				t.Fatalf("candidate report wrong: count=%d (want 0 verified; candidate in appendix)", report.FindingCount)
			}
		})
	}
}

func TestEvalContextCompactionKeepsLongEngagementWithinBudget(t *testing.T) {
	taskID := setupEvalWorkspace(t)
	t.Setenv("PWNTERM_CONTEXT_WINDOW", "12000")
	t.Setenv("PWNTERM_CONTEXT_RESERVE_TOKENS", "1000")
	t.Setenv("PWNTERM_KEEP_RECENT_TOKENS", "1500")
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
	compacted := drain("Continue the assessment with a long follow-up prompt " + strings.Repeat("detail ", 1500))
	if !compacted {
		t.Fatal("expected automatic compaction event in long engagement")
	}
	status := app.queryEngine.ContextStatus()
	if status.Compactions == 0 {
		t.Fatalf("context compaction count = 0: %+v", status)
	}
	if !status.LastCompaction.Compacted || status.LastCompaction.AfterTokens >= status.LastCompaction.BeforeTokens {
		t.Fatalf("compaction did not reduce context: %+v", status.LastCompaction)
	}
}

// TestEvalGoalModeStopHookUsesModelJudgeAndContinuesUntilComplete exercises the
// full goal-mode loop through the CLI App: a partial assistant stop is blocked
// by the goal stop hook, the injected model evaluator judges the goal
// incomplete, the engine continues, and a second stop is approved once the
// evaluator reports completion.
func TestEvalGoalModeStopHookUsesModelJudgeAndContinuesUntilComplete(t *testing.T) {
	setupEvalWorkspace(t)

	var mu sync.Mutex
	normalCalls := 0
	judgeCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Model    string           `json:"model"`
			Messages []map[string]any `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		system := ""
		for _, msg := range body.Messages {
			if msg["role"] == "system" {
				if text, ok := msg["content"].(string); ok {
					system = text
				}
			}
		}
		mu.Lock()
		defer mu.Unlock()
		var text string
		if strings.Contains(system, "completion judge") {
			judgeCalls++
			if judgeCalls == 1 {
				text = `{"complete":false,"confidence":0.4,"reason":"only partial evidence so far","next_step":"verify the remaining asset and report evidence"}`
			} else {
				text = `{"complete":true,"confidence":0.9,"reason":"transcript shows concrete evidence","next_step":""}`
			}
		} else {
			normalCalls++
			if normalCalls == 1 {
				text = "Partial progress only; stopping before the goal is complete."
			} else {
				text = "Goal complete with concrete verified evidence."
			}
		}
		message := map[string]any{"role": "assistant", "content": text}
		resp := map[string]any{
			"id":      "chatcmpl-goal",
			"object":  "chat.completion",
			"created": 1,
			"model":   body.Model,
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     server.URL + "/v1",
		APIKey:      "sk-eval",
		Model:       "eval-local-model",
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "session_goal_e2e",
		MaxTurns:    6,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	reply, handled, _ := app.handleSlash("/goal Complete the full assessment with concrete evidence")
	if !handled || !strings.Contains(reply, "goal set (agent mode)") {
		t.Fatalf("goal slash reply = %q handled=%v", reply, handled)
	}
	output, err := app.queryEngine.SubmitMessage(context.Background(), "Start the assessment.")
	if err != nil {
		t.Fatalf("SubmitMessage: %v", err)
	}
	stopBlocked := 0
	resultSubtype := ""
	finalText := ""
	for event := range output {
		switch msg := event.(type) {
		case query.SDKMessage:
			if msg.Type == "system" {
				if payload, ok := msg.Message.(map[string]string); ok && payload["subtype"] == "stop_blocked" {
					stopBlocked++
				}
			}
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
	if stopBlocked != 1 {
		t.Fatalf("stop_blocked events = %d, want 1", stopBlocked)
	}
	if normalCalls != 2 || judgeCalls != 2 {
		t.Fatalf("model calls normal=%d judge=%d, want 2 and 2", normalCalls, judgeCalls)
	}
	if !strings.Contains(finalText, "Goal complete with concrete verified evidence") {
		t.Fatalf("final text = %q", finalText)
	}
	if goal, ok := app.goalManager.Current(); ok {
		t.Fatalf("goal should be cleared after completion, still %+v", goal)
	}
}

// TestEvalInteractiveREPLSlashLoop drives the actual interactive REPL loop with
// a scripted reader, covering slash commands that mutate persisted settings and
// bind a workspace task without starting a model turn.
func TestEvalInteractiveREPLSlashLoop(t *testing.T) {
	taskID := setupEvalWorkspace(t)
	home := storage.Current().Home
	outFile, err := os.CreateTemp(t.TempDir(), "repl-out-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = outFile
	defer func() { os.Stdout = oldStdout }()

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     "http://127.0.0.1:11434/v1",
		APIKey:      "sk-repl",
		Model:       "local-model",
		AutoApprove: true,
		PrintMode:   false,
		SessionID:   "session_repl_e2e",
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	script := strings.Join([]string{
		"/help",
		"/status",
		"/discard-unknown-command-not-sent",
		"/task use " + taskID,
		"/task show " + taskID,
		"/finding list",
		"/stats",
		"/context set 120000",
		"/context",
		"/compact",
		"/prompt guarded",
		"/mode recon",
		"/permissions plan",
		"/goal keyword: DONE",
		"/goal status",
		"/report markdown",
		"/doctor",
		"/exit",
	}, "\n") + "\n"
	// Drop the unknown-command line; it would otherwise be sent to a model.
	script = strings.Replace(script, "/discard-unknown-command-not-sent\n", "", 1)
	app.reader = bufio.NewReader(strings.NewReader(script))
	if err := app.runInteractive(""); err != nil {
		t.Fatalf("runInteractive: %v", err)
	}
	if _, err := outFile.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(outFile)
	_ = outFile.Close()
	os.Stdout = oldStdout

	if app.task == nil || app.task.ID != taskID {
		t.Fatalf("task not bound by /task use: %+v", app.task)
	}
	if app.settings.ContextWindow != 120000 {
		t.Fatalf("context window = %d, want 120000", app.settings.ContextWindow)
	}
	if app.settings.PromptStyle != "guarded" {
		t.Fatalf("prompt style = %q, want guarded", app.settings.PromptStyle)
	}
	if app.settings.Workflow != "recon" {
		t.Fatalf("workflow = %q, want recon", app.settings.Workflow)
	}
	if app.permissionManager == nil || string(app.permissionManager.GetMode()) != "plan" {
		t.Fatalf("permission mode = %v, want plan", app.permissionManager)
	}
	goal, ok := app.goalManager.Current()
	if !ok || goal.Pattern != "DONE" || goal.Mode != "keyword" {
		t.Fatalf("goal = %+v ok=%v, want keyword DONE", goal, ok)
	}
	text := string(out)
	for _, want := range []string{
		"Slash commands:", "context window set to 120,000 tokens",
		"prompt style set to guarded", "workflow set to recon",
		"goal set (keyword mode): DONE", "active goal: DONE (keyword)",
		"report written to", "context", "doctor",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("REPL output missing %q:\n%s", want, text)
		}
	}
	if _, err := os.Stat(home); err != nil {
		t.Fatalf("home missing: %v", err)
	}
}

// TestEvalInteractiveREPLCompactWithRealMessages drives real multi-turn history
// through the interactive REPL, runs /compact, then sends another prompt and
// verifies the next model request actually carries the compaction summary plus
// the preserved recent exchange.
func TestEvalInteractiveREPLCompactWithRealMessages(t *testing.T) {
	setupEvalWorkspace(t)

	var mu sync.Mutex
	callCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
		mu.Lock()
		callCount++
		call := callCount
		mu.Unlock()

		var text string
		switch call {
		case 1:
			text = strings.Repeat("initial-evidence ", 400)
		case 2:
			text = "short answer"
		case 3:
			combined := ""
			for _, msg := range body.Messages {
				if content, ok := msg["content"].(string); ok {
					combined += content + "\n"
				}
			}
			for _, want := range []string{
				"[context compacted]", "Initial long request", "Follow-up short", "short answer",
				"guarded template for online models", "Active workflow: 资产侦察",
			} {
				if !strings.Contains(combined, want) {
					t.Errorf("post-compaction model request missing %q", want)
				}
			}
			if strings.Contains(combined, strings.Repeat("initial-evidence ", 100)) {
				t.Errorf("post-compaction model request still contains the compacted long history")
			}
			text = "post-compaction answer"
		default:
			text = "unexpected call"
		}
		message := map[string]any{"role": "assistant", "content": text}
		promptTokens := len(rawBody) / 4
		if promptTokens < 100 {
			promptTokens = 100
		}
		resp := map[string]any{
			"id":      "chatcmpl-compact-repl",
			"object":  "chat.completion",
			"created": 1,
			"model":   body.Model,
			"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	outFile, err := os.CreateTemp(t.TempDir(), "repl-compact-out-*.txt")
	if err != nil {
		t.Fatal(err)
	}
	oldStdout := os.Stdout
	os.Stdout = outFile
	defer func() { os.Stdout = oldStdout }()

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     server.URL + "/v1",
		APIKey:      "sk-repl",
		Model:       "local-model",
		AutoApprove: true,
		PrintMode:   false,
		SessionID:   "session_repl_compact_real",
		MaxTurns:    4,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	script := strings.Join([]string{
		"Initial long request",
		"Follow-up short",
		"/compact",
		"/context",
		"/context set 150000",
		"/prompt guarded",
		"/mode recon",
		"After compaction",
		"/exit",
	}, "\n") + "\n"
	app.reader = bufio.NewReader(strings.NewReader(script))
	if err := app.runInteractive(""); err != nil {
		t.Fatalf("runInteractive: %v", err)
	}
	if _, err := outFile.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(outFile)
	_ = outFile.Close()
	os.Stdout = oldStdout

	text := string(out)
	if !strings.Contains(text, "context compacted:") {
		t.Fatalf("REPL /compact did not compact real history:\n%s", text)
	}
	if !strings.Contains(text, "compactions=1") {
		t.Fatalf("REPL /context did not report compaction count:\n%s", text)
	}
	if callCount != 3 {
		t.Fatalf("model calls = %d, want 3", callCount)
	}
	status := app.queryEngine.ContextStatus()
	if status.Compactions != 1 || !status.LastCompaction.Compacted {
		t.Fatalf("context status = %+v", status)
	}
	if status.LastCompaction.AfterTokens >= status.LastCompaction.BeforeTokens {
		t.Fatalf("compaction did not reduce real history: %+v", status.LastCompaction)
	}
	if status.WindowTokens != 150000 {
		t.Fatalf("context window after /context set = %d, want 150000", status.WindowTokens)
	}
	if app.settings.PromptStyle != "guarded" || app.settings.Workflow != "recon" {
		t.Fatalf("mid-session settings not applied: prompt=%q workflow=%q", app.settings.PromptStyle, app.settings.Workflow)
	}
}
