package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
)

func containsToolName(names []string, want string) bool {
	for _, name := range names {
		if name == want {
			return true
		}
	}
	return false
}

func createPlaybookCLITask(t *testing.T, goal string) string {
	t.Helper()
	layout := storage.Current()
	store, err := platform.Open(layout.PlatformFile)
	if err != nil {
		t.Fatalf("open platform store: %v", err)
	}
	defer store.Close()
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "Playbook task",
		Goal:  goal,
		Scope: []string{"example.com"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	return task.ID
}

// subAgentPromptServer records the system prompt of each delegated model
// request and returns a substantive final report without tool calls.
type subAgentPromptServer struct {
	mu      sync.Mutex
	systems []string
	server  *httptest.Server
}

func newSubAgentPromptServer(t *testing.T) *subAgentPromptServer {
	t.Helper()
	m := &subAgentPromptServer{}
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
		for _, msg := range body.Messages {
			if msg["role"] == "system" {
				if text, ok := msg["content"].(string); ok {
					m.systems = append(m.systems, text)
				}
			}
		}
		m.mu.Unlock()
		promptTokens := len(rawBody) / 4
		if promptTokens < 100 {
			promptTokens = 100
		}
		resp := map[string]any{
			"id":      "chatcmpl-subagent-playbook",
			"object":  "chat.completion",
			"created": 1,
			"model":   body.Model,
			"choices": []map[string]any{{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "Delegated report: inspected the order endpoint and recorded the evidence IDs."},
				"finish_reason": "stop",
			}},
			"usage": map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *subAgentPromptServer) allSystems() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.systems...)
}

// TestSubAgentAutoLoadsPlaybookFromTaskAndPrompt covers runSubAgent with
// CustomSystemPrompt: a playbook triggered by the parent task goal or the
// delegated prompt is appended to the sub-agent system prompt, an untriggered
// run gets none, and a playbook body already copied into the delegated prompt
// is not duplicated into the system prompt.
func TestSubAgentAutoLoadsPlaybookFromTaskAndPrompt(t *testing.T) {
	setupEvalWorkspace(t)
	taskID := createPlaybookCLITask(t, "Audit /api/orders for IDOR/BOLA cross-tenant object access")
	genericTaskID := createPlaybookCLITask(t, "Assess example.com externally")
	mock := newSubAgentPromptServer(t)

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mock.server.URL + "/v1",
		APIKey:      "sk-subagent-playbook",
		Model:       "eval-local-model",
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "session_subagent_playbook",
		TaskID:      taskID,
		MaxTurns:    4,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	// 1. Generic delegated prompt, but the parent task goal is a BOLA intent.
	result, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		Description:      "Inspect order endpoint",
		EngagementTaskID: taskID,
	}, "Inspect the order endpoint response behavior")
	if err != nil {
		t.Fatalf("runSubAgent(goal-triggered): %v", err)
	}
	if !strings.Contains(result, "inspected the order endpoint") {
		t.Fatalf("unexpected sub-agent result: %q", result)
	}
	systems := mock.allSystems()
	if len(systems) != 1 {
		t.Fatalf("sub-agent model requests = %d, want 1", len(systems))
	}
	if !strings.Contains(systems[0], "# Auto-loaded skill: bughunt-bola") ||
		!strings.Contains(systems[0], "# BOLA / IDOR — object-level authorization playbook") {
		t.Fatalf("sub-agent system prompt missing task-goal-triggered BOLA playbook (len=%d)", len(systems[0]))
	}
	if got := strings.Count(systems[0], tools.AutoLoadedSkillSectionPrefix); got != 1 {
		t.Fatalf("sub-agent auto-loaded sections = %d, want exactly 1", got)
	}
	for _, other := range []string{"# Auto-loaded skill: bughunt-ssrf", "# Auto-loaded skill: bughunt-auth-boundary", "# Auto-loaded skill: bughunt-backup-exposure"} {
		if strings.Contains(systems[0], other) {
			t.Fatalf("sub-agent system prompt accumulated %q", other)
		}
	}
	if strings.Contains(systems[0], "# Skill catalog (progressive loading)") {
		t.Fatal("sub-agent custom prompt unexpectedly received the resident skill catalog")
	}

	// 2. Untriggered task + untriggered prompt: no playbook content at all.
	if _, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		Description:      "Inspect headers",
		EngagementTaskID: genericTaskID,
	}, "Inspect the response headers on the homepage"); err != nil {
		t.Fatalf("runSubAgent(untriggered): %v", err)
	}
	systems = mock.allSystems()
	if len(systems) != 2 {
		t.Fatalf("sub-agent model requests = %d, want 2", len(systems))
	}
	if strings.Contains(systems[1], "bughunt-") || strings.Contains(systems[1], "# Auto-loaded skill:") {
		t.Fatalf("untriggered sub-agent received playbook content:\n%s", systems[1])
	}

	// 3. Playbook body already copied into the delegated prompt: do not append
	// a second copy to the sub-agent system prompt.
	skills, _ := tools.LoadSkillDefinitions("")
	var body string
	for _, skill := range skills {
		if skill.Name == "bughunt-bola" {
			body = skill.Content
		}
	}
	if body == "" {
		t.Fatal("bughunt-bola builtin skill not found")
	}
	if _, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		Description:      "Follow copied playbook",
		EngagementTaskID: taskID,
	}, "Follow the already-copied playbook below.\n"+body); err != nil {
		t.Fatalf("runSubAgent(already copied): %v", err)
	}
	systems = mock.allSystems()
	if len(systems) != 3 {
		t.Fatalf("sub-agent model requests = %d, want 3", len(systems))
	}
	if strings.Contains(systems[2], "# Auto-loaded skill: bughunt-bola") {
		t.Fatal("sub-agent system prompt appended a playbook body already present in the delegated prompt")
	}

	// 4. A subtask explicitly about SSRF under a BOLA-goal parent must load the
	// SSRF playbook, not the higher-priority parent BOLA playbook.
	if _, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		Description:      "Test SSRF image_url",
		EngagementTaskID: taskID,
	}, "Check whether the image_url parameter is vulnerable to server-side request forgery (SSRF) and can reach internal metadata."); err != nil {
		t.Fatalf("runSubAgent(SSRF child): %v", err)
	}
	systems = mock.allSystems()
	if len(systems) != 4 {
		t.Fatalf("sub-agent model requests = %d, want 4", len(systems))
	}
	if !strings.Contains(systems[3], "# Auto-loaded skill: bughunt-ssrf") {
		t.Fatalf("SSRF sub-agent under BOLA-goal parent did not load bughunt-ssrf (len=%d)", len(systems[3]))
	}
	if strings.Contains(systems[3], "# Auto-loaded skill: bughunt-bola") {
		t.Fatal("SSRF sub-agent under BOLA-goal parent was shadowed by the parent BOLA playbook")
	}
	if got := strings.Count(systems[3], tools.AutoLoadedSkillSectionPrefix); got != 1 {
		t.Fatalf("SSRF sub-agent auto-loaded sections = %d, want 1", got)
	}

	// 5. An auth-boundary subtask under a BOLA-goal parent loads auth-boundary.
	if _, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		Description:      "Check admin-only endpoint",
		EngagementTaskID: taskID,
	}, "Check whether a low-privilege user can access the admin-only endpoint /api/admin/users."); err != nil {
		t.Fatalf("runSubAgent(auth-boundary child): %v", err)
	}
	systems = mock.allSystems()
	if len(systems) != 5 {
		t.Fatalf("sub-agent model requests = %d, want 5", len(systems))
	}
	if !strings.Contains(systems[4], "# Auto-loaded skill: bughunt-auth-boundary") {
		t.Fatalf("auth-boundary sub-agent under BOLA-goal parent did not load its own playbook (len=%d)", len(systems[4]))
	}
	if strings.Contains(systems[4], "# Auto-loaded skill: bughunt-bola") {
		t.Fatal("auth-boundary sub-agent under BOLA-goal parent was shadowed by the parent BOLA playbook")
	}

	// 6. The short description label is less specific than the delegated prompt:
	// a BOLA description with an SSRF prompt still loads SSRF.
	if _, err := app.runSubAgent(context.Background(), tools.AgentRunRequest{
		Description:      "BOLA order access audit",
		EngagementTaskID: taskID,
	}, "Check whether the image_url parameter is vulnerable to server-side request forgery (SSRF)."); err != nil {
		t.Fatalf("runSubAgent(SSRF prompt + BOLA description): %v", err)
	}
	systems = mock.allSystems()
	if len(systems) != 6 {
		t.Fatalf("sub-agent model requests = %d, want 6", len(systems))
	}
	if !strings.Contains(systems[5], "# Auto-loaded skill: bughunt-ssrf") || strings.Contains(systems[5], "# Auto-loaded skill: bughunt-bola") {
		t.Fatalf("BOLA description outranked the SSRF delegated prompt: %s", systems[5])
	}
}

// reconPlaybookServer scripts the recon trigger-miss discovery path
// (ToolSearch -> Skill -> playbook) and records each request's prompt/tool
// footprint.
type reconPlaybookServer struct {
	mu              sync.Mutex
	systems         []string
	toolNames       [][]string
	toolSchemaBytes []int
	rawBodies       []string
	stages          int
	server          *httptest.Server
}

func newReconPlaybookServer(t *testing.T) *reconPlaybookServer {
	t.Helper()
	m := &reconPlaybookServer{}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *reconPlaybookServer) handle(w http.ResponseWriter, r *http.Request) {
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
	names := make([]string, 0, len(body.Tools))
	schemaBytes := 0
	for _, rawTool := range body.Tools {
		schemaBytes += len(rawTool)
		var def struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if err := json.Unmarshal(rawTool, &def); err == nil && def.Function.Name != "" {
			names = append(names, def.Function.Name)
		}
	}
	system := ""
	for _, msg := range body.Messages {
		if msg["role"] == "system" {
			if text, ok := msg["content"].(string); ok {
				system = text
			}
		}
	}
	m.mu.Lock()
	stage := m.stages
	m.stages++
	m.rawBodies = append(m.rawBodies, string(rawBody))
	m.systems = append(m.systems, system)
	m.toolNames = append(m.toolNames, names)
	m.toolSchemaBytes = append(m.toolSchemaBytes, schemaBytes)
	m.mu.Unlock()

	message := map[string]any{"role": "assistant"}
	finish := "stop"
	switch stage {
	case 0:
		// No trigger hit: discover playbooks through the always-resident
		// ToolSearch description hint.
		finish = "tool_calls"
		message["content"] = ""
		message["tool_calls"] = []map[string]any{{
			"id":   "call_search_skill",
			"type": "function",
			"function": map[string]any{
				"name":      "ToolSearch",
				"arguments": `{"query":"bug-hunt playbook"}`,
			},
		}}
	case 1:
		// Skill is now callable; load the playbook by name from its listing.
		finish = "tool_calls"
		message["content"] = ""
		message["tool_calls"] = []map[string]any{{
			"id":   "call_skill_bola",
			"type": "function",
			"function": map[string]any{
				"name":      "Skill",
				"arguments": `{"skill_name":"bughunt-bola"}`,
			},
		}}
	default:
		message["content"] = "Playbook loaded: BOLA"
	}
	promptTokens := len(rawBody) / 4
	if promptTokens < 100 {
		promptTokens = 100
	}
	resp := map[string]any{
		"id":      "chatcmpl-recon-playbook",
		"object":  "chat.completion",
		"created": 1,
		"model":   body.Model,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// TestReconWorkflowDiscoversAndLoadsPlaybook is the end-to-end trigger-miss
// path for the compact recon workflow: the first request stays compact and
// contains no playbook body, ToolSearch's resident description points at Skill,
// ToolSearch loads Skill, and Skill(bughunt-bola) returns the playbook.
func TestReconWorkflowDiscoversAndLoadsPlaybook(t *testing.T) {
	setupEvalWorkspace(t)
	taskID := createPlaybookCLITask(t, "Assess example.com externally")
	mock := newReconPlaybookServer(t)

	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mock.server.URL + "/v1",
		APIKey:      "sk-recon-playbook",
		Model:       "eval-local-model",
		Workflow:    "recon",
		AutoApprove: true,
		PrintMode:   true,
		SessionID:   "session_recon_playbook",
		TaskID:      taskID,
		MaxTurns:    6,
	}, "eval")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()
	// Apply the configured recon workflow to the resident set the same way
	// /mode recon does.
	app.refreshResidentTools()

	output, err := app.queryEngine.SubmitMessage(context.Background(), "Audit the web app and map its API surface.")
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
		t.Fatalf("result subtype = %q, want success (final=%q)", resultSubtype, finalText)
	}
	if !strings.Contains(finalText, "Playbook loaded: BOLA") {
		t.Fatalf("final model text = %q, want playbook-loaded confirmation", finalText)
	}

	mock.mu.Lock()
	systems := append([]string(nil), mock.systems...)
	toolNames := make([][]string, len(mock.toolNames))
	for i := range mock.toolNames {
		toolNames[i] = append([]string(nil), mock.toolNames[i]...)
	}
	schemaBytes := append([]int(nil), mock.toolSchemaBytes...)
	rawBodies := append([]string(nil), mock.rawBodies...)
	mock.mu.Unlock()
	if len(systems) != 3 || len(toolNames) != 3 || len(schemaBytes) != 3 {
		t.Fatalf("recon requests = %d, want 3 (ToolSearch, Skill, final)", len(systems))
	}

	// Compact recon footprint: Skill stays deferred and the first prompt
	// carries no playbook body. These are the existing compact-gate thresholds
	// (<=15 tools, <30KB schema, <11500 system chars) plus the recon-specific
	// ceiling measured for the compact resident set. v3.5.1 adds the resident
	// plugin_search tool (capability discovery); its schema raises the
	// measured recon ceiling from 16000 to under 18500 bytes while staying well
	// below the 30KB gate. plugin_install is ToolSearch-loadable (deferred).
	if len(toolNames[0]) > 7 {
		t.Fatalf("recon initial tool count = %d (%v), want compact (<=7, incl. resident plugin_search)", len(toolNames[0]), toolNames[0])
	}
	if containsToolName(toolNames[0], "Skill") {
		t.Fatalf("Skill should stay deferred in recon: %v", toolNames[0])
	}
	if !containsToolName(toolNames[0], tools.ToolSearchName) {
		t.Fatalf("recon initial tool surface missing ToolSearch: %v", toolNames[0])
	}
	if schemaBytes[0] >= 30000 {
		t.Fatalf("recon initial tool schema bytes = %d, want <30000", schemaBytes[0])
	}
	if schemaBytes[0] > 19200 {
		t.Fatalf("recon initial tool schema bytes = %d, want <=19200 (compact recon ceiling incl. resident plugin_search and explicit budget fields)", schemaBytes[0])
	}
	// v3.13 adds ~1.8KB of trace-driven WAF/close-out/batching rules; the
	// recon prompt stays below 13500 chars while its tool/schema gates remain
	// unchanged.
	if len(systems[0]) >= 13500 {
		t.Fatalf("recon initial system chars = %d, want <13500", len(systems[0]))
	}
	if strings.Contains(systems[0], "bughunt-") || strings.Contains(systems[0], "# Auto-loaded skill:") {
		t.Fatalf("recon first prompt unexpectedly carried playbook content (len=%d)", len(systems[0]))
	}
	if !strings.Contains(rawBodies[0], "PwnTerm skill playbooks") || !strings.Contains(rawBodies[0], "search") || !strings.Contains(rawBodies[0], "Skill tool") {
		t.Fatalf("recon first request's ToolSearch description lacks the playbook discovery hint")
	}
	t.Logf("recon first request: tools=%d schema_bytes=%d system_chars=%d", len(toolNames[0]), schemaBytes[0], len(systems[0]))

	// After ToolSearch("bug-hunt playbook") the Skill tool is callable and the
	// three-step discovery path actually loaded the BOLA playbook body.
	if !containsToolName(toolNames[1], "Skill") {
		t.Fatalf("ToolSearch did not make Skill callable on the next turn: %v", toolNames[1])
	}
	if len(schemaBytes) >= 3 && schemaBytes[1] <= schemaBytes[0] {
		t.Fatalf("expected Skill schema to be added after ToolSearch: before=%d after=%d", schemaBytes[0], schemaBytes[1])
	}
	// The playbook body arrives as the Skill tool result in the conversation,
	// not as an auto-injected system-prompt section (no trigger matched).
	if !strings.Contains(rawBodies[2], "BOLA / IDOR — object-level authorization playbook") || !strings.Contains(rawBodies[2], "Skill: bughunt-bola") {
		t.Fatal("Skill(bughunt-bola) result did not carry the playbook body into the recon conversation")
	}
	if strings.Contains(systems[2], "# Auto-loaded skill:") {
		t.Fatal("trigger-miss recon turn unexpectedly auto-injected a playbook into the system prompt")
	}
}
