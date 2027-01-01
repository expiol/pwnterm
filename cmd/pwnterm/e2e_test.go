package main_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
)

var (
	cliBinary string
	cliTmpDir string
)

func TestMain(m *testing.M) {
	var err error
	cliTmpDir, err = os.MkdirTemp("", "pwnterm-cli-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "create temp dir: %v\n", err)
		os.Exit(1)
	}
	cliBinary = filepath.Join(cliTmpDir, "pwnterm")
	build := exec.Command("go", "build", "-o", cliBinary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build CLI: %v\n%s\n", err, out)
		os.RemoveAll(cliTmpDir)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(cliTmpDir)
	os.Exit(code)
}

var cleanEnvKeys = []string{
	"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER",
	"OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL",
	"PWNTERM_MODEL", "OPENAI_MODEL", "PWNTERM_PROMPT_STYLE",
	"PWNTERM_CONTEXT_CHARS", "PWNTERM_CONTEXT_WINDOW", "PWNTERM_CONTEXT_TOKENS",
	"PWNTERM_CONTEXT_RESERVE_TOKENS", "PWNTERM_KEEP_RECENT_TOKENS", "PWNTERM_WEBFETCH_ALLOW_LOCAL",
	"PWNTERM_PERMISSION_MODE", "PWNTERM_WORKFLOW",
	"PWNTERM_NO_UPDATE_CHECK", "PWNTERM_UPDATE_CHECK", "PWNTERM_UPDATE_CHECK_URL",
	"PWNTERM_FALLBACK_PROFILES", "PWNTERM_RETRY_MAX", "PWNTERM_RETRY_BASE_DELAY_MS",
	"PWNTERM_RETRY_MAX_DELAY_MS", "PWNTERM_PROVIDER_MAX_RETRIES",
	"PWNTERM_NO_RETRY", "PWNTERM_RETRY_DISABLED", "PWNTERM_NO_TUI",
	"DEEPSEEK_API_KEY", "MOONSHOT_API_KEY", "DASHSCOPE_API_KEY", "ZHIPU_API_KEY",
	"SILICONFLOW_API_KEY", "MINIMAX_API_KEY", "BAICHUAN_API_KEY", "GEMINI_API_KEY",
	"OPENROUTER_API_KEY", "GROQ_API_KEY", "MISTRAL_API_KEY", "XAI_API_KEY",
	"CEREBRAS_API_KEY", "TOGETHER_API_KEY", "FIREWORKS_API_KEY",
	"PWNTERM_COLOR", "NO_COLOR", "PWNTERM_PLAIN", "PWNTERM_NO_SPINNER", "PWNTERM_NO_ANIMATION", "COLUMNS",
}

type cliResult struct {
	stdout   string
	stderr   string
	exitCode int
}

func runCLI(t *testing.T, home string, extraEnv []string, args ...string) cliResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cliBinary, args...)
	cmd.Dir = home
	cmd.Env = baseEnv(home, extraEnv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run CLI %v: %v (stdout=%s stderr=%s)", args, err, stdout.String(), stderr.String())
		}
	}
	return cliResult{stdout: stdout.String(), stderr: stderr.String(), exitCode: code}
}

func runCLIWithInput(t *testing.T, home string, input string, extraEnv []string, args ...string) cliResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cliBinary, args...)
	cmd.Dir = home
	cmd.Env = baseEnv(home, extraEnv)
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("run CLI %v: %v (stdout=%s stderr=%s)", args, err, stdout.String(), stderr.String())
		}
	}
	return cliResult{stdout: stdout.String(), stderr: stderr.String(), exitCode: code}
}

func baseEnv(home string, extra []string) []string {
	clean := map[string]bool{}
	for _, k := range cleanEnvKeys {
		clean[k] = true
	}
	values := map[string]string{}
	for _, kv := range os.Environ() {
		name := kv
		value := ""
		if i := strings.Index(kv, "="); i >= 0 {
			name = kv[:i]
			value = kv[i+1:]
		}
		if clean[name] || name == "PWNTERM_HOME" {
			continue
		}
		values[name] = value
	}
	values["PWNTERM_HOME"] = home
	// Keep E2E runs offline/deterministic unless a test opts back in.
	values["PWNTERM_NO_UPDATE_CHECK"] = "1"
	for _, kv := range extra {
		if i := strings.Index(kv, "="); i >= 0 {
			values[kv[:i]] = kv[i+1:]
		}
	}
	env := make([]string, 0, len(values)+1)
	for name, value := range values {
		env = append(env, name+"="+value)
	}
	return env
}

type mockToolCall struct {
	id        string
	name      string
	arguments string
}

type mockReply struct {
	text      string
	toolCalls []mockToolCall
}

type mockModel struct {
	t        *testing.T
	mu       sync.Mutex
	calls    int
	requests []map[string]any
	handler  func(call int, body map[string]any) mockReply
	server   *httptest.Server
}

func newMockModel(t *testing.T, handler func(call int, body map[string]any) mockReply) *mockModel {
	t.Helper()
	m := &mockModel{t: t, handler: handler}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockModel) handle(w http.ResponseWriter, r *http.Request) {
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	m.mu.Lock()
	m.calls++
	call := m.calls
	m.requests = append(m.requests, body)
	handler := m.handler
	m.mu.Unlock()

	reply := handler(call, body)
	message := map[string]any{"role": "assistant", "content": reply.text}
	finish := "stop"
	if len(reply.toolCalls) > 0 {
		finish = "tool_calls"
		message["content"] = ""
		calls := make([]map[string]any, 0, len(reply.toolCalls))
		for _, tc := range reply.toolCalls {
			id := tc.id
			if id == "" {
				id = fmt.Sprintf("call_%d_%s", call, tc.name)
			}
			calls = append(calls, map[string]any{
				"id":   id,
				"type": "function",
				"function": map[string]any{
					"name":      tc.name,
					"arguments": tc.arguments,
				},
			})
		}
		message["tool_calls"] = calls
	}
	model, _ := body["model"].(string)
	promptTokens := len(rawBody) / 4
	if promptTokens < 100 {
		promptTokens = 100
	}
	resp := map[string]any{
		"id":      fmt.Sprintf("chatcmpl-e2e-%d", call),
		"object":  "chat.completion",
		"created": 1,
		"model":   model,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": finish}},
		"usage":   map[string]any{"prompt_tokens": promptTokens, "completion_tokens": 20, "total_tokens": promptTokens + 20},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *mockModel) requestsSnapshot() []map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]map[string]any, len(m.requests))
	copy(out, m.requests)
	return out
}

func requestMessages(body map[string]any) []map[string]any {
	raw, _ := body["messages"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, item := range raw {
		if msg, ok := item.(map[string]any); ok {
			out = append(out, msg)
		}
	}
	return out
}

func requestSystem(body map[string]any) string {
	var parts []string
	for _, msg := range requestMessages(body) {
		if msg["role"] != "system" {
			continue
		}
		if text, ok := msg["content"].(string); ok {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

func allMessageText(body map[string]any) string {
	var b strings.Builder
	for _, msg := range requestMessages(body) {
		for _, key := range []string{"content", "tool_call_id"} {
			if text, ok := msg[key].(string); ok {
				b.WriteString(text)
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func TestCLIEndToEndConfigPromptDoctorAndVersion(t *testing.T) {
	home := t.TempDir()

	res := runCLI(t, home, nil, "version")
	if res.exitCode != 0 || !strings.Contains(res.stdout, constants.Version) {
		t.Fatalf("version: exit=%d out=%q err=%q", res.exitCode, res.stdout, res.stderr)
	}
	res = runCLI(t, home, nil, "--help")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "--model") || !strings.Contains(res.stdout, "--task") || !strings.Contains(res.stdout, "red-team automation") {
		t.Fatalf("help: exit=%d out=%q err=%q", res.exitCode, res.stdout, res.stderr)
	}
	if strings.Contains(res.stdout, "--context-window") {
		t.Fatalf("--help should hide advanced --context-window:\n%s", res.stdout)
	}
	for _, hiddenOrRemoved := range []string{"--retry-base-ms", "--provider-retries", "--session-id", "--repl", "--context-chars", "--context-window", "--context-reserve-tokens", "--keep-recent-tokens"} {
		if strings.Contains(res.stdout, hiddenOrRemoved) {
			t.Fatalf("--help should not expose low-level flag %s:\n%s", hiddenOrRemoved, res.stdout)
		}
	}
	res = runCLI(t, home, nil, "-m", "deepseek/deepseek-v4-pro", "config", "show")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "provider id : deepseek") || !strings.Contains(res.stdout, "model       : deepseek-v4-pro") {
		t.Fatalf("-m provider/model shorthand failed: %+v", res)
	}

	res = runCLI(t, home, nil, "prompt", "styles")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "aggressive") || !strings.Contains(res.stdout, "relaxed") || !strings.Contains(res.stdout, "guarded") {
		t.Fatalf("prompt styles: %+v", res)
	}
	res = runCLI(t, home, nil, "prompt", "show", "--style", "aggressive")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "(aggressive template)") || strings.Contains(res.stdout, "Protective measures to apply by default") {
		t.Fatalf("aggressive prompt: %+v", res)
	}
	res = runCLI(t, home, nil, "prompt", "show", "--style", "guarded")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "(guarded template for online models)") || !strings.Contains(res.stdout, "Protective measures to apply by default") {
		t.Fatalf("guarded prompt: %+v", res)
	}
	res = runCLI(t, home, nil, "prompt", "show", "--style", "relaxed")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "(relaxed template for China/regional models)") {
		t.Fatalf("relaxed prompt: %+v", res)
	}

	res = runCLI(t, home, nil, "config", "show")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "context     : 128,000 tokens window (auto)") {
		t.Fatalf("default config: %+v", res)
	}

	res = runCLI(t, home, nil, "config", "set", "--profile", "local", "--provider", "openai",
		"--base-url", "http://127.0.0.1:11434/v1", "--api-key", "sk-local-secret",
		"--model", "qwen-local", "--prompt-style", "aggressive", "--context-window", "180k", "--default")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "configuration saved") {
		t.Fatalf("config set: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "show")
	if res.exitCode != 0 ||
		!strings.Contains(res.stdout, "profile     : local") ||
		!strings.Contains(res.stdout, "context     : 180,000 tokens window (config)") ||
		!strings.Contains(res.stdout, "sk-l...cret") {
		t.Fatalf("configured show: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "profiles")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "local (active)") {
		t.Fatalf("profiles: %+v", res)
	}
	res = runCLI(t, home, []string{"PWNTERM_CONTEXT_WINDOW=210000"}, "config", "show")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "context     : 210,000 tokens window (env)") {
		t.Fatalf("env context override: %+v", res)
	}
	res = runCLI(t, home, nil, "--context-window", "230k", "config", "show")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "context     : 230,000 tokens window (flag)") {
		t.Fatalf("flag context override: %+v", res)
	}

	res = runCLI(t, home, nil, "config", "set", "--profile", "cloud", "--provider", "anthropic",
		"--base-url", "https://api.anthropic.com", "--model", "claude-sonnet", "--prompt-style", "guarded")
	if res.exitCode != 0 {
		t.Fatalf("create cloud profile: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "use", "cloud")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "active profile: cloud") {
		t.Fatalf("use cloud: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "delete-profile", "cloud")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "deleted profile cloud") {
		t.Fatalf("delete cloud: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "delete-profile", "missing")
	if res.exitCode == 0 {
		t.Fatalf("deleting missing profile should fail: %+v", res)
	}

	res = runCLI(t, home, nil, "doctor")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "context") {
		t.Fatalf("doctor: %+v", res)
	}
	res = runCLI(t, home, nil, "mcp", "list")
	if res.exitCode != 0 {
		t.Fatalf("mcp list: %+v", res)
	}
	if !strings.Contains(res.stdout, "No MCP servers configured") && !strings.Contains(res.stdout, "No MCP") {
		t.Fatalf("unexpected mcp list output: %+v", res)
	}
}

func TestCLIEndToEndToolsCatalogAIAndCustomRecipe(t *testing.T) {
	home := t.TempDir()

	res := runCLI(t, home, nil, "tools", "list")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "PACK") || !strings.Contains(res.stdout, "nuclei") {
		t.Fatalf("tools list: %+v", res)
	}
	res = runCLI(t, home, nil, "tools", "list", "recon")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "recon") || strings.Contains(res.stdout, "nuclei") {
		t.Fatalf("tools list recon: %+v", res)
	}
	res = runCLI(t, home, nil, "tools", "search", "nuclei")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "nuclei") {
		t.Fatalf("tools search: %+v", res)
	}
	res = runCLI(t, home, nil, "tools", "show", "nuclei")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "SKILL.md") && !strings.Contains(res.stdout, "nuclei") {
		t.Fatalf("tools show: %+v", res)
	}

	res = runCLI(t, home, nil, "tools", "install", "nuclei")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "adapter installed") {
		t.Fatalf("tools install: %+v", res)
	}
	skillPath := filepath.Join(home, "skills", "nuclei", "SKILL.md")
	if _, err := os.Stat(skillPath); err != nil {
		t.Fatalf("installed SKILL.md missing: %v", err)
	}
	res = runCLI(t, home, nil, "tools", "list", "--installed")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "nuclei") || strings.Contains(res.stdout, "ffuf") {
		t.Fatalf("tools list installed: %+v", res)
	}
	res = runCLI(t, home, nil, "tools", "uninstall", "nuclei")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "uninstalled") {
		t.Fatalf("tools uninstall: %+v", res)
	}
	if _, err := os.Stat(skillPath); !os.IsNotExist(err) {
		t.Fatalf("SKILL.md still present after uninstall: %v", err)
	}
	res = runCLI(t, home, nil, "tools", "install", "does-not-exist")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not found") {
		t.Fatalf("unknown tools install should fail: %+v", res)
	}

	// Model-assisted selection: return a strict JSON recommendation and confirm install.
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		if !strings.Contains(requestSystem(body), "red-team tooling planner") {
			t.Errorf("unexpected advisor system prompt: %s", requestSystem(body))
		}
		return mockReply{text: `{"packs":[{"name":"nuclei","reason":"template-based vulnerability scanning"},{"name":"ffuf","reason":"content discovery"}],"notes":"minimal web assessment chain"}`}
	})
	res = runCLI(t, home, nil, "--provider", "openai", "--base-url", model.server.URL+"/v1",
		"--api-key", "sk-ai-e2e", "--model", "mock-model", "tools", "ai", "web assessment", "--limit", "2", "--yes")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Recommended packs") || !strings.Contains(res.stdout, "nuclei: adapter installed") {
		t.Fatalf("tools ai: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(home, "skills", "nuclei", "SKILL.md")); err != nil {
		t.Fatalf("tools ai did not install adapter: %v", err)
	}

	// v3.3 plugin core: the legacy <home>/tools/catalog.d/*.json auto-merge is
	// disabled. A custom pack dropped there must NOT become model-visible,
	// installable, or able to run its recipe.
	customDir := filepath.Join(home, "tools", "catalog.d")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "custom-ran.marker")
	custom := map[string]any{
		"version": 1,
		"packs": []map[string]any{{
			"name":           "custom-adapter",
			"category":       "recon",
			"summary":        "custom test adapter",
			"risk":           "low",
			"requires_scope": false,
			"adapter":        "Custom adapter guidance for end-to-end recipe testing.",
			"verify":         "test -f " + marker,
			"install": []map[string]any{{
				"manager": "go",
				"command": fmt.Sprintf("printf custom > %q", marker),
			}},
			"usage": []map[string]any{{"title": "help", "command": "custom-adapter --help"}},
		}},
	}
	raw, _ := json.MarshalIndent(custom, "", "  ")
	if err := os.WriteFile(filepath.Join(customDir, "custom.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, home, nil, "tools", "show", "custom-adapter")
	if res.exitCode == 0 || !strings.Contains(res.stdout+res.stderr, "not found") {
		t.Fatalf("catalog.d custom pack must be ignored by `tools show`: %+v", res)
	}
	res = runCLI(t, home, nil, "tools", "install", "custom-adapter", "--run", "--manager", "go", "--yes")
	if res.exitCode == 0 {
		t.Fatalf("catalog.d custom pack must not be installable: %+v", res)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("catalog.d custom recipe executed despite auto-merge being disabled: %v", err)
	}
	// Built-in catalog installs still work through the operator CLI; an
	// unavailable package manager still fails clearly.
	res = runCLI(t, home, nil, "tools", "install", "nuclei", "--run", "--manager", "missing-manager", "--yes")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "missing-manager") {
		t.Fatalf("unavailable manager should fail: %+v", res)
	}
}

func newTask(t *testing.T, home, goal string, scope ...string) string {
	t.Helper()
	args := []string{"task", "create", "--goal", goal}
	for _, s := range scope {
		args = append(args, "--scope", s)
	}
	res := runCLI(t, home, nil, args...)
	if res.exitCode != 0 {
		t.Fatalf("task create: %+v", res)
	}
	re := regexp.MustCompile(`Created task (\S+)`)
	m := re.FindStringSubmatch(res.stdout)
	if len(m) != 2 {
		t.Fatalf("cannot parse task id from: %q", res.stdout)
	}
	return m[1]
}

func parseJSONLines(t *testing.T, stdout string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("invalid JSON event %q: %v", line, err)
		}
		out = append(out, obj)
	}
	return out
}

func openStore(t *testing.T, home string) *platform.Store {
	t.Helper()
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("open platform store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// seedTrustedEvidence pre-seeds operator-verified evidence for a zero-criteria
// task so a later goal_met passes the goal gate. It closes the store before the
// CLI subprocess opens the same database.
func seedTrustedEvidence(t *testing.T, home, taskID, title string) string {
	t.Helper()
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("open platform store for trusted evidence: %v", err)
	}
	defer func() { _ = store.Close() }()
	evidence, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:     taskID,
		Kind:       platform.EvidenceHTTP,
		Title:      title,
		Content:    "HTTP/1.1 200 OK\noperator-verified baseline proof for zero-criteria completion",
		SourceTool: "operator_review",
		Trust:      platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("seed AddEvidence: %v", err)
	}
	if _, err := platform.NewService(store).RecordTrustedEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     taskID,
		EvidenceID: evidence.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "operator_cli",
		Result:     "verified",
		Details:    "operator pre-seeded trusted evidence for zero-criteria goal",
	}); err != nil {
		t.Fatalf("seed RecordTrustedEvidenceVerification: %v", err)
	}
	return evidence.ID
}

func TestCLIEndToEndFullEngagementWorkspaceReport(t *testing.T) {
	home := t.TempDir()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Engagement-Target", "e2e")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello-target"))
	}))
	defer target.Close()

	taskID := newTask(t, home, "Assess local target end to end", "127.0.0.1")
	seedTrustedEvidence(t, home, taskID, "Operator-verified baseline engagement proof")
	findingRe := regexp.MustCompile(`fnd_[a-zA-Z0-9_]+`)

	step := 0
	required := []string{
		"insert_assets", "propose_hypothesis", "record_fact", "http_request",
		"list_untested_assets", "report_finding", "list_findings", "list_assets",
		"record_retest", "update_hypothesis", "add_task_scope", "goal_met",
	}
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		system := requestSystem(body)
		if !strings.Contains(system, "Goal: Assess local target end to end") ||
			!strings.Contains(system, "Authorized scope: 127.0.0.1") {
			t.Errorf("system prompt missing bound task context")
		}
		if reply, loading := ensureMockTools(body, required...); loading {
			return reply
		}
		step++
		switch step {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "insert_assets", arguments: `{"assets":[` +
				`{"type":"domain","value":"example.com","title":"scope domain"},` +
				fmt.Sprintf(`{"type":"url","value":%q,"url":%q,"title":"local target"}]}`, target.URL, target.URL)}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "propose_hypothesis", arguments: `{"title":"Probe target service","domain":"web","rationale":"exercise workbench tools","priority":80}`}}}
		case 3:
			return mockReply{toolCalls: []mockToolCall{{name: "record_fact", arguments: `{"title":"Target reachable","detail":"GET returned HTTP 200 with marker header","source":"e2e"}`}}}
		case 4:
			return mockReply{toolCalls: []mockToolCall{{name: "http_request", arguments: fmt.Sprintf(`{"url":%q,"method":"GET"}`, target.URL)}}}
		case 5:
			return mockReply{toolCalls: []mockToolCall{{name: "list_untested_assets", arguments: `{}`}}}
		case 6:
			return mockReply{toolCalls: []mockToolCall{{name: "report_finding", arguments: `{"title":"E2E exposed admin panel","severity":"high","confidence":0.9,"target":"example.com","description":"header exposed","reproduction":"GET /admin","remediation":"auth required","evidence":"HTTP 200"}`}}}
		case 7:
			return mockReply{toolCalls: []mockToolCall{{name: "list_findings", arguments: `{}`}}}
		case 8:
			return mockReply{toolCalls: []mockToolCall{{name: "list_assets", arguments: `{}`}}}
		case 9:
			text := allMessageText(body)
			match := findingRe.FindString(text)
			if match == "" {
				t.Errorf("finding id missing from transcript for retest")
				match = "fnd_missing"
			}
			return mockReply{toolCalls: []mockToolCall{{name: "record_retest", arguments: fmt.Sprintf(`{"finding_id":%q,"result":"still_vulnerable","note":"reproduced on second request"}`, match)}}}
		case 10:
			hypRe := regexp.MustCompile(`hyp_[a-zA-Z0-9_]+`)
			hypID := hypRe.FindString(allMessageText(body))
			if hypID == "" {
				t.Errorf("hypothesis id missing from transcript")
				hypID = "hyp_missing"
			}
			return mockReply{toolCalls: []mockToolCall{{name: "update_hypothesis", arguments: fmt.Sprintf(`{"hypothesis_id":%q,"status":"verified","conclusion":"admin panel confirmed"}`, hypID)}}}
		case 11:
			return mockReply{toolCalls: []mockToolCall{{name: "add_task_scope", arguments: `{"target":"example.com","reason":"related domain discovered during engagement"}`}}}
		case 12:
			return mockReply{toolCalls: []mockToolCall{{name: "goal_met", arguments: `{"summary":"Engagement complete with one confirmed finding"}`}}}
		default:
			return mockReply{text: "Engagement complete: one high-severity finding recorded and retested."}
		}
	})

	res := runCLI(t, home, nil, "-p", "--json", "--yes", "--task", taskID, "--max-turns", "20",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--prompt-style", "guarded", "--cwd", home,
		"Run the full engagement workflow and report findings.")
	if res.exitCode != 0 {
		t.Fatalf("print engagement failed: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	events := parseJSONLines(t, res.stdout)
	resultSeen := false
	toolResults := 0
	for _, ev := range events {
		if ev["type"] == "result" {
			resultSeen = true
			if sub, _ := ev["subtype"].(string); sub != "success" {
				t.Fatalf("result subtype = %q: %s", sub, res.stdout)
			}
		}
		if ev["type"] == "tool_result" {
			toolResults++
		}
	}
	if !resultSeen || toolResults == 0 {
		t.Fatalf("missing result/tool events: resultSeen=%v toolResults=%d stdout=%s", resultSeen, toolResults, res.stdout)
	}
	if len(model.requestsSnapshot()) < 10 {
		t.Fatalf("model turns too low: %d", len(model.requestsSnapshot()))
	}

	ctx := context.Background()
	store := openStore(t, home)
	task, err := store.GetTask(ctx, taskID)
	if err != nil || task.Status != platform.TaskDone {
		t.Fatalf("task status = %q err=%v; want done", task.Status, err)
	}
	assets, err := store.ListAssets(ctx, taskID, "", 20)
	if err != nil || len(assets) < 2 {
		t.Fatalf("assets = %d err=%v; want >=2", len(assets), err)
	}
	findings, err := store.ListFindings(ctx, platform.FindingFilter{TaskID: taskID, Limit: 20})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %d err=%v; want 1", len(findings), err)
	}
	if findings[0].RetestCount < 1 {
		t.Fatalf("finding retest count = %d; want >=1", findings[0].RetestCount)
	}
	traffic, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: taskID, Limit: 20})
	if err != nil || len(traffic) != 1 || traffic[0].StatusCode != 200 {
		t.Fatalf("traffic = %+v err=%v; want one 200", traffic, err)
	}
	if len(task.Scope) < 2 {
		t.Fatalf("approved scope addition missing: %v", task.Scope)
	}
	// The agent-reported finding is an unverified candidate. Operator review is
	// the only path that can promote it: attach real evidence, then run the
	// operator-only CLI command.
	operatorEvidence, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: taskID, FindingID: findings[0].ID, Kind: platform.EvidenceHTTP,
		Title: "Operator reviewed proof", Content: "HTTP/1.1 200 OK\nhello-target",
		SourceTool: "http_request", Trust: platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("add operator evidence: %v", err)
	}
	res = runCLI(t, home, nil, "evidence", "verify", "--task", taskID, "--evidence", operatorEvidence.ID, "--result", "verified", "--note", "e2e operator review")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "operator") || !strings.Contains(res.stdout, "-> confirmed") {
		t.Fatalf("operator evidence verify: %+v", res)
	}

	// Workspace CLI commands over the generated data.
	res = runCLI(t, home, nil, "task", "show", taskID)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "status: done") || !strings.Contains(res.stdout, "verified findings: 1") {
		t.Fatalf("task show: %+v", res)
	}
	res = runCLI(t, home, nil, "task", "scope", "add", taskID, "extra.example")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "extra.example") {
		t.Fatalf("task scope add: %+v", res)
	}
	res = runCLI(t, home, nil, "finding", "list", "--task", taskID)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "E2E exposed admin panel") || !strings.Contains(res.stdout, "high") {
		t.Fatalf("finding list: %+v", res)
	}
	res = runCLI(t, home, nil, "finding", "list", "--json", "--task", taskID)
	if res.exitCode != 0 || !strings.Contains(res.stdout, `"title": "E2E exposed admin panel"`) {
		t.Fatalf("finding list --json: %+v", res)
	}
	res = runCLI(t, home, nil, "task", "list", "--json")
	if res.exitCode != 0 || !strings.Contains(res.stdout, `"id": "`+taskID+`"`) {
		t.Fatalf("task list --json: %+v", res)
	}
	res = runCLI(t, home, nil, "asset", "list", "--json", "--task", taskID)
	if res.exitCode != 0 || !strings.Contains(res.stdout, `"value": "example.com"`) {
		t.Fatalf("asset list --json: %+v", res)
	}
	res = runCLI(t, home, nil, "task", "show", taskID, "--json")
	if res.exitCode != 0 || !strings.Contains(res.stdout, `"id": "`+taskID+`"`) || !strings.Contains(res.stdout, `"stats"`) {
		t.Fatalf("task show --json: %+v", res)
	}
	res = runCLI(t, home, nil, "stats", "--json")
	if res.exitCode != 0 || !strings.Contains(res.stdout, `"tasks"`) || !strings.Contains(res.stdout, `"findings"`) {
		t.Fatalf("stats --json: %+v", res)
	}
	res = runCLI(t, home, nil, "target", "list", "--task", taskID, "--json")
	if res.exitCode != 0 || !strings.Contains(res.stdout, `"targets"`) {
		t.Fatalf("target list --json: %+v", res)
	}
	res = runCLI(t, home, nil, "asset", "list", "--task", taskID)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "example.com") || !strings.Contains(res.stdout, target.URL) {
		t.Fatalf("asset list: %+v", res)
	}
	res = runCLI(t, home, nil, "stats")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "verified findings: 1") || !strings.Contains(res.stdout, "traffic: 1") {
		t.Fatalf("stats: %+v", res)
	}

	mdPath := filepath.Join(home, "reports", "engagement.md")
	res = runCLI(t, home, nil, "report", "generate", taskID, "--format", "markdown", "--out", mdPath)
	if res.exitCode != 0 {
		t.Fatalf("report markdown: %+v", res)
	}
	if data, err := os.ReadFile(mdPath); err != nil || !strings.Contains(string(data), "E2E exposed admin panel") {
		t.Fatalf("markdown report missing finding: %v", err)
	}
	htmlPath := filepath.Join(home, "reports", "engagement.html")
	res = runCLI(t, home, nil, "report", "generate", taskID, "--format", "html", "--out", htmlPath)
	if res.exitCode != 0 {
		t.Fatalf("report html: %+v", res)
	}
	if data, err := os.ReadFile(htmlPath); err != nil || !strings.Contains(string(data), "<html") || !strings.Contains(string(data), "E2E exposed admin panel") {
		t.Fatalf("html report invalid: %v", err)
	}
	csvPath := filepath.Join(home, "reports", "findings.csv")
	res = runCLI(t, home, nil, "report", "findings-csv", taskID, "--out", csvPath)
	if res.exitCode != 0 {
		t.Fatalf("findings csv: %+v", res)
	}
	if data, err := os.ReadFile(csvPath); err != nil || !strings.Contains(string(data), "E2E exposed admin panel") {
		t.Fatalf("csv export missing finding: %v", err)
	}
	bundlePath := filepath.Join(home, "reports", "bundle.zip")
	res = runCLI(t, home, nil, "report", "bundle", taskID, "--out", bundlePath)
	if res.exitCode != 0 {
		t.Fatalf("bundle: %+v", res)
	}
	if data, err := os.ReadFile(bundlePath); err != nil || len(data) < 4 || string(data[:2]) != "PK" {
		t.Fatalf("bundle zip invalid: len=%d err=%v", len(data), err)
	}
}

func TestCLIEndToEndScopeEnforcementAndBashPermissions(t *testing.T) {
	home := t.TempDir()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should-not-be-hit"))
	}))
	defer target.Close()

	// Task with scope that does not cover 127.0.0.1: HTTP must be rejected.
	taskID := newTask(t, home, "Scoped target", "example.com")
	step := 0
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		if reply, loading := ensureMockTools(body, "http_request"); loading {
			return reply
		}
		step++
		switch step {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "http_request", arguments: fmt.Sprintf(`{"url":%q,"method":"GET"}`, target.URL)}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "Bash", arguments: `{"command":"printf safe-ok"}`}}}
		default:
			return mockReply{text: "Finished scope and bash checks."}
		}
	})
	res := runCLI(t, home, nil, "-p", "--json", "--yes", "--task", taskID, "--max-turns", "8",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Test scope enforcement and safe bash.")
	if res.exitCode != 0 {
		t.Fatalf("scope run failed: %+v", res)
	}
	if !requestsContain(model.requestsSnapshot(), "outside the authorized scope") {
		t.Fatalf("out-of-scope request did not return scope error to model")
	}
	if !requestsContain(model.requestsSnapshot(), "safe-ok") {
		t.Fatalf("safe bash result not returned to model")
	}
	store := openStore(t, home)
	traffic, err := store.ListTraffic(context.Background(), platform.TrafficFilter{TaskID: taskID, Limit: 10})
	if err != nil || len(traffic) != 0 {
		t.Fatalf("out-of-scope traffic recorded: %+v err=%v", traffic, err)
	}

	// Task without any scope: HTTP must report missing authorized scope.
	taskNoScope := newTask(t, home, "No scope target")
	noScopeStep := 0
	modelNoScope := newMockModel(t, func(call int, body map[string]any) mockReply {
		if reply, loading := ensureMockTools(body, "http_request"); loading {
			return reply
		}
		noScopeStep++
		if noScopeStep == 1 {
			return mockReply{toolCalls: []mockToolCall{{name: "http_request", arguments: fmt.Sprintf(`{"url":%q,"method":"GET"}`, target.URL)}}}
		}
		return mockReply{text: "Done."}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--task", taskNoScope, "--max-turns", "4",
		"--provider", "openai", "--base-url", modelNoScope.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Test missing scope.")
	if res.exitCode != 0 {
		t.Fatalf("missing-scope run failed: %+v", res)
	}
	if !requestsContain(modelNoScope.requestsSnapshot(), "no authorized scope") {
		t.Fatalf("missing scope error not returned to model")
	}

	// Dangerous/ask Bash confirmation without --yes must be denied in print mode;
	// with --yes it is approved and executes.
	modelBash := newMockModel(t, func(call int, body map[string]any) mockReply {
		if call == 1 {
			return mockReply{toolCalls: []mockToolCall{{name: "Bash", arguments: `{"command":"printf piped-ok | sh"}`}}}
		}
		return mockReply{text: "Bash check done."}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--task", taskNoScope, "--max-turns", "4",
		"--provider", "openai", "--base-url", modelBash.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Run piped command without approval.")
	if res.exitCode != 0 {
		t.Fatalf("bash denied run failed: %+v", res)
	}
	if text := allMessageText(modelBash.requestsSnapshot()[1]); !strings.Contains(text, "user declined command") && !strings.Contains(text, "denied") && !strings.Contains(text, "requires approval") && !strings.Contains(text, "not approved") {
		t.Fatalf("ask bash was not denied without --yes: %q", text)
	}
	modelBash2 := newMockModel(t, func(call int, body map[string]any) mockReply {
		if call == 1 {
			return mockReply{toolCalls: []mockToolCall{{name: "Bash", arguments: `{"command":"printf piped-ok | sh"}`}}}
		}
		return mockReply{text: "Bash approved."}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--task", taskNoScope, "--max-turns", "4",
		"--provider", "openai", "--base-url", modelBash2.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Run piped command with approval.")
	if res.exitCode != 0 {
		t.Fatalf("bash approved run failed: %+v", res)
	}
	if text := allMessageText(modelBash2.requestsSnapshot()[1]); !strings.Contains(text, "piped-ok") {
		t.Fatalf("approved bash did not execute: %q", text)
	}
}

// validateToolCallPairs checks that no tool result is orphaned and that every
// assistant tool_call issued in a request has a matching tool result. This
// guards compaction cuts from splitting tool_use/tool_result pairs.
func validateToolCallPairs(body map[string]any) error {
	seen := map[string]bool{}
	results := map[string]bool{}
	for _, msg := range requestMessages(body) {
		role, _ := msg["role"].(string)
		switch role {
		case "assistant":
			rawCalls, _ := msg["tool_calls"].([]any)
			for _, raw := range rawCalls {
				call, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				id, _ := call["id"].(string)
				if id != "" {
					seen[id] = true
				}
			}
		case "tool":
			id, _ := msg["tool_call_id"].(string)
			if id != "" {
				if !seen[id] {
					return fmt.Errorf("orphan tool result for id %s", id)
				}
				results[id] = true
			}
		}
	}
	for id := range seen {
		if !results[id] {
			return fmt.Errorf("tool call %s has no matching tool result", id)
		}
	}
	return nil
}

func TestCLIEndToEndLongTaskCompactionAndMaxTurns(t *testing.T) {
	home := t.TempDir()
	taskID := newTask(t, home, "Long-running autonomous assessment", "example.com")
	seedTrustedEvidence(t, home, taskID, "Operator-verified baseline long-task proof")

	const totalTurns = 40
	turn := 0
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		if reply, loading := ensureMockTools(body, "record_fact", "goal_met"); loading {
			return reply
		}
		turn++
		switch {
		case turn < totalTurns:
			args := fmt.Sprintf(`{"title":"long-fact-%d","detail":%q,"source":"long-e2e"}`, turn, strings.Repeat("detail-", 80)+fmt.Sprintf("#%d", turn))
			return mockReply{toolCalls: []mockToolCall{{name: "record_fact", arguments: args}}}
		case turn == totalTurns:
			return mockReply{toolCalls: []mockToolCall{{name: "goal_met", arguments: `{"summary":"Long engagement finished"}`}}}
		default:
			return mockReply{text: "Long engagement complete after repeated context compaction."}
		}
	})

	res := runCLI(t, home, []string{
		"PWNTERM_CONTEXT_WINDOW=16000",
		"PWNTERM_CONTEXT_RESERVE_TOKENS=2000",
		"PWNTERM_KEEP_RECENT_TOKENS=2000",
	}, "-p", "--json", "--yes", "--task", taskID,
		"--max-turns", "60", "--provider", "openai", "--base-url", model.server.URL+"/v1",
		"--api-key", "sk-e2e", "--model", "mock-model", "--cwd", home,
		"Run a long autonomous engagement.")
	if res.exitCode != 0 {
		t.Fatalf("long task failed: exit=%d stderr=%s stdout tail=%s", res.exitCode, res.stderr, res.stdout[max(0, len(res.stdout)-2000):])
	}
	events := parseJSONLines(t, res.stdout)
	compactions := 0
	sawSummary := false
	sawGoalAnchor := false
	for _, ev := range events {
		if ev["type"] == "system" {
			if msg, ok := ev["message"].(map[string]any); ok {
				if msg["subtype"] == "compacted" {
					compactions++
				}
			}
		}
		if ev["type"] == "result" {
			if sub, _ := ev["subtype"].(string); sub != "success" {
				t.Fatalf("long task result subtype = %q", sub)
			}
		}
	}
	if compactions < 2 {
		t.Fatalf("expected repeated automatic compactions, got %d", compactions)
	}
	for _, body := range model.requestsSnapshot() {
		text := allMessageText(body)
		if strings.Contains(text, "[context compacted]") {
			sawSummary = true
			if strings.Contains(text, "Run a long autonomous engagement.") {
				sawGoalAnchor = true
			}
		}
		if err := validateToolCallPairs(body); err != nil {
			t.Fatalf("invalid tool call/result pairing in request: %v", err)
		}
	}
	if !sawSummary {
		t.Fatalf("compaction summary was never forwarded to the model")
	}
	if !sawGoalAnchor {
		t.Fatalf("compaction summary lost the earliest user goal anchor")
	}
	requests := model.requestsSnapshot()
	if len(requests) < totalTurns {
		t.Fatalf("model calls = %d, want >= %d", len(requests), totalTurns)
	}
	lastMessages := requestMessages(requests[len(requests)-1])
	if len(lastMessages) >= totalTurns {
		t.Fatalf("context did not stay compact: last request has %d messages for %d turns", len(lastMessages), totalTurns)
	}

	ctx := context.Background()
	store := openStore(t, home)
	task, err := store.GetTask(ctx, taskID)
	if err != nil || task.Status != platform.TaskDone {
		t.Fatalf("long task status = %q err=%v; want done", task.Status, err)
	}
	graph, err := store.GetGraph(ctx, taskID)
	if err != nil {
		t.Fatalf("get graph: %v", err)
	}
	factCount := 0
	for _, node := range graph.Nodes {
		if node.Kind == platform.NodeFact {
			factCount++
		}
	}
	if factCount < totalTurns-2 {
		t.Fatalf("persisted facts = %d; want >= %d", factCount, totalTurns-2)
	}

	// Max-turns failure path must surface a structured error with non-zero exit.
	maxStep := 0
	maxModel := newMockModel(t, func(call int, body map[string]any) mockReply {
		if reply, loading := ensureMockTools(body, "record_fact"); loading {
			return reply
		}
		maxStep++
		return mockReply{toolCalls: []mockToolCall{{name: "record_fact", arguments: fmt.Sprintf(`{"title":"max-turn-%d","detail":"loop"}`, maxStep)}}}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--task", taskID, "--max-turns", "3",
		"--provider", "openai", "--base-url", maxModel.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Force max turns.")
	if res.exitCode == 0 {
		t.Fatalf("max turns run should exit non-zero: %+v", res)
	}
	if !strings.Contains(res.stdout, "max_turns_reached") && !strings.Contains(res.stderr, "max_turns_reached") {
		t.Fatalf("max turns failure missing subtype: stdout=%s stderr=%s", res.stdout, res.stderr)
	}
	if len(maxModel.requestsSnapshot()) != 3 {
		t.Fatalf("max turns model calls = %d, want 3", len(maxModel.requestsSnapshot()))
	}
}

func requestToolNames(body map[string]any) []string {
	raw, _ := body["tools"].([]any)
	names := make([]string, 0, len(raw))
	for _, item := range raw {
		tool, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := tool["name"].(string)
		if name == "" {
			if fn, ok := tool["function"].(map[string]any); ok {
				name, _ = fn["name"].(string)
			}
		}
		if name != "" {
			names = append(names, name)
		}
	}
	return names
}

func requestHasAllTools(body map[string]any, required ...string) bool {
	have := make(map[string]bool)
	for _, name := range requestToolNames(body) {
		have[name] = true
	}
	for _, name := range required {
		if !have[name] {
			return false
		}
	}
	return true
}

// ensureMockTools returns a ToolSearch call whenever a mock model needs a
// deferred tool that is not yet in the request's tool surface. The next model
// turn receives the loaded schema, mirroring real progressive tool loading.
func ensureMockTools(body map[string]any, required ...string) (mockReply, bool) {
	if requestHasAllTools(body, required...) {
		return mockReply{}, false
	}
	args, _ := json.Marshal(map[string]any{
		"query":       strings.Join(required, " "),
		"max_results": 8,
	})
	return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: string(args)}}}, true
}

func requestsContain(requests []map[string]any, substr string) bool {
	for _, body := range requests {
		if strings.Contains(allMessageText(body), substr) {
			return true
		}
	}
	return false
}

func TestCLIEndToEndSubAgentDelegationAndPlanMode(t *testing.T) {
	home := t.TempDir()

	const subagentMarker = "general-purpose delegated sub-agent"
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		system := requestSystem(body)
		if strings.Contains(system, subagentMarker) {
			// Sub-agent call: must not receive recursive Agent tooling.
			for _, name := range requestToolNames(body) {
				if name == "Agent" {
					t.Errorf("sub-agent tool surface unexpectedly exposes Agent")
				}
			}
			if strings.Contains(system, "configure_runtime") || strings.Contains(system, "configure_engagement") {
				t.Errorf("sub-agent prompt leaked main-session management instructions")
			}
			return mockReply{text: "Sub-agent report: inspected example.com DNS records and found two A records; evidence saved."}
		}
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "Agent", arguments: `{"description":"DNS inspection","prompt":"Inspect DNS records for example.com and report evidence."}`}}}
		default:
			return mockReply{text: "Parent received the sub-agent report and finished."}
		}
	})

	res := runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "8",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Delegate DNS inspection to a sub-agent.")
	if res.exitCode != 0 {
		t.Fatalf("sub-agent run failed: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	reqs := model.requestsSnapshot()
	if len(reqs) != 3 {
		t.Fatalf("sub-agent model calls = %d, want 3 (parent -> subagent -> parent final)", len(reqs))
	}
	if !strings.Contains(allMessageText(reqs[2]), "Sub-agent report: inspected example.com DNS records") {
		t.Fatalf("parent did not receive sub-agent report: %s", allMessageText(reqs[2]))
	}

	// Plan permission mode must inject the plan runtime guidance into the model prompt.
	planModel := newMockModel(t, func(call int, body map[string]any) mockReply {
		if sys := requestSystem(body); !strings.Contains(sys, "# Plan Mode") {
			t.Errorf("plan mode system prompt missing # Plan Mode")
		}
		return mockReply{text: "Plan drafted with ExitPlanMode summary."}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--permission-mode", "plan", "--max-turns", "2",
		"--provider", "openai", "--base-url", planModel.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Draft an assessment plan.")
	if res.exitCode != 0 {
		t.Fatalf("plan mode run failed: %+v", res)
	}
	if len(planModel.requestsSnapshot()) != 1 {
		t.Fatalf("plan mode model calls = %d, want 1", len(planModel.requestsSnapshot()))
	}
}

func newE2EMCPServer(t *testing.T) *httptest.Server {
	t.Helper()
	type envelope struct {
		ID     *int64 `json:"id"`
		Method string `json:"method"`
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env envelope
		if err := json.Unmarshal(body, &env); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch env.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-e2e")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": env.ID,
				"result": map[string]any{
					"serverInfo":   map[string]any{"name": "e2e-mcp", "version": "1.0"},
					"capabilities": map[string]any{"tools": map[string]any{"listChanged": false}},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": env.ID,
				"result": map[string]any{"tools": []map[string]any{{
					"name":        "scan",
					"description": "Scan a target through MCP",
					"inputSchema": map[string]any{
						"type":       "object",
						"properties": map[string]any{"target": map[string]any{"type": "string"}},
						"required":   []string{"target"},
					},
				}}},
			})
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": env.ID,
				"result": map[string]any{"content": "mcp-scan-done"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestCLIEndToEndMCPAgentTools(t *testing.T) {
	home := t.TempDir()
	mcpServer := newE2EMCPServer(t)
	defer mcpServer.Close()

	cfg := fmt.Sprintf(`{"mcpServers":{"httpsrv":{"type":"http","url":%q}}}`, mcpServer.URL)
	if err := os.WriteFile(filepath.Join(home, "mcp.json"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	res := runCLI(t, home, nil, "mcp", "list")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "httpsrv [pending]") {
		t.Fatalf("mcp list configured: %+v", res)
	}
	res = runCLI(t, home, nil, "mcp", "tools")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "mcp__httpsrv__scan") {
		t.Fatalf("mcp tools: %+v", res)
	}

	step := 0
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		if reply, loading := ensureMockTools(body, "mcp__httpsrv__scan"); loading {
			return reply
		}
		step++
		switch step {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "mcp__httpsrv__scan", arguments: `{"target":"example.test"}`}}}
		default:
			if !strings.Contains(allMessageText(body), "mcp-scan-done") {
				t.Errorf("MCP tool result not delivered to model: %s", allMessageText(body))
			}
			return mockReply{text: "MCP scan complete."}
		}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "4",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Use the configured MCP server to scan example.test.")
	if res.exitCode != 0 {
		t.Fatalf("MCP agent run failed: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	if len(model.requestsSnapshot()) != 3 {
		t.Fatalf("MCP agent model calls = %d, want 3 (ToolSearch + MCP tool + final)", len(model.requestsSnapshot()))
	}
}

// findToolDescription returns the description of a named tool from an OpenAI
// request body (supports both chat-completions and Responses-style entries).
func findToolDescription(body map[string]any, name string) string {
	raw, _ := body["tools"].([]any)
	for _, item := range raw {
		tool, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if fn, ok := tool["function"].(map[string]any); ok {
			if n, _ := fn["name"].(string); n == name {
				desc, _ := fn["description"].(string)
				return desc
			}
		}
		if n, _ := tool["name"].(string); n == name {
			desc, _ := tool["description"].(string)
			return desc
		}
	}
	return ""
}

func TestCLIEndToEndSkillLoadingAndProgressiveDisclosure(t *testing.T) {
	home := t.TempDir()
	// A valid global skill with a bundled reference file, plus a malformed skill
	// that must not break loading of the others.
	probeDir := filepath.Join(home, "skills", "probe-skill")
	if err := os.MkdirAll(filepath.Join(probeDir, "references"), 0o755); err != nil {
		t.Fatal(err)
	}
	probeSkill := "---\nname: probe-skill\ndescription: Progressive E2E skill\n---\n\n# Probe\nLoad references/checklist.md.\n"
	if err := os.WriteFile(filepath.Join(probeDir, "SKILL.md"), []byte(probeSkill), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(probeDir, "references", "checklist.md"), []byte("CHECKLIST-BODY-E2E"), 0o644); err != nil {
		t.Fatal(err)
	}
	badDir := filepath.Join(home, "skills", "broken-skill")
	if err := os.MkdirAll(badDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badDir, "SKILL.md"), []byte("not frontmatter"), 0o644); err != nil {
		t.Fatal(err)
	}

	const longProbe = "CHECKLIST-BODY-E2E"
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			desc := findToolDescription(body, "Skill")
			for _, want := range []string{"pwnterm-settings", "skill-creator", "probe-skill: Progressive E2E skill"} {
				if !strings.Contains(desc, want) {
					t.Errorf("Skill tool description missing %q: %s", want, desc)
				}
			}
			if strings.Contains(desc, longProbe) || strings.Contains(desc, "cloud_ssh_host") {
				t.Errorf("Skill tool description eagerly embedded referenced file content")
			}
			if !strings.Contains(desc, "Some skill files could not be loaded") {
				t.Errorf("malformed skill warning missing from description: %s", desc)
			}
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"pwnterm-settings"}`}}}
		case 2:
			if !strings.Contains(allMessageText(body), "references/remote-and-hub.md") || !strings.Contains(allMessageText(body), "Source: builtin") {
				t.Errorf("built-in pwnterm-settings skill did not load in CLI agent: %s", allMessageText(body))
			}
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"probe-skill"}`}}}
		case 3:
			text := allMessageText(body)
			if !strings.Contains(text, "references/checklist.md") || strings.Contains(text, longProbe) {
				t.Errorf("progressive skill listing wrong: %s", text)
			}
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"probe-skill","file":"references/checklist.md"}`}}}
		case 4:
			if !strings.Contains(allMessageText(body), longProbe) {
				t.Errorf("referenced skill file not loaded: %s", allMessageText(body))
			}
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"probe-skill","file":"../secret"}`}}}
		case 5:
			text := allMessageText(body)
			if !strings.Contains(text, "relative path") && !strings.Contains(text, "escapes") {
				t.Errorf("path traversal was not rejected: %s", text)
			}
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"missing-skill"}`}}}
		case 6:
			if !strings.Contains(allMessageText(body), "not found") {
				t.Errorf("missing skill did not report not found: %s", allMessageText(body))
			}
			return mockReply{text: "Skill loading checks complete."}
		default:
			return mockReply{text: "Done."}
		}
	})
	res := runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "10",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Verify skill loading.")
	if res.exitCode != 0 {
		t.Fatalf("skill loading run failed: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	if len(model.requestsSnapshot()) != 6 {
		t.Fatalf("skill loading model calls = %d, want 6", len(model.requestsSnapshot()))
	}

	// Installed adapter skills load from the global skills directory.
	res = runCLI(t, home, nil, "tools", "install", "nuclei")
	if res.exitCode != 0 {
		t.Fatalf("install nuclei adapter: %+v", res)
	}
	adapterModel := newMockModel(t, func(call int, body map[string]any) mockReply {
		if call == 1 {
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"nuclei"}`}}}
		}
		text := allMessageText(body)
		if !strings.Contains(text, "# nuclei adapter") || !strings.Contains(text, "Source: global") {
			t.Errorf("installed adapter skill did not load: %s", text)
		}
		return mockReply{text: "Adapter skill loaded."}
	})
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "4",
		"--provider", "openai", "--base-url", adapterModel.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", home, "Load the nuclei adapter.")
	if res.exitCode != 0 {
		t.Fatalf("installed adapter loading failed: %+v", res)
	}

	// A global skill with the same name overrides the embedded built-in.
	overrideHome := t.TempDir()
	overrideDir := filepath.Join(overrideHome, "skills", "pwnterm-config")
	if err := os.MkdirAll(overrideDir, 0o755); err != nil {
		t.Fatal(err)
	}
	override := "---\nname: pwnterm-config\ndescription: Custom override\n---\n\nCUSTOM-OVERRIDE-BODY\n"
	if err := os.WriteFile(filepath.Join(overrideDir, "SKILL.md"), []byte(override), 0o644); err != nil {
		t.Fatal(err)
	}
	overrideModel := newMockModel(t, func(call int, body map[string]any) mockReply {
		if call == 1 {
			if desc := findToolDescription(body, "Skill"); !strings.Contains(desc, "pwnterm-config: Custom override") {
				t.Errorf("override skill description not loaded: %s", desc)
			}
			return mockReply{toolCalls: []mockToolCall{{name: "Skill", arguments: `{"skill_name":"pwnterm-config"}`}}}
		}
		text := allMessageText(body)
		if !strings.Contains(text, "CUSTOM-OVERRIDE-BODY") || !strings.Contains(text, "Source: global") {
			t.Errorf("override skill did not replace builtin: %s", text)
		}
		return mockReply{text: "Override loaded."}
	})
	res = runCLI(t, overrideHome, nil, "-p", "--json", "--yes", "--max-turns", "4",
		"--provider", "openai", "--base-url", overrideModel.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--cwd", overrideHome, "Load the overridden config skill.")
	if res.exitCode != 0 {
		t.Fatalf("override skill loading failed: %+v", res)
	}
}

func TestCLIEndToEndSkillAutoLoadByTrigger(t *testing.T) {
	cases := []struct {
		name       string
		prompt     string
		wantSkill  string
		otherSkill string
	}{
		{
			name:       "runtime remote",
			prompt:     "打开 pwnterm 的 /remote local",
			wantSkill:  "pwnterm-settings",
			otherSkill: "pwnterm-dev",
		},
		{
			name:       "rebuild remote web ui",
			prompt:     "帮我重新编译最新的remote的local",
			wantSkill:  "pwnterm-dev",
			otherSkill: "pwnterm-settings",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			// The auto-loaded SKILL.md body must be present, but the referenced
			// file bodies must stay on demand.
			var sawAuto bool
			model := newMockModel(t, func(call int, body map[string]any) mockReply {
				system := requestSystem(body)
				if strings.Contains(system, "# Auto-loaded skill: "+tc.wantSkill) {
					sawAuto = true
				}
				if strings.Contains(system, "# Auto-loaded skill: "+tc.otherSkill) {
					t.Errorf("unexpected auto-loaded skill %s for prompt %q", tc.otherSkill, tc.prompt)
				}
				for _, eager := range []string{"cloud_ssh_host", "COPYFILE_DISABLE"} {
					if strings.Contains(system, eager) {
						t.Errorf("skill reference body %q was eagerly injected", eager)
					}
				}
				return mockReply{text: "Auto-loaded skill acknowledged."}
			})
			res := runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "2",
				"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
				"--model", "mock-model", "--cwd", home, tc.prompt)
			if res.exitCode != 0 {
				t.Fatalf("auto skill run failed: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
			}
			if !sawAuto {
				t.Fatalf("system prompt did not auto-load %s for prompt %q", tc.wantSkill, tc.prompt)
			}
		})
	}
}

func TestCLIEndToEndProviderOnboardingInsideCLI(t *testing.T) {
	home := t.TempDir()
	// /provider lists the built-in provider catalog inside the session.
	res := runCLIWithInput(t, home, "/provider\n/exit\n", nil, "--repl")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Provider catalog") || !strings.Contains(res.stdout, "deepseek") || !strings.Contains(res.stdout, "anthropic") || !strings.Contains(res.stdout, "ollama") {
		t.Fatalf("/provider catalog: %+v", res)
	}
	// Provider setup happens inside the CLI, persisted with 0600 permissions.
	res = runCLIWithInput(t, home, "/provider deepseek --api-key sk-setup-secret --yes\n/exit\n", nil, "--repl")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Provider configured") || !strings.Contains(res.stdout, "deepseek") {
		t.Fatalf("/provider deepseek: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "show")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "provider id : deepseek") ||
		!strings.Contains(res.stdout, "category    : china") ||
		!strings.Contains(res.stdout, "base URL    : https://api.deepseek.com/v1") ||
		!strings.Contains(res.stdout, "retry       : max=3 base=2000ms max_delay=60000ms provider_retries=0") ||
		!strings.Contains(res.stdout, "sk-s...cret") {
		t.Fatalf("config after /provider: %+v", res)
	}
	info, err := os.Stat(filepath.Join(home, "config.json"))
	if err != nil {
		t.Fatalf("config file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config file mode = %o, want 600", info.Mode().Perm())
	}
	// Local provider setup requires no key and switches the active profile.
	res = runCLIWithInput(t, home, "/provider ollama --profile local --yes\n/exit\n", nil, "--repl")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Provider configured") {
		t.Fatalf("/provider ollama: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "profiles")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "local (active): ollama") || !strings.Contains(res.stdout, "qwen2.5-coder") {
		t.Fatalf("profiles after /provider: %+v", res)
	}
}

func TestCLIEndToEndRetryAndProfileFallback(t *testing.T) {
	home := t.TempDir()
	// Retry with server-provided Retry-After before success.
	var retryCalls int32
	retryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&retryCalls, 1)
		if n <= 2 {
			w.Header().Set("Retry-After", "0")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"overloaded"}}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-retry","object":"chat.completion","model":"mock-model","choices":[{"index":0,"message":{"role":"assistant","content":"recovered after retry"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer retryServer.Close()

	res := runCLI(t, home, nil, "config", "set", "--profile", "retry", "--provider", "openai",
		"--base-url", retryServer.URL+"/v1", "--api-key", "sk-retry", "--model", "mock-model",
		"--prompt-style", "guarded", "--retry-base-ms", "1", "--retry-max-delay-ms", "20", "--default")
	if res.exitCode != 0 {
		t.Fatalf("config retry profile: %+v", res)
	}
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "2", "check retry")
	if res.exitCode != 0 {
		t.Fatalf("retry run: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	if atomic.LoadInt32(&retryCalls) != 3 {
		t.Fatalf("retry server calls = %d, want 3", retryCalls)
	}
	events := parseJSONLines(t, res.stdout)
	starts, ends := 0, 0
	sawText := false
	for _, ev := range events {
		if ev["type"] == "system" {
			sub, _ := ev["message"].(map[string]any)
			if sub != nil {
				if sub["subtype"] == "auto_retry_start" {
					starts++
				}
				if sub["subtype"] == "auto_retry_end" && sub["success"] == "true" {
					ends++
				}
			}
		}
		if strings.Contains(fmt.Sprint(ev), "recovered after retry") {
			sawText = true
		}
	}
	if starts != 2 || ends != 1 || !sawText {
		t.Fatalf("retry events starts=%d ends=%d sawText=%v stdout=%s", starts, ends, sawText, res.stdout)
	}

	// Fallback: active primary fails with 401, backup DeepSeek profile succeeds.
	var primaryCalls int32
	primaryServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&primaryCalls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid api key"}}`))
	}))
	defer primaryServer.Close()
	backupModel := newMockModel(t, func(call int, body map[string]any) mockReply {
		return mockReply{text: "fallback profile answered"}
	})
	res = runCLI(t, home, nil, "config", "set", "--profile", "backup", "--provider", "deepseek",
		"--base-url", backupModel.server.URL+"/v1", "--api-key", "sk-backup", "--model", "deepseek-flash",
		"--prompt-style", "auto")
	if res.exitCode != 0 {
		t.Fatalf("config backup: %+v", res)
	}
	res = runCLI(t, home, nil, "config", "set", "--profile", "primary", "--provider", "openai",
		"--base-url", primaryServer.URL+"/v1", "--api-key", "sk-primary", "--model", "gpt-4o-mini",
		"--prompt-style", "guarded", "--fallbacks", "backup", "--default")
	if res.exitCode != 0 {
		t.Fatalf("config primary: %+v", res)
	}
	res = runCLI(t, home, nil, "-p", "--json", "--yes", "--max-turns", "2", "try fallback")
	if res.exitCode != 0 {
		t.Fatalf("fallback run: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	if atomic.LoadInt32(&primaryCalls) != 1 {
		t.Fatalf("primary calls = %d, want 1 (401 not retried)", primaryCalls)
	}
	reqs := backupModel.requestsSnapshot()
	if len(reqs) != 1 || reqs[0]["model"] != "deepseek-flash" {
		t.Fatalf("backup requests = %+v, want one deepseek-flash request", reqs)
	}
	fallbackSeen, answerSeen := false, false
	for _, ev := range parseJSONLines(t, res.stdout) {
		raw := fmt.Sprint(ev)
		if strings.Contains(raw, "model_fallback") && strings.Contains(raw, "backup") {
			fallbackSeen = true
		}
		if strings.Contains(raw, "fallback profile answered") {
			answerSeen = true
		}
	}
	if !fallbackSeen || !answerSeen {
		t.Fatalf("fallback events missing: fallbackSeen=%v answerSeen=%v stdout=%s", fallbackSeen, answerSeen, res.stdout)
	}
}

func TestCLIEndToEndBuiltinToolInventoryAndTerminalRendering(t *testing.T) {
	home := t.TempDir()
	// 1. Built-in agent tool inventory is complete and machine-readable.
	res := runCLI(t, home, nil, "tools", "builtin", "--json")
	if res.exitCode != 0 {
		t.Fatalf("tools builtin --json: %+v", res)
	}
	var tools []struct {
		Name            string `json:"name"`
		Description     string `json:"description"`
		ReadOnly        bool   `json:"readOnly"`
		ConcurrencySafe bool   `json:"concurrencySafe"`
		Destructive     bool   `json:"destructive"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &tools); err != nil {
		t.Fatalf("tools builtin JSON: %v\n%s", err, res.stdout)
	}
	if len(tools) != 84 {
		t.Fatalf("builtin tool count = %d, want 84 (includes run_oracle, search_worker_traces, merge_findings, oast/secops v1+v2+offline-triage primitives, the 6 v3.3 c2_* broker tools, the 2 v3.5.1 agent plugin tools and tool_install)", len(tools))
	}
	got := map[string]bool{}
	for _, tool := range tools {
		got[tool.Name] = true
		if tool.Name == "Read" && (!tool.ReadOnly || !tool.ConcurrencySafe) {
			t.Fatalf("Read metadata = %+v, want readOnly+concurrencySafe", tool)
		}
	}
	for _, want := range []string{
		"Bash", "Read", "Write", "Edit", "MultiEdit", "Glob", "Grep", "WebFetch", "browser", "browser_agent", "TodoWrite", "TaskGet", "TaskList", "TaskKill", "Skill",
		"Agent", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode",
		"tool_catalog", "tool_install", "configure_engagement", "configure_runtime",
		"report_finding", "merge_findings", "insert_assets", "list_findings", "list_assets", "record_fact",
		"http_request", "list_untested_assets", "add_task_scope",
		"record_retest", "goal_met",
		"upsert_identity", "list_identities", "traffic_search", "traffic_replay_matrix", "run_oracle",
		"propose_hypothesis", "update_hypothesis", "list_hypotheses", "read_artifact_slice",
		"search_worker_traces",
		"session_open", "session_send", "session_read", "session_resize", "session_list", "session_close", "session_attach_info",
		"listener_open", "listener_list", "listener_close",
		"propose_roe", "manage_criteria", "record_evidence", "sync_recon", "record_graph_edge", "attack_paths", "memory_note",
		// v3.3 fixed C2 broker tools (registered always; exposed only while the
		// active task authorizes a c2-adapter plugin, and execute/stop require
		// live interactive per-call operator approval).
		"c2_list_sessions", "c2_list_listeners", "c2_list_operations",
		"c2_task_execute", "c2_task_output", "c2_task_stop",
		// v3.5.1 agent plugin discovery: read-only plugin_search + the
		// live-operator-approval-gated plugin_install proposal tool.
		"plugin_search", "plugin_install",
		// v3.7 OAST + protocol/concurrency/signing/static-recon primitives.
		"oast_allocate", "oast_poll",
		"raw_http_request", "http_race_probe", "request_mutator", "js_recon", "openapi_diff",
		"ad_triage", "cloud_audit", "bin_triage",
	} {
		if !got[want] {
			t.Fatalf("builtin tool inventory missing %q", want)
		}
	}
	res = runCLI(t, home, nil, "tools", "builtin")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Agent tools (84)") || !strings.Contains(res.stdout, "Bash") {
		t.Fatalf("tools builtin text: %+v", res)
	}

	// 2. Interactive terminal shows colorized banner/help when color is forced.
	res = runCLIWithInput(t, home, "/help\n/exit\n", []string{"PWNTERM_COLOR=always"}, "--repl")
	if res.exitCode != 0 {
		t.Fatalf("interactive color run: %+v", res)
	}
	interactive := res.stdout
	if !strings.Contains(interactive, "\x1b[") || !strings.Contains(interactive, "PwnTerm") ||
		!strings.Contains(interactive, "›") || !strings.Contains(interactive, "Slash commands:") {
		t.Fatalf("colored interactive output missing ANSI/banner/help: %q stderr=%q", interactive, res.stderr)
	}
	if strings.Contains(interactive, "\x1b[") && !strings.Contains(interactive, ansiResetForTest()) {
		t.Fatalf("colored interactive output did not reset SGR: %q", interactive)
	}

	// 3. Color disabled (PWNTERM_COLOR=never) produces plain text.
	res = runCLIWithInput(t, home, "/exit\n", []string{"PWNTERM_COLOR=never"}, "--repl")
	if res.exitCode != 0 || strings.Contains(res.stdout, "\x1b[") {
		t.Fatalf("plain interactive output should not contain ANSI: %+v", res)
	}

	// 4. Tool cards render in verbose print mode with command summary, output
	// preview and duration/status styling.
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "Bash", arguments: `{"command":"printf pwnterm-terminal-card"}`}}}
		default:
			return mockReply{text: "terminal render done"}
		}
	})
	res = runCLI(t, home, []string{"PWNTERM_COLOR=always"}, "-p", "--verbose", "--yes", "--max-turns", "3",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-terminal",
		"--model", "mock-model", "--cwd", home, "exercise terminal rendering")
	if res.exitCode != 0 {
		t.Fatalf("terminal card run: exit=%d stderr=%s stdout=%s", res.exitCode, res.stderr, res.stdout)
	}
	if !strings.Contains(res.stdout, "terminal render done") {
		t.Fatalf("assistant output missing in print mode: %q", res.stdout)
	}
	for _, want := range []string{"\x1b[", "Bash(printf pwnterm-terminal-card)", "⎿", "pwnterm-terminal-card"} {
		if !strings.Contains(res.stderr, want) {
			t.Fatalf("verbose tool card missing %q in stderr: %q", want, res.stderr)
		}
	}
}

func ansiResetForTest() string {
	return "\x1b[0m"
}

type syncedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncedBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncedBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type ptyRun struct {
	t        *testing.T
	cmd      *exec.Cmd
	stdin    io.WriteCloser
	buf      *syncedBuffer
	waitDone chan struct{}
	waitErr  error
}

func quoteShellArg(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func startCLIPTY(t *testing.T, home string, extraEnv []string, args ...string) *ptyRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("PTY test uses script(1)")
	}
	scriptPath, err := exec.LookPath("script")
	if err != nil {
		t.Skip("script(1) not available")
	}
	var cmd *exec.Cmd
	if runtime.GOOS == "darwin" {
		argv := append([]string{"-q", "/dev/null", cliBinary}, args...)
		cmd = exec.Command(scriptPath, argv...)
	} else {
		quoted := make([]string, 0, len(args)+1)
		quoted = append(quoted, quoteShellArg(cliBinary))
		for _, arg := range args {
			quoted = append(quoted, quoteShellArg(arg))
		}
		cmd = exec.Command(scriptPath, "-q", "-e", "-c", strings.Join(quoted, " "), "/dev/null")
	}
	cmd.Dir = home
	cmd.Env = baseEnv(home, extraEnv)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("pty stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("pty stdout pipe: %v", err)
	}
	buf := &syncedBuffer{}
	run := &ptyRun{t: t, cmd: cmd, stdin: stdin, buf: buf, waitDone: make(chan struct{})}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start pty command: %v", err)
	}
	copyDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(buf, stdout)
		close(copyDone)
	}()
	go func() {
		run.waitErr = cmd.Wait()
		<-copyDone
		close(run.waitDone)
	}()
	t.Cleanup(func() {
		select {
		case <-run.waitDone:
		default:
			_ = cmd.Process.Kill()
			<-run.waitDone
		}
		_ = stdin.Close()
	})
	return run
}

func (p *ptyRun) Write(text string) {
	p.t.Helper()
	if _, err := io.WriteString(p.stdin, text); err != nil {
		p.t.Fatalf("write PTY input %q: %v; output=%s", text, err, p.buf.String())
	}
}

func (p *ptyRun) WaitContains(substr string, timeout time.Duration) {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(p.buf.String(), substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.t.Fatalf("timeout waiting for %q in PTY output:\n%s", substr, p.buf.String())
}

// WaitContainsAfter waits for substr to appear after the last occurrence of
// anchor. It is used to distinguish a fresh idle prompt from an older one when
// CI/race scheduling makes the TUI render slightly later.
func (p *ptyRun) WaitContainsAfter(anchor, substr string, timeout time.Duration) {
	p.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out := p.buf.String()
		if i := strings.LastIndex(out, anchor); i >= 0 && strings.Contains(out[i+len(anchor):], substr) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	p.t.Fatalf("timeout waiting for %q after %q in PTY output:\n%s", substr, anchor, p.buf.String())
}

func (p *ptyRun) WaitExit(timeout time.Duration) int {
	p.t.Helper()
	select {
	case <-p.waitDone:
	case <-time.After(timeout):
		p.t.Fatalf("PTY process did not exit; output:\n%s", p.buf.String())
	}
	if p.waitErr == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(p.waitErr, &exitErr) {
		return exitErr.ExitCode()
	}
	p.t.Fatalf("PTY wait error: %v", p.waitErr)
	return -1
}

type e2eGateCall struct {
	body  string
	gate  chan struct{}
	reply string
}

type e2eGateModel struct {
	t        *testing.T
	calls    chan *e2eGateCall
	canceled chan *e2eGateCall
	server   *httptest.Server
}

func newE2EGateModel(t *testing.T) *e2eGateModel {
	t.Helper()
	m := &e2eGateModel{
		t:        t,
		calls:    make(chan *e2eGateCall, 16),
		canceled: make(chan *e2eGateCall, 16),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *e2eGateModel) handle(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	raw, _ := json.Marshal(body["messages"])
	call := &e2eGateCall{body: string(raw), gate: make(chan struct{})}
	m.calls <- call
	select {
	case <-r.Context().Done():
		m.canceled <- call
		return
	case <-call.gate:
	}
	reply := call.reply
	if reply == "" {
		reply = "GATED_OK"
	}
	model, _ := body["model"].(string)
	resp := map[string]any{
		"id":      "chatcmpl-e2e-gate",
		"object":  "chat.completion",
		"created": 1,
		"model":   model,
		"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": reply}, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (m *e2eGateModel) nextCall() *e2eGateCall {
	m.t.Helper()
	select {
	case call := <-m.calls:
		return call
	case <-time.After(8 * time.Second):
		m.t.Fatal("timeout waiting for model request")
		return nil
	}
}

func TestCLIEndToEndCookedReplCtrlCExits(t *testing.T) {
	home := t.TempDir()
	pty := startCLIPTY(t, home, []string{
		"API_PROVIDER=openai",
		"OPENAI_API_KEY=sk-cooked",
		"OPENAI_MODEL=mock-model",
		"PWNTERM_NO_TUI=1",
		"PWNTERM_COLOR=never",
	})
	pty.WaitContains("] > ", 8*time.Second)
	pty.Write("\x03")
	if code := pty.WaitExit(8 * time.Second); code != 0 {
		t.Fatalf("cooked Ctrl+C exit status = %d; output:\n%s", code, pty.buf.String())
	}
}

func TestCLIEndToEndTUIProviderPrompt(t *testing.T) {
	home := t.TempDir()
	pty := startCLIPTY(t, home, []string{"PWNTERM_COLOR=never"})
	// First run on an unconfigured workspace launches the guided Welcome picker automatically.
	pty.WaitContains("Welcome to PwnTerm", 10*time.Second)
	pty.WaitContains("deepseek/deepseek-flash", 8*time.Second)

	// Press Esc to skip initial onboarding, then configure via unified /model command.
	pty.Write("\x1b")
	pty.WaitContains("Type a message or / for commands", 8*time.Second)

	pty.Write("/model deepseek/deepseek-v4-pro --profile ptyprompt\r")
	pty.WaitContains("API key for DeepSeek", 8*time.Second)
	pty.Write("sk-pty-prompt-key\r")
	pty.WaitContains("Provider configured.", 8*time.Second)

	cfgPath := filepath.Join(home, "config.json")
	info, err := os.Stat(cfgPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config.json mode = %v err=%v", info, err)
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(data), "ptyprompt") || !strings.Contains(string(data), "sk-pty-prompt-key") || !strings.Contains(string(data), "deepseek-v4-pro") {
		t.Fatalf("config.json missing prompted profile/key/model: %v %s", err, data)
	}

	pty.Write("\x03")
	if code := pty.WaitExit(8 * time.Second); code != 0 {
		t.Fatalf("TUI Ctrl+C exit status = %d; output:\n%s", code, pty.buf.String())
	}
}

func TestCLIEndToEndTUIFirstRunOnboardingDirectSelect(t *testing.T) {
	home := t.TempDir()
	pty := startCLIPTY(t, home, []string{"PWNTERM_COLOR=never"})
	pty.WaitContains("Welcome to PwnTerm", 10*time.Second)
	// Row 1 is deepseek/deepseek-flash (recommended) — press Enter directly!
	pty.Write("\r")
	pty.WaitContains("API key for DeepSeek", 8*time.Second)
	pty.Write("sk-onboard-first-run\r")
	pty.WaitContains("Provider configured.", 8*time.Second)
	pty.WaitContains("Type a message or / for commands", 8*time.Second)

	pty.Write("\x03")
	if code := pty.WaitExit(8 * time.Second); code != 0 {
		t.Fatalf("TUI onboarding exit status = %d; output:\n%s", code, pty.buf.String())
	}
	data, err := os.ReadFile(filepath.Join(home, "config.json"))
	if err != nil || !strings.Contains(string(data), "sk-onboard-first-run") || !strings.Contains(string(data), "deepseek-flash") {
		t.Fatalf("config.json after direct onboarding: err=%v data=%s", err, data)
	}
}

func TestCLIEndToEndTUIQueueInterruptAndCtrlCExit(t *testing.T) {
	home := t.TempDir()
	model := newE2EGateModel(t)
	env := []string{
		"API_PROVIDER=openai",
		"OPENAI_API_KEY=sk-e2e-pty",
		"OPENAI_BASE_URL=" + model.server.URL + "/v1",
		"OPENAI_MODEL=mock-model",
		"PWNTERM_PROMPT_STYLE=aggressive",
		"PWNTERM_NO_RETRY=1",
		"PWNTERM_COLOR=never",
	}
	pty := startCLIPTY(t, home, env)
	pty.WaitContains("Type a message or / for commands", 10*time.Second)

	pty.Write("first prompt\r")
	first := model.nextCall()
	if !strings.Contains(first.body, "first prompt") {
		t.Fatalf("first model request missing prompt: %s", first.body)
	}

	pty.Write("queued prompt\r")
	pty.WaitContains("queued: queued prompt", 5*time.Second)
	pty.WaitContains("1 queued", 5*time.Second)

	first.reply = "FIRST_PTY_REPLY"
	close(first.gate)
	pty.WaitContains("FIRST_PTY_REPLY", 8*time.Second)

	second := model.nextCall()
	if !strings.Contains(second.body, "queued prompt") {
		t.Fatalf("queued prompt not sent after first turn: %s", second.body)
	}
	second.reply = "SECOND_PTY_REPLY"
	close(second.gate)
	pty.WaitContains("SECOND_PTY_REPLY", 8*time.Second)

	pty.Write("slow prompt\r")
	model.nextCall()
	pty.WaitContains("Working", 5*time.Second)
	pty.Write("\x03")
	select {
	case <-model.canceled:
	case <-time.After(8 * time.Second):
		t.Fatalf("Ctrl+C did not cancel in-flight request; output:\n%s", pty.buf.String())
	}
	pty.WaitContains("■ Interrupted", 8*time.Second)
	if c := strings.Count(pty.buf.String(), "■ Interrupted"); c != 1 {
		t.Fatalf("expected one Interrupted notice, got %d:\n%s", c, pty.buf.String())
	}

	pty.Write("after interrupt\r")
	fourth := model.nextCall()
	if !strings.Contains(fourth.body, "after interrupt") {
		t.Fatalf("post-interrupt prompt not submitted: %s", fourth.body)
	}
	fourth.reply = "FOURTH_PTY_REPLY"
	close(fourth.gate)
	pty.WaitContains("FOURTH_PTY_REPLY", 8*time.Second)
	// Wait until the TUI has actually returned to its idle prompt after the
	// streamed reply; under -race an immediate Ctrl+C can race the end-of-turn
	// rendering and be treated as an in-flight interrupt instead of a clean exit.
	pty.WaitContainsAfter("FOURTH_PTY_REPLY", "Type a message or / for commands", 8*time.Second)

	// Empty idle Ctrl+C must exit cleanly (the original bug).
	pty.Write("\x03")
	if code := pty.WaitExit(12 * time.Second); code != 0 {
		t.Fatalf("Ctrl+C exit status = %d; output:\n%s", code, pty.buf.String())
	}
	if !strings.Contains(pty.buf.String(), "Bye.") {
		t.Fatalf("Ctrl+C exit did not print Bye.:\n%s", pty.buf.String())
	}
}
