package main_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/plugin"
)

// ---------------------------------------------------------------------------
// v3.5.1 agent plugin tools — real binary E2E:
//   plugin_search (read-only, resident) + plugin_install (live operator
//   approval; --yes/non-interactive cannot bypass; interactive y installs,
//   interactive n does not mutate).
// ---------------------------------------------------------------------------

func paAgentEnv(modelURL string) []string {
	return []string{
		"API_PROVIDER=openai",
		"OPENAI_API_KEY=sk-e2e",
		"OPENAI_BASE_URL=" + modelURL,
		"OPENAI_MODEL=mock-model",
		"PWNTERM_PROMPT_STYLE=guarded",
		"PWNTERM_NO_RETRY=1",
		"PWNTERM_NO_UPDATE_CHECK=1",
		"PWNTERM_COLOR=never",
		"PWNTERM_NO_TUI=1",
		"CALDERA_API_KEY=",
		"CALDERA_URL=",
		"SLIVER_CONFIG=",
		"SLIVER_BRIDGE_URL=",
		"SLIVER_BRIDGE_TOKEN=",
	}
}

func paWait(t *testing.T, timeout time.Duration, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

func paReadLockIfExists(home string) (plugin.Lock, bool) {
	raw, err := os.ReadFile(filepath.Join(home, "plugin-lock.json"))
	if err != nil {
		return plugin.Lock{}, false
	}
	var lock plugin.Lock
	if err := json.Unmarshal(raw, &lock); err != nil {
		return plugin.Lock{}, false
	}
	return lock, true
}

func paTaskAllowedPlugins(t *testing.T, home, taskID string) []string {
	t.Helper()
	store := openStore(t, home)
	task, err := store.GetTask(context.Background(), taskID)
	if err != nil {
		t.Fatalf("GetTask(%s): %v", taskID, err)
	}
	return append([]string(nil), task.AllowedPlugins...)
}

// paToolResults extracts the tool_result SDK messages from `-p --json` output.
func paToolResults(t *testing.T, stdout string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, ev := range parseJSONLines(t, stdout) {
		if ev["type"] != "tool_result" {
			continue
		}
		msg, ok := ev["message"].(map[string]any)
		if !ok {
			continue
		}
		out = append(out, msg)
	}
	return out
}

func paFindToolResult(t *testing.T, results []map[string]any, toolName string) map[string]any {
	t.Helper()
	for _, r := range results {
		if name, _ := r["tool_name"].(string); name == toolName {
			return r
		}
	}
	t.Fatalf("no tool_result for %s in %d results", toolName, len(results))
	return nil
}

func paResultContent(t *testing.T, r map[string]any) string {
	t.Helper()
	content, _ := r["content"].(string)
	if content == "" {
		raw, _ := json.Marshal(r)
		t.Fatalf("tool_result has no content: %s", raw)
	}
	return content
}

// paFlat strips approval-card boxing and whitespace so assertions survive the
// hard line wrapping of long values inside the card.
func paFlat(s string) string {
	return strings.NewReplacer("│", "", "─", "", "╭", "", "╮", "", "╰", "", "╯", "", " ", "", "\t", "", "\r", "", "\n", "").Replace(s)
}

func paMustContainFlat(t *testing.T, text, label string, wants ...string) {
	t.Helper()
	flat := paFlat(text)
	for _, w := range wants {
		if !strings.Contains(flat, paFlat(w)) {
			t.Errorf("%s missing %q", label, w)
		}
	}
}

func paWaitLockEnabled(t *testing.T, home, id string, timeout time.Duration) plugin.LockEntry {
	t.Helper()
	var entry plugin.LockEntry
	paWait(t, timeout, "enabled lock entry "+id, func() bool {
		lock, ok := paReadLockIfExists(home)
		if !ok {
			return false
		}
		e, ok := lock.Plugins[id]
		if !ok || !e.Enabled {
			return false
		}
		entry = e
		return true
	})
	return entry
}

func paRequestJSON(t *testing.T, body map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal model request: %v", err)
	}
	return string(raw)
}

// TestPluginAgentToolSearchAndNonInteractiveInstallDeniedE2E drives the real
// binary through `-p --json --yes`: the resident plugin_search tool finds real
// bundled plugins (never c2-mock), and a model-initiated plugin_install is
// denied because no live operator can approve it (--yes cannot bypass).
func TestPluginAgentToolSearchAndNonInteractiveInstallDeniedE2E(t *testing.T) {
	home := t.TempDir()
	taskID := newTask(t, home, "plugin agent E2E noninteractive", "127.0.0.1")

	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "plugin_search", arguments: `{"query":"c2"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "plugin_search", arguments: `{"query":"cve"}`}}}
		case 3:
			// plugin_install is ToolSearch-deferred; load it before proposing.
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"plugin_install"}`}}}
		case 4:
			return mockReply{toolCalls: []mockToolCall{{name: "plugin_install", arguments: `{"id":"mcp-cve-kb"}`}}}
		default:
			return mockReply{text: "Plugin search complete; the install was not approved."}
		}
	})

	res := runCLI(t, home, paAgentEnv(model.server.URL+"/v1"),
		"-p", "--json", "--yes", "--task", taskID, "--max-turns", "10",
		"--provider", "openai", "--base-url", model.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--prompt-style", "guarded", "--cwd", home,
		"Find a C2 plugin, find a CVE lookup plugin, then install mcp-cve-kb.")
	if res.exitCode != 0 {
		t.Fatalf("print run failed: exit=%d\nstdout:\n%s\nstderr:\n%s", res.exitCode, res.stdout, res.stderr)
	}

	requests := model.requestsSnapshot()
	if len(requests) < 5 {
		t.Fatalf("model requests = %d, want >= 5", len(requests))
	}
	// plugin_search is resident/advertised from the first request; plugin_install
	// is ToolSearch-deferred and only advertised after the ToolSearch turn.
	first := paRequestJSON(t, requests[0])
	for _, want := range []string{`"name":"plugin_search"`, "Read-only search of PwnTerm's plugin catalog"} {
		if !strings.Contains(first, want) {
			t.Errorf("first model request missing tool wiring %q", want)
		}
	}
	if strings.Contains(first, `"name":"plugin_install"`) {
		t.Errorf("plugin_install should be deferred (not resident) in the first request")
	}
	afterToolSearch := paRequestJSON(t, requests[3])
	for _, want := range []string{`"name":"plugin_install"`, "Propose installing one BUNDLED first-party plugin"} {
		if !strings.Contains(afterToolSearch, want) {
			t.Errorf("model request after ToolSearch missing %q", want)
		}
	}

	results := paToolResults(t, res.stdout)
	searchContents := []string{}
	for _, r := range results {
		if name, _ := r["tool_name"].(string); name == "plugin_search" {
			searchContents = append(searchContents, paResultContent(t, r))
		}
	}
	if len(searchContents) != 2 {
		t.Fatalf("plugin_search tool results = %d, want 2\nstdout:\n%s", len(searchContents), res.stdout)
	}
	if !strings.Contains(searchContents[0], "c2-caldera") || !strings.Contains(searchContents[0], "c2-sliver") {
		t.Errorf("C2 search result missing real catalog plugins:\n%s", searchContents[0])
	}
	if strings.Contains(searchContents[0], "c2-mock") || strings.Contains(strings.Join(searchContents, "\n"), "c2-mock") {
		t.Errorf("plugin_search result mentions test-only c2-mock:\n%s", strings.Join(searchContents, "\n"))
	}
	if !strings.Contains(searchContents[1], "mcp-cve-kb") || !strings.Contains(searchContents[1], "CVE Knowledge Base") {
		t.Errorf("CVE search result missing mcp-cve-kb:\n%s", searchContents[1])
	}

	installRes := paFindToolResult(t, results, "plugin_install")
	installContent := paResultContent(t, installRes)
	for _, want := range []string{"live interactive operator approval", "non-interactive", "--yes", "nothing was installed"} {
		if !strings.Contains(installContent, want) {
			t.Errorf("non-interactive plugin_install denial missing %q:\n%s", want, installContent)
		}
	}
	if isErr, _ := installRes["is_error"].(bool); !isErr {
		t.Errorf("plugin_install denial not marked is_error: %+v", installRes)
	}

	// No install and no task grant happened.
	if _, ok := paReadLockIfExists(home); ok {
		t.Fatal("non-interactive --yes plugin_install wrote plugin-lock.json")
	}
	for _, id := range paTaskAllowedPlugins(t, home, taskID) {
		if id == "mcp-cve-kb" {
			t.Fatal("non-interactive --yes plugin_install granted the task")
		}
	}
	if out, _ := os.ReadFile(filepath.Join(home, "audit.log")); len(out) > 0 && strings.Contains(string(out), `"action":"agent_install"`) {
		t.Fatal("non-interactive --yes plugin_install wrote an agent_install audit entry")
	}
}

// TestPluginAgentInteractiveDeclineNoMutationE2E is the real-binary cooked
// REPL approval flow: the card is shown, the operator types n, and nothing is
// installed or granted.
func TestPluginAgentInteractiveDeclineNoMutationE2E(t *testing.T) {
	home := t.TempDir()
	taskID := newTask(t, home, "plugin agent E2E decline", "127.0.0.1")

	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"plugin_install"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "plugin_install", arguments: `{"id":"mcp-cve-kb"}`}}}
		default:
			return mockReply{text: "Understood: the operator declined the install."}
		}
	})

	pty := startCLIPTY(t, home, paAgentEnv(model.server.URL+"/v1"),
		"--task", taskID, "--max-turns", "10", "--cwd", home)
	pty.WaitContains("] > ", 12*time.Second)
	pty.Write("Please install the CVE lookup plugin for this task.\r")

	pty.WaitContains("plugin_install requires approval", 15*time.Second)
	pty.WaitContains("Explicit operator ratification required", 15*time.Second)
	card := pty.buf.String()
	paMustContainFlat(t, card, "mcp-cve-kb approval card", "plugin: mcp-cve-kb v1.0.0 (stdio-mcp)", "source: bundled first-party", "task: PWN-", "guard:", "--yes/AutoApprove/bypassPermissions cannot bypass", "Explicit operator ratification required")
	pty.Write("n\r")

	pty.WaitContains("operator declined", 15*time.Second)
	pty.WaitContainsAfter("operator declined", "] > ", 15*time.Second)
	pty.Write("\x03")
	if code := pty.WaitExit(10 * time.Second); code != 0 {
		t.Fatalf("cooked REPL exit status = %d; output:\n%s", code, pty.buf.String())
	}

	if _, ok := paReadLockIfExists(home); ok {
		t.Fatal("operator decline still wrote plugin-lock.json")
	}
	for _, id := range paTaskAllowedPlugins(t, home, taskID) {
		if id == "mcp-cve-kb" {
			t.Fatal("operator decline still granted the task")
		}
	}
	if requests := model.requestsSnapshot(); len(requests) != 3 {
		t.Fatalf("model requests after decline = %d, want 3 (ToolSearch + tool call + final)", len(requests))
	}
}

// TestPluginAgentInteractiveApproveInstallsMCPToolE2E is the real-binary
// approval flow: live operator types y on the card; mcp-cve-kb is installed,
// enabled and task-authorized; a second install also needs approval; the new
// MCP tool is usable.
func TestPluginAgentInteractiveApproveInstallsMCPToolE2E(t *testing.T) {
	home := t.TempDir()
	taskID := newTask(t, home, "plugin agent E2E approve", "127.0.0.1")

	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"plugin_install"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "plugin_install", arguments: `{"id":"mcp-cve-kb"}`}}}
		default:
			return mockReply{text: "The operator approved the mcp-cve-kb install."}
		}
	})

	pty := startCLIPTY(t, home, paAgentEnv(model.server.URL+"/v1"),
		"--task", taskID, "--max-turns", "10", "--cwd", home)
	pty.WaitContains("] > ", 12*time.Second)
	pty.Write("Please install the CVE lookup plugin for this task.\r")
	pty.WaitContains("plugin_install requires approval", 15*time.Second)
	pty.WaitContains("Explicit operator ratification required", 15*time.Second)
	pty.Write("y\r")

	entry := paWaitLockEnabled(t, home, "mcp-cve-kb", 15*time.Second)
	if entry.SourceType != "bundled" || entry.SignatureStatus != plugin.SignatureVerified {
		t.Fatalf("approved install lock entry = %+v", entry)
	}
	pty.WaitContains("plugin_install applied after live operator approval", 15*time.Second)

	// The next model request (after ToolSearch + plugin_install) carries the
	// approved tool result.
	paWait(t, 10*time.Second, "model request after approved install", func() bool {
		return len(model.requestsSnapshot()) >= 3
	})
	afterInstall := paRequestJSON(t, model.requestsSnapshot()[2])
	for _, want := range []string{"plugin_install applied after live operator approval", "mcp-cve-kb v1.0.0", "AUTHORIZED", "mcp__mcp-cve-kb__lookup-cve"} {
		if !strings.Contains(afterInstall, want) {
			t.Errorf("model request after install missing %q", want)
		}
	}

	pty.Write("\x03")
	if code := pty.WaitExit(10 * time.Second); code != 0 {
		t.Fatalf("cooked REPL exit status = %d; output:\n%s", code, pty.buf.String())
	}

	// Task authorization and audit persisted.
	found := false
	for _, id := range paTaskAllowedPlugins(t, home, taskID) {
		if id == "mcp-cve-kb" {
			found = true
		}
	}
	if !found {
		t.Fatalf("task allowedPlugins missing mcp-cve-kb: %v", paTaskAllowedPlugins(t, home, taskID))
	}
	auditRaw, err := os.ReadFile(filepath.Join(home, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	for _, want := range []string{`"action":"agent_install"`, `"approvedBy":"live_interactive_operator_approval"`, `"taskId":"` + taskID + `"`} {
		if !strings.Contains(string(auditRaw), want) {
			t.Errorf("audit.log missing %q:\n%s", want, auditRaw)
		}
	}
}

func paFakeCalderaAgentServer(t *testing.T, apiKey string) (*httptest.Server, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Header.Get("KEY") != apiKey {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"bad key"}`)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/api/v2/agents" {
			_, _ = io.WriteString(w, `[{"paw":"cal-paw-1","host":"caldera-host.test","platform":"linux","username":"alice","group":"red","trusted":true,"last_seen":"2026-01-02 03:04:05","executors":{"sh":{}}}]`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"no route"}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &requests
}

// TestPluginAgentCalderaInstallSecretAndRealC2ListE2E covers the complete real
// binary path for c2-caldera: interactive approval card (id/version/kind/
// source/permissions/network rewrite/task/url; no secret) → approve → setup
// semantics (installed+enabled+task-authorized, network rewritten, secret
// missing guidance) → operator sets the key via the real CLI secret store →
// the real builtin Caldera adapter lists sessions.
func TestPluginAgentCalderaInstallSecretAndRealC2ListE2E(t *testing.T) {
	fake, requests := paFakeCalderaAgentServer(t, "agent-e2e-key")
	u, _ := url.Parse(fake.URL)

	home := t.TempDir()
	taskID := newTask(t, home, "plugin agent E2E caldera", "127.0.0.1")
	task, err := openStore(t, home).GetTask(context.Background(), taskID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	taskRef := task.IssueKey
	if taskRef == "" {
		taskRef = task.ID
	}

	// ---- 1) interactive model run: propose c2-caldera with the URL, operator approves.
	model := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"plugin_install"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "plugin_install", arguments: `{"id":"c2-caldera","url":"` + fake.URL + `"}`}}}
		default:
			return mockReply{text: "The operator approved the Caldera adapter install."}
		}
	})
	pty := startCLIPTY(t, home, paAgentEnv(model.server.URL+"/v1"),
		"--task", taskID, "--max-turns", "10", "--cwd", home)
	pty.WaitContains("] > ", 12*time.Second)
	pty.Write("Please set up the Caldera C2 adapter at " + fake.URL + " for this task.\r")
	pty.WaitContains("plugin_install requires approval", 15*time.Second)
	pty.WaitContains("Explicit operator ratification required", 15*time.Second)
	card := pty.buf.String()
	paMustContainFlat(t, card, "caldera approval card",
		"plugin: c2-caldera v1.0.0 (c2-adapter)",
		"source: bundled first-party",
		"bundle sha256:",
		"permissions: spawn=true; network=[127.0.0.1:8888] -> rewritten to "+u.Host,
		"url: "+fake.URL,
		"task: "+taskRef,
		"CALDERA_API_KEY=not set",
		"guard:", "--yes/AutoApprove/bypassPermissions cannot bypass")
	if strings.Contains(card, "agent-e2e-key") {
		t.Fatalf("approval card leaked a secret:\n%s", card)
	}
	pty.Write("y\r")

	entry := paWaitLockEnabled(t, home, "c2-caldera", 15*time.Second)
	if entry.SourceType != "bundled" || entry.SignatureStatus != plugin.SignatureVerified {
		t.Fatalf("caldera lock entry = %+v", entry)
	}
	pty.WaitContains("plugin_install applied after live operator approval", 15*time.Second)

	// The tool result tells the model/operator the missing required secret and
	// the exact operator-only command — never a secret value.
	paWait(t, 10*time.Second, "model request after caldera install", func() bool {
		return len(model.requestsSnapshot()) >= 3
	})
	afterInstall := paRequestJSON(t, model.requestsSnapshot()[2])
	for _, want := range []string{
		"plugin_install applied after live operator approval: c2-caldera v1.0.0",
		"MISSING REQUIRED SECRETS: CALDERA_API_KEY",
		"/plugin secret set c2-caldera CALDERA_API_KEY",
		"pwnterm plugin secret set c2-caldera CALDERA_API_KEY",
		"c2_list_sessions",
		"c2_task_execute and c2_task_stop still require live interactive per-call operator approval",
	} {
		if !strings.Contains(afterInstall, want) {
			t.Errorf("model request after caldera install missing %q", want)
		}
	}
	pty.Write("\x03")
	if code := pty.WaitExit(10 * time.Second); code != 0 {
		t.Fatalf("cooked REPL exit status = %d; output:\n%s", code, pty.buf.String())
	}

	// Network rewrite + task auth + non-secret env stored, no secret value.
	lock, ok := paReadLockIfExists(home)
	if !ok {
		t.Fatal("plugin-lock.json missing after approved caldera install")
	}
	if e := lock.Plugins["c2-caldera"]; !e.Enabled {
		t.Fatalf("c2-caldera not enabled in lock: %+v", e)
	}
	found := false
	for _, id := range paTaskAllowedPlugins(t, home, taskID) {
		if id == "c2-caldera" {
			found = true
		}
	}
	if !found {
		t.Fatalf("task allowedPlugins missing c2-caldera: %v", paTaskAllowedPlugins(t, home, taskID))
	}
	pkgDir := filepath.Join(home, "plugins", "packages", "c2-caldera", lock.Plugins["c2-caldera"].Version)
	manifestRaw, err := os.ReadFile(filepath.Join(pkgDir, plugin.ManifestFileName))
	if err != nil {
		t.Fatalf("read installed manifest: %v", err)
	}
	var m plugin.Manifest
	if jerr := json.Unmarshal(manifestRaw, &m); jerr != nil {
		t.Fatalf("parse installed manifest: %v", jerr)
	}
	if len(m.Permissions.Network) != 1 || m.Permissions.Network[0] != u.Host {
		t.Fatalf("installed permissions.network = %v, want [%s]", m.Permissions.Network, u.Host)
	}
	envFile, _ := plugin.PluginEnvFile(home, "c2-caldera")
	envRaw, err := os.ReadFile(envFile)
	if err != nil {
		t.Fatalf("read plugin-env: %v", err)
	}
	if !strings.Contains(string(envRaw), "CALDERA_URL="+fake.URL) {
		t.Fatalf("plugin-env missing stored CALDERA_URL:\n%s", envRaw)
	}
	if strings.Contains(string(envRaw), "CALDERA_API_KEY=") || strings.Contains(string(envRaw), "agent-e2e-key") {
		t.Fatalf("agent plugin_install stored the API key:\n%s", envRaw)
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), "agent-e2e-key") {
			t.Fatalf("%s leaked the API key", p)
		}
	}

	// ---- 2) operator sets the secret through the real CLI --stdin path.
	secretRes := runCLIWithInput(t, home, "agent-e2e-key\n", paAgentEnv("http://127.0.0.1:1/v1"),
		"plugin", "secret", "set", "c2-caldera", "CALDERA_API_KEY", "--stdin")
	if secretRes.exitCode != 0 {
		t.Fatalf("plugin secret set --stdin failed: exit=%d stdout=%s stderr=%s", secretRes.exitCode, secretRes.stdout, secretRes.stderr)
	}
	uxMustContain(t, secretRes, "stored CALDERA_API_KEY for c2-caldera", "value hidden")
	if strings.Contains(secretRes.stdout+secretRes.stderr, "agent-e2e-key") {
		t.Fatal("plugin secret set echoed the secret value")
	}

	// ---- 3) real binary run: ToolSearch loads c2_list_sessions, the real builtin
	// c2-caldera adapter launches with the stored key+URL and lists sessions.
	model2 := newMockModel(t, func(call int, body map[string]any) mockReply {
		switch call {
		case 1:
			return mockReply{toolCalls: []mockToolCall{{name: "ToolSearch", arguments: `{"query":"c2_list_sessions"}`}}}
		case 2:
			return mockReply{toolCalls: []mockToolCall{{name: "c2_list_sessions", arguments: `{}`}}}
		default:
			return mockReply{text: "Listed C2 sessions from the installed Caldera adapter."}
		}
	})
	res2 := runCLI(t, home, paAgentEnv(model2.server.URL+"/v1"),
		"-p", "--json", "--yes", "--task", taskID, "--max-turns", "10",
		"--provider", "openai", "--base-url", model2.server.URL+"/v1", "--api-key", "sk-e2e",
		"--model", "mock-model", "--prompt-style", "guarded", "--cwd", home,
		"List the C2 sessions through the installed Caldera adapter.")
	if res2.exitCode != 0 {
		t.Fatalf("c2_list_sessions run failed: exit=%d\nstdout:\n%s\nstderr:\n%s", res2.exitCode, res2.stdout, res2.stderr)
	}
	uxMustContain(t, res2, "c2_list_sessions run", "cal-paw-1", "caldera-host.test", "plugin:c2-caldera")
	// The real adapter reached the fake Caldera server with the stored key.
	sawAgents := false
	for _, req := range *requests {
		if req == "GET /api/v2/agents" {
			sawAgents = true
		}
	}
	if !sawAgents {
		t.Fatalf("installed c2-caldera adapter never reached /api/v2/agents; requests=%v", *requests)
	}
}
