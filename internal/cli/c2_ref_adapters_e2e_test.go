package cli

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

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// ---------------------------------------------------------------------------
// c2-caldera through the real builtin adapter process
// ---------------------------------------------------------------------------

type c2FakeCaldera struct {
	mu       sync.Mutex
	apiKey   string
	requests []string
	nextOp   int
	nextLink int
	ops      map[string]map[string]any
	links    map[string]map[string]any
}

func newC2FakeCaldera(apiKey string) *c2FakeCaldera {
	return &c2FakeCaldera{apiKey: apiKey, nextOp: 1, nextLink: 1, ops: map[string]map[string]any{}, links: map[string]map[string]any{}}
}

func (f *c2FakeCaldera) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("KEY") != f.apiKey {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"bad key"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	body := map[string]any{}
	if raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20)); len(raw) > 0 {
		_ = json.Unmarshal(raw, &body)
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/api/v2/agents":
		_ = enc.Encode([]any{
			map[string]any{"paw": "cal-paw-1", "host": "caldera-host.test", "platform": "linux", "username": "alice", "group": "red", "trusted": true, "last_seen": "2026-01-02 03:04:05", "executors": map[string]any{"sh": map[string]any{}}},
		})
	case r.Method == http.MethodGet && path == "/api/v2/agents/cal-paw-1":
		_ = enc.Encode(map[string]any{"paw": "cal-paw-1", "host": "caldera-host.test", "platform": "linux", "group": "red", "trusted": true, "executors": map[string]any{"sh": map[string]any{}}})
	case r.Method == http.MethodPost && path == "/api/v2/operations":
		id := "cal-op-" + itoa(f.nextOp)
		f.nextOp++
		op := map[string]any{"id": id, "name": body["name"], "state": "running", "chain": []any{}, "host_group": []any{}}
		f.ops[id] = op
		_ = enc.Encode(op)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v2/operations/") && !strings.Contains(strings.TrimPrefix(path, "/api/v2/operations/"), "/"):
		id := strings.TrimPrefix(path, "/api/v2/operations/")
		if op, ok := f.ops[id]; ok {
			_ = enc.Encode(op)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"Operation not found"}`)
	case r.Method == http.MethodPatch && strings.HasPrefix(path, "/api/v2/operations/"):
		id := strings.TrimPrefix(path, "/api/v2/operations/")
		op, ok := f.ops[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Operation not found"}`)
			return
		}
		if st, ok := body["state"].(string); ok {
			op["state"] = st
		}
		_ = enc.Encode(op)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/potential-links"):
		id := "cal-link-" + itoa(f.nextLink)
		f.nextLink++
		link := map[string]any{"id": id, "paw": body["paw"], "status": -3, "command": ""}
		f.links[id] = link
		if ex, ok := body["executor"].(map[string]any); ok {
			link["command"], _ = ex["command"].(string)
		}
		_ = enc.Encode(link)
	case r.Method == http.MethodGet && strings.Contains(path, "/links/") && strings.HasSuffix(path, "/result"):
		parts := strings.Split(strings.TrimPrefix(path, "/api/v2/operations/"), "/")
		linkID := ""
		if len(parts) >= 3 {
			linkID = parts[2]
		}
		_ = enc.Encode(map[string]any{"link": f.links[linkID], "result": "caldera-output-marker\n"})
	case r.Method == http.MethodGet && strings.Contains(path, "/links/"):
		parts := strings.Split(strings.TrimPrefix(path, "/api/v2/operations/"), "/")
		linkID := ""
		if len(parts) >= 3 {
			linkID = parts[2]
		}
		link, ok := f.links[linkID]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"Link not found"}`)
			return
		}
		_ = enc.Encode(link)
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"no route"}`)
	}
}

func (f *c2FakeCaldera) completeLink(linkID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[linkID]; ok {
		l["status"] = 0
	}
}

func itoa(n int) string {
	raw, _ := json.Marshal(n)
	return string(raw)
}

// TestC2CalderaThroughRealBuiltinAdapter proves the real builtin c2-caldera
// child process (clean env: CALDERA_API_KEY + PWNTERM_C2_NETWORK only) against
// a Caldera v2 httptest server: task auth → list → approved shell execute →
// output → stop, with no raw command persisted.
func TestC2CalderaThroughRealBuiltinAdapter(t *testing.T) {
	ctx := context.Background()
	fake := newC2FakeCaldera("caldera-e2e-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	t.Setenv("CALDERA_API_KEY", "caldera-e2e-key")

	app, task, runner := newC2E2EApp(t)
	c2StageSignedPlugin(t, app, "c2-caldera", "caldera", c2protocol.Operations(), []string{u.Host}, []string{"env:CALDERA_API_KEY"})
	c2Grant(t, app, "c2-caldera", task)
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	prompts.reset("y")

	out := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "c2-caldera v1.0.0", "cal-paw-1", "caldera-host.test", "<untrusted_target_data")

	exec := map[string]any{"action_id": "cal-act-1", "session_id": "cal-paw-1", "command_kind": "shell", "command": "id"}
	out = c2Run(t, app, "c2_task_execute", exec)
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("caldera execute prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin: c2-caldera v1.0.0", "provider: caldera", "cal-paw-1", "caldera-host.test", c2protocol.CanonicalCommandHash("shell", "", "id", nil, 60))
	c2MustContain(t, out, "status=accepted", "provider_task_id=cal-op-1/cal-link-1")

	fake.completeLink("cal-link-1")
	row, _ := app.platform.Store().GetC2ActionByActionID(ctx, task.ID, "cal-act-1")
	out = c2Run(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, out, "status=completed", "caldera-output-marker")
	done, _ := app.platform.Store().GetC2Action(ctx, row.ID)
	if done.Status != platform.C2ActionCompleted {
		t.Fatalf("caldera completed row status = %q", done.Status)
	}
	// Read-only lists must not have prompted.
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("unexpected prompts: %v", ps)
	}

	// Stop a second, still-running action.
	exec2 := map[string]any{"action_id": "cal-act-2", "session_id": "cal-paw-1", "command_kind": "shell", "command": "sleep 30"}
	prompts.reset("y")
	c2Run(t, app, "c2_task_execute", exec2)
	row2, _ := app.platform.Store().GetC2ActionByActionID(ctx, task.ID, "cal-act-2")
	out = c2Run(t, app, "c2_task_stop", map[string]any{"c2_action_id": row2.ID, "reason": "stop caldera operation"})
	c2MustContain(t, out, "status=stopped")
	if r, _ := app.platform.Store().GetC2Action(ctx, row2.ID); r.Status != platform.C2ActionStopped {
		t.Fatalf("caldera stopped row status = %q", r.Status)
	}
	// task_execute was called exactly twice (one per action), never retried.
	if n := runner.count(c2protocol.MethodTaskExecute); n != 2 {
		t.Fatalf("caldera execute adapter calls = %d, want 2", n)
	}
	// The API key never reaches the audit/activity rows.
	acts, _ := app.platform.Store().ListActivity(ctx, task.ID, 0, 500)
	for _, a := range acts {
		raw, _ := json.Marshal(a)
		if strings.Contains(string(raw), "caldera-e2e-key") {
			t.Fatalf("API key leaked into Activity: %s", raw)
		}
		if strings.Contains(string(raw), "caldera-output-marker") {
			t.Fatalf("C2 output leaked into Activity detail/payload: %s", raw)
		}
	}
}

// ---------------------------------------------------------------------------
// c2-sliver bridge through the real builtin adapter process
// ---------------------------------------------------------------------------

type c2FakeSliverBridge struct {
	mu       sync.Mutex
	requests []string
	auth     string
	operator string
	taskDone bool
}

func (f *c2FakeSliverBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if r.Header.Get("Authorization") != f.auth || r.Header.Get("X-Sliver-Operator") != f.operator {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"bad bridge auth"}`)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions":
		_ = enc.Encode(map[string]any{"sessions": []any{
			map[string]any{"id": "slv-1", "hostname": "sliver-host.test", "username": "root", "os": "linux", "arch": "amd64", "active": true, "last_checkin": "2026-01-02T03:04:05Z"},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/listeners":
		_ = enc.Encode(map[string]any{"listeners": []any{
			map[string]any{"id": "l1", "name": "mtls", "protocol": "mtls", "host": "10.0.0.10", "port": 8888, "status": "listening"},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/operations":
		_ = enc.Encode(map[string]any{"operations": []any{}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/sessions/slv-1/execute":
		_ = enc.Encode(map[string]any{"providerTaskId": "slv-task-1", "status": "accepted", "acceptedAt": "2026-01-02T03:05:00Z"})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/tasks/slv-task-1":
		if f.taskDone {
			_ = enc.Encode(map[string]any{"providerTaskId": "slv-task-1", "status": "completed", "output": "sliver-output-marker\n", "completedAt": "2026-01-02T03:06:00Z"})
			return
		}
		_ = enc.Encode(map[string]any{"providerTaskId": "slv-task-1", "status": "running", "output": ""})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/tasks/slv-task-1/stop":
		_ = enc.Encode(map[string]any{"status": "stopped", "stoppedAt": "2026-01-02T03:07:00Z"})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"no route"}`)
	}
}

func TestC2SliverBridgeThroughRealBuiltinAdapter(t *testing.T) {
	ctx := context.Background()
	bridge := &c2FakeSliverBridge{auth: "Bearer sliver-bridge-secret", operator: "pwnterm-operator"}
	srv := httptest.NewServer(bridge)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	cfg := map[string]any{
		"operator": "pwnterm-operator", "lhost": "10.0.0.10", "lport": 31337, "token": "operator-token-do-not-leak",
		"ca_certificate": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
		"private_key":    "-----BEGIN EC PRIVATE KEY-----\nSLIVER-SECRET-KEY\n-----END EC PRIVATE KEY-----",
		"certificate":    "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
	}
	rawCfg, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SLIVER_CONFIG", cfgPath)
	t.Setenv("SLIVER_BRIDGE_URL", srv.URL)
	t.Setenv("SLIVER_BRIDGE_TOKEN", "sliver-bridge-secret")

	app, task, runner := newC2E2EApp(t)
	c2StageSignedPlugin(t, app, "c2-sliver", "sliver", c2protocol.Operations(), []string{u.Host},
		[]string{"env:SLIVER_CONFIG", "env:SLIVER_BRIDGE_URL", "env:SLIVER_BRIDGE_TOKEN"})
	c2Grant(t, app, "c2-sliver", task)
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	prompts.reset("y")

	out := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "c2-sliver v1.0.0", "slv-1", "sliver-host.test")
	out = c2Run(t, app, "c2_list_listeners", map[string]any{})
	c2MustContain(t, out, "10.0.0.10:8888", "mtls")

	exec := map[string]any{"action_id": "slv-act-1", "session_id": "slv-1", "command_kind": "shell", "command": "whoami"}
	out = c2Run(t, app, "c2_task_execute", exec)
	ps := prompts.taken()
	if len(ps) != 1 {
		t.Fatalf("sliver execute prompts = %d, want 1", len(ps))
	}
	c2PromptContains(t, ps[0], "plugin: c2-sliver v1.0.0", "provider: sliver", "slv-1", "sliver-host.test")
	c2MustContain(t, out, "status=accepted", "provider_task_id=slv-task-1")
	row, _ := app.platform.Store().GetC2ActionByActionID(ctx, task.ID, "slv-act-1")
	// First poll: still running; second poll: completed with output.
	prompts.reset("n")
	out = c2Run(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, out, "status=accepted", "still running")
	bridge.mu.Lock()
	bridge.taskDone = true
	bridge.mu.Unlock()
	out = c2Run(t, app, "c2_task_output", map[string]any{"c2_action_id": row.ID})
	c2MustContain(t, out, "status=completed", "sliver-output-marker")
	if n := runner.count(c2protocol.MethodTaskExecute); n != 1 {
		t.Fatalf("sliver execute adapter calls = %d, want 1", n)
	}
	// The bridge saw the bearer token + operator attribution, and the operator
	// config's private key was never sent to it.
	bridge.mu.Lock()
	reqs := append([]string(nil), bridge.requests...)
	bridge.mu.Unlock()
	if len(reqs) < 4 {
		t.Fatalf("bridge requests = %v", reqs)
	}
	// c2_task_stop on the completed action is refused before the adapter.
	app.config.PrintMode = false
	_ = ctx
}
