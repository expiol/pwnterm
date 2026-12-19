package c2ref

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

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

const sliverTestPrivateKey = "-----BEGIN EC PRIVATE KEY-----\nSUPER-SECRET-KEY-MATERIAL\n-----END EC PRIVATE KEY-----"
const sliverTestBridgeToken = "bridge-secret-token"

func writeSliverConfig(t *testing.T, cfg map[string]any) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func validSliverConfig() map[string]any {
	return map[string]any{
		"operator":       "pwnterm-operator",
		"lhost":          "10.0.0.10",
		"lport":          31337,
		"token":          "operator-token-do-not-leak",
		"ca_certificate": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
		"private_key":    sliverTestPrivateKey,
		"certificate":    "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
	}
}

type fakeSliverBridge struct {
	mu       sync.Mutex
	requests []string
	bodies   []map[string]any
	tasks    map[string]map[string]any
	auth     string
	operator string
	fail     int
}

func newFakeSliverBridge() *fakeSliverBridge {
	return &fakeSliverBridge{
		auth: "Bearer " + sliverTestBridgeToken, operator: "pwnterm-operator",
		tasks: map[string]map[string]any{},
	}
}

func (f *fakeSliverBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	raw, _ := readAll(r)
	if len(raw) > 0 {
		body := map[string]any{}
		_ = json.Unmarshal(raw, &body)
		f.bodies = append(f.bodies, body)
	}
	if f.fail != 0 {
		w.WriteHeader(f.fail)
		_, _ = w.Write([]byte(`{"error":"injected bridge failure"}`))
		return
	}
	if r.Header.Get("Authorization") != f.auth || r.Header.Get("X-Sliver-Operator") != f.operator {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"bad bridge auth"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/sessions":
		_ = enc.Encode(map[string]any{"sessions": []any{
			map[string]any{"id": "slv-sess-1", "name": "sess-1", "hostname": "linux-01.corp.test", "username": "root", "os": "linux", "arch": "amd64", "active": true, "last_checkin": "2026-01-02T03:04:05Z"},
			map[string]any{"id": "slv-sess-2", "name": "sess-2", "hostname": "win-02.corp.test", "username": "admin", "os": "windows", "arch": "amd64", "active": false},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/listeners":
		_ = enc.Encode(map[string]any{"listeners": []any{
			map[string]any{"id": "l-1", "name": "mtls", "protocol": "mtls", "host": "10.0.0.10", "port": 8888, "status": "listening", "last_seen": "2026-01-02T03:00:00Z"},
		}})
	case r.Method == http.MethodGet && r.URL.Path == "/v1/operations":
		_ = enc.Encode(map[string]any{"operations": []any{
			map[string]any{"id": "op-1", "name": "beacon task", "status": "completed", "sessionId": "slv-sess-1", "target": "linux-01.corp.test", "startedAt": "2026-01-02T03:00:00Z", "completedAt": "2026-01-02T03:01:00Z"},
		}})
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/sessions/") && strings.HasSuffix(r.URL.Path, "/execute"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/sessions/"), "/execute")
		if id != "slv-sess-1" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"session not found"}`))
			return
		}
		taskID := "sliver-task-1"
		f.tasks[taskID] = map[string]any{"providerTaskId": taskID, "status": "running", "output": ""}
		_ = enc.Encode(map[string]any{"providerTaskId": taskID, "status": "accepted", "acceptedAt": "2026-01-02T03:05:00Z"})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/tasks/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/tasks/")
		task, ok := f.tasks[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"task not found"}`))
			return
		}
		_ = enc.Encode(task)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/tasks/") && strings.HasSuffix(r.URL.Path, "/stop"):
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/tasks/"), "/stop")
		if _, ok := f.tasks[id]; !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"task not found"}`))
			return
		}
		_ = enc.Encode(map[string]any{"status": "stopped", "stoppedAt": "2026-01-02T03:06:00Z"})
	default:
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no such bridge route"}`))
	}
}

func readAll(r *http.Request) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, 1<<20))
}

func sliverAdapterFor(t *testing.T, srv *httptest.Server, cfgPath string) *sliverAdapter {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	t.Setenv("PWNTERM_C2_NETWORK", u.Host)
	t.Setenv("SLIVER_BRIDGE_URL", srv.URL)
	t.Setenv("SLIVER_BRIDGE_TOKEN", sliverTestBridgeToken)
	t.Setenv("SLIVER_CONFIG", cfgPath)
	a, err := newSliverAdapter("c2-sliver")
	if err != nil {
		t.Fatalf("newSliverAdapter: %v", err)
	}
	return a
}

func sliverCall(t *testing.T, a *sliverAdapter, method string, params any) (c2protocol.Envelope, *c2protocol.RPCError) {
	t.Helper()
	return a.Handle(context.Background(), method, mustJSON(t, params))
}

func TestSliverOperatorConfigParsing(t *testing.T) {
	raw, _ := json.Marshal(validSliverConfig())
	cfg, err := parseSliverOperatorConfig(raw)
	if err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if cfg.LHost != "10.0.0.10" || cfg.LPort != 31337 || cfg.Operator != "pwnterm-operator" {
		t.Fatalf("parsed cfg = %+v", cfg)
	}
	// Unknown fields from newer Sliver configs are tolerated.
	raw2 := []byte(`{"operator":"op","lhost":"h","lport":1,"ca_certificate":"-----BEGIN CERTIFICATE-----","private_key":"-----BEGIN EC PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----","wg":{"x":1}}`)
	if _, err := parseSliverOperatorConfig(raw2); err != nil {
		t.Fatalf("extra field rejected: %v", err)
	}
	for name, mutate := range map[string]func(map[string]any){
		"bad json": nil,
		"no lhost": func(c map[string]any) { delete(c, "lhost") },
		"bad port": func(c map[string]any) { c["lport"] = 70000 },
		"no cert":  func(c map[string]any) { c["certificate"] = "" },
		"no key":   func(c map[string]any) { c["private_key"] = "" },
	} {
		var data []byte
		if mutate == nil {
			data = []byte("{not json")
		} else {
			c := validSliverConfig()
			mutate(c)
			data, _ = json.Marshal(c)
		}
		if _, err := parseSliverOperatorConfig(data); err == nil {
			t.Fatalf("%s: invalid config accepted", name)
		}
	}
	if _, err := parseSliverOperatorConfig([]byte(strings.Repeat(" ", sliverMaxConfigBytes+1))); err == nil {
		t.Fatal("oversized config accepted")
	}
}

func TestSliverBridgeEndToEnd(t *testing.T) {
	bridge := newFakeSliverBridge()
	srv := httptest.NewServer(bridge)
	defer srv.Close()
	cfgPath := writeSliverConfig(t, validSliverConfig())
	a := sliverAdapterFor(t, srv, cfgPath)

	// list_sessions
	env, rpcErr := sliverCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_sessions: %v", rpcErr)
	}
	var sd c2protocol.ListSessionsData
	decodeEnv(t, env, &sd)
	if len(sd.Sessions) != 2 || sd.Sessions[0].ID != "slv-sess-1" || sd.Sessions[0].Target != "linux-01.corp.test" || sd.Sessions[0].Status != "alive" || sd.Sessions[0].Provider != "sliver" {
		t.Fatalf("sessions = %+v", sd.Sessions)
	}
	if sd.Sessions[1].Status != "inactive" {
		t.Fatalf("inactive session status = %q", sd.Sessions[1].Status)
	}
	// list_listeners
	env, rpcErr = sliverCall(t, a, c2protocol.MethodListListeners, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_listeners: %v", rpcErr)
	}
	var ld c2protocol.ListListenersData
	decodeEnv(t, env, &ld)
	if len(ld.Listeners) != 1 || ld.Listeners[0].Address != "10.0.0.10:8888" || ld.Listeners[0].Protocol != "mtls" {
		t.Fatalf("listeners = %+v", ld.Listeners)
	}
	// list_operations
	env, rpcErr = sliverCall(t, a, c2protocol.MethodListOperations, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_operations: %v", rpcErr)
	}
	var od c2protocol.ListOperationsData
	decodeEnv(t, env, &od)
	if len(od.Operations) != 1 || od.Operations[0].ID != "op-1" || od.Operations[0].SessionID != "slv-sess-1" {
		t.Fatalf("operations = %+v", od.Operations)
	}

	// task_execute → accepted
	exec := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-1", SessionID: "slv-sess-1",
		CommandKind: "shell", Command: "whoami", Args: []string{"-a"},
	}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	env, rpcErr = sliverCall(t, a, c2protocol.MethodTaskExecute, exec)
	if rpcErr != nil {
		t.Fatalf("execute: %v", rpcErr)
	}
	var ex c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex)
	if env.Status != c2protocol.StatusAccepted || ex.ProviderTaskID != "sliver-task-1" || ex.CommandHash != exec.CommandHash {
		t.Fatalf("execute = env %+v data %+v", env, ex)
	}

	// task_output running, then completed (bridge state changed).
	env, rpcErr = sliverCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID})
	if rpcErr != nil {
		t.Fatalf("output running: %v", rpcErr)
	}
	if env.Status != c2protocol.StatusRunning {
		t.Fatalf("running status = %q", env.Status)
	}
	bridge.mu.Lock()
	bridge.tasks["sliver-task-1"] = map[string]any{"providerTaskId": "sliver-task-1", "status": "completed", "output": "root\n", "completedAt": "2026-01-02T03:07:00Z", "exitCode": 0}
	bridge.mu.Unlock()
	env, rpcErr = sliverCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID})
	if rpcErr != nil {
		t.Fatalf("output completed: %v", rpcErr)
	}
	var out c2protocol.TaskOutputData
	decodeEnv(t, env, &out)
	if env.Status != c2protocol.StatusCompleted || out.Output != "root\n" || out.ExitCode == nil || *out.ExitCode != 0 || out.CompletedAt != "2026-01-02T03:07:00Z" {
		t.Fatalf("completed output = %+v", out)
	}

	// task_stop
	env, rpcErr = sliverCall(t, a, c2protocol.MethodTaskStop, c2protocol.TaskStopParams{
		PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID, Reason: "operator stop"})
	if rpcErr != nil {
		t.Fatalf("stop: %v", rpcErr)
	}
	var st c2protocol.TaskStopData
	decodeEnv(t, env, &st)
	if env.Status != c2protocol.StatusStopped || st.Status != c2protocol.StatusStopped {
		t.Fatalf("stop = env %+v data %+v", env, st)
	}

	// The bridge saw bearer auth + operator attribution; the config's private
	// key never appears in requests or frames.
	bridge.mu.Lock()
	reqs := append([]string(nil), bridge.requests...)
	bodies := append([]map[string]any(nil), bridge.bodies...)
	bridge.mu.Unlock()
	if len(reqs) < 6 {
		t.Fatalf("bridge requests = %v", reqs)
	}
	for _, body := range bodies {
		encoded, _ := json.Marshal(body)
		if strings.Contains(string(encoded), "SUPER-SECRET-KEY-MATERIAL") || strings.Contains(string(encoded), "operator-token-do-not-leak") {
			t.Fatalf("operator config secret leaked to bridge: %s", encoded)
		}
	}
	// The bridge never saw the config token; a wrong bridge token fails.
	t.Setenv("SLIVER_BRIDGE_TOKEN", "wrong")
	wrong, err := newSliverAdapter("c2-sliver")
	if err != nil {
		t.Fatalf("adapter with wrong bridge token: %v", err)
	}
	if _, rpcErr := sliverCall(t, wrong, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"}); rpcErr == nil || rpcErr.Data.ErrorCode != "upstream_unauthorized" {
		t.Fatalf("unauthorized bridge error = %+v", rpcErr)
	}
}

func TestSliverErrorsAndConfigHandling(t *testing.T) {
	bridge := newFakeSliverBridge()
	srv := httptest.NewServer(bridge)
	defer srv.Close()
	cfgPath := writeSliverConfig(t, validSliverConfig())
	a := sliverAdapterFor(t, srv, cfgPath)

	// Unknown session → session_not_found.
	exec := c2protocol.TaskExecuteParams{PwntermTaskID: "t", ActionID: "a", SessionID: "nope", CommandKind: "shell", Command: "id"}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	if _, rpcErr := sliverCall(t, a, c2protocol.MethodTaskExecute, exec); rpcErr == nil || rpcErr.Data.ErrorCode != "session_not_found" {
		t.Fatalf("unknown session error = %+v", rpcErr)
	}
	// Unknown task → provider_task_not_found.
	if _, rpcErr := sliverCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "t", ActionID: "a", ProviderTaskID: "does-not-exist"}); rpcErr == nil || rpcErr.Data.ErrorCode != "provider_task_not_found" {
		t.Fatalf("unknown task error = %+v", rpcErr)
	}
	// Missing provider task id fails closed (no resend).
	if _, rpcErr := sliverCall(t, a, c2protocol.MethodTaskStop, c2protocol.TaskStopParams{PwntermTaskID: "t", ActionID: "a"}); rpcErr == nil || rpcErr.Data.ErrorCode != "provider_task_missing" {
		t.Fatalf("missing provider task error = %+v", rpcErr)
	}
	// 5xx bridge failure is mapped, not retried.
	bridge.mu.Lock()
	bridge.fail = 502
	bridge.mu.Unlock()
	if _, rpcErr := sliverCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"}); rpcErr == nil || rpcErr.Data.ErrorCode != "upstream_error" {
		t.Fatalf("bridge 502 error = %+v", rpcErr)
	}
	bridge.mu.Lock()
	bridge.fail = 0
	bridge.mu.Unlock()

	// Missing SLIVER_CONFIG → fail closed.
	t.Setenv("SLIVER_CONFIG", "")
	if _, err := newSliverAdapter("c2-sliver"); err == nil || !strings.Contains(err.Error(), "SLIVER_CONFIG") {
		t.Fatalf("missing SLIVER_CONFIG err = %v", err)
	}
	// Unreadable config path.
	t.Setenv("SLIVER_CONFIG", filepath.Join(t.TempDir(), "missing.cfg"))
	if _, err := newSliverAdapter("c2-sliver"); err == nil {
		t.Fatal("unreadable SLIVER_CONFIG accepted")
	}

	// An invalid config error must never echo key material.
	badCfg := validSliverConfig()
	badCfg["lport"] = 0
	badPath := writeSliverConfig(t, badCfg)
	t.Setenv("SLIVER_CONFIG", badPath)
	_, err := newSliverAdapter("c2-sliver")
	if err == nil || !strings.Contains(err.Error(), "lport") {
		t.Fatalf("bad lport err = %v", err)
	}
	if strings.Contains(err.Error(), "SUPER-SECRET-KEY-MATERIAL") || strings.Contains(err.Error(), "operator-token-do-not-leak") {
		t.Fatalf("config secret leaked in error: %v", err)
	}

	// Bridge URL outside permissions.network → refused.
	t.Setenv("SLIVER_CONFIG", cfgPath)
	t.Setenv("PWNTERM_C2_NETWORK", "127.0.0.1:1")
	if _, err := newSliverAdapter("c2-sliver"); err == nil || !strings.Contains(err.Error(), "not in permissions.network") {
		t.Fatalf("bridge outside allowlist err = %v", err)
	}
}
