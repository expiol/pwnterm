package c2ref

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// fakeCaldera is a compact in-memory implementation of the MITRE Caldera API
// v2 contract the adapter depends on (agents, contactlist, abilities,
// adversaries, operations, potential-links, link results and operation
// reports). It enforces the `KEY` header like the real server and records
// every request so contract tests can assert exact calls.
type fakeCaldera struct {
	mu          sync.Mutex
	apiKey      string
	agents      []map[string]any
	contacts    []map[string]any
	operations  []map[string]any
	abilities   []map[string]any
	adversaries []map[string]any
	requests    []string
	nextOp      int
	nextLink    int
	pagedAgents bool
	delay       time.Duration
	failStatus  int
	lastPatch   map[string]any
}

func newFakeCaldera(apiKey string) *fakeCaldera {
	return &fakeCaldera{
		apiKey: apiKey,
		agents: []map[string]any{
			{"paw": "paw-1", "host": "web-01.corp.test", "hostname": "web-01", "platform": "linux", "username": "alice", "group": "red", "last_seen": "2026-01-02 03:04:05", "trusted": true, "executors": map[string]any{"sh": map[string]any{}}},
			{"paw": "paw-2", "host": "win-02.corp.test", "hostname": "win-02", "platform": "windows", "username": "bob", "group": "red", "last_seen": "2026-01-02 03:04:06", "trusted": false, "executors": map[string]any{"psh": map[string]any{}, "cmd": map[string]any{}}},
		},
		contacts: []map[string]any{{"name": "HTTP", "description": "HTTP contact"}, {"name": "TCP", "description": "TCP contact"}},
		abilities: []map[string]any{
			{"ability_id": "T1059", "name": "Command and Scripting Interpreter"},
			{"ability_id": "T1082", "name": "System Information Discovery"},
		},
		operations: []map[string]any{}, adversaries: []map[string]any{},
		nextOp: 1, nextLink: 1,
	}
}

func (f *fakeCaldera) setDelay(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.delay = d
}

func (f *fakeCaldera) setFailStatus(status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failStatus = status
}

func (f *fakeCaldera) addRequest(r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
}

func (f *fakeCaldera) sawRequest(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, req := range f.requests {
		if strings.HasPrefix(req, prefix) {
			return true
		}
	}
	return false
}

func (f *fakeCaldera) json(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fakeCaldera) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.addRequest(r)
	f.mu.Lock()
	delay := f.delay
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if r.Header.Get("KEY") != f.apiKey {
		f.json(w, http.StatusUnauthorized, map[string]any{"error": "invalid api key"})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failStatus != 0 {
		f.json(w, f.failStatus, map[string]any{"error": "injected upstream failure"})
		return
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == "/api/v2/agents":
		if f.pagedAgents && r.URL.Query().Get("page") == "2" {
			f.json(w, 200, map[string]any{"items": f.agents[1:], "next": 0})
			return
		}
		if f.pagedAgents {
			f.json(w, 200, map[string]any{"items": f.agents[:1], "next": 2})
			return
		}
		f.json(w, 200, f.agents)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/api/v2/agents/"):
		paw := strings.TrimPrefix(path, "/api/v2/agents/")
		for _, a := range f.agents {
			if a["paw"] == paw {
				f.json(w, 200, a)
				return
			}
		}
		f.json(w, 404, map[string]any{"error": "Agent not found"})
	case r.Method == http.MethodGet && path == "/api/v2/contactlist":
		f.json(w, 200, f.contacts)
	case r.Method == http.MethodGet && path == "/api/v2/abilities":
		f.json(w, 200, f.abilities)
	case r.Method == http.MethodGet && path == "/api/v2/adversaries":
		f.json(w, 200, f.adversaries)
	case r.Method == http.MethodPost && path == "/api/v2/adversaries":
		body := readJSONBody(r)
		id, _ := body["adversary_id"].(string)
		for _, adv := range f.adversaries {
			if adv["adversary_id"] == id {
				f.json(w, 400, map[string]any{"error": "Adversary with given id already exists"})
				return
			}
		}
		f.adversaries = append(f.adversaries, body)
		f.json(w, 200, body)
	case r.Method == http.MethodGet && path == "/api/v2/operations":
		f.json(w, 200, f.operations)
	case r.Method == http.MethodPost && path == "/api/v2/operations":
		body := readJSONBody(r)
		op := map[string]any{
			"id": fmt.Sprintf("op-%d", f.nextOp), "name": body["name"], "state": "running",
			"start": "2026-01-02 03:05:00", "finish": "", "chain": []any{}, "host_group": f.agents,
		}
		if st, ok := body["state"].(string); ok && st != "" {
			op["state"] = st
		}
		if adv, ok := body["adversary"]; ok {
			op["adversary"] = adv
		}
		f.nextOp++
		f.operations = append(f.operations, op)
		f.json(w, 200, op)
	case strings.HasPrefix(path, "/api/v2/operations/"):
		f.handleOperation(w, r)
	default:
		f.json(w, 404, map[string]any{"error": "no such route: " + path})
	}
}

func (f *fakeCaldera) handleOperation(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v2/operations/")
	parts := strings.Split(rest, "/")
	op := f.findOperation(parts[0])
	if op == nil {
		f.json(w, 404, map[string]any{"error": "Operation not found"})
		return
	}
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		f.json(w, 200, op)
	case len(parts) == 1 && r.Method == http.MethodPatch:
		body := readJSONBody(r)
		if st, ok := body["state"].(string); ok {
			op["state"] = st
		}
		f.lastPatch = body
		f.json(w, 200, op)
	case len(parts) == 2 && parts[1] == "potential-links" && r.Method == http.MethodPost:
		body := readJSONBody(r)
		link := map[string]any{
			"id": fmt.Sprintf("link-%d", f.nextLink), "paw": body["paw"], "status": -3,
			"command": "", "output": "",
		}
		f.nextLink++
		if ex, ok := body["executor"].(map[string]any); ok {
			link["command"], _ = ex["command"].(string)
		}
		op["chain"] = append(op["chain"].([]any), link)
		f.json(w, 200, link)
	case len(parts) == 2 && parts[1] == "report" && r.Method == http.MethodPost:
		f.json(w, 200, map[string]any{"steps": map[string]any{
			"paw-1": map[string]any{"steps": []any{
				map[string]any{"link_id": "link-x", "ability_id": "T1059", "status": 0, "output": []any{map[string]any{"stdout": "uid=0(root)"}}},
			}},
		}})
	case len(parts) == 4 && parts[1] == "links" && parts[3] == "result":
		f.json(w, 200, map[string]any{"link": map[string]any{"id": parts[2]}, "result": "uid=0(root)\n"})
	case len(parts) == 3 && parts[1] == "links" && r.Method == http.MethodGet:
		for _, raw := range op["chain"].([]any) {
			link := raw.(map[string]any)
			if link["id"] == parts[2] {
				f.json(w, 200, link)
				return
			}
		}
		f.json(w, 404, map[string]any{"error": "Link not found"})
	default:
		f.json(w, 404, map[string]any{"error": "no such operation route"})
	}
}

func (f *fakeCaldera) findOperation(id string) map[string]any {
	for _, op := range f.operations {
		if op["id"] == id {
			return op
		}
	}
	return nil
}

func (f *fakeCaldera) setLinkStatus(opID, linkID string, status int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if op := f.findOperation(opID); op != nil {
		for _, raw := range op["chain"].([]any) {
			link := raw.(map[string]any)
			if link["id"] == linkID {
				link["status"] = status
			}
		}
	}
}

func readJSONBody(r *http.Request) map[string]any {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

func calderaAdapterFor(t *testing.T, srv *httptest.Server) *calderaAdapter {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	t.Setenv("PWNTERM_C2_NETWORK", u.Host)
	t.Setenv("CALDERA_API_KEY", "caldera-test-key")
	t.Setenv("CALDERA_URL", srv.URL)
	a, err := newCalderaAdapter("c2-caldera")
	if err != nil {
		t.Fatalf("newCalderaAdapter: %v", err)
	}
	return a
}

func calderaCall(t *testing.T, a *calderaAdapter, method string, params any) (c2protocol.Envelope, *c2protocol.RPCError) {
	t.Helper()
	return a.Handle(context.Background(), method, mustJSON(t, params))
}

func TestCalderaReadLists(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)

	env, rpcErr := calderaCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_sessions: %v", rpcErr)
	}
	var sd c2protocol.ListSessionsData
	decodeEnv(t, env, &sd)
	if len(sd.Sessions) != 2 {
		t.Fatalf("sessions = %+v", sd.Sessions)
	}
	if sd.Sessions[0].ID != "paw-1" || sd.Sessions[0].Target != "web-01.corp.test" || sd.Sessions[0].Status != "alive" || sd.Sessions[0].Platform != "linux" || sd.Sessions[0].Group != "red" {
		t.Fatalf("session[0] = %+v", sd.Sessions[0])
	}
	if sd.Sessions[0].LastSeen != "2026-01-02T03:04:05Z" {
		t.Fatalf("lastSeen not normalized: %q", sd.Sessions[0].LastSeen)
	}
	if sd.Sessions[1].Status != "untrusted" {
		t.Fatalf("untrusted agent status = %q", sd.Sessions[1].Status)
	}

	env, rpcErr = calderaCall(t, a, c2protocol.MethodListListeners, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_listeners: %v", rpcErr)
	}
	var ld c2protocol.ListListenersData
	decodeEnv(t, env, &ld)
	if len(ld.Listeners) != 2 || ld.Listeners[0].Protocol != "HTTP" || ld.Listeners[0].ID != "contact:HTTP" {
		t.Fatalf("listeners = %+v", ld.Listeners)
	}

	env, rpcErr = calderaCall(t, a, c2protocol.MethodListOperations, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_operations: %v", rpcErr)
	}
	var od c2protocol.ListOperationsData
	decodeEnv(t, env, &od)
	if len(od.Operations) != 0 {
		t.Fatalf("operations = %+v", od.Operations)
	}
	fake.operations = append(fake.operations, map[string]any{
		"id": "op-x", "name": "existing op", "state": "finished", "start": "2026-01-02 03:05:00", "finish": "2026-01-02 03:06:00",
		"host_group": []any{map[string]any{"paw": "paw-1", "host": "web-01.corp.test"}}, "chain": []any{},
	})
	env, rpcErr = calderaCall(t, a, c2protocol.MethodListOperations, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_operations 2: %v", rpcErr)
	}
	decodeEnv(t, env, &od)
	if len(od.Operations) != 1 || od.Operations[0].ID != "op-x" || od.Operations[0].Status != "finished" || od.Operations[0].SessionID != "paw-1" {
		t.Fatalf("operations = %+v", od.Operations)
	}
	// Auth header was enforced by the fake server for every request.
	if !fake.sawRequest("GET /api/v2/agents") || !fake.sawRequest("GET /api/v2/contactlist") || !fake.sawRequest("GET /api/v2/operations") {
		t.Fatalf("requests = %v", fake.requests)
	}
}

func TestCalderaPaginationEnvelope(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	fake.pagedAgents = true
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)

	env, rpcErr := calderaCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "task-1"})
	if rpcErr != nil {
		t.Fatalf("list_sessions: %v", rpcErr)
	}
	var sd c2protocol.ListSessionsData
	decodeEnv(t, env, &sd)
	if len(sd.Sessions) != 2 {
		t.Fatalf("paginated sessions = %+v", sd.Sessions)
	}
	fake.mu.Lock()
	reqs := append([]string(nil), fake.requests...)
	fake.mu.Unlock()
	if len(reqs) != 2 || !strings.Contains(reqs[1], "page=2") || !strings.Contains(reqs[1], "limit=100") {
		t.Fatalf("pagination requests = %v", reqs)
	}
	// Page 1 must not send unknown pagination query params to a stock Caldera.
	if strings.Contains(reqs[0], "page=") || strings.Contains(reqs[0], "limit=") {
		t.Fatalf("page 1 sent pagination params: %s", reqs[0])
	}
}

func TestCalderaShellExecuteOutputStop(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)

	exec := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-1", SessionID: "paw-1",
		CommandKind: "shell", Command: "id", TimeoutSec: 45,
	}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	env, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, exec)
	if rpcErr != nil {
		t.Fatalf("execute shell: %v", rpcErr)
	}
	var ex c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex)
	if env.Status != c2protocol.StatusAccepted || ex.Status != c2protocol.StatusAccepted || ex.ProviderTaskID != "op-1/link-1" {
		t.Fatalf("execute = env %+v data %+v", env, ex)
	}
	if ex.SessionID != "paw-1" || ex.Target != "web-01.corp.test" || ex.CommandHash != exec.CommandHash || ex.Retryable {
		t.Fatalf("execute data = %+v", ex)
	}

	// The ad-hoc operation is created with auto_close=false and the potential
	// link is pinned to the exact paw with the sh executor.
	fake.mu.Lock()
	op := fake.findOperation("op-1")
	chain := op["chain"].([]any)
	fake.mu.Unlock()
	if len(chain) != 1 {
		t.Fatalf("chain = %+v", chain)
	}
	link := chain[0].(map[string]any)
	if link["paw"] != "paw-1" || link["command"] != "id" {
		t.Fatalf("potential link = %+v", link)
	}

	// While the link is still executing the poll reports "running".
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID, CommandHash: exec.CommandHash})
	if rpcErr != nil {
		t.Fatalf("output running: %v", rpcErr)
	}
	if env.Status != c2protocol.StatusRunning {
		t.Fatalf("running poll status = %q", env.Status)
	}

	// Terminal success: completed output is fetched from the link result and
	// the ad-hoc operation is closed.
	fake.setLinkStatus("op-1", "link-1", 0)
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: ex.ProviderTaskID})
	if rpcErr != nil {
		t.Fatalf("output completed: %v", rpcErr)
	}
	var od c2protocol.TaskOutputData
	decodeEnv(t, env, &od)
	if env.Status != c2protocol.StatusCompleted || od.Status != c2protocol.StatusCompleted || !strings.Contains(od.Output, "uid=0(root)") {
		t.Fatalf("completed poll = env %+v data %+v", env, od)
	}
	fake.mu.Lock()
	state := fake.findOperation("op-1")["state"]
	fake.mu.Unlock()
	if state != "finished" {
		t.Fatalf("operation state after terminal poll = %v", state)
	}

	// A link-level error maps to failed.
	exec2 := exec
	exec2.ActionID = "act-2"
	exec2.Command = "false"
	exec2.CommandHash = c2protocol.CanonicalCommandHash(exec2.CommandKind, exec2.OperationID, exec2.Command, exec2.Args, exec2.TimeoutSec)
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskExecute, exec2)
	if rpcErr != nil {
		t.Fatalf("execute 2: %v", rpcErr)
	}
	var ex2 c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex2)
	fake.setLinkStatus("op-2", "link-2", 1)
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-2", ProviderTaskID: ex2.ProviderTaskID})
	if rpcErr != nil {
		t.Fatalf("output failed: %v", rpcErr)
	}
	if env.Status != c2protocol.StatusFailed {
		t.Fatalf("error link poll status = %q, want failed", env.Status)
	}

	// task_stop finishes the running operation; a second stop is idempotent.
	exec3 := exec
	exec3.ActionID = "act-3"
	exec3.Command = "sleep 30"
	exec3.CommandHash = c2protocol.CanonicalCommandHash(exec3.CommandKind, exec3.OperationID, exec3.Command, exec3.Args, exec3.TimeoutSec)
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskExecute, exec3)
	if rpcErr != nil {
		t.Fatalf("execute 3: %v", rpcErr)
	}
	var ex3 c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex3)
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskStop, c2protocol.TaskStopParams{
		PwntermTaskID: "task-1", ActionID: "act-3", ProviderTaskID: ex3.ProviderTaskID, Reason: "operator stop"})
	if rpcErr != nil {
		t.Fatalf("stop: %v", rpcErr)
	}
	var sd c2protocol.TaskStopData
	decodeEnv(t, env, &sd)
	if env.Status != c2protocol.StatusStopped || sd.Status != c2protocol.StatusStopped || sd.ProviderTaskID != "op-3/link-3" {
		t.Fatalf("stop = env %+v data %+v", env, sd)
	}
	fake.mu.Lock()
	state = fake.findOperation("op-3")["state"]
	fake.mu.Unlock()
	if state != "finished" {
		t.Fatalf("operation state after stop = %v", state)
	}
	if _, rpcErr := calderaCall(t, a, c2protocol.MethodTaskStop, c2protocol.TaskStopParams{
		PwntermTaskID: "task-1", ActionID: "act-3", ProviderTaskID: ex3.ProviderTaskID}); rpcErr != nil {
		t.Fatalf("idempotent stop: %v", rpcErr)
	}
	// Stop with no providerTaskId must fail closed (never resend/fabricate).
	if _, rpcErr := calderaCall(t, a, c2protocol.MethodTaskStop, c2protocol.TaskStopParams{PwntermTaskID: "task-1", ActionID: "act-x"}); rpcErr == nil || rpcErr.Data.ErrorCode != "provider_task_missing" {
		t.Fatalf("stop without providerTaskId = %v", rpcErr)
	}
}

func TestCalderaAbilityExecuteAndPoll(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)

	exec := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-ability", SessionID: "paw-1",
		CommandKind: "ability", Command: "T1059",
	}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	env, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, exec)
	if rpcErr != nil {
		t.Fatalf("execute ability: %v", rpcErr)
	}
	var ex c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex)
	if ex.ProviderTaskID != "op-1" {
		t.Fatalf("ability providerTaskId = %q, want op-1", ex.ProviderTaskID)
	}
	// An ad-hoc adversary containing the ability was created and the
	// operation targets the agent group (red), not all agents.
	fake.mu.Lock()
	if len(fake.adversaries) != 1 {
		t.Fatalf("adversaries = %+v", fake.adversaries)
	}
	adv := fake.adversaries[0]
	ordering := adv["atomic_ordering"].([]any)
	if len(ordering) != 1 || ordering[0] != "T1059" || !strings.HasPrefix(adv["adversary_id"].(string), "pwnterm-") {
		t.Fatalf("adversary = %+v", adv)
	}
	op := fake.findOperation("op-1")
	fake.mu.Unlock()
	advRef := op["adversary"].(map[string]any)
	if advRef["adversary_id"] != adv["adversary_id"] || op["state"] != "running" {
		t.Fatalf("operation = %+v", op)
	}

	// Running poll.
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-ability", ProviderTaskID: "op-1"})
	if rpcErr != nil {
		t.Fatalf("ability output running: %v", rpcErr)
	}
	if env.Status != c2protocol.StatusRunning {
		t.Fatalf("running status = %q", env.Status)
	}

	// Finished operation with a successful link + report output.
	fake.mu.Lock()
	fake.findOperation("op-1")["state"] = "finished"
	fake.findOperation("op-1")["chain"] = []any{map[string]any{"id": "link-x", "paw": "paw-1", "status": 0, "ability_id": "T1059"}}
	fake.findOperation("op-1")["finish"] = "2026-01-02 03:07:00"
	fake.mu.Unlock()
	env, rpcErr = calderaCall(t, a, c2protocol.MethodTaskOutput, c2protocol.TaskOutputParams{
		PwntermTaskID: "task-1", ActionID: "act-ability", ProviderTaskID: "op-1"})
	if rpcErr != nil {
		t.Fatalf("ability output finished: %v", rpcErr)
	}
	var od c2protocol.TaskOutputData
	decodeEnv(t, env, &od)
	if env.Status != c2protocol.StatusCompleted || od.Status != c2protocol.StatusCompleted {
		t.Fatalf("ability final = env %+v data %+v", env, od)
	}
	if !strings.Contains(od.Output, "uid=0(root)") || !strings.Contains(od.Output, "T1059") {
		t.Fatalf("ability report output = %q", od.Output)
	}
	if od.CompletedAt != "2026-01-02T03:07:00Z" {
		t.Fatalf("completedAt = %q", od.CompletedAt)
	}

	// Unknown ability fails before creating anything.
	bad := exec
	bad.ActionID = "act-bad"
	bad.Command = "NOPE-999"
	bad.CommandHash = c2protocol.CanonicalCommandHash(bad.CommandKind, bad.OperationID, bad.Command, bad.Args, bad.TimeoutSec)
	if _, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, bad); rpcErr == nil || rpcErr.Data.ErrorCode != "ability_not_found" {
		t.Fatalf("unknown ability error = %v", rpcErr)
	}
	// Ability mode refuses an agent without a group (cannot fan out safely).
	bad2 := exec
	bad2.ActionID = "act-nogroup"
	bad2.SessionID = "paw-nogroup"
	fake.mu.Lock()
	fake.agents = append(fake.agents, map[string]any{"paw": "paw-nogroup", "host": "x", "platform": "linux", "group": "", "executors": map[string]any{"sh": map[string]any{}}})
	fake.mu.Unlock()
	bad2.CommandHash = c2protocol.CanonicalCommandHash(bad2.CommandKind, bad2.OperationID, bad2.Command, bad2.Args, bad2.TimeoutSec)
	if _, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, bad2); rpcErr == nil || rpcErr.Data.ErrorCode != "ability_mode_requires_group" {
		t.Fatalf("group-less ability error = %v", rpcErr)
	}
}

func TestCalderaErrorCodesAndTimeouts(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)

	// Wrong API key → 401 → structured upstream_unauthorized, no secret leak.
	t.Setenv("CALDERA_API_KEY", "wrong-key")
	wrong, err := newCalderaAdapter("c2-caldera")
	if err != nil {
		t.Fatalf("adapter with wrong key: %v", err)
	}
	_, rpcErr := calderaCall(t, wrong, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"})
	if rpcErr == nil || rpcErr.Data.ErrorCode != "upstream_unauthorized" {
		t.Fatalf("401 error = %+v", rpcErr)
	}
	if strings.Contains(rpcErr.Message, "wrong-key") || strings.Contains(rpcErr.Message, "caldera-test-key") {
		t.Fatalf("api key leaked in error: %s", rpcErr.Message)
	}

	// 5xx → upstream_error.
	fake.setFailStatus(500)
	_, rpcErr = calderaCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"})
	if rpcErr == nil || rpcErr.Data.ErrorCode != "upstream_error" || rpcErr.Data.Retryable {
		t.Fatalf("500 error = %+v", rpcErr)
	}
	fake.setFailStatus(0)

	// Unknown agent → session_not_found.
	exec := c2protocol.TaskExecuteParams{PwntermTaskID: "t", ActionID: "a", SessionID: "paw-missing", CommandKind: "shell", Command: "id"}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	_, rpcErr = calderaCall(t, a, c2protocol.MethodTaskExecute, exec)
	if rpcErr == nil || rpcErr.Data.ErrorCode != "session_not_found" {
		t.Fatalf("missing agent error = %+v", rpcErr)
	}

	// Context deadline → upstream_timeout (the broker's 30s RPC kill is the
	// real enforcement; this proves the HTTP client honours cancellation).
	fake.setDelay(300 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	_, rpcErr = a.Handle(ctx, c2protocol.MethodListSessions, mustJSON(t, c2protocol.ListParams{PwntermTaskID: "t"}))
	if rpcErr == nil || rpcErr.Data.ErrorCode != "upstream_timeout" || rpcErr.Code != c2protocol.CodeTimeout {
		t.Fatalf("timeout error = %+v", rpcErr)
	}
	fake.setDelay(0)

	// Unsupported command kind is rejected without touching Caldera.
	before := len(fake.requests)
	badKind := c2protocol.TaskExecuteParams{PwntermTaskID: "t", ActionID: "a", SessionID: "paw-1", CommandKind: "javascript", Command: "x"}
	badKind.CommandHash = c2protocol.CanonicalCommandHash(badKind.CommandKind, badKind.OperationID, badKind.Command, badKind.Args, badKind.TimeoutSec)
	if _, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, badKind); rpcErr == nil || rpcErr.Data.ErrorCode != "unsupported_command_kind" {
		t.Fatalf("bad kind error = %+v", rpcErr)
	}
	if len(fake.requests) != before {
		t.Fatalf("bad kind still contacted Caldera")
	}
}

func TestCalderaNetworkAllowlistAndEndpointResolution(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	// Empty allowlist → fail closed.
	t.Setenv("PWNTERM_C2_NETWORK", "")
	t.Setenv("CALDERA_API_KEY", "caldera-test-key")
	t.Setenv("CALDERA_URL", srv.URL)
	if _, err := newCalderaAdapter("c2-caldera"); err == nil || !strings.Contains(err.Error(), "PWNTERM_C2_NETWORK") {
		t.Fatalf("empty allowlist err = %v", err)
	}

	// Endpoint outside the allowlist → refused.
	t.Setenv("PWNTERM_C2_NETWORK", "127.0.0.1:1")
	if _, err := newCalderaAdapter("c2-caldera"); err == nil || !strings.Contains(err.Error(), "not in permissions.network") {
		t.Fatalf("host outside allowlist err = %v", err)
	}

	// Credentials embedded in the URL are refused.
	t.Setenv("PWNTERM_C2_NETWORK", u.Host)
	t.Setenv("CALDERA_URL", "http://user:pass@"+u.Host)
	if _, err := newCalderaAdapter("c2-caldera"); err == nil || !strings.Contains(err.Error(), "must not embed credentials") {
		t.Fatalf("embedded credential err = %v", err)
	}

	// Missing CALDERA_URL + exactly one network entry → http://<entry>.
	t.Setenv("CALDERA_URL", "")
	a, err := newCalderaAdapter("c2-caldera")
	if err != nil {
		t.Fatalf("derive URL from allowlist: %v", err)
	}
	if env, rpcErr := calderaCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"}); rpcErr != nil || env.Status != c2protocol.StatusOK {
		t.Fatalf("derived endpoint call: env=%+v err=%v", env, rpcErr)
	}

	// Missing API key → clear error, no request.
	t.Setenv("CALDERA_API_KEY", "")
	if _, err := newCalderaAdapter("c2-caldera"); err == nil || !strings.Contains(err.Error(), "CALDERA_API_KEY") {
		t.Fatalf("missing api key err = %v", err)
	}
}

func TestCalderaShellArgsQuoted(t *testing.T) {
	if got := calderaShellCommand("grep", []string{"-n", "it's", ""}); got != `grep '-n' 'it'\''s' ''` {
		t.Fatalf("calderaShellCommand = %q", got)
	}
}
