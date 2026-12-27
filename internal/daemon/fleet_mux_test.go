package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/drone"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// wireDroneNode starts a real stateless drone over in-memory pipes and serves
// its transport on the daemon Server's RuntimeHub.
func wireDroneNode(t *testing.T, srv *Server, id, name, role string) *drone.Drone {
	t.Helper()
	c2dR, c2dW, err := os.Pipe() // server -> drone
	if err != nil {
		t.Fatalf("os.Pipe c2d: %v", err)
	}
	d2cR, d2cW, err := os.Pipe() // drone -> server
	if err != nil {
		_ = c2dR.Close()
		_ = c2dW.Close()
		t.Fatalf("os.Pipe d2c: %v", err)
	}

	d, err := drone.New(drone.Config{ID: id, Name: name, Role: role, Stdio: true, Reader: c2dR, Writer: d2cW, Closer: c2dR})
	if err != nil {
		t.Fatalf("drone.New: %v", err)
	}
	dctx, dcancel := context.WithCancel(context.Background())
	go func() { _ = d.Run(dctx) }()

	serverConn := fleet.NewStdioFrameConn(d2cR, c2dW, d2cW)
	sctx, scancel := context.WithCancel(context.Background())
	go srv.ServeRuntimeTransport(sctx, "ssh:"+id, id, true, serverConn)

	t.Cleanup(func() {
		scancel()
		dcancel()
		_ = serverConn.Close()
		_ = c2dR.Close()
		_ = c2dW.Close()
		_ = d2cR.Close()
		_ = d2cW.Close()
	})
	return d
}

func waitOnline(t *testing.T, srv *Server, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if srv.runtimeHub.IsOnline(id) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("runtime %s did not come online", id)
}

func newFleetServer(t *testing.T) (*Server, *platform.Store, *http.Client, string) {
	t.Helper()
	srv, store, client, tok := newHardeningServer(t, nil)
	return srv, store, client, tok
}

func createTaskWithRoE(t *testing.T, store *platform.Store, include []string) platform.Task {
	t.Helper()
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{
		Name:  "fleet-task",
		Goal:  "verify fleet relay",
		Scope: include,
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	_, err = store.SaveActiveRoE(context.Background(), task.ID, platform.RoE{
		Targets: platform.RoETargets{Include: include, AllowPrivateIPs: true},
	}, "operator", "operator")
	if err != nil {
		t.Fatalf("SaveActiveRoE: %v", err)
	}
	return task
}

func TestFleetExecOnNodeStreamsChunks(t *testing.T) {
	srv, _, _, _ := newFleetServer(t)
	wireDroneNode(t, srv, "rt_worker", "worker-a", "worker")
	waitOnline(t, srv, "rt_worker")

	var chunks []string
	res, err := srv.Fleet().ExecOnNode(context.Background(), "rt_worker", "", "", "printf HELLO", 10*time.Second, func(channel, text string) {
		chunks = append(chunks, text)
	})
	if err != nil {
		t.Fatalf("ExecOnNode: %v", err)
	}
	if !strings.Contains(res.Output, "HELLO") {
		t.Fatalf("ExecOnNode output = %q", res.Output)
	}
	if len(chunks) == 0 {
		t.Fatalf("no live chunks streamed")
	}
	if !strings.Contains(strings.Join(chunks, ""), "HELLO") {
		t.Fatalf("chunks = %v, want HELLO", chunks)
	}
}

func TestFleetDialViaNodeRelayAndAudit(t *testing.T) {
	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{"*"})
	srv.fleetMgr.SyncTaskRoE(context.Background(), task.ID)

	wireDroneNode(t, srv, "rt_relay", "relay-b", "relay")
	waitOnline(t, srv, "rt_relay")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	conn, err := srv.Fleet().DialViaNode(context.Background(), "rt_relay", task.ID, ln.Addr().String(), ln.Addr().String())
	if err != nil {
		t.Fatalf("DialViaNode: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "PING" {
		t.Fatalf("echo = %q, want PING", string(buf))
	}

	records, err := store.ListRelayAudit(context.Background(), task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListRelayAudit: %v", err)
	}
	if len(records) == 0 || records[0].Outcome != "allowed" {
		t.Fatalf("relay audit = %+v, want allowed record", records)
	}
}

func TestFleetDialViaNodeDeniesOutOfScope(t *testing.T) {
	srv, store, _, _ := newFleetServer(t)
	task := createTaskWithRoE(t, store, []string{"example.com"})
	srv.fleetMgr.SyncTaskRoE(context.Background(), task.ID)

	wireDroneNode(t, srv, "rt_relay", "relay-b", "relay")
	waitOnline(t, srv, "rt_relay")

	_, err := srv.Fleet().DialViaNode(context.Background(), "rt_relay", task.ID, "127.0.0.1:8080", "127.0.0.1:8080")
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("DialViaNode error = %v, want denied", err)
	}
	records, _ := store.ListRelayAudit(context.Background(), task.ID, "", 10)
	if len(records) == 0 || records[0].Outcome != "denied" {
		t.Fatalf("relay audit = %+v, want denied record", records)
	}
}

func TestFleetSyncDeltaPersistence(t *testing.T) {
	srv, store, _, _ := newFleetServer(t)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{Name: "d", Goal: "d"})
	if err != nil {
		t.Fatal(err)
	}
	cr := &connectedRuntime{id: "rt_src"}
	delta := &fleet.SyncDeltaPayload{
		TaskID:    task.ID,
		RuntimeID: "rt_src",
		Assets:    []platform.Asset{{ID: "ast_1", TaskID: task.ID, Type: "host", Value: "api.example.com"}},
		Traffic:   []platform.Traffic{{ID: "trf_1", TaskID: task.ID, Method: "GET", URL: "http://api.example.com/", StatusCode: 200}},
	}
	srv.fleetMgr.onSyncDelta(cr, delta)

	assets, err := store.ListAssets(context.Background(), task.ID, "", 10)
	if err != nil {
		t.Fatalf("ListAssets: %v", err)
	}
	if len(assets) == 0 || assets[0].RuntimeID != "rt_src" {
		t.Fatalf("assets = %+v, want runtime-stamped asset", assets)
	}
	traffic, err := store.ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID, Limit: 10})
	if err != nil {
		t.Fatalf("ListTraffic: %v", err)
	}
	if len(traffic) == 0 || traffic[0].RuntimeID != "rt_src" {
		t.Fatalf("traffic = %+v, want runtime-stamped traffic", traffic)
	}
}

func TestFleetHTTPEndpoints(t *testing.T) {
	srv, _, client, tok := newFleetServer(t)
	base := srv.URL()

	resp, body := doJSON(t, client, http.MethodGet, base+"/api/v1/fleet/nodes", "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /fleet/nodes = %d body=%s", resp.StatusCode, body)
	}
	if !strings.Contains(body, "nodes") {
		t.Fatalf("nodes body = %s", body)
	}

	resp, body = doJSON(t, client, http.MethodGet, base+"/api/v1/fleet/audit", "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "records") {
		t.Fatalf("GET /fleet/audit = %d body=%s", resp.StatusCode, body)
	}
}

func TestFleetRemoteBrowserRequiresRoE(t *testing.T) {
	srv, _, _, _ := newFleetServer(t)
	browserFleet, ok := srv.Fleet().(fleet.BrowserExecutor)
	if !ok {
		t.Fatal("FleetManager does not implement fleet.BrowserExecutor")
	}
	wireDroneNode(t, srv, "rt_browser_roe", "browser-roe", "worker")
	waitOnline(t, srv, "rt_browser_roe")

	// An unknown task has no loadable RoE: the coordinator must refuse before
	// touching the node (remote browser scope is enforced from a synced RoE).
	_, err := browserFleet.BrowserOpenOnNode(context.Background(), "rt_browser_roe", "", fleet.RemoteBrowserOpenRequest{
		TaskID: "tsk_missing", URL: "http://127.0.0.1:1/",
	})
	if err == nil || !strings.Contains(err.Error(), "requires an active RoE") {
		t.Fatalf("BrowserOpenOnNode without loadable RoE = %v, want RoE requirement error", err)
	}

	// Empty task id is rejected too.
	if _, err := browserFleet.BrowserOpenOnNode(context.Background(), "rt_browser_roe", "", fleet.RemoteBrowserOpenRequest{}); err == nil || !strings.Contains(err.Error(), "active task") {
		t.Fatalf("BrowserOpenOnNode without task = %v, want active task error", err)
	}
	if _, err := browserFleet.BrowserCloseOnNode(context.Background(), "rt_browser_roe", fleet.RemoteBrowserCloseRequest{TaskID: "tsk_missing"}); err == nil || !strings.Contains(err.Error(), "session id") {
		t.Fatalf("BrowserCloseOnNode without session = %v, want session id error", err)
	}
}

func TestFleetRemoteBrowserToolNodeAndViaE2E(t *testing.T) {
	if browser.FindChromeExecutable() == "" {
		t.Skip("Chrome/Chromium not installed; skipping remote browser E2E")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()

	srv, store, _, _ := newFleetServer(t)
	browserFleet, ok := srv.Fleet().(fleet.BrowserExecutor)
	if !ok {
		t.Fatal("FleetManager does not implement fleet.BrowserExecutor")
	}

	const formHTML = `<!doctype html><html><head><title>Remote Browser OK</title></head><body>
<h1>Remote Hello</h1>
<input id="name"><button id="go" onclick="document.getElementById('out').textContent='hi '+document.getElementById('name').value">Go</button>
<div id="out"></div><div style="height:1200px">tall</div>
<script>localStorage.setItem("remote_ls","v1"); document.cookie="remote_js=1; path=/";</script>
</body></html>`
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/form" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, formHTML)
	}))
	defer target.Close()
	parsedTarget, err := url.Parse(target.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}
	// A second hostname on the same listener gives a target that is outside the
	// task's authorized include scope.
	blockedURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1) + "/form"

	task := createTaskWithRoE(t, store, []string{parsedTarget.Host})
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)

	wireDroneNode(t, srv, "rt_worker", "worker-a", "worker")
	wireDroneNode(t, srv, "rt_relay", "relay-a", "relay")
	waitOnline(t, srv, "rt_worker")
	waitOnline(t, srv, "rt_relay")
	// Rebroadcast now that both drones are connected and their RoE caches can
	// hold the task scope.
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)

	// The coordinator-side local manager has no usable Chrome: every browser
	// operation in this test must go through the Fleet node.
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-local-chrome")})
	tool := tools.NewBrowserTool(mgr, platform.NewService(store), func() string { return task.ID }, "sess-remote-browser")
	tool.SetFleet(srv.Fleet(), "", "")

	call := func(args map[string]any) map[string]any {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_browser"}, nil, nil, nil)
		if err != nil {
			t.Fatalf("remote browser %v transport error: %v", args["action"], err)
		}
		if res == nil || res.Error != nil {
			t.Fatalf("remote browser %v error: %v; output=%v", args["action"], res, res.Output)
		}
		out, _ := res.Output.(string)
		var decoded map[string]any
		if err := json.Unmarshal([]byte(out), &decoded); err != nil {
			t.Fatalf("decode remote browser %v output %q: %v", args["action"], out, err)
		}
		return decoded
	}
	callFail := func(args map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatalf("marshal args: %v", err)
		}
		res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_browser_fail"}, nil, nil, nil)
		if err != nil {
			t.Fatalf("remote browser %v transport error: %v", args["action"], err)
		}
		if res == nil || res.Error == nil {
			t.Fatalf("remote browser %v unexpectedly succeeded: %+v", args["action"], res)
		}
		out, _ := res.Output.(string)
		return out
	}
	waitTitle := func(sessionID, want string) map[string]any {
		t.Helper()
		deadline := time.Now().Add(8 * time.Second)
		var last map[string]any
		for {
			last = call(map[string]any{"action": "snapshot", "session_id": sessionID})
			if last["title"] == want {
				return last
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for remote title %q; last snapshot=%v", want, last)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	// --- node-only path -----------------------------------------------------
	opened := call(map[string]any{"action": "open", "node": "worker-a", "url": target.URL + "/form"})
	sessionID, _ := opened["session_id"].(string)
	if sessionID == "" || opened["remote"] != true || opened["node"] != "worker-a" ||
		opened["runtime_id"] != "rt_worker" || opened["tab_id"] != "tab-1" {
		t.Fatalf("remote open result = %v", opened)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote open launched a local browser session: %+v", got)
	}

	snap := waitTitle(sessionID, "Remote Browser OK")
	if !strings.Contains(snap["text"].(string), "Remote Hello") {
		t.Fatalf("remote snapshot text = %v", snap["text"])
	}
	if ax, _ := snap["ax_text"].(string); !strings.Contains(ax, "Remote Hello") {
		t.Fatalf("remote snapshot ax_text = %q", ax)
	}

	// type + click + evaluate round-trip through the drone's browser.
	typed := call(map[string]any{"action": "type", "session_id": sessionID, "selector": "#name", "text": "pwnterm"})
	if typed["status"] != "typed" {
		t.Fatalf("remote type = %v", typed)
	}
	clicked := call(map[string]any{"action": "click", "session_id": sessionID, "selector": "#go"})
	if clicked["status"] != "clicked" {
		t.Fatalf("remote click = %v", clicked)
	}
	var outText string
	deadline := time.Now().Add(5 * time.Second)
	for {
		ev := call(map[string]any{"action": "evaluate", "session_id": sessionID, "expression": "document.getElementById('out').textContent"})
		outText, _ = ev["result"].(string)
		if outText == "hi pwnterm" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote evaluate after click = %v, want hi pwnterm", ev)
		}
		time.Sleep(100 * time.Millisecond)
	}

	// storage participates in the same evaluation path.
	storage := call(map[string]any{"action": "storage", "session_id": sessionID})
	if !strings.Contains(fmt.Sprint(storage["storage"]), "remote_ls") {
		t.Fatalf("remote storage = %v", storage)
	}

	// Cookie set/list/delete via CDP.
	set := call(map[string]any{"action": "cookie_set", "session_id": sessionID, "name": "remote_cookie", "value": "v1", "url": target.URL + "/"})
	if set["status"] != "set" {
		t.Fatalf("remote cookie_set = %v", set)
	}
	cookies := call(map[string]any{"action": "cookies", "session_id": sessionID})
	if !strings.Contains(fmt.Sprint(cookies["cookies"]), "remote_cookie") {
		t.Fatalf("remote cookies = %v", cookies)
	}
	del := call(map[string]any{"action": "cookie_delete", "session_id": sessionID, "name": "remote_cookie", "url": target.URL + "/"})
	if del["status"] != "deleted" {
		t.Fatalf("remote cookie_delete = %v", del)
	}

	// Tabs: new_tab / switch_tab / close_tab are serialized on the drone.
	newTab := call(map[string]any{"action": "new_tab", "session_id": sessionID, "url": target.URL + "/form"})
	if newTab["tab_id"] != "tab-2" || newTab["active_tab_id"] != "tab-2" {
		t.Fatalf("remote new_tab = %v", newTab)
	}
	waitTitle(sessionID, "Remote Browser OK")
	switched := call(map[string]any{"action": "switch_tab", "session_id": sessionID, "tab_id": "tab-1"})
	if switched["active_tab_id"] != "tab-1" {
		t.Fatalf("remote switch_tab = %v", switched)
	}
	closedTab := call(map[string]any{"action": "close_tab", "session_id": sessionID, "tab_id": "tab-2"})
	if closedTab["status"] != "closed" || closedTab["active_tab_id"] != "tab-1" {
		t.Fatalf("remote close_tab = %v", closedTab)
	}

	// Screenshot is returned as bounded PNG bytes and persisted as coordinator
	// task evidence/artifact.
	shot := call(map[string]any{"action": "screenshot", "session_id": sessionID, "full_page": true})
	if shot["remote"] != true || shot["node"] != "worker-a" || shot["sha256"] == "" ||
		shot["artifact_id"] == "" || shot["evidence_id"] == "" {
		t.Fatalf("remote screenshot = %v", shot)
	}
	art, err := store.GetArtifact(ctx, shot["artifact_id"].(string))
	if err != nil || art.ByteSize == 0 {
		t.Fatalf("remote screenshot artifact = %+v err=%v", art, err)
	}

	// Scope enforcement: navigating outside the task's synced include scope is
	// blocked by the drone's per-session egress gateway.
	call(map[string]any{"action": "navigate", "session_id": sessionID, "url": blockedURL})
	blocked := waitScopeDenied(t, tool, ctx, sessionID)
	if !strings.Contains(strings.ToLower(blocked), "scope") && !strings.Contains(strings.ToLower(blocked), "authorized") {
		t.Fatalf("out-of-scope remote navigation was not denied; snapshot text=%q", blocked)
	}
	// Recovery: navigation to an in-scope URL still works after a denial.
	call(map[string]any{"action": "navigate", "session_id": sessionID, "url": target.URL + "/form"})
	waitTitle(sessionID, "Remote Browser OK")

	// A different task cannot drive the session.
	if _, err := browserFleet.BrowserActionOnNode(ctx, "rt_worker", fleet.RemoteBrowserActionRequest{
		TaskID: "other-task", SessionID: sessionID, Action: "snapshot",
	}); err == nil || !strings.Contains(err.Error(), "different task") {
		t.Fatalf("cross-task BrowserActionOnNode = %v, want different task", err)
	}

	// list shows the remote session and no local session.
	listed := call(map[string]any{"action": "list"})
	if ids, _ := listed["sessions"].([]any); len(ids) != 0 {
		t.Fatalf("remote session leaked into local sessions: %v", listed)
	}
	if remotes, _ := listed["remote_sessions"].([]any); len(remotes) != 1 {
		t.Fatalf("remote_sessions = %v", listed["remote_sessions"])
	}

	closed := call(map[string]any{"action": "close", "session_id": sessionID})
	if closed["status"] != "closed" || closed["remote"] != true {
		t.Fatalf("remote close = %v", closed)
	}
	out := callFail(map[string]any{"action": "snapshot", "session_id": sessionID})
	if !strings.Contains(out, "no active browser session") && !strings.Contains(out, "not found") {
		t.Fatalf("snapshot after remote close error = %q", out)
	}

	// --- via relay path -----------------------------------------------------
	openedVia := call(map[string]any{"action": "open", "node": "rt_worker", "via": "rt_relay", "url": target.URL + "/form"})
	viaSession, _ := openedVia["session_id"].(string)
	if viaSession == "" || viaSession == sessionID || openedVia["remote"] != true || openedVia["via"] != "rt_relay" {
		t.Fatalf("remote via open result = %v", openedVia)
	}
	viaSnap := waitTitle(viaSession, "Remote Browser OK")
	if !strings.Contains(viaSnap["text"].(string), "Remote Hello") {
		t.Fatalf("remote via snapshot = %v", viaSnap)
	}
	// The relay node enforces the same scope policy: an out-of-scope URL via the
	// relay must also be denied.
	call(map[string]any{"action": "navigate", "session_id": viaSession, "url": blockedURL})
	viaBlocked := waitScopeDenied(t, tool, ctx, viaSession)
	if !strings.Contains(strings.ToLower(viaBlocked), "scope") && !strings.Contains(strings.ToLower(viaBlocked), "authorized") {
		t.Fatalf("out-of-scope via navigation was not denied; snapshot text=%q", viaBlocked)
	}
	// Via screenshot also comes back to the coordinator.
	viaShot := call(map[string]any{"action": "screenshot", "session_id": viaSession})
	if viaShot["remote"] != true || viaShot["via"] != "rt_relay" || viaShot["evidence_id"] == "" {
		t.Fatalf("remote via screenshot = %v", viaShot)
	}
	closedVia := call(map[string]any{"action": "close", "session_id": viaSession})
	if closedVia["status"] != "closed" {
		t.Fatalf("remote via close = %v", closedVia)
	}

	// A task created after the drones connected has not had its RoE broadcast
	// yet; BrowserOpenOnNode must push the current scope on demand before the
	// open command. No SyncTaskRoE call is made for this task.
	lateTask, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name: "late-browser-task", Goal: "on-demand RoE sync", Scope: []string{parsedTarget.Host},
	})
	if err != nil {
		t.Fatalf("CreateTask(late): %v", err)
	}
	if _, err := store.SaveActiveRoE(ctx, lateTask.ID, platform.RoE{
		Targets: platform.RoETargets{Include: []string{parsedTarget.Host}, AllowPrivateIPs: true},
	}, "operator", "operator"); err != nil {
		t.Fatalf("SaveActiveRoE(late): %v", err)
	}
	lateTool := tools.NewBrowserTool(mgr, platform.NewService(store), func() string { return lateTask.ID }, "sess-remote-browser-late")
	lateTool.SetFleet(srv.Fleet(), "", "")
	lateOpenRaw, _ := json.Marshal(map[string]any{"action": "open", "node": "worker-a", "url": "about:blank"})
	lateRes, err := lateTool.Call(ctx, lateOpenRaw, &types.ToolContext{ToolUseId: "tu_remote_browser_late"}, nil, nil, nil)
	if err != nil || lateRes == nil || lateRes.Error != nil {
		t.Fatalf("late-task remote open failed (on-demand RoE push): err=%v res=%+v", err, lateRes)
	}
	var lateOpened map[string]any
	if out, _ := lateRes.Output.(string); out == "" || json.Unmarshal([]byte(out), &lateOpened) != nil {
		t.Fatalf("decode late-task open output: %v", lateRes.Output)
	}
	lateSession, _ := lateOpened["session_id"].(string)
	if lateSession == "" || lateOpened["remote"] != true {
		t.Fatalf("late-task remote open = %v", lateOpened)
	}
	lateCloseRaw, _ := json.Marshal(map[string]any{"action": "close", "session_id": lateSession})
	lateCloseRes, err := lateTool.Call(ctx, lateCloseRaw, &types.ToolContext{ToolUseId: "tu_remote_browser_late_close"}, nil, nil, nil)
	if err != nil || lateCloseRes == nil || lateCloseRes.Error != nil {
		t.Fatalf("late-task remote close failed: err=%v res=%+v", err, lateCloseRes)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote E2E launched a local browser session: %+v", got)
	}
}

// waitScopeDenied polls snapshot until the page shows the egress scope denial
// body returned to Chrome by the drone's browser gateway.
func waitScopeDenied(t *testing.T, tool *tools.BrowserTool, ctx context.Context, sessionID string) string {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var lastText string
	for {
		raw, _ := json.Marshal(map[string]any{"action": "snapshot", "session_id": sessionID})
		res, err := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_browser_scope"}, nil, nil, nil)
		if err == nil && res != nil && res.Error == nil {
			if out, ok := res.Output.(string); ok {
				var decoded map[string]any
				if json.Unmarshal([]byte(out), &decoded) == nil {
					lastText, _ = decoded["text"].(string)
					lower := strings.ToLower(lastText)
					if strings.Contains(lower, "scope") || strings.Contains(lower, "authorized") {
						return lastText
					}
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for scope denial; last snapshot text=%q", lastText)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
