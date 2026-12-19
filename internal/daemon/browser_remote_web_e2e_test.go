package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// remoteBrowserWebPage is the test page for the real-drone remote Web workspace
// E2E: a clickable button, a text input with an Enter handler, a tall body for
// scrolling and a status readout.
const remoteBrowserWebPage = `<!doctype html><html><head><title>Remote Web Workspace OK</title></head><body>
<h1>Remote Workspace</h1>
<button id="btn" onclick="document.getElementById('status').textContent='clicked'" style="position:absolute;left:20px;top:20px;width:160px;height:40px">Click me</button>
<input id="name" style="position:absolute;left:20px;top:100px;width:220px;height:30px" />
<p id="status">waiting</p>
<p id="out">none</p>
<div style="height:2000px"></div>
<script>
document.getElementById('name').addEventListener('keydown', function(e){ if(e.key==='Enter'){ document.getElementById('out').textContent += '|enter:'+this.value; } });
</script>
</body></html>`

// remoteBrowserWebE2E bundles the real Chrome + real in-process drone + daemon
// setup shared by the remote Web workspace E2E tests.
type remoteBrowserWebE2E struct {
	ctx        context.Context
	t          *testing.T
	srv        *Server
	store      *platform.Store
	client     *http.Client
	token      string
	base       string
	mgr        *browser.Manager
	tool       *tools.BrowserTool
	task       platform.Task
	pageSrv    *httptest.Server
	targetHost string
}

func newRemoteBrowserWebE2E(t *testing.T) *remoteBrowserWebE2E {
	t.Helper()
	if browser.FindChromeExecutable() == "" {
		t.Skip("Chrome/Chromium not installed; skipping remote browser Web E2E")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	t.Cleanup(cancel)

	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/second":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><html><head><title>Remote Second Page</title></head><body><h1>Second</h1></body></html>`)
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, remoteBrowserWebPage)
		}
	}))
	t.Cleanup(pageSrv.Close)
	parsed, err := url.Parse(pageSrv.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}

	// The coordinator-side local manager has no usable Chrome: every browser
	// operation in this test must go through the Fleet node.
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-local-chrome")})
	srv, store, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	task := createTaskWithRoE(t, store, []string{parsed.Host})
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)
	wireDroneNode(t, srv, "rt_worker", "worker-a", "worker")
	waitOnline(t, srv, "rt_worker")
	srv.fleetMgr.SyncTaskRoE(ctx, task.ID)

	tool := tools.NewBrowserTool(mgr, platform.NewService(store), func() string { return task.ID }, "sess-remote-web")
	tool.SetFleet(srv.Fleet(), "", "")
	return &remoteBrowserWebE2E{
		ctx: ctx, t: t, srv: srv, store: store, client: client, token: tok,
		base: srv.URL(), mgr: mgr, tool: tool, task: task, pageSrv: pageSrv, targetHost: parsed.Host,
	}
}

func (e *remoteBrowserWebE2E) auth() map[string]string { return browserBearer(e.token) }
func (e *remoteBrowserWebE2E) jsonAuth() map[string]string {
	return browserJSONAuth(e.token)
}
func (e *remoteBrowserWebE2E) url(id, rest string) string {
	return e.base + "/api/v1/browser/sessions/" + id + rest
}

func (e *remoteBrowserWebE2E) toolCall(args map[string]any) map[string]any {
	e.t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		e.t.Fatalf("marshal args: %v", err)
	}
	res, err := e.tool.Call(e.ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_web"}, nil, nil, nil)
	if err != nil {
		e.t.Fatalf("remote browser %v transport error: %v", args["action"], err)
	}
	if res == nil || res.Error != nil {
		e.t.Fatalf("remote browser %v error: %v; output=%v", args["action"], res, res.Output)
	}
	out, _ := res.Output.(string)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		e.t.Fatalf("decode remote browser %v output %q: %v", args["action"], out, err)
	}
	return decoded
}

func (e *remoteBrowserWebE2E) toolCallCwd(args map[string]any, cwd string) map[string]any {
	e.t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		e.t.Fatalf("marshal args: %v", err)
	}
	res, err := e.tool.Call(e.ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_web_cwd", Options: types.ToolOptions{Cwd: cwd}}, nil, nil, nil)
	if err != nil {
		e.t.Fatalf("remote browser %v transport error: %v", args["action"], err)
	}
	if res == nil || res.Error != nil {
		e.t.Fatalf("remote browser %v error: %v; output=%v", args["action"], res, res.Output)
	}
	out, _ := res.Output.(string)
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		e.t.Fatalf("decode remote browser %v output %q: %v", args["action"], out, err)
	}
	return decoded
}

func writeTempFile(dir, name, content string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
}

func (e *remoteBrowserWebE2E) toolFail(args map[string]any) string {
	e.t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		e.t.Fatalf("marshal args: %v", err)
	}
	res, err := e.tool.Call(e.ctx, raw, &types.ToolContext{ToolUseId: "tu_remote_web_fail"}, nil, nil, nil)
	if err != nil {
		e.t.Fatalf("remote browser %v transport error: %v", args["action"], err)
	}
	if res == nil || res.Error == nil {
		e.t.Fatalf("remote browser %v unexpectedly succeeded: %+v", args["action"], res)
	}
	out, _ := res.Output.(string)
	return out
}

func (e *remoteBrowserWebE2E) eval(sessionID, expr string) any {
	e.t.Helper()
	out := e.toolCall(map[string]any{"action": "evaluate", "session_id": sessionID, "expression": expr})
	return out["result"]
}

func (e *remoteBrowserWebE2E) waitTitle(sessionID, want string) map[string]any {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last map[string]any
	for {
		last = e.toolCall(map[string]any{"action": "snapshot", "session_id": sessionID})
		if last["title"] == want {
			return last
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for remote title %q; last snapshot=%v", want, last)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (e *remoteBrowserWebE2E) waitEval(sessionID, expr, want string) {
	e.t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	var last string
	for {
		last = fmt.Sprint(e.eval(sessionID, expr))
		if last == want {
			return
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("timed out waiting for %s = %q; last=%q", expr, want, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (e *remoteBrowserWebE2E) eventsEnvelope(sessionID string) browserEventsEnvelope {
	e.t.Helper()
	resp, body := doJSON(e.t, e.client, http.MethodGet, e.url(sessionID, "/events"), "", e.auth())
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("GET events = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		e.t.Fatalf("events Cache-Control = %q, want no-store", cc)
	}
	return decodeBrowserEvents(e.t, body)
}

func (e *remoteBrowserWebE2E) annotationsEnvelope(sessionID string) browserAnnotationsEnvelope {
	e.t.Helper()
	resp, body := doJSON(e.t, e.client, http.MethodGet, e.url(sessionID, "/annotations"), "", e.auth())
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("GET annotations = %d (%s), want 200", resp.StatusCode, body)
	}
	return decodeBrowserAnnotations(e.t, body)
}

// TestRemoteBrowserWebWorkspaceE2E drives the full operator Web workspace for a
// session running on a real in-process drone with real Chrome: list, frame,
// operator lease/takeover/expiry, normalized input, annotations, timeline,
// privacy, screenshot artifact serving and close.
func TestRemoteBrowserWebWorkspaceE2E(t *testing.T) {
	e := newRemoteBrowserWebE2E(t)
	ctx := e.ctx

	opened := e.toolCall(map[string]any{"action": "open", "node": "worker-a", "url": e.pageSrv.URL + "/"})
	sid, _ := opened["session_id"].(string)
	if sid == "" || opened["remote"] != true || opened["node"] != "worker-a" || opened["runtime_id"] != "rt_worker" {
		t.Fatalf("remote open = %v", opened)
	}
	snap := e.waitTitle(sid, "Remote Web Workspace OK")
	if !strings.Contains(fmt.Sprint(snap["elements"]), "#btn") {
		t.Fatalf("remote snapshot missing element hints: %v", snap["elements"])
	}

	// ---- list shows the remote session with additive metadata ----------------
	resp, body := doJSON(t, e.client, http.MethodGet, e.base+"/api/v1/browser/sessions", "", e.auth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET list = %d (%s), want 200", resp.StatusCode, body)
	}
	views := decodeBrowserSessions(t, body)
	if len(views) != 1 {
		t.Fatalf("list = %+v, want exactly the one remote session", views)
	}
	v := views[0]
	if v.ID != sid || !v.Remote || v.Node != "worker-a" || v.TaskID != e.task.ID || v.RuntimeID != "rt_worker" {
		t.Fatalf("remote list view = %+v", v)
	}
	if v.Title != "Remote Web Workspace OK" || v.URL == "" {
		t.Fatalf("remote list metadata = %+v (title/url not mirrored from snapshot)", v)
	}
	if got := e.mgr.List(); len(got) != 0 {
		t.Fatalf("remote session leaked into local sessions: %+v", got)
	}

	// ---- remote frame: authenticated, PNG, no-store, creates no artifact -----
	beforeEvents := len(e.eventsEnvelope(sid).Events)
	resp, body = doJSON(t, e.client, http.MethodGet, e.url(sid, "/frame"), "", e.auth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET remote frame = %d (%s), want 200", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("remote frame content-type = %q, want image/png", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("remote frame Cache-Control = %q, want no-store", cc)
	}
	if xcto := resp.Header.Get("X-Content-Type-Options"); xcto != "nosniff" {
		t.Fatalf("remote frame X-Content-Type-Options = %q, want nosniff", xcto)
	}
	if len(body) == 0 || !strings.HasPrefix(body, "\x89PNG\r\n\x1a\n") {
		t.Fatalf("remote frame is not a PNG (%d bytes)", len(body))
	}
	// Frame capture does not add a screenshot timeline event or artifact.
	if after := len(e.eventsEnvelope(sid).Events); after != beforeEvents {
		t.Fatalf("remote frame changed timeline: %d -> %d events", beforeEvents, after)
	}

	// Measure target positions via the agent while the session is un-leased;
	// later operator input reuses these normalized coordinates (agent evaluate
	// is blocked once the operator lease is taken).
	measure := func(selector string) (float64, float64) {
		t.Helper()
		expr := fmt.Sprintf(`(() => { const el = document.querySelector(%q); if (!el) return {x:0,y:0}; const r = el.getBoundingClientRect(); return {x:(r.left+r.width/2)/window.innerWidth, y:(r.top+r.height/2)/window.innerHeight}; })()`, selector)
		out := e.toolCall(map[string]any{"action": "evaluate", "session_id": sid, "expression": expr})
		m, _ := out["result"].(map[string]any)
		xf, _ := m["x"].(float64)
		yf, _ := m["y"].(float64)
		return xf, yf
	}
	bx, by := measure("#btn")
	nx, ny := measure("#name")
	if bx <= 0 || by <= 0 || nx <= 0 || ny <= 0 {
		t.Fatalf("target coordinates = button(%v,%v) input(%v,%v)", bx, by, nx, ny)
	}

	// ---- take operator control; agent page actions are blocked, notes allowed
	resp, body = doJSON(t, e.client, http.MethodPost, e.url(sid, "/control"), `{"action":"take","ttl_seconds":60}`, e.jsonAuth())
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"control":"operator"`) {
		t.Fatalf("remote take control = %d (%s), want 200 operator", resp.StatusCode, body)
	}
	if out := e.toolFail(map[string]any{"action": "snapshot", "session_id": sid}); !strings.Contains(out, "operator takeover") {
		t.Fatalf("agent snapshot while operator-controlled = %q", out)
	}
	if out := e.toolFail(map[string]any{"action": "click", "session_id": sid, "selector": "#btn"}); !strings.Contains(out, "operator takeover") {
		t.Fatalf("agent click while operator-controlled = %q", out)
	}
	if out := e.toolFail(map[string]any{"action": "screenshot", "session_id": sid}); !strings.Contains(out, "operator takeover") {
		t.Fatalf("agent screenshot while operator-controlled = %q", out)
	}
	if out := e.toolFail(map[string]any{"action": "close", "session_id": sid}); !strings.Contains(out, "operator takeover") {
		t.Fatalf("agent close while operator-controlled = %q", out)
	}
	// Reading operator annotations is explicitly allowed while the lease is held.
	anns := e.toolCall(map[string]any{"action": "annotations", "session_id": sid})
	if anns["remote"] != true || anns["count"] != float64(0) {
		t.Fatalf("agent annotations while operator-controlled = %v", anns)
	}

	// ---- annotations lifecycle via Web + agent read --------------------------
	annPath := e.url(sid, "/annotations")
	resp, body = doJSON(t, e.client, http.MethodPost, annPath, `{"text":"operator note: check the login form","x":0.25,"y":0.5}`, e.jsonAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST annotation = %d (%s), want 201", resp.StatusCode, body)
	}
	var created browserAnnotationEnvelope
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.Annotation.ID == "" {
		t.Fatalf("decode created annotation %q: %v", body, err)
	}
	noteID := created.Annotation.ID
	if created.Annotation.X == nil || *created.Annotation.X != 0.25 || created.Annotation.Author != "operator" ||
		created.Annotation.URL == "" || created.Annotation.Title != "Remote Web Workspace OK" {
		t.Fatalf("created remote annotation = %+v", created.Annotation)
	}
	// Second unanchored note, then list via both Web and the agent tool.
	resp, body = doJSON(t, e.client, http.MethodPost, annPath, `{"text":"second note"}`, e.jsonAuth())
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST second annotation = %d (%s), want 201", resp.StatusCode, body)
	}
	env := e.annotationsEnvelope(sid)
	if env.Count != 2 || len(env.Annotations) != 2 || env.Limit != browser.MaxAnnotationsPerSession {
		t.Fatalf("remote annotations = %+v", env)
	}
	agentAnns := e.toolCall(map[string]any{"action": "annotations", "session_id": sid})
	if agentAnns["remote"] != true || agentAnns["count"] != float64(2) {
		t.Fatalf("agent remote annotations = %v", agentAnns)
	}
	// Validation errors and cross-session/scoped ids stay bounded 400/404s.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"text":"   "}`, http.StatusBadRequest},
		{`{"text":"x","x":0.5}`, http.StatusBadRequest},
		{`not-json`, http.StatusBadRequest},
	} {
		resp, body = doJSON(t, e.client, http.MethodPost, annPath, tc.body, e.jsonAuth())
		if resp.StatusCode != tc.want {
			t.Fatalf("POST invalid annotation %q = %d (%s), want %d", tc.body, resp.StatusCode, body, tc.want)
		}
	}
	resp, body = doJSON(t, e.client, http.MethodDelete, annPath+"/ann_missing", "", e.auth())
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("DELETE missing annotation = %d (%s), want 404", resp.StatusCode, body)
	}

	// ---- operator input: normalized click, text, key, scroll ------------------
	postInput := func(in map[string]any) int {
		t.Helper()
		raw, _ := json.Marshal(in)
		resp, body := doJSON(t, e.client, http.MethodPost, e.url(sid, "/input"), string(raw), e.jsonAuth())
		if resp.StatusCode != http.StatusOK {
			t.Logf("input %v -> %d (%s)", in, resp.StatusCode, body)
		}
		return resp.StatusCode
	}
	if st := postInput(map[string]any{"type": "click", "x": bx, "y": by}); st != http.StatusOK {
		t.Fatalf("operator click = %d, want 200", st)
	}
	if st := postInput(map[string]any{"type": "click", "x": nx, "y": ny}); st != http.StatusOK {
		t.Fatalf("operator click input = %d, want 200", st)
	}
	if st := postInput(map[string]any{"type": "text", "text": "operator-name"}); st != http.StatusOK {
		t.Fatalf("operator text = %d, want 200", st)
	}
	if st := postInput(map[string]any{"type": "key", "key": "Enter"}); st != http.StatusOK {
		t.Fatalf("operator key = %d, want 200", st)
	}
	if st := postInput(map[string]any{"type": "scroll", "delta_y": 300}); st != http.StatusOK {
		t.Fatalf("operator scroll = %d, want 200", st)
	}
	// Invalid inputs are rejected without touching the page.
	if st := postInput(map[string]any{"type": "click", "x": 2, "y": 0.5}); st != http.StatusBadRequest {
		t.Fatalf("invalid normalized click = %d, want 400", st)
	}
	if st := postInput(map[string]any{"type": "key", "key": "NotAKey"}); st != http.StatusBadRequest {
		t.Fatalf("unsupported operator key = %d, want 400", st)
	}
	if st := postInput(map[string]any{"type": "text", "text": ""}); st != http.StatusBadRequest {
		t.Fatalf("empty operator text = %d, want 400", st)
	}
	if st := postInput(map[string]any{"type": "bogus"}); st != http.StatusBadRequest {
		t.Fatalf("bogus operator input type = %d, want 400", st)
	}
	// Operator events were recorded while the lease was held; typed text is not.
	opEvents := e.eventsEnvelope(sid)
	rawOpEvents, _ := json.Marshal(opEvents)
	if strings.Contains(string(rawOpEvents), "operator-name") {
		t.Fatalf("operator timeline leaked typed text: %s", rawOpEvents)
	}
	for _, typ := range []string{browser.EventClick, browser.EventTypeText, browser.EventKeyPress, browser.EventScroll} {
		found := false
		for _, ev := range opEvents.Events {
			if ev.Type == typ && ev.Actor == browser.EventActorOperator {
				found = true
			}
		}
		if !found {
			t.Errorf("operator timeline missing %s event: %+v", typ, opEvents.Events)
		}
	}

	// Release control; the agent can verify the page state the operator produced.
	resp, body = doJSON(t, e.client, http.MethodPost, e.url(sid, "/control"), `{"action":"release"}`, e.jsonAuth())
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"control":"agent"`) {
		t.Fatalf("release operator control = %d (%s), want 200 agent", resp.StatusCode, body)
	}
	e.waitEval(sid, `document.getElementById('status').textContent`, "clicked")
	e.waitEval(sid, `document.getElementById('out').textContent`, "none|enter:operator-name")
	var scrollY string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		scrollY = fmt.Sprint(e.eval(sid, `window.scrollY`))
		if scrollY != "0" {
			break
		}
	}
	if scrollY == "" || scrollY == "0" {
		t.Fatalf("operator scroll did not move the page: scrollY=%v", e.eval(sid, `window.scrollY`))
	}

	// ---- lease expiry: an agent attempt does not refresh the lease ------------
	resp, body = doJSON(t, e.client, http.MethodPost, e.url(sid, "/control"), `{"action":"take","ttl_seconds":1}`, e.jsonAuth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("short take control = %d (%s), want 200", resp.StatusCode, body)
	}
	time.Sleep(400 * time.Millisecond)
	if out := e.toolFail(map[string]any{"action": "snapshot", "session_id": sid}); !strings.Contains(out, "operator takeover") {
		t.Fatalf("agent action during lease = %q", out)
	}
	// Sleep past the original 1s expiry (an agent attempt must not have extended
	// it). Operator input is refused once the lease expired.
	time.Sleep(900 * time.Millisecond)
	if st := postInput(map[string]any{"type": "text", "text": "late"}); st != http.StatusConflict {
		t.Fatalf("operator input after lease expiry = %d, want 409", st)
	}
	afterExpiry := e.toolCall(map[string]any{"action": "snapshot", "session_id": sid})
	if afterExpiry["title"] != "Remote Web Workspace OK" {
		t.Fatalf("agent snapshot after lease expiry = %v", afterExpiry)
	}

	// ---- agent actions after expiry: privacy + timeline types ------------------
	const (
		typedSecret   = "TYPE-SECRET-161803"
		cookieSecret  = "COOKIE-SECRET-314159"
		evalSecret    = "EVAL-SECRET-271828"
		uploadSecret  = "UPLOAD-SECRET-141421"
		uploadedFname = "remote-secret.txt"
	)
	e.toolCall(map[string]any{"action": "type", "session_id": sid, "selector": "#name", "text": typedSecret})
	e.toolCall(map[string]any{"action": "press", "session_id": sid, "key": "Backspace"})
	evOut := e.toolCall(map[string]any{"action": "evaluate", "session_id": sid, "expression": `window.__x = "` + evalSecret + `"; "` + evalSecret + `"`})
	if evOut["result"] != evalSecret {
		t.Fatalf("evaluate result = %v", evOut["result"])
	}
	e.toolCall(map[string]any{"action": "cookie_set", "session_id": sid, "name": "remote_secret_cookie", "value": cookieSecret, "url": e.pageSrv.URL + "/"})
	e.toolCall(map[string]any{"action": "console", "session_id": sid})
	e.toolCall(map[string]any{"action": "har", "session_id": sid})

	// Upload a file with a secret payload, then verify the page sees name/size
	// only and the timeline never contains the contents.
	work := t.TempDir()
	if err := writeTempFile(work, uploadedFname, uploadSecret); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	// Page has no file input: add one dynamically, then upload it via the tool.
	e.toolCall(map[string]any{"action": "evaluate", "session_id": sid, "expression": `(() => { const i = document.createElement('input'); i.type='file'; i.id='remote-file'; i.style.position='absolute'; i.style.left='20px'; i.style.top='300px'; i.style.width='200px'; i.style.height='30px'; document.body.appendChild(i); return true; })()`})
	up := e.toolCallCwd(map[string]any{"action": "upload", "session_id": sid, "selector": "#remote-file", "paths": []string{uploadedFname}}, work)
	if up["status"] != "uploaded" || up["file_count"] != float64(1) || up["total_bytes"] != float64(len(uploadSecret)) {
		t.Fatalf("remote upload = %v", up)
	}
	if raw, _ := json.Marshal(up); strings.Contains(string(raw), uploadSecret) {
		t.Fatalf("remote upload result leaked contents: %s", raw)
	}
	e.waitEval(sid, `(() => { const f = document.getElementById('remote-file').files[0]; return f ? f.name+':'+f.size : 'none'; })()`, fmt.Sprintf("%s:%d", uploadedFname, len(uploadSecret)))

	// Screenshot: artifact persisted on the coordinator and served for the event.
	shot := e.toolCall(map[string]any{"action": "screenshot", "session_id": sid})
	shotArtifact, _ := shot["artifact_id"].(string)
	shotEvidence, _ := shot["evidence_id"].(string)
	shotSHA, _ := shot["sha256"].(string)
	if shotArtifact == "" || shotEvidence == "" || shotSHA == "" || shot["remote"] != true {
		t.Fatalf("remote screenshot = %v", shot)
	}
	art, err := e.store.GetArtifact(ctx, shotArtifact)
	if err != nil || art.Kind != "browser_screenshot" || art.ByteSize == 0 {
		t.Fatalf("remote screenshot artifact = %+v err=%v", art, err)
	}

	// ---- timeline: complete, actor-tagged, privacy-safe, no content leaks ------
	evEnv := e.eventsEnvelope(sid)
	events := evEnv.Events
	wantTypes := map[string]bool{
		browser.EventOpen: false, browser.EventSnapshot: false,
		browser.EventClick: false, browser.EventTypeText: false, browser.EventKeyPress: false,
		browser.EventScroll: false, browser.EventControl: false, browser.EventAnnotation: false,
		browser.EventEvaluate: false, browser.EventCookieSet: false,
		browser.EventUpload: false, browser.EventScreenshot: false,
	}
	var shotEvent *browser.Event
	for i := range events {
		ev := &events[i]
		if _, ok := wantTypes[ev.Type]; ok {
			wantTypes[ev.Type] = true
		}
		if ev.Type == browser.EventScreenshot {
			shotEvent = ev
		}
	}
	for typ, seen := range wantTypes {
		if !seen {
			t.Errorf("remote timeline missing event type %q", typ)
		}
	}
	rawEvents, _ := json.Marshal(evEnv)
	for _, secret := range []string{typedSecret, cookieSecret, evalSecret, uploadSecret} {
		if strings.Contains(string(rawEvents), secret) {
			t.Errorf("remote timeline leaked secret %q: %s", secret, rawEvents)
		}
	}
	// The annotation operator note itself is operator input and does appear.
	if !strings.Contains(string(rawEvents), "operator note: check the login form") {
		t.Errorf("remote timeline missing operator annotation note")
	}
	if shotEvent == nil || shotEvent.ArtifactID != shotArtifact || shotEvent.SHA256 != shotSHA || shotEvent.EvidenceID != shotEvidence {
		t.Fatalf("remote screenshot event = %+v, want artifact %s evidence %s", shotEvent, shotArtifact, shotEvidence)
	}
	// Event timestamps/ids and summary bounds are intact.
	for _, ev := range events {
		if ev.ID == "" || ev.Time.IsZero() || ev.Summary == "" || len(ev.Summary) > browser.MaxEventSummaryLen+3 {
			t.Fatalf("malformed remote event: %+v", ev)
		}
	}

	// GET .../events/{eventId}/screenshot serves the persisted artifact with the
	// same PNG/no-store headers (never captures a new image).
	resp, pngBody := doJSON(t, e.client, http.MethodGet, e.url(sid, "/events/"+shotEvent.ID+"/screenshot"), "", e.auth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET screenshot event = %d (%s), want 200", resp.StatusCode, pngBody)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("event screenshot content-type = %q, want image/png", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("event screenshot Cache-Control = %q, want no-store", cc)
	}
	sum := sha256.Sum256([]byte(pngBody))
	if hex.EncodeToString(sum[:]) != shotSHA {
		t.Fatalf("served screenshot sha256 = %s, want %s", hex.EncodeToString(sum[:]), shotSHA)
	}

	// ---- annotation delete updates timeline; navigation mirrors metadata ----
	resp, body = doJSON(t, e.client, http.MethodDelete, annPath+"/"+noteID, "", e.auth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE annotation = %d (%s), want 200", resp.StatusCode, body)
	}
	if env := e.annotationsEnvelope(sid); env.Count != 1 {
		t.Fatalf("annotations after delete = %+v", env)
	}
	e.toolCall(map[string]any{"action": "navigate", "session_id": sid, "url": e.pageSrv.URL + "/second"})
	e.waitTitle(sid, "Remote Second Page")
	_, body = doJSON(t, e.client, http.MethodGet, e.base+"/api/v1/browser/sessions", "", e.auth())
	views = decodeBrowserSessions(t, body)
	if len(views) != 1 || views[0].Title != "Remote Second Page" {
		t.Fatalf("list after navigate = %+v", views)
	}
	finalEvents := e.eventsEnvelope(sid).Events
	sawDelete, sawNavigate := false, false
	for _, ev := range finalEvents {
		if ev.Type == browser.EventAnnotationDelete {
			sawDelete = true
		}
		if ev.Type == browser.EventNavigate {
			sawNavigate = true
		}
	}
	if !sawDelete || !sawNavigate {
		t.Fatalf("timeline missing annotation_delete/navigate: delete=%v navigate=%v (%+v)", sawDelete, sawNavigate, finalEvents)
	}

	// ---- cross-task ownership remains enforced by the drone -------------------
	browserFleet, ok := e.srv.Fleet().(fleet.BrowserExecutor)
	if !ok {
		t.Fatal("server Fleet does not implement BrowserExecutor")
	}
	if _, err := browserFleet.BrowserActionOnNode(ctx, "rt_worker", fleet.RemoteBrowserActionRequest{
		TaskID: "other-task", SessionID: sid, Action: "snapshot",
	}); err == nil || !strings.Contains(err.Error(), "different task") {
		t.Fatalf("cross-task remote action = %v, want different task", err)
	}

	// ---- close removes the remote session from the Web workspace -------------
	closed := e.toolCall(map[string]any{"action": "close", "session_id": sid})
	if closed["status"] != "closed" || closed["remote"] != true {
		t.Fatalf("remote close = %v", closed)
	}
	resp, body = doJSON(t, e.client, http.MethodGet, e.base+"/api/v1/browser/sessions", "", e.auth())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list after close = %d (%s)", resp.StatusCode, body)
	}
	if got := decodeBrowserSessions(t, body); len(got) != 0 {
		t.Fatalf("list after close = %+v, want empty", got)
	}
	for _, path := range []string{e.url(sid, "/frame"), e.url(sid, "/annotations"), e.url(sid, "/events")} {
		resp, body = doJSON(t, e.client, http.MethodGet, path, "", e.auth())
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s after close = %d (%s), want 404", path, resp.StatusCode, body)
		}
	}
	if got := e.mgr.List(); len(got) != 0 {
		t.Fatalf("remote Web E2E launched a local browser: %+v", got)
	}
}
