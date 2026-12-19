package tools

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
)

func TestBrowserAnnotationsActionReadOnlyAndNonTarget(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-annotations")

	// The action is advertised and classified read-only.
	schema := tool.InputSchema()
	enum, ok := schema.Properties["action"]["enum"].([]string)
	if !ok {
		t.Fatalf("action schema enum = %T", schema.Properties["action"]["enum"])
	}
	found := false
	for _, action := range enum {
		if action == "annotations" {
			found = true
		}
	}
	if !found {
		t.Fatalf("action enum missing annotations: %v", enum)
	}
	if !tool.IsReadOnly(json.RawMessage(`{"action":"annotations"}`)) {
		t.Fatal("IsReadOnly(annotations) = false, want true")
	}
	if tool.IsReadOnly(json.RawMessage(`{"action":"annotations","text":"x"}`)) != true {
		t.Fatal("IsReadOnly(annotations with extra fields) = false, want true")
	}

	// The RoE classifier treats reading operator annotations as non-target.
	cls := platform.ClassifyToolAction("browser", json.RawMessage(`{"action":"annotations","url":"https://evil.example/"}`))
	if cls.Technique != platform.TechniqueNonTarget || cls.NoiseLevel != "none" || len(cls.Targets) != 0 {
		t.Fatalf("annotations classification = %+v, want non_target/none with no targets", cls)
	}

	// Without a session the read action fails cleanly and launches nothing.
	out := callBrowserToolFail(t, tool, map[string]any{"action": "annotations"})
	if !strings.Contains(out, "no active browser session") {
		t.Fatalf("annotations without session error = %q", out)
	}
	out = callBrowserToolFail(t, tool, map[string]any{"action": "annotations", "session_id": "br_missing"})
	if !strings.Contains(out, "not found") {
		t.Fatalf("annotations with unknown session error = %q", out)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("validation-only annotations calls launched a browser session: %+v", got)
	}

	// A remote node hint without an active remote session fails explicitly
	// instead of inventing an empty note list or falling back to local.
	out = callBrowserToolFail(t, tool, map[string]any{"action": "annotations", "node": "worker-a"})
	if !strings.Contains(out, "no active remote browser session") {
		t.Fatalf("remote annotations without session error = %q", out)
	}

	// Remote sessions use the shared coordinator hub for annotations. Register
	// one directly (no drone needed) and verify the agent read returns its note.
	if _, err := mgr.RemoteRegister(browser.RemoteSessionMeta{
		SessionID: "br_remote_ann_1", TaskID: "task-1", Node: "worker-a", RuntimeID: "rt_worker",
		URL: "https://target.test/", Title: "Remote Title",
	}); err != nil {
		t.Fatalf("RemoteRegister: %v", err)
	}
	note, err := mgr.AddAnnotation("br_remote_ann_1", browser.AnnotationInput{Text: "check the login form", X: ptrFloat(0.5), Y: ptrFloat(0.25)})
	if err != nil {
		t.Fatalf("AddAnnotation remote: %v", err)
	}
	remote := callBrowserToolOK(t, tool, map[string]any{"action": "annotations", "session_id": "br_remote_ann_1"})
	if remote["unsupported"] != nil || remote["remote"] != true || remote["session_id"] != "br_remote_ann_1" {
		t.Fatalf("remote annotations result = %v", remote)
	}
	anns, _ := remote["annotations"].([]any)
	if len(anns) != 1 {
		t.Fatalf("remote annotations = %#v, want one note", remote["annotations"])
	}
	if first, _ := anns[0].(map[string]any); first["id"] != note.ID || first["text"] != "check the login form" {
		t.Fatalf("remote annotation = %#v", anns[0])
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote annotations call launched a local browser session: %+v", got)
	}
}

func ptrFloat(v float64) *float64 { return &v }

func TestBrowserAnnotationsActionLocalSessionAndTimelinePrivacy(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser annotations tool test")
	}

	const page = `<!doctype html><html><head><title>Annotations Tool OK</title></head><body>
<h1>Annotation target</h1>
<button id="btn" onclick="document.getElementById('status').textContent='clicked'" style="position:absolute;left:20px;top:20px;width:140px;height:40px">Click me</button>
<input id="name" style="position:absolute;left:20px;top:100px;width:220px;height:30px" />
<p id="status">waiting</p>
</body></html>`
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(page))
	}))
	defer pageSrv.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"), Timeout: 60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	tool := NewBrowserTool(mgr, nil, nil, "sess-browser-annotations")
	ctx := context.Background()

	opened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "url": pageSrv.URL + "/"})
	sessionID, _ := opened["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("open result = %v", opened)
	}

	// The open action is already on the timeline.
	events, err := mgr.Events(sessionID)
	if err != nil {
		t.Fatalf("manager Events: %v", err)
	}
	if len(events) != 1 || events[0].Type != browser.EventOpen || events[0].Actor != browser.EventActorAgent {
		t.Fatalf("events after open = %+v", events)
	}

	// Snapshot establishes the URL/title metadata that annotations snapshot.
	callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID})

	// An operator note is visible to the read-only tool action, including while
	// the operator holds the control lease (which blocks page-driving actions).
	noteX, noteY := 0.4, 0.6
	ann, err := mgr.AddAnnotation(sessionID, browser.AnnotationInput{Text: "operator note for the agent", X: &noteX, Y: &noteY})
	if err != nil {
		t.Fatalf("manager AddAnnotation: %v", err)
	}
	if _, err := mgr.TakeControl(sessionID, "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl: %v", err)
	}
	beforeEvents, _ := mgr.Events(sessionID)
	annsOut := callBrowserToolOK(t, tool, map[string]any{"action": "annotations", "session_id": sessionID})
	afterEvents, _ := mgr.Events(sessionID)
	if len(afterEvents) != len(beforeEvents) {
		t.Fatalf("read-only annotations action appended events: %d -> %d", len(beforeEvents), len(afterEvents))
	}
	if annsOut["session_id"] != sessionID || annsOut["count"] != float64(1) {
		t.Fatalf("annotations output = %v", annsOut)
	}
	rawAnns, _ := annsOut["annotations"].([]any)
	if len(rawAnns) != 1 {
		t.Fatalf("annotations list = %v, want one", annsOut["annotations"])
	}
	first, _ := rawAnns[0].(map[string]any)
	if first["id"] != ann.ID || first["text"] != "operator note for the agent" || first["author"] != "operator" {
		t.Fatalf("annotation in tool output = %v", first)
	}
	if first["x"] != 0.4 || first["y"] != 0.6 {
		t.Fatalf("annotation coords in tool output = %v / %v", first["x"], first["y"])
	}
	if first["url"] != pageSrv.URL+"/" || first["title"] != "Annotations Tool OK" {
		t.Fatalf("annotation snapshot in tool output = %v / %v", first["url"], first["title"])
	}

	// Page-driving actions remain blocked while the lease is active.
	snapRaw, _ := json.Marshal(map[string]any{"action": "snapshot", "session_id": sessionID})
	res, err := tool.Call(ctx, snapRaw, nil, nil, nil, nil)
	if err != nil || res == nil || res.Error == nil {
		t.Fatalf("snapshot during operator takeover unexpectedly succeeded: %+v err=%v", res, err)
	}
	if !mgr.ReleaseControl(sessionID) {
		t.Fatal("ReleaseControl reported no active lease")
	}

	// Exercise a spread of actions with secret material in typed text, evaluate
	// expressions and cookie values. Events must summarize without leaking any.
	const (
		typedSecret  = "hunter2-typed-secret"
		evalSecret   = "hunter2-eval-secret"
		cookieSecret = "hunter2-cookie-secret"
		cookieName   = "sid_tool_test"
	)
	callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sessionID})
	callBrowserToolOK(t, tool, map[string]any{"action": "type", "session_id": sessionID, "selector": "#name", "text": typedSecret})
	callBrowserToolOK(t, tool, map[string]any{"action": "click", "session_id": sessionID, "selector": "#btn"})
	callBrowserToolOK(t, tool, map[string]any{"action": "evaluate", "session_id": sessionID, "expression": `document.title + "` + evalSecret + `"`})
	callBrowserToolOK(t, tool, map[string]any{"action": "cookie_set", "session_id": sessionID, "name": cookieName, "value": cookieSecret, "url": pageSrv.URL + "/"})
	callBrowserToolOK(t, tool, map[string]any{"action": "cookies", "session_id": sessionID})
	shot := callBrowserToolOK(t, tool, map[string]any{"action": "screenshot", "session_id": sessionID})
	if shot["sha256"] == "" {
		t.Fatalf("screenshot output = %v, want a sha256", shot)
	}
	if path, _ := shot["screenshot_path"].(string); path != "" {
		defer os.Remove(path)
	}

	events, err = mgr.Events(sessionID)
	if err != nil {
		t.Fatalf("manager Events after actions: %v", err)
	}
	rawEvents, _ := json.Marshal(events)
	eventJSON := string(rawEvents)
	for _, secret := range []string{typedSecret, evalSecret, cookieSecret} {
		if strings.Contains(eventJSON, secret) {
			t.Fatalf("timeline leaked secret %q: %s", secret, eventJSON)
		}
	}
	// The cookie value is not in the timeline, but the cookie name is useful.
	if !strings.Contains(eventJSON, cookieName) {
		t.Fatalf("timeline missing cookie name %q: %s", cookieName, eventJSON)
	}

	byType := map[string][]browser.Event{}
	for _, ev := range events {
		byType[ev.Type] = append(byType[ev.Type], ev)
	}
	for _, want := range []string{
		browser.EventOpen, browser.EventAnnotation, browser.EventSnapshot, browser.EventTypeText,
		browser.EventClick, browser.EventEvaluate, browser.EventCookieSet, browser.EventCookies,
		browser.EventScreenshot,
	} {
		if len(byType[want]) == 0 {
			t.Errorf("timeline missing %q event type; types=%v", want, keysOfEvents(byType))
		}
	}
	// All events carry an id/time/actor and the active tab's metadata.
	for i, ev := range events {
		if ev.ID == "" || ev.Time.IsZero() || ev.Summary == "" || ev.Actor == "" {
			t.Errorf("event %d is incomplete: %+v", i, ev)
		}
		if ev.TabID != "tab-1" {
			t.Errorf("event %d tab_id = %q, want tab-1", i, ev.TabID)
		}
	}
	if got := byType[browser.EventTypeText][0].Summary; !strings.Contains(got, "chars") || strings.Contains(got, typedSecret) {
		t.Fatalf("type event summary = %q", got)
	}
	if got := byType[browser.EventEvaluate][0].Summary; !strings.Contains(got, "evaluated JavaScript") || strings.Contains(got, evalSecret) {
		t.Fatalf("evaluate event summary = %q", got)
	}
	if got := byType[browser.EventClick][0].Summary; !strings.Contains(got, "#btn") {
		t.Fatalf("click event summary = %q", got)
	}
	if got := byType[browser.EventScreenshot][0]; got.SHA256 != shot["sha256"] || !strings.Contains(got.Summary, "viewport") {
		t.Fatalf("screenshot event = %+v, want sha256 %v", got, shot["sha256"])
	}
	// Read-only annotations action did not add an event: open + snapshot +
	// annotation + snapshot + type + click + evaluate + cookie_set + cookies +
	// screenshot.
	// (Control lease events are recorded by the daemon handlers, not by the raw
	// Manager.TakeControl/ReleaseControl calls used here.)
	if got := len(events); got != 10 {
		t.Fatalf("event count = %d, want 10: %s", got, eventJSON)
	}

	// The note is listed again once control is back with the agent.
	annsOut = callBrowserToolOK(t, tool, map[string]any{"action": "annotations"})
	if annsOut["session_id"] != sessionID || annsOut["count"] != float64(1) {
		t.Fatalf("active-session annotations output = %v", annsOut)
	}

	// Deleting the note removes it from the tool-visible list.
	if err := mgr.DeleteAnnotation(sessionID, ann.ID); err != nil {
		t.Fatalf("manager DeleteAnnotation: %v", err)
	}
	annsOut = callBrowserToolOK(t, tool, map[string]any{"action": "annotations", "session_id": sessionID})
	if annsOut["count"] != float64(0) {
		t.Fatalf("annotations after delete = %v", annsOut)
	}
}

func keysOfEvents(m map[string][]browser.Event) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
