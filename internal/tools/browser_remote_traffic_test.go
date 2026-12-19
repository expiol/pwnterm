package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// trafficStubFleet is a BrowserExecutor stub that returns configurable traffic
// batches from open/action/close replies so the coordinator persistence path
// can be verified without Chrome.
type trafficStubFleet struct {
	fleet.FleetExecutor

	mu            sync.Mutex
	nextOpen      int
	openTraffic   []platform.Traffic
	openDropped   int
	actionTraffic []platform.Traffic
	actionDropped int
	closeTraffic  []platform.Traffic
	closeDropped  int
	screenshotPNG []byte
}

func (s *trafficStubFleet) openResult(sid, via string) fleet.RemoteBrowserResult {
	return fleet.RemoteBrowserResult{
		RuntimeID: "rt_worker", ViaRuntimeID: via, SessionID: sid,
		Payload:        json.RawMessage(fmt.Sprintf(`{"session_id":%q,"status":"opened","url":"http://target.test/","tab_id":"tab-1"}`, sid)),
		Traffic:        append([]platform.Traffic(nil), s.openTraffic...),
		TrafficDropped: s.openDropped,
	}
}

func (s *trafficStubFleet) BrowserOpenOnNode(_ context.Context, nodeRef, viaRef string, req fleet.RemoteBrowserOpenRequest) (fleet.RemoteBrowserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextOpen++
	sid := fmt.Sprintf("br_traffic_%d", s.nextOpen)
	return s.openResult(sid, req.ViaRuntimeID), nil
}

func (s *trafficStubFleet) BrowserActionOnNode(_ context.Context, nodeRef string, req fleet.RemoteBrowserActionRequest) (fleet.RemoteBrowserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var payload map[string]any
	switch req.Action {
	case "snapshot":
		payload = map[string]any{
			"session_id": req.SessionID, "tab_id": "tab-1", "url": "http://target.test/", "title": "Remote Traffic Title",
			"text": "Remote Traffic Body", "ax_text": "- heading \"Remote Traffic Body\"", "ax_nodes": 1,
		}
	case "screenshot":
		payload = map[string]any{
			"session_id": req.SessionID, "tab_id": "tab-1", "url": "http://target.test/", "title": "Remote Traffic Title",
			"bytes": len(s.screenshotPNG), "full_page": req.FullPage, "screenshot": s.screenshotPNG,
		}
	default:
		payload = map[string]any{"session_id": req.SessionID, "status": req.Action + "ed"}
	}
	raw, _ := json.Marshal(payload)
	return fleet.RemoteBrowserResult{
		RuntimeID: "rt_worker", SessionID: req.SessionID, Payload: raw,
		Traffic: append([]platform.Traffic(nil), s.actionTraffic...), TrafficDropped: s.actionDropped,
	}, nil
}

func (s *trafficStubFleet) BrowserCloseOnNode(_ context.Context, nodeRef string, req fleet.RemoteBrowserCloseRequest) (fleet.RemoteBrowserResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	payload, _ := json.Marshal(map[string]any{"session_id": req.SessionID, "status": "closed"})
	return fleet.RemoteBrowserResult{
		RuntimeID: "rt_worker", SessionID: req.SessionID, Payload: payload,
		Traffic: append([]platform.Traffic(nil), s.closeTraffic...), TrafficDropped: s.closeDropped,
	}, nil
}

func trafficByPath(t *testing.T, store *platform.Store, taskID string) map[string]platform.Traffic {
	t.Helper()
	list, err := store.ListTraffic(context.Background(), platform.TrafficFilter{TaskID: taskID, Limit: 500})
	if err != nil {
		t.Fatalf("ListTraffic: %v", err)
	}
	out := make(map[string]platform.Traffic, len(list))
	for _, tr := range list {
		if _, dup := out[tr.Path]; dup {
			t.Fatalf("traffic path %q stored more than once: %+v", tr.Path, list)
		}
		out[tr.Path] = tr
	}
	return out
}

// TestBrowserToolPersistsRemoteBrowserTraffic verifies that the coordinator
// BrowserTool writes traffic batches returned by remote open/action/screenshot/
// close replies into the platform TrafficStore exactly once, pinned to the
// coordinator-resolved task and runtime/via identity (wire-supplied identity
// fields and IDs are never trusted), with query/header redaction applied by
// AddTraffic, and with only counts surfaced in tool payloads/timeline.
func TestBrowserToolPersistsRemoteBrowserTraffic(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	const otherTask = "task-other"
	createdAt := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
	createdTask, err := store.CreateTask(ctx, platform.CreateTaskInput{Name: "traffic-tool-task", Goal: "remote browser traffic persistence", Scope: []string{"target.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	taskID := createdTask.ID

	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-local-chrome")})
	stub := &trafficStubFleet{}
	// Deliberately hostile wire values: a different task, spoofed identity, a
	// pre-set ID, and the gateway's own source string must all be replaced.
	stub.openTraffic = []platform.Traffic{{
		ID: "trf_injected", TaskID: otherTask, RuntimeID: "rt_spoofed", ViaRuntimeID: "via_spoofed",
		Source: "egress_proxy", Method: "GET", URL: "http://target.test/", Host: "target.test", Path: "/",
		StatusCode: 200, RequestHeaders: "X-Probe: probe-ok\n", ResponseBody: "open-response-body",
		DurationMS: 7, CreatedAt: createdAt,
	}}
	stub.openDropped = 1

	tool := NewBrowserTool(mgr, platform.NewService(store), func() string { return taskID }, "sess-tool-traffic")
	tool.SetFleet(stub, "", "")

	// --- open: batch persisted with trusted identity, counts in payload -------
	opened := callBrowserToolOK(t, tool, map[string]any{
		"action": "open", "node": "@worker-a", "via": "relay-1", "url": "http://target.test/",
	})
	if opened["traffic_recorded"] != float64(1) || opened["traffic_dropped"] != float64(1) {
		t.Fatalf("open traffic counts = %v (want recorded=1 dropped=1)", opened)
	}
	records := trafficByPath(t, store, taskID)
	if len(records) != 1 {
		t.Fatalf("after open: %d stored records, want 1", len(records))
	}
	root := records["/"]
	if root.ID == "" || root.ID == "trf_injected" {
		t.Fatalf("open record kept wire-supplied ID: %q", root.ID)
	}
	if root.TaskID != taskID || root.RuntimeID != "rt_worker" || root.ViaRuntimeID != "relay-1" {
		t.Fatalf("open record identity = task %q runtime %q via %q", root.TaskID, root.RuntimeID, root.ViaRuntimeID)
	}
	if root.Source != "remote_browser" {
		t.Fatalf("open record source = %q, want remote_browser", root.Source)
	}
	if root.StatusCode != 200 || root.Host != "target.test" || root.ResponseBody != "open-response-body" || root.DurationMS != 7 {
		t.Fatalf("open record fields = %+v", root)
	}
	if !root.CreatedAt.Equal(createdAt) {
		t.Fatalf("open record createdAt = %v, want captured time %v", root.CreatedAt, createdAt)
	}
	if leaked, _ := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: otherTask}); len(leaked) != 0 {
		t.Fatalf("wire-supplied taskID was honored: %+v", leaked)
	}

	// --- action (snapshot): second batch persisted, query secret redacted -----
	stub.actionTraffic = []platform.Traffic{{
		TaskID: otherTask, RuntimeID: "rt_spoofed", Source: "egress_proxy",
		Method: "POST", URL: "http://target.test/api?token=action-url-secret", Host: "target.test", Path: "/api",
		StatusCode: 201, RequestBody: "action-request-body", ResponseBody: "action-response-body",
	}}
	snap := callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": "br_traffic_1"})
	if snap["traffic_recorded"] != float64(1) {
		t.Fatalf("snapshot traffic count = %v", snap)
	}
	if _, has := snap["traffic_dropped"]; has {
		t.Fatalf("snapshot unexpectedly reported dropped traffic: %v", snap)
	}
	records = trafficByPath(t, store, taskID)
	if len(records) != 2 {
		t.Fatalf("after snapshot: %d stored records, want 2", len(records))
	}
	api := records["/api"]
	if api.TaskID != taskID || api.RuntimeID != "rt_worker" || api.ViaRuntimeID != "relay-1" || api.Source != "remote_browser" {
		t.Fatalf("action record identity = %+v", api)
	}
	if api.Method != "POST" || api.StatusCode != 201 || api.RequestBody != "action-request-body" || api.ResponseBody != "action-response-body" {
		t.Fatalf("action record fields = %+v", api)
	}
	if api.URL != "http://target.test/api?token=REDACTED" {
		t.Fatalf("action record URL was not redacted: %q", api.URL)
	}

	// --- screenshot: traffic returned on the direct screenshot RPC persists --
	stub.screenshotPNG = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4}
	stub.actionTraffic = []platform.Traffic{{
		TaskID: otherTask, Method: "GET", URL: "http://target.test/shot", Host: "target.test", Path: "/shot",
		StatusCode: 200, ResponseBody: "shot-response-body",
	}}
	shot := callBrowserToolOK(t, tool, map[string]any{"action": "screenshot", "session_id": "br_traffic_1"})
	if shot["traffic_recorded"] != float64(1) {
		t.Fatalf("screenshot traffic count = %v", shot)
	}
	if shot["remote"] != true || shot["evidence_id"] == nil || shot["evidence_id"] == "" {
		t.Fatalf("screenshot output lost existing fields after count annotation: %v", shot)
	}
	if _, hasBytes := shot["bytes"]; !hasBytes {
		t.Fatalf("screenshot output lost bytes field: %v", shot)
	}
	if got := len(trafficByPath(t, store, taskID)); got != 3 {
		t.Fatalf("after screenshot: %d stored records, want 3", got)
	}

	// --- timeline before close: counts/refs only, never traffic content -------
	events, err := mgr.Events("br_traffic_1")
	if err != nil {
		t.Fatalf("mgr.Events: %v", err)
	}
	eventsRaw, _ := json.Marshal(events)
	for _, secret := range []string{
		"open-response-body", "action-request-body", "action-response-body", "shot-response-body",
		"action-url-secret", "X-Probe", "egress_proxy",
	} {
		if strings.Contains(string(eventsRaw), secret) {
			t.Fatalf("timeline leaked traffic content %q: %s", secret, eventsRaw)
		}
	}

	// --- close: final batch + dropped count flushed, no duplicates ------------
	stub.closeTraffic = []platform.Traffic{{
		TaskID: otherTask, Source: "egress_proxy", Method: "GET", URL: "http://target.test/final",
		Host: "target.test", Path: "/final", StatusCode: 200, ResponseBody: "final-response-body",
	}}
	stub.closeDropped = 2
	closed := callBrowserToolOK(t, tool, map[string]any{"action": "close", "session_id": "br_traffic_1"})
	if closed["status"] != "closed" || closed["traffic_recorded"] != float64(1) || closed["traffic_dropped"] != float64(2) {
		t.Fatalf("close traffic counts = %v", closed)
	}
	records = trafficByPath(t, store, taskID)
	if len(records) != 4 {
		t.Fatalf("after close: %d stored records, want 4: %v", len(records), records)
	}
	final := records["/final"]
	if final.TaskID != taskID || final.RuntimeID != "rt_worker" || final.ViaRuntimeID != "relay-1" || final.Source != "remote_browser" {
		t.Fatalf("close record identity = %+v", final)
	}
	if final.ResponseBody != "final-response-body" || final.StatusCode != 200 {
		t.Fatalf("close record fields = %+v", final)
	}
	seenIDs := map[string]bool{}
	for path, tr := range records {
		if seenIDs[tr.ID] {
			t.Fatalf("duplicate traffic ID %q across paths (path %q)", tr.ID, path)
		}
		seenIDs[tr.ID] = true
	}
	if leaked, _ := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: otherTask}); len(leaked) != 0 {
		t.Fatalf("traffic was stored under wire-supplied task after close: %+v", leaked)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("stub test launched a local browser: %+v", got)
	}
}

// TestBrowserToolRemoteTrafficSkippedWithoutPlatform verifies the persistence
// path is a no-op (and never fails an already-performed browser action) when no
// platform service/task store is bound.
func TestBrowserToolRemoteTrafficSkippedWithoutPlatform(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-local-chrome")})
	stub := &trafficStubFleet{}
	stub.openTraffic = []platform.Traffic{{TaskID: "task-other", URL: "http://target.test/", Host: "target.test", Path: "/", StatusCode: 200, ResponseBody: "no-store-body"}}
	stub.actionTraffic = []platform.Traffic{{TaskID: "task-other", URL: "http://target.test/api", Host: "target.test", Path: "/api", StatusCode: 200, ResponseBody: "no-store-api"}}
	stub.closeTraffic = []platform.Traffic{{TaskID: "task-other", URL: "http://target.test/final", Host: "target.test", Path: "/final", StatusCode: 200, ResponseBody: "no-store-final"}}

	tool := NewBrowserTool(mgr, nil, func() string { return "task-no-store" }, "sess-no-store")
	tool.SetFleet(stub, "", "")
	opened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "node": "@worker-a", "url": "http://target.test/"})
	if _, has := opened["traffic_recorded"]; has {
		t.Fatalf("open reported traffic_recorded without a platform store: %v", opened)
	}
	sid, _ := opened["session_id"].(string)
	snap := callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sid})
	if _, has := snap["traffic_recorded"]; has {
		t.Fatalf("snapshot reported traffic_recorded without a platform store: %v", snap)
	}
	closed := callBrowserToolOK(t, tool, map[string]any{"action": "close", "session_id": sid})
	if _, has := closed["traffic_recorded"]; has {
		t.Fatalf("close reported traffic_recorded without a platform store: %v", closed)
	}
}
