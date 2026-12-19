package tools

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
)

// TestRemoteAnnotationsAndRoutingSharedAcrossBrowserToolInstances verifies that
// two BrowserTool instances sharing the process-wide manager see the same
// remote hub session: annotations written through the manager are readable by
// the second tool and actions with only a session_id route to the correct node
// via hub metadata (no per-instance remote map entry).
func TestRemoteAnnotationsAndRoutingSharedAcrossBrowserToolInstances(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	stub := &stubBrowserFleet{}
	active := func() string { return "task-remote" }
	tool1 := NewBrowserTool(mgr, nil, active, "sess-tool-1")
	tool1.SetFleet(stub, "", "")
	opened := callBrowserToolOK(t, tool1, map[string]any{"action": "open", "node": "@worker-a", "url": "http://target.test/"})
	sid, _ := opened["session_id"].(string)
	if sid == "" {
		t.Fatalf("remote open = %v", opened)
	}
	// The hub now carries the remote session metadata and no local session was
	// launched by the coordinator.
	meta, ok := mgr.Remote(sid)
	if !ok {
		t.Fatalf("remote hub missing session %s", sid)
	}
	info := meta.Info()
	if info.TaskID != "task-remote" || info.Node != "@worker-a" || info.RuntimeID != "rt_worker" {
		t.Fatalf("hub metadata = %+v", info)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote open launched a local session: %+v", got)
	}

	// Operator note via the manager (what the daemon POST uses).
	note, err := mgr.AddAnnotation(sid, browser.AnnotationInput{Text: "from the operator", X: floatPtr(0.25), Y: floatPtr(0.5)})
	if err != nil {
		t.Fatalf("AddAnnotation: %v", err)
	}

	// Second tool instance has no remote map entry for sid: it must find the
	// shared hub metadata, list the note and route a follow-up action.
	tool2 := NewBrowserTool(mgr, nil, active, "sess-tool-2")
	tool2.SetFleet(stub, "", "")
	got := callBrowserToolOK(t, tool2, map[string]any{"action": "annotations", "session_id": sid})
	if got["remote"] != true || got["count"] != float64(1) || got["session_id"] != sid {
		t.Fatalf("second tool annotations = %v", got)
	}
	if anns, _ := got["annotations"].([]any); len(anns) != 1 {
		t.Fatalf("second tool annotations = %v", got["annotations"])
	} else if first, _ := anns[0].(map[string]any); first["id"] != note.ID || first["text"] != "from the operator" {
		t.Fatalf("second tool note = %v", first)
	}

	before := len(stub.actionReqs)
	snap := callBrowserToolOK(t, tool2, map[string]any{"action": "snapshot", "session_id": sid})
	if snap["remote"] != true || snap["title"] != "Remote Title" {
		t.Fatalf("second tool snapshot = %v", snap)
	}
	if len(stub.actionReqs) != before+1 {
		t.Fatalf("second tool snapshot did not route to the fleet: %+v", stub.actionReqs)
	}
	if got := stub.actionReqs[before]; got.SessionID != sid || got.TaskID != "task-remote" || got.Action != "snapshot" {
		t.Fatalf("second tool snapshot request = %+v", got)
	}
	if len(stub.actionNodes) == 0 || stub.actionNodes[len(stub.actionNodes)-1] != "@worker-a" {
		t.Fatalf("second tool snapshot node = %v, want @worker-a from hub metadata", stub.actionNodes)
	}
}

// TestBrowserToolRemoteOperatorLeaseBlocksAgent verifies the agent-side remote
// takeover block: an unexpired operator lease on a hub session blocks page
// actions and close, annotations remain readable, agent attempts never refresh
// the lease, and expiry returns control to the agent.
func TestBrowserToolRemoteOperatorLeaseBlocksAgent(t *testing.T) {
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-such-chrome")})
	stub := &stubBrowserFleet{}
	tool := NewBrowserTool(mgr, nil, func() string { return "task-remote" }, "sess-tool-lease")
	tool.SetFleet(stub, "", "")
	opened := callBrowserToolOK(t, tool, map[string]any{"action": "open", "node": "@worker-a", "url": "http://target.test/"})
	sid, _ := opened["session_id"].(string)
	if sid == "" {
		t.Fatalf("remote open = %v", opened)
	}

	// No lease: agent snapshot works and is recorded in the remote timeline.
	callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sid})

	if _, err := mgr.TakeControl(sid, "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl: %v", err)
	}
	actionsBefore := len(stub.actionReqs)
	opensBefore := len(stub.openReqs)
	for _, args := range []map[string]any{
		{"action": "snapshot", "session_id": sid},
		{"action": "click", "session_id": sid, "selector": "#btn"},
		{"action": "type", "session_id": sid, "text": "x"},
		{"action": "navigate", "session_id": sid, "url": "http://target.test/next"},
		{"action": "press", "session_id": sid, "key": "Enter"},
		{"action": "evaluate", "session_id": sid, "expression": "1+1"},
		{"action": "screenshot", "session_id": sid},
		{"action": "dialog", "session_id": sid, "accept": true},
		{"action": "console", "session_id": sid},
		{"action": "upload", "session_id": sid, "selector": "#f", "paths": []string{"/etc/hosts"}},
		{"action": "download", "session_id": sid, "selector": "#dl"},
		{"action": "close", "session_id": sid},
		// open on an existing controlled session is also refused
		{"action": "open", "session_id": sid},
	} {
		out := callBrowserToolFail(t, tool, args)
		if !strings.Contains(out, "operator takeover") {
			t.Errorf("agent %v during lease error = %q, want operator takeover", args["action"], out)
		}
	}
	// No page action, download or close reached the fleet while the lease held.
	if len(stub.actionReqs) != actionsBefore {
		t.Fatalf("agent actions bypassed operator lease: %+v", stub.actionReqs[actionsBefore:])
	}
	if len(stub.openReqs) != opensBefore {
		t.Fatalf("agent open bypassed operator lease: %+v", stub.openReqs[opensBefore:])
	}
	// Reading operator notes is allowed while the lease is held.
	anns := callBrowserToolOK(t, tool, map[string]any{"action": "annotations", "session_id": sid})
	if anns["remote"] != true || anns["count"] != float64(0) {
		t.Fatalf("agent annotations during lease = %v", anns)
	}
	// list is read-only and still allowed.
	listed := callBrowserToolOK(t, tool, map[string]any{"action": "list"})
	if remotes, _ := listed["remote_sessions"].([]any); len(remotes) != 1 {
		t.Fatalf("agent list during lease = %v", listed)
	}

	// Expiry releases the lease. A blocked agent attempt must not extend it.
	if _, err := mgr.TakeControl(sid, "operator", 80*time.Millisecond); err != nil {
		t.Fatalf("TakeControl short: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if out := callBrowserToolFail(t, tool, map[string]any{"action": "snapshot", "session_id": sid}); !strings.Contains(out, "operator takeover") {
		t.Fatalf("agent snapshot during short lease = %q", out)
	}
	time.Sleep(90 * time.Millisecond)
	if mgr.OperatorControlled(sid) {
		t.Fatal("operator lease did not expire")
	}
	if got := callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sid}); got["remote"] != true || got["title"] != "Remote Title" {
		t.Fatalf("agent snapshot after lease expiry = %v", got)
	}

	// Explicit release also returns control.
	if _, err := mgr.TakeControl(sid, "operator", time.Minute); err != nil {
		t.Fatalf("TakeControl again: %v", err)
	}
	if !mgr.ReleaseControl(sid) {
		t.Fatal("ReleaseControl returned false")
	}
	if got := callBrowserToolOK(t, tool, map[string]any{"action": "snapshot", "session_id": sid}); got["title"] != "Remote Title" {
		t.Fatalf("agent snapshot after release = %v", got)
	}

	// The remote timeline records agent and operator actions with safe
	// summaries and the right actors.
	if _, err := mgr.AddAnnotation(sid, browser.AnnotationInput{Text: "operator note"}); err != nil {
		t.Fatalf("AddAnnotation during timeline check: %v", err)
	}
	events, err := mgr.Events(sid)
	if err != nil {
		t.Fatalf("mgr.Events: %v", err)
	}
	sawAgent, sawOperator := false, false
	for _, ev := range events {
		if ev.Type == browser.EventSnapshot && ev.Actor == browser.EventActorAgent {
			sawAgent = true
		}
		if (ev.Type == browser.EventAnnotation || ev.Type == browser.EventControl) && ev.Actor == browser.EventActorOperator {
			sawOperator = true
		}
	}
	if !sawAgent || !sawOperator {
		t.Fatalf("remote timeline missing agent snapshot / operator event: %+v", events)
	}
}

func floatPtr(v float64) *float64 { return &v }
