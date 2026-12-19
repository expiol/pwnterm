package fleet

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestResolveNodeAndNormalizeRole(t *testing.T) {
	nodes := []platform.RuntimeNode{
		{ID: "rt_local", Name: "macbook", Hostname: "mac.local", Role: RoleBrain, Status: "online"},
		{ID: "rt_recon1", Name: "recon-vps", Hostname: "vps-01", Role: RoleRecon, Status: "online"},
		{ID: "rt_relay1", Name: "dmz-gateway", Hostname: "dmz-01", Role: RoleRelay, Status: "online"},
		{ID: "rt_old", Name: "recon-vps", Hostname: "vps-old", Role: RoleRecon, Status: "offline"},
	}

	if got, ok := ResolveNode(nodes, "@recon-vps"); !ok || got.ID != "rt_recon1" {
		t.Fatalf("ResolveNode(@recon-vps) = (%+v, %v), want rt_recon1", got, ok)
	}
	if got, ok := ResolveNode(nodes, "pivot"); !ok || got.ID != "rt_relay1" {
		t.Fatalf("ResolveNode(pivot) = (%+v, %v), want rt_relay1", got, ok)
	}
	if got, ok := ResolveNode(nodes, "dmz-01"); !ok || got.ID != "rt_relay1" {
		t.Fatalf("ResolveNode(dmz-01) = (%+v, %v), want rt_relay1", got, ok)
	}
	if NormalizeRole("jumpbox") != RoleRelay {
		t.Fatalf("NormalizeRole(jumpbox) = %q, want %q", NormalizeRole("jumpbox"), RoleRelay)
	}
}

func TestStdioFrameConnSkipsNonJSONLinesAndCompactsMultilineJSON(t *testing.T) {
	pr, pw := io.Pipe()
	connW := NewStdioFrameConn(bytes.NewReader(nil), pw, pw)
	connR := NewStdioFrameConn(pr, io.Discard, pr)

	go func() {
		_, _ = pw.Write([]byte("Welcome to Ubuntu 24.04 LTS\n\n"))
		_ = connW.WriteFrame([]byte("{\n  \"type\": \"hello\",\n  \"ackOk\": true\n}"))
		_ = pw.Close()
	}()

	frame, err := connR.ReadFrame()
	if err != nil {
		t.Fatalf("ReadFrame: %v", err)
	}
	if string(frame) != `{"type":"hello","ackOk":true}` {
		t.Fatalf("unexpected frame: %s", string(frame))
	}
}

func TestRemoteBrowserProtocolPayloadsRoundTrip(t *testing.T) {
	if MaxRemoteBrowserScreenshotBytes*4/3 >= MaxStdioFrameBytes {
		t.Fatalf("screenshot cap %d would overflow stdio frame limit %d after base64", MaxRemoteBrowserScreenshotBytes, MaxStdioFrameBytes)
	}
	if MaxRemoteBrowserTransferBytes*4/3+64<<10 >= MaxStdioFrameBytes {
		t.Fatalf("remote transfer cap %d would overflow stdio frame limit %d after base64", MaxRemoteBrowserTransferBytes, MaxStdioFrameBytes)
	}
	// A reply can carry a maximum-size screenshot and a full traffic batch
	// together: both caps must still leave room under the stdio frame limit.
	if MaxRemoteBrowserTrafficBytes+MaxRemoteBrowserScreenshotBytes*4/3+64<<10 >= MaxStdioFrameBytes {
		t.Fatalf("traffic batch cap %d + screenshot cap %d would overflow stdio frame limit %d", MaxRemoteBrowserTrafficBytes, MaxRemoteBrowserScreenshotBytes*4/3, MaxStdioFrameBytes)
	}
	if MaxRemoteBrowserTrafficRecords <= 0 || MaxRemoteBrowserTrafficBytes <= 0 {
		t.Fatalf("remote browser traffic caps must be positive")
	}

	openReq := RemoteBrowserOpenRequest{
		TaskID: "task-1", URL: "http://example.test/", ViaRuntimeID: "rt_relay", RoEHash: "h1",
	}
	raw, err := json.Marshal(openReq)
	if err != nil {
		t.Fatalf("marshal open: %v", err)
	}
	for _, want := range []string{`"taskId":"task-1"`, `"viaRuntimeId":"rt_relay"`, `"roeHash":"h1"`, `"url":"http://example.test/"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("open request JSON %s missing %s", raw, want)
		}
	}
	var openBack RemoteBrowserOpenRequest
	if err := json.Unmarshal(raw, &openBack); err != nil || openBack != openReq {
		t.Fatalf("open request round trip = %+v err=%v", openBack, err)
	}

	accept := true
	dialogAuto := false
	action := RemoteBrowserActionRequest{
		TaskID: "task-1", SessionID: "br_1", Action: "type", Selector: "#name", Text: "hello",
		Expression: "1+1", FullPage: true, TimeoutMS: 1500, DeltaY: 300, TabID: "tab-2",
		Name: "sid", Value: "v", Domain: "example.test", Path: "/", HTTPOnly: true, Secure: true, SameSite: "Lax",
		Key: "Enter", Accept: &accept, PromptText: "prompt", DialogAutoDismiss: &dialogAuto,
		Files: []RemoteBrowserUploadFile{{Name: "a.txt", Data: []byte("upload-bytes")}}, X: 12.5, Y: 34.5,
	}
	raw, err = json.Marshal(action)
	if err != nil {
		t.Fatalf("marshal action: %v", err)
	}
	for _, want := range []string{
		`"sessionId":"br_1"`, `"fullPage":true`, `"timeoutMs":1500`, `"deltaY":300`, `"tabId":"tab-2"`,
		`"httpOnly":true`, `"sameSite":"Lax"`, `"key":"Enter"`, `"accept":true`, `"promptText":"prompt"`,
		`"dialogAutoDismiss":false`, `"name":"a.txt"`, `"x":12.5`, `"y":34.5`,
	} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("action request JSON %s missing %s", raw, want)
		}
	}
	// RemoteBrowserActionRequest now carries a slice (upload files), so compare
	// the round-tripped value structurally rather than with ==.
	var actionBack RemoteBrowserActionRequest
	if err := json.Unmarshal(raw, &actionBack); err != nil || !reflect.DeepEqual(actionBack, action) {
		t.Fatalf("action request round trip = %+v err=%v", actionBack, err)
	}
	// Default (non-upload) actions keep the old wire shape: no files/x/y/key/etc.
	plain := RemoteBrowserActionRequest{TaskID: "task-1", SessionID: "br_1", Action: "snapshot"}
	plainRaw, err := json.Marshal(plain)
	if err != nil {
		t.Fatalf("marshal plain action: %v", err)
	}
	for _, unwanted := range []string{"files", "key", "accept", "promptText", "dialogAutoDismiss", "x", "y"} {
		if strings.Contains(string(plainRaw), `"`+unwanted+`"`) {
			t.Fatalf("plain action JSON gained %q: %s", unwanted, plainRaw)
		}
	}

	// A plain result keeps the old wire shape: no traffic keys appear.
	plainRes := RemoteBrowserResult{
		RuntimeID: "rt_worker", ViaRuntimeID: "rt_relay", SessionID: "br_1",
		Payload: json.RawMessage(`{"session_id":"br_1","status":"opened"}`),
	}
	plainResRaw, err := json.Marshal(plainRes)
	if err != nil {
		t.Fatalf("marshal plain result: %v", err)
	}
	for _, unwanted := range []string{`"traffic"`, `"trafficDropped"`} {
		if strings.Contains(string(plainResRaw), unwanted) {
			t.Fatalf("plain result gained %s: %s", unwanted, plainResRaw)
		}
	}

	// RemoteBrowserResult carries the bounded traffic batch drained from the
	// drone's per-session browser gateway, including host/status/runtime/body.
	captured := time.Date(2026, 12, 18, 20, 0, 0, 0, time.UTC)
	traffic := []platform.Traffic{{
		TaskID: "task-1", Method: http.MethodGet, URL: "http://example.test/api/ping?token=REDACTED",
		Host: "example.test", Path: "/api/ping", StatusCode: http.StatusOK,
		RequestHeaders:  "User-Agent: test\nAuthorization: Bearer <redacted>\n",
		ResponseHeaders: "Content-Type: text/plain\n", ResponseBody: "pong",
		DurationMS: 12, Source: "egress_proxy", RuntimeID: "rt_worker", ViaRuntimeID: "rt_relay",
		CreatedAt: captured,
	}}
	res := RemoteBrowserResult{
		RuntimeID: "rt_worker", ViaRuntimeID: "rt_relay", SessionID: "br_1",
		Payload:        json.RawMessage(`{"session_id":"br_1","status":"opened"}`),
		Traffic:        traffic,
		TrafficDropped: 3,
	}
	raw, err = json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal result: %v", err)
	}
	for _, want := range []string{`"traffic":[{`, `"host":"example.test"`, `"statusCode":200`, `"runtimeId":"rt_worker"`, `"viaRuntimeId":"rt_relay"`, `"responseBody":"pong"`, `"trafficDropped":3`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("result JSON missing %s: %s", want, raw)
		}
	}
	var resBack RemoteBrowserResult
	if err := json.Unmarshal(raw, &resBack); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(resBack.Payload, &payload); err != nil || payload["status"] != "opened" || resBack.SessionID != "br_1" {
		t.Fatalf("result round trip = %+v payload=%v err=%v", resBack, payload, err)
	}
	if resBack.TrafficDropped != 3 || !reflect.DeepEqual(resBack.Traffic, traffic) {
		t.Fatalf("traffic batch round trip = %+v dropped=%d, want %+v dropped=3", resBack.Traffic, resBack.TrafficDropped, traffic)
	}
	var rawBack map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawBack); err != nil {
		t.Fatalf("unmarshal raw result: %v", err)
	}
	if got := string(rawBack["traffic"]); !strings.Contains(got, `"createdAt":"2026-12-18T20:00:00Z"`) {
		t.Fatalf("traffic createdAt did not round trip: %s", got)
	}
}

func TestRemoteBrowserOpenProfileAndHeadlessPayload(t *testing.T) {
	// Default requests keep the existing wire shape: profile/headless omitted.
	base := RemoteBrowserOpenRequest{TaskID: "task-1", URL: "http://example.test/", ViaRuntimeID: "rt_relay", RoEHash: "h1"}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal base open: %v", err)
	}
	if strings.Contains(string(raw), "profile") || strings.Contains(string(raw), "headless") {
		t.Fatalf("default open request gained profile/headless fields: %s", raw)
	}

	// Pointer-backed headless preserves the tri-state: omitted (drone default),
	// explicitly true (headless) and explicitly false (headed).
	headlessTrue, headlessFalse := true, false
	for _, tc := range []struct {
		name     string
		headless *bool
		wantJSON string
		want     bool
	}{
		{"omitted", nil, "", true},
		{"headless-true", &headlessTrue, `"headless":true`, true},
		{"headed", &headlessFalse, `"headless":false`, false},
	} {
		req := RemoteBrowserOpenRequest{TaskID: "task-1", URL: "http://example.test/", Profile: "work", Headless: tc.headless}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("%s: marshal: %v", tc.name, err)
		}
		if !strings.Contains(string(raw), `"profile":"work"`) {
			t.Fatalf("%s: open JSON %s missing profile", tc.name, raw)
		}
		if tc.wantJSON == "" {
			if strings.Contains(string(raw), "headless") {
				t.Fatalf("%s: unexpected headless field in %s", tc.name, raw)
			}
		} else if !strings.Contains(string(raw), tc.wantJSON) {
			t.Fatalf("%s: open JSON %s missing %s", tc.name, raw, tc.wantJSON)
		}
		var back RemoteBrowserOpenRequest
		if err := json.Unmarshal(raw, &back); err != nil {
			t.Fatalf("%s: unmarshal: %v", tc.name, err)
		}
		if back.Profile != "work" || back.TaskID != "task-1" {
			t.Fatalf("%s: round trip = %+v", tc.name, back)
		}
		if tc.headless == nil {
			if back.Headless != nil {
				t.Fatalf("%s: Headless = %v, want nil", tc.name, *back.Headless)
			}
		} else if back.Headless == nil || *back.Headless != tc.want {
			t.Fatalf("%s: Headless = %v, want %v", tc.name, back.Headless, tc.want)
		}
	}
}
