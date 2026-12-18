package drone

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// testDrone wires a drone to an in-memory frame pipe and returns the drone plus
// a coordinator-side frame connection.
func testDrone(t *testing.T, cfg Config) (*Drone, *fleet.StdioFrameConn, context.CancelFunc) {
	t.Helper()
	c2dR, c2dW := io.Pipe() // coordinator -> drone
	d2cR, d2cW := io.Pipe() // drone -> coordinator

	if cfg.Stdio {
		cfg.Reader = c2dR
		cfg.Writer = d2cW
		cfg.Closer = c2dR
	} else {
		cfg.Stdio = true
		cfg.Reader = c2dR
		cfg.Writer = d2cW
		cfg.Closer = c2dR
	}
	d, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = d.Run(ctx) }()

	coord := fleet.NewStdioFrameConn(d2cR, c2dW, d2cW)
	// Read the initial hello.
	if _, err := coord.ReadFrame(); err != nil {
		t.Fatalf("read hello: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = coord.Close()
	})
	return d, coord, cancel
}

func coordWrite(t *testing.T, coord *fleet.StdioFrameConn, f frame) {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	if err := coord.WriteFrame(raw); err != nil {
		t.Fatalf("write frame: %v", err)
	}
}

func coordRead(t *testing.T, coord *fleet.StdioFrameConn) frame {
	t.Helper()
	raw, err := coord.ReadFrame()
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	var f frame
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal frame: %v", err)
	}
	return f
}

// coordReadAck reads frames until it receives an ack, discarding sync_delta and
// stream_data frames the drone may emit asynchronously.
func coordReadAck(t *testing.T, coord *fleet.StdioFrameConn) frame {
	t.Helper()
	for {
		f := coordRead(t, coord)
		if f.Type == "ack" {
			return f
		}
	}
}

func TestDroneHelloAndProbeProfile(t *testing.T) {
	_, coord, _ := testDrone(t, Config{ID: "rt_test", Name: "test", Role: "recon", Tags: []string{"a"}})

	coordWrite(t, coord, frame{Type: "command", ReqID: "r1", Command: &command{Action: "probe_profile"}})
	ack := coordReadAck(t, coord)
	if !ack.AckOK {
		t.Fatalf("probe_profile ack not ok: %s", ack.AckErr)
	}
	var node struct {
		ID     string   `json:"id"`
		Role   string   `json:"role"`
		OSArch string   `json:"osArch"`
		Tools  []string `json:"tools"`
	}
	if err := json.Unmarshal(ack.Result, &node); err != nil {
		t.Fatalf("unmarshal probe result: %v", err)
	}
	if node.ID != "rt_test" || node.Role != "recon" || node.OSArch == "" {
		t.Fatalf("probe node = %+v", node)
	}
}

func TestDroneExecStreamsChunks(t *testing.T) {
	_, coord, _ := testDrone(t, Config{ID: "rt_x", Role: "worker"})

	req := fleet.RemoteExecRequest{Command: "printf HELLO; printf ERR >&2", StreamID: "s1"}
	payload, _ := json.Marshal(req)
	coordWrite(t, coord, frame{Type: "command", ReqID: "r2", Command: &command{Action: "exec", Payload: payload}})

	var out strings.Builder
	gotAck := false
	for {
		f := coordRead(t, coord)
		switch f.Type {
		case "stream_data":
			if f.StreamData != nil {
				out.Write(f.StreamData.Data)
			}
		case "ack":
			gotAck = true
		}
		if gotAck {
			break
		}
	}
	if !strings.Contains(out.String(), "HELLO") {
		t.Fatalf("exec stream output = %q, want HELLO", out.String())
	}
}

func TestDroneSessionLifecycle(t *testing.T) {
	_, coord, _ := testDrone(t, Config{ID: "rt_s", Role: "worker"})

	open, _ := json.Marshal(fleet.RemoteSessionOpenRequest{TaskID: "t1", Command: "cat", Backend: "pipe"})
	coordWrite(t, coord, frame{Type: "command", ReqID: "o", Command: &command{Action: "session_open", Payload: open}})
	ack := coordReadAck(t, coord)
	if !ack.AckOK {
		t.Fatalf("session_open failed: %s", ack.AckErr)
	}
	var res fleet.RemoteSessionResult
	_ = json.Unmarshal(ack.Result, &res)
	sid := res.Session.ID
	if sid == "" {
		t.Fatal("empty session id")
	}

	send, _ := json.Marshal(fleet.RemoteSessionSendRequest{SessionID: sid, Input: "hello", AppendNL: true, WaitMS: 300})
	coordWrite(t, coord, frame{Type: "command", ReqID: "s", Command: &command{Action: "session_send", Payload: send}})
	ackSend := coordReadAck(t, coord)
	if !ackSend.AckOK {
		t.Fatalf("session_send failed: %s", ackSend.AckErr)
	}
	_ = json.Unmarshal(ackSend.Result, &res)
	if !strings.Contains(res.Output, "hello") {
		t.Fatalf("session_send output = %q, want hello", res.Output)
	}

	rd, _ := json.Marshal(fleet.RemoteSessionReadRequest{SessionID: sid, WaitMS: 300})
	coordWrite(t, coord, frame{Type: "command", ReqID: "rd", Command: &command{Action: "session_read", Payload: rd}})
	ack = coordReadAck(t, coord)
	_ = json.Unmarshal(ack.Result, &res)
	if !strings.Contains(res.Output, "hello") {
		t.Fatalf("session output = %q, want hello", res.Output)
	}

	cls, _ := json.Marshal(fleet.RemoteSessionCloseRequest{SessionID: sid})
	coordWrite(t, coord, frame{Type: "command", ReqID: "c", Command: &command{Action: "session_close", Payload: cls}})
	coordReadAck(t, coord)
}

func TestDroneListenerLifecycle(t *testing.T) {
	_, coord, _ := testDrone(t, Config{ID: "rt_l", Role: "oob"})

	open, _ := json.Marshal(fleet.RemoteListenerOpenRequest{TaskID: "task-l", Protocol: "tcp"})
	coordWrite(t, coord, frame{Type: "command", ReqID: "o", Command: &command{Action: "listener_open", Payload: open}})
	ack := coordReadAck(t, coord)
	if !ack.AckOK {
		t.Fatalf("listener_open failed: %s", ack.AckErr)
	}
	var res fleet.RemoteListenerResult
	_ = json.Unmarshal(ack.Result, &res)
	if res.Listener == nil || res.Listener.Port == 0 {
		t.Fatalf("listener result = %+v", res)
	}
	addr := net.JoinHostPort("127.0.0.1", itoa(res.Listener.Port))
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial listener: %v", err)
	}
	_, _ = conn.Write([]byte("callback-payload"))
	_ = conn.Close()
	time.Sleep(100 * time.Millisecond)

	listPayload, _ := json.Marshal(fleet.RemoteListenerListRequest{TaskID: "task-l"})
	coordWrite(t, coord, frame{Type: "command", ReqID: "l", Command: &command{Action: "listener_list", Payload: listPayload}})
	ack = coordReadAck(t, coord)
	_ = json.Unmarshal(ack.Result, &res)
	if len(res.Listeners) != 1 || len(res.Listeners[0].Events) == 0 {
		t.Fatalf("listener list = %+v, want 1 listener with events", res)
	}
	if !strings.Contains(res.Listeners[0].Events[0].Payload, "callback-payload") {
		t.Fatalf("listener event payload = %q", res.Listeners[0].Events[0].Payload)
	}

	cls, _ := json.Marshal(fleet.RemoteListenerCloseRequest{TaskID: "task-l", ListenerID: res.Listeners[0].ID})
	coordWrite(t, coord, frame{Type: "command", ReqID: "c", Command: &command{Action: "listener_close", Payload: cls}})
	closeAck := coordReadAck(t, coord)
	if !closeAck.AckOK {
		t.Fatalf("listener_close failed: %s", closeAck.AckErr)
	}
}

func openTestListener(t *testing.T, coord *fleet.StdioFrameConn, taskID, protocol string) fleet.RemoteListenerRecord {
	t.Helper()
	payload, _ := json.Marshal(fleet.RemoteListenerOpenRequest{TaskID: taskID, Protocol: protocol})
	coordWrite(t, coord, frame{Type: "command", ReqID: "open-" + taskID + "-" + protocol, Command: &command{Action: "listener_open", Payload: payload}})
	ack := coordReadAck(t, coord)
	if !ack.AckOK {
		t.Fatalf("listener_open(%s): %s", taskID, ack.AckErr)
	}
	var res fleet.RemoteListenerResult
	if err := json.Unmarshal(ack.Result, &res); err != nil || res.Listener == nil {
		t.Fatalf("listener_open(%s) result = %s (err=%v)", taskID, ack.Result, err)
	}
	return *res.Listener
}

func listTestListeners(t *testing.T, coord *fleet.StdioFrameConn, taskID string) (frame, fleet.RemoteListenerResult) {
	t.Helper()
	payload, _ := json.Marshal(fleet.RemoteListenerListRequest{TaskID: taskID})
	coordWrite(t, coord, frame{Type: "command", ReqID: "list-" + taskID, Command: &command{Action: "listener_list", Payload: payload}})
	ack := coordReadAck(t, coord)
	var res fleet.RemoteListenerResult
	if ack.AckOK {
		_ = json.Unmarshal(ack.Result, &res)
	}
	return ack, res
}

func waitListenerEvents(t *testing.T, d *Drone, taskID string, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		count := 0
		d.sessMu.Lock()
		for _, l := range d.listeners {
			if l.taskID != taskID {
				continue
			}
			l.mu.Lock()
			count += len(l.events)
			l.mu.Unlock()
		}
		d.sessMu.Unlock()
		if count >= want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("listener %s did not record %d event(s); got %d", taskID, want, count)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDroneListenerTaskIsolationAndPayload(t *testing.T) {
	d, coord, _ := testDrone(t, Config{ID: "rt_iso", Role: "oob"})
	a := openTestListener(t, coord, "task-a", "tcp")
	b := openTestListener(t, coord, "task-b", "tcp")

	missing, _ := json.Marshal(fleet.RemoteListenerOpenRequest{Protocol: "tcp"})
	coordWrite(t, coord, frame{Type: "command", ReqID: "open-missing", Command: &command{Action: "listener_open", Payload: missing}})
	if ack := coordReadAck(t, coord); ack.AckOK || !strings.Contains(ack.AckErr, "taskId") {
		t.Fatalf("listener_open without taskId = ok=%v err=%q, want fail-closed", ack.AckOK, ack.AckErr)
	}

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(a.Port)))
	if err != nil {
		t.Fatalf("dial task-a listener: %v", err)
	}
	_, _ = conn.Write([]byte("task-a-callback-payload"))
	_ = conn.Close()
	waitListenerEvents(t, d, "task-a", 1)

	listA, resA := listTestListeners(t, coord, "task-a")
	if !listA.AckOK || len(resA.Listeners) != 1 || resA.Listeners[0].ID != a.ID {
		t.Fatalf("task-a listener_list = ok=%v err=%q result=%+v", listA.AckOK, listA.AckErr, resA)
	}
	if len(resA.Listeners[0].Events) != 1 || !strings.Contains(resA.Listeners[0].Events[0].Payload, "task-a-callback-payload") {
		t.Fatalf("task-a listener event payload = %+v", resA.Listeners[0].Events)
	}

	listB, resB := listTestListeners(t, coord, "task-b")
	if !listB.AckOK || len(resB.Listeners) != 1 || resB.Listeners[0].ID != b.ID {
		t.Fatalf("task-b listener_list leaked task-a state: ok=%v err=%q result=%+v", listB.AckOK, listB.AckErr, resB)
	}
	if len(resB.Listeners[0].Events) != 0 {
		t.Fatalf("task-b listener saw task-a events: %+v", resB.Listeners[0].Events)
	}

	// An empty task selector must fail closed rather than list every task.
	noTask, _ := json.Marshal(fleet.RemoteListenerListRequest{})
	coordWrite(t, coord, frame{Type: "command", ReqID: "list-empty", Command: &command{Action: "listener_list", Payload: noTask}})
	if ack := coordReadAck(t, coord); ack.AckOK || !strings.Contains(ack.AckErr, "taskId") {
		t.Fatalf("unscoped listener_list = ok=%v err=%q, want fail-closed", ack.AckOK, ack.AckErr)
	}

	wrongTaskClose, _ := json.Marshal(fleet.RemoteListenerCloseRequest{TaskID: "task-b", ListenerID: a.ID})
	coordWrite(t, coord, frame{Type: "command", ReqID: "close-wrong", Command: &command{Action: "listener_close", Payload: wrongTaskClose}})
	if ack := coordReadAck(t, coord); ack.AckOK {
		t.Fatal("task-b closed task-a listener")
	}
	_, resAAfter := listTestListeners(t, coord, "task-a")
	if len(resAAfter.Listeners) != 1 || resAAfter.Listeners[0].ID != a.ID {
		t.Fatalf("task-a listener disappeared after cross-task close attempt: %+v", resAAfter)
	}

	rightTaskClose, _ := json.Marshal(fleet.RemoteListenerCloseRequest{TaskID: "task-a", ListenerID: a.ID})
	coordWrite(t, coord, frame{Type: "command", ReqID: "close-right", Command: &command{Action: "listener_close", Payload: rightTaskClose}})
	if ack := coordReadAck(t, coord); !ack.AckOK {
		t.Fatalf("task-a listener_close failed: %s", ack.AckErr)
	}
	_, resAEmpty := listTestListeners(t, coord, "task-a")
	if len(resAEmpty.Listeners) != 0 {
		t.Fatalf("task-a listener still present after own close: %+v", resAEmpty)
	}
}

func TestDroneHTTPListenerCapturesContentLengthBody(t *testing.T) {
	d, coord, _ := testDrone(t, Config{ID: "rt_http_listener", Role: "oob"})
	linfo := openTestListener(t, coord, "task-http-listener", "http")
	body := "BODY-HEAD-" + strings.Repeat("body-", 700) + "TAIL_MARKER"
	rawReq := fmt.Sprintf("POST /callback?id=42 HTTP/1.1\r\nHost: callback.test\r\nContent-Length: %d\r\nX-Trace: listener-test\r\n\r\n%s",
		len(body), body)

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(linfo.Port)))
	if err != nil {
		t.Fatalf("dial HTTP listener: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write HTTP callback: %v", err)
	}
	response, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || !strings.Contains(string(response), "HTTP/1.1 200 OK") {
		t.Fatalf("HTTP listener response = %q (err=%v)", string(response), err)
	}
	waitListenerEvents(t, d, "task-http-listener", 1)

	_, res := listTestListeners(t, coord, "task-http-listener")
	if len(res.Listeners) != 1 || len(res.Listeners[0].Events) != 1 {
		t.Fatalf("HTTP listener events = %+v", res.Listeners)
	}
	ev := res.Listeners[0].Events[0]
	if ev.Summary != "POST /callback?id=42" {
		t.Fatalf("HTTP listener summary = %q", ev.Summary)
	}
	for _, want := range []string{"Host: callback.test", "X-Trace: listener-test", "Content-Length:", "BODY-HEAD-", "TAIL_MARKER"} {
		if !strings.Contains(ev.Payload, want) {
			t.Fatalf("HTTP listener payload missing %q (payload length=%d)", want, len(ev.Payload))
		}
	}
}

func TestDroneHTTPListenerPayloadIsBounded(t *testing.T) {
	d, coord, _ := testDrone(t, Config{ID: "rt_http_listener_bounded", Role: "oob"})
	linfo := openTestListener(t, coord, "task-http-bounded", "http")
	body := strings.Repeat("B", fleet.MaxRemoteListenerPayloadBytes+4096)
	rawReq := fmt.Sprintf("POST /large HTTP/1.1\r\nHost: callback.test\r\nContent-Length: %d\r\n\r\n%s", len(body), body)

	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(linfo.Port)))
	if err != nil {
		t.Fatalf("dial HTTP listener: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	go func() {
		_, _ = io.WriteString(conn, rawReq)
		_ = conn.Close()
	}()
	waitListenerEvents(t, d, "task-http-bounded", 1)

	_, res := listTestListeners(t, coord, "task-http-bounded")
	if len(res.Listeners) != 1 || len(res.Listeners[0].Events) != 1 {
		t.Fatalf("bounded HTTP listener events = %+v", res.Listeners)
	}
	payload := res.Listeners[0].Events[0].Payload
	if len(payload) > fleet.MaxRemoteListenerPayloadBytes {
		t.Fatalf("listener payload not bounded: %d > %d", len(payload), fleet.MaxRemoteListenerPayloadBytes)
	}
	if !strings.HasSuffix(payload, "[listener payload truncated]") {
		t.Fatalf("bounded payload missing truncation marker: %q", payload[len(payload)-80:])
	}
}

func TestDroneHTTPRequestDoesNotEmitTrafficSync(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "no-duplicate")
	}))
	defer target.Close()
	_, coord, _ := testDrone(t, Config{ID: "rt_http_no_sync", Role: "worker"})

	coordWrite(t, coord, frame{Type: "sync_roe", RoESync: &fleet.RoESyncPayload{
		TaskID: "task-http-no-sync", RoEHash: "roe-hash",
		ScopePolicy: platform.ScopePolicy{Include: []string{"127.0.0.1"}, AllowPrivateIPs: true},
	}})
	payload, _ := json.Marshal(fleet.RemoteHTTPRequest{
		TaskID: "task-http-no-sync", Method: http.MethodGet, URL: target.URL + "/probe",
		RoEHash: "roe-hash", TimeoutSec: 5,
	})
	coordWrite(t, coord, frame{Type: "command", ReqID: "http-no-sync", Command: &command{Action: "http_request", Payload: payload}})

	first := coordRead(t, coord)
	if first.Type != "ack" {
		t.Fatalf("http_request emitted %q before ack; duplicate traffic sync regression", first.Type)
	}
	if !first.AckOK {
		t.Fatalf("http_request failed: %s", first.AckErr)
	}
	var res fleet.RemoteHTTPResponse
	if err := json.Unmarshal(first.Result, &res); err != nil {
		t.Fatalf("decode http_request ack: %v", err)
	}
	if res.StatusCode != http.StatusOK || res.Body != "no-duplicate" {
		t.Fatalf("http_request response = %+v", res)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [8]byte
	p := len(b)
	for i > 0 {
		p--
		b[p] = byte('0' + i%10)
		i /= 10
	}
	return string(b[p:])
}

// TestDroneTunnelProxyParsesConnect verifies the ephemeral HTTP CONNECT proxy
// listener and that it opens a tcp_relay stream to the requested target.
func TestDroneTunnelProxyParsesConnect(t *testing.T) {
	d, coord, _ := testDrone(t, Config{ID: "rt_b", Role: "worker"})

	type opened struct {
		target string
	}
	openedCh := make(chan opened, 1)
	go func() {
		for {
			raw, err := coord.ReadFrame()
			if err != nil {
				return
			}
			var f frame
			if err := json.Unmarshal(raw, &f); err != nil {
				continue
			}
			if f.Type == "stream_open" && f.StreamOpen != nil {
				openedCh <- opened{target: f.StreamOpen.Target}
			}
		}
	}()

	p, err := d.startTunnelProxy("relay-1", "t1", "hash")
	if err != nil {
		t.Fatalf("startTunnelProxy: %v", err)
	}
	defer p.Close()

	conn, err := net.Dial("tcp", p.Addr())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte("CONNECT 10.10.0.5:443 HTTP/1.1\r\nHost: x\r\n\r\n"))
	br := bufio.NewReader(conn)
	status, _ := br.ReadString('\n')
	if !strings.Contains(status, "200") {
		t.Fatalf("CONNECT status = %q", status)
	}
	select {
	case o := <-openedCh:
		if o.target != "10.10.0.5:443" {
			t.Fatalf("stream_open target = %q, want 10.10.0.5:443", o.target)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stream_open")
	}
}
