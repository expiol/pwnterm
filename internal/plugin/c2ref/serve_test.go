package c2ref

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

func runAdapter(t *testing.T, a Adapter, frames ...any) (responses []c2protocol.Response, code int, stderr string) {
	t.Helper()
	var in bytes.Buffer
	for _, f := range frames {
		if s, ok := f.(string); ok {
			in.WriteString(s)
			if !strings.HasSuffix(s, "\n") {
				in.WriteString("\n")
			}
			continue
		}
		if err := c2protocol.WriteFrame(&in, f); err != nil {
			t.Fatalf("write frame: %v", err)
		}
	}
	var out, errb bytes.Buffer
	code = Serve(context.Background(), a, &in, &out, &errb)
	fr := c2protocol.NewFrameReader(&out)
	for {
		line, err := fr.ReadFrame()
		if err != nil {
			break
		}
		var resp c2protocol.Response
		if uerr := json.Unmarshal(line, &resp); uerr != nil {
			t.Fatalf("adapter wrote non-JSON-RPC stdout line %q: %v", line, uerr)
		}
		responses = append(responses, resp)
	}
	return responses, code, errb.String()
}

func hs(id string) c2protocol.Request {
	params, _ := json.Marshal(c2protocol.HandshakeParams{Protocol: c2protocol.ProtocolName, PwntermTaskID: "task-1"})
	return c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"` + id + `"`), Method: c2protocol.MethodHandshake, Params: params}
}

func callReq(id, method string, params any, taskID, actionID string) c2protocol.Request {
	raw, _ := json.Marshal(params)
	// The broker injects task/action ids into every params object; do the same
	// for hand-built test requests.
	var obj map[string]any
	_ = json.Unmarshal(raw, &obj)
	if obj == nil {
		obj = map[string]any{}
	}
	if taskID != "" {
		obj["pwntermTaskId"] = taskID
	}
	if actionID != "" {
		obj["actionId"] = actionID
	}
	raw, _ = json.Marshal(obj)
	return c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"` + id + `"`), Method: method, Params: raw}
}

func TestServeHandshakeGatingAndEnvelope(t *testing.T) {
	a := newMockAdapter("c2-mock")

	// A data method before the handshake is rejected with a structured error.
	resps, code, _ := runAdapter(t, a,
		callReq("1", c2protocol.MethodListSessions, c2protocol.ListParams{}, "task-1", ""))
	if code != ExitOK || len(resps) != 1 || resps[0].Error == nil {
		t.Fatalf("pre-handshake list: code=%d resps=%+v", code, resps)
	}
	if resps[0].Error.Code != c2protocol.CodeHandshakeRequired || resps[0].Error.Data.ErrorCode != "handshake_required" {
		t.Fatalf("pre-handshake error = %+v", resps[0].Error)
	}
	if resps[0].Error.Data.Retryable {
		t.Fatal("rpc error marked retryable")
	}

	// Wrong protocol version is refused and does not unlock the session.
	badParams, _ := json.Marshal(c2protocol.HandshakeParams{Protocol: "pwnterm-c2/2"})
	resps, code, _ = runAdapter(t, a,
		c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"h"`), Method: c2protocol.MethodHandshake, Params: badParams},
		callReq("1", c2protocol.MethodListSessions, c2protocol.ListParams{}, "task-1", ""))
	if code != ExitOK || len(resps) != 2 || resps[0].Error == nil || resps[0].Error.Data.ErrorCode != "protocol_mismatch" {
		t.Fatalf("wrong protocol handshake: %+v", resps)
	}
	if resps[1].Error == nil || resps[1].Error.Code != c2protocol.CodeHandshakeRequired {
		t.Fatalf("wrong protocol handshake unlocked session: %+v", resps[1])
	}

	// Unknown methods are refused; arbitrary RPC names never reach the adapter.
	resps, _, _ = runAdapter(t, a,
		hs("h"),
		c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"x"`), Method: "c2.raw_rpc", Params: json.RawMessage(`{}`)})
	if len(resps) != 2 || resps[1].Error == nil || resps[1].Error.Code != c2protocol.CodeMethodNotFound {
		t.Fatalf("arbitrary method: %+v", resps)
	}

	// A valid handshake + list response echoes the broker ids and is never
	// marked retryable.
	resps, code, _ = runAdapter(t, a,
		hs("h"),
		callReq("1", c2protocol.MethodListSessions, c2protocol.ListParams{}, "task-1", "act-1"))
	if code != ExitOK || len(resps) != 2 || resps[0].Error != nil || resps[1].Error != nil {
		t.Fatalf("handshake+list: code=%d resps=%+v", code, resps)
	}
	var env c2protocol.Envelope
	if err := json.Unmarshal(resps[1].Result, &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	if env.TaskID != "task-1" || env.Status != c2protocol.StatusOK || env.Retryable {
		t.Fatalf("envelope = %+v", env)
	}
	var hsEnv c2protocol.Envelope
	if err := json.Unmarshal(resps[0].Result, &hsEnv); err != nil {
		t.Fatalf("decode handshake envelope: %v", err)
	}
	if hsEnv.Status != c2protocol.StatusOK || hsEnv.TaskID != "task-1" || hsEnv.Retryable {
		t.Fatalf("handshake envelope = %+v", hsEnv)
	}
	var hsData c2protocol.HandshakeData
	if err := json.Unmarshal(hsEnv.Data, &hsData); err != nil {
		t.Fatalf("decode handshake data: %v", err)
	}
	if hsData.Protocol != c2protocol.ProtocolName || hsData.Provider != "mock" || hsData.Adapter != "c2-mock" || len(hsData.Operations) != 6 {
		t.Fatalf("handshake data = %+v", hsData)
	}
}

func TestServeRequiresRequestID(t *testing.T) {
	// A notification-style request without an id is rejected (pwnterm-c2/1 has
	// no notifications) and must not reach the adapter.
	resps, code, _ := runAdapter(t, newMockAdapter("c2-mock"),
		`{"jsonrpc":"2.0","method":"c2.handshake","params":{"protocol":"pwnterm-c2/1"}}`,
		`{"jsonrpc":"2.0","id":"1","method":"c2.handshake","params":{"protocol":"pwnterm-c2/1"}}`)
	if code != ExitOK || len(resps) != 2 {
		t.Fatalf("responses = %d code=%d", len(resps), code)
	}
	if resps[0].Error == nil || resps[0].Error.Code != c2protocol.CodeInvalidRequest || resps[0].Error.Data.ErrorCode != "id_required" {
		t.Fatalf("missing-id response = %+v", resps[0])
	}
	if resps[1].Error != nil {
		t.Fatalf("valid handshake after id_required failed: %+v", resps[1].Error)
	}
}

func TestServeUnknownOperationAndBadJSON(t *testing.T) {
	// An adapter advertising only one operation refuses the others.
	limited := &limitedAdapter{mockAdapter: newMockAdapter("c2-limited"), ops: []string{c2protocol.OpListSessions}}
	resps, _, _ := runAdapter(t, limited, hs("h"),
		callReq("1", c2protocol.MethodTaskExecute, c2protocol.TaskExecuteParams{}, "task-1", "a"))
	if len(resps) != 2 || resps[1].Error == nil {
		t.Fatalf("limited adapter responses = %+v", resps)
	}
	if resps[1].Error.Code != c2protocol.CodeOperationNotAllowed {
		t.Fatalf("limited adapter error = %+v", resps[1].Error)
	}

	// Invalid JSON gets a parse error but the loop keeps serving.
	resps, _, _ = runAdapter(t, newMockAdapter("c2-mock"), "{not json}\n", hs("h"),
		callReq("1", c2protocol.MethodListSessions, c2protocol.ListParams{}, "task-1", ""))
	if len(resps) != 3 || resps[0].Error == nil || resps[0].Error.Code != c2protocol.CodeParseError {
		t.Fatalf("parse error responses = %+v", resps)
	}
	if resps[1].Error != nil || resps[2].Error != nil {
		t.Fatalf("loop did not recover after parse error: %+v", resps)
	}
}

type limitedAdapter struct {
	*mockAdapter
	ops []string
}

func (l *limitedAdapter) Operations() []string { return l.ops }

func TestServeSimulatedCrashWritesNoResponse(t *testing.T) {
	params := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-1", SessionID: mockSessionOne,
		CommandKind: "shell", Command: "mock:crash",
	}
	params.CommandHash = c2protocol.CanonicalCommandHash(params.CommandKind, params.OperationID, params.Command, params.Args, params.TimeoutSec)
	resps, code, _ := runAdapter(t, newMockAdapter("c2-mock"), hs("h"),
		callReq("1", c2protocol.MethodTaskExecute, params, "task-1", "act-1"))
	if code != ExitSimulatedCrash {
		t.Fatalf("crash exit code = %d, want %d", code, ExitSimulatedCrash)
	}
	if len(resps) != 1 {
		t.Fatalf("crash wrote %d responses, want only the handshake (%+v)", len(resps), resps)
	}
}

func TestNewRejectsUnknownProvider(t *testing.T) {
	if _, err := New("metasploit", "c2-x"); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if prov, ok := ProviderForPluginID("c2-mock"); !ok || prov != "mock" {
		t.Fatalf("ProviderForPluginID(c2-mock) = %q,%v", prov, ok)
	}
	if _, ok := ProviderForPluginID("evil"); ok {
		t.Fatal("unknown plugin id accepted as builtin provider")
	}
}
