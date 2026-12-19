package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
	"github.com/expiol/pwnterm/internal/plugin/c2ref"
)

func TestC2BuiltinAdaptersRegistered(t *testing.T) {
	for _, id := range []string{"c2-mock", "c2-caldera", "c2-sliver"} {
		driver, ok := builtinAdapterDrivers[id]
		if !ok || driver == nil {
			t.Fatalf("builtin C2 adapter %q is not registered via registerBuiltinAdapter", id)
		}
	}
	// Not an arbitrary/provider-specifiable registry: unknown ids stay absent
	// and the dispatcher fails closed for them.
	if _, ok := builtinAdapterDrivers["c2-evil"]; ok {
		t.Fatal("unknown c2 adapter id registered")
	}
	if prov, ok := c2ref.ProviderForPluginID("c2-mock"); !ok || prov != "mock" {
		t.Fatalf("c2-mock provider mapping = %q,%v", prov, ok)
	}
}

func TestC2MockBuiltinDriverHandshakeExecuteOutput(t *testing.T) {
	driver := builtinAdapterDrivers["c2-mock"]
	hash := c2protocol.CanonicalCommandHash("shell", "", "id", nil, 0)
	frames := []any{
		c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"h"`), Method: c2protocol.MethodHandshake,
			Params: mustJSONRaw(t, c2protocol.HandshakeParams{Protocol: c2protocol.ProtocolName, PwnTermVersion: "3.3.0", PwntermTaskID: "task-1"})},
		c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"1"`), Method: c2protocol.MethodListSessions,
			Params: mustJSONRaw(t, c2protocol.ListParams{PwntermTaskID: "task-1"})},
		c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"2"`), Method: c2protocol.MethodTaskExecute,
			Params: mustJSONRaw(t, c2protocol.TaskExecuteParams{PwntermTaskID: "task-1", ActionID: "act-1", SessionID: "mock-sess-1", CommandKind: "shell", Command: "id", CommandHash: hash})},
		c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"3"`), Method: c2protocol.MethodTaskOutput,
			Params: mustJSONRaw(t, c2protocol.TaskOutputParams{PwntermTaskID: "task-1", ActionID: "act-1", ProviderTaskID: "mock:act-1:" + hash, CommandHash: hash})},
	}
	var in, out, errb bytes.Buffer
	for _, f := range frames {
		if err := c2protocol.WriteFrame(&in, f); err != nil {
			t.Fatal(err)
		}
	}
	code := driver(context.Background(), "c2-mock", &in, &out, &errb)
	if code != c2ref.ExitOK {
		t.Fatalf("driver exit = %d stderr=%s", code, errb.String())
	}
	fr := c2protocol.NewFrameReader(&out)
	var envs []c2protocol.Envelope
	for {
		line, err := fr.ReadFrame()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read response frame: %v", err)
		}
		var resp c2protocol.Response
		if uerr := json.Unmarshal(line, &resp); uerr != nil || resp.Error != nil {
			t.Fatalf("bad response %s: %v / %+v", line, uerr, resp.Error)
		}
		var env c2protocol.Envelope
		if uerr := json.Unmarshal(resp.Result, &env); uerr != nil {
			t.Fatalf("decode envelope: %v", uerr)
		}
		envs = append(envs, env)
	}
	if len(envs) != 4 {
		t.Fatalf("responses = %d, want 4", len(envs))
	}
	if envs[0].Status != c2protocol.StatusOK || envs[1].Status != c2protocol.StatusOK || envs[2].Status != c2protocol.StatusAccepted || envs[3].Status != c2protocol.StatusCompleted {
		t.Fatalf("statuses = %q %q %q %q", envs[0].Status, envs[1].Status, envs[2].Status, envs[3].Status)
	}
	for i, env := range envs {
		if env.Retryable {
			t.Fatalf("response %d marked retryable", i)
		}
	}
	if !strings.Contains(string(envs[3].Data), "[c2-mock]") {
		t.Fatalf("mock output = %s", envs[3].Data)
	}
}

func TestC2MockBuiltinDriverCrashExitsWithoutResponse(t *testing.T) {
	driver := builtinAdapterDrivers["c2-mock"]
	hash := c2protocol.CanonicalCommandHash("shell", "", "mock:crash", nil, 0)
	var in, out, errb bytes.Buffer
	_ = c2protocol.WriteFrame(&in, c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"h"`), Method: c2protocol.MethodHandshake,
		Params: mustJSONRaw(t, c2protocol.HandshakeParams{Protocol: c2protocol.ProtocolName})})
	_ = c2protocol.WriteFrame(&in, c2protocol.Request{JSONRPC: "2.0", ID: json.RawMessage(`"1"`), Method: c2protocol.MethodTaskExecute,
		Params: mustJSONRaw(t, c2protocol.TaskExecuteParams{PwntermTaskID: "task-1", ActionID: "act-crash", SessionID: "mock-sess-1", CommandKind: "shell", Command: "mock:crash", CommandHash: hash})})
	code := driver(context.Background(), "c2-mock", &in, &out, &errb)
	if code != c2ref.ExitSimulatedCrash {
		t.Fatalf("crash exit = %d, want %d", code, c2ref.ExitSimulatedCrash)
	}
	fr := c2protocol.NewFrameReader(&out)
	lines := 0
	for {
		_, err := fr.ReadFrame()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		lines++
	}
	if lines != 1 {
		t.Fatalf("crash wrote %d frames, want only the handshake", lines)
	}
}

func mustJSONRaw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
