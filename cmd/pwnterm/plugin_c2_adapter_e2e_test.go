package main_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// TestBuiltinC2MockAdapterSubcommandE2E runs the real built pwnterm binary as
// the hidden builtin C2 adapter (`pwnterm __plugin-adapter c2-mock`) over a
// real NDJSON stdin/stdout pipe — the exact process the c2broker spawns with a
// clean env. It proves the first-party registration (cmd/pwnterm/
// plugin_adapter_c2_register.go) and the wire contract end to end.
func TestBuiltinC2MockAdapterSubcommandE2E(t *testing.T) {
	home := t.TempDir()
	hash := c2protocol.CanonicalCommandHash("shell", "", "id", nil, 30)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"h","method":"c2.handshake","params":{"protocol":"pwnterm-c2/1","pwntermVersion":"3.3.0","pwntermTaskId":"task-1"}}`,
		`{"jsonrpc":"2.0","id":"1","method":"c2.list_sessions","params":{"pwntermTaskId":"task-1"}}`,
		`{"jsonrpc":"2.0","id":"2","method":"c2.task_execute","params":{"pwntermTaskId":"task-1","actionId":"act-e2e","sessionId":"mock-sess-1","commandKind":"shell","command":"id","commandHash":"` + hash + `","timeoutSec":30}}`,
		`{"jsonrpc":"2.0","id":"3","method":"c2.task_output","params":{"pwntermTaskId":"task-1","actionId":"act-e2e","providerTaskId":"mock:act-e2e:` + hash + `"}}`,
		`{"jsonrpc":"2.0","id":"4","method":"c2.task_stop","params":{"pwntermTaskId":"task-1","actionId":"act-e2e","providerTaskId":"mock:act-e2e:` + hash + `"}}`,
	}, "\n") + "\n"
	res := runCLIWithInput(t, home, input, nil, "__plugin-adapter", "c2-mock")
	if res.exitCode != 0 {
		t.Fatalf("__plugin-adapter c2-mock exit=%d stderr=%q stdout=%q", res.exitCode, res.stderr, res.stdout)
	}
	responses := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(res.stdout), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var env map[string]any
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("stdout is not pure NDJSON JSON-RPC (diagnostics leaked?): line=%q stderr=%q", line, res.stderr)
		}
		id, _ := env["id"].(string)
		responses[id] = env
	}
	if len(responses) != 5 {
		t.Fatalf("responses = %d, want 5: %q", len(responses), res.stdout)
	}
	envelope := func(id string) map[string]any {
		t.Helper()
		resp := responses[id]
		if resp == nil || resp["error"] != nil {
			t.Fatalf("response %s = %v", id, resp)
		}
		env, ok := resp["result"].(map[string]any)
		if !ok {
			t.Fatalf("response %s result is not an envelope: %v", id, resp["result"])
		}
		return env
	}
	hs := envelope("h")
	hsData, _ := hs["data"].(map[string]any)
	if hsData["protocol"] != "pwnterm-c2/1" || hsData["provider"] != "mock" || hsData["adapter"] != "c2-mock" {
		t.Fatalf("handshake = %v", hs)
	}
	if ops, _ := hsData["operations"].([]any); len(ops) != 6 {
		t.Fatalf("handshake operations = %v", hsData["operations"])
	}
	sessions := envelope("1")
	if sessions["status"] != "ok" || !strings.Contains(mustMarshalForTest(t, sessions["data"]), "mock-sess-1") {
		t.Fatalf("list_sessions = %v", sessions)
	}
	exec := envelope("2")
	if exec["status"] != "accepted" || exec["taskId"] != "task-1" || exec["retryable"] != false {
		t.Fatalf("task_execute = %v", exec)
	}
	execData, _ := exec["data"].(map[string]any)
	if execData["providerTaskId"] != "mock:act-e2e:"+hash {
		t.Fatalf("providerTaskId = %v", execData["providerTaskId"])
	}
	out := envelope("3")
	if out["status"] != "completed" || !strings.Contains(mustMarshalForTest(t, out["data"]), "[c2-mock]") {
		t.Fatalf("task_output = %v", out)
	}
	if stop := envelope("4"); stop["status"] != "stopped" {
		t.Fatalf("task_stop = %v", stop)
	}
}

func TestBuiltinC2MockAdapterCrashHasNoExecuteResponse(t *testing.T) {
	home := t.TempDir()
	hash := c2protocol.CanonicalCommandHash("shell", "", "mock:crash", nil, 0)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"h","method":"c2.handshake","params":{"protocol":"pwnterm-c2/1","pwntermTaskId":"task-1"}}`,
		`{"jsonrpc":"2.0","id":"2","method":"c2.task_execute","params":{"pwntermTaskId":"task-1","actionId":"act-crash","sessionId":"mock-sess-1","commandKind":"shell","command":"mock:crash","commandHash":"` + hash + `"}}`,
	}, "\n") + "\n"
	res := runCLIWithInput(t, home, input, nil, "__plugin-adapter", "c2-mock")
	if res.exitCode == 0 {
		t.Fatalf("crash adapter exited 0; stderr=%q stdout=%q", res.stderr, res.stdout)
	}
	lines := 0
	for _, line := range strings.Split(strings.TrimSpace(res.stdout), "\n") {
		if strings.TrimSpace(line) != "" {
			lines++
		}
	}
	if lines != 1 {
		t.Fatalf("crash wrote %d stdout frames, want only the handshake response: %q", lines, res.stdout)
	}
	if !strings.Contains(res.stderr, "status 3") && !strings.Contains(res.stderr, "simulated adapter crash") {
		t.Fatalf("stderr missing crash diagnostic: %q", res.stderr)
	}
	// The broker treats this exit (EOF before a response) as unknown_crash;
	// the adapter's own contract is simply "no response frame", which the
	// c2broker ProcessRunner tests assert against CallError{Unknown:true}.
}

func TestBuiltinC2MockAdapterRequiresHandshake(t *testing.T) {
	home := t.TempDir()
	input := `{"jsonrpc":"2.0","id":"1","method":"c2.list_sessions","params":{"pwntermTaskId":"task-1"}}` + "\n"
	res := runCLIWithInput(t, home, input, nil, "__plugin-adapter", "c2-mock")
	if res.exitCode != 0 {
		t.Fatalf("pre-handshake call exit=%d stderr=%q", res.exitCode, res.stderr)
	}
	var resp map[string]any
	line := strings.TrimSpace(res.stdout)
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		t.Fatalf("stdout not JSON-RPC: %q", res.stdout)
	}
	errObj, _ := resp["error"].(map[string]any)
	data, _ := errObj["data"].(map[string]any)
	if errObj == nil || data["errorCode"] != "handshake_required" {
		t.Fatalf("pre-handshake response = %v", resp)
	}
}

func mustMarshalForTest(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
