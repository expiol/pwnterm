package mcpbuiltin

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func runCVEKBSession(t *testing.T, requests string) map[float64]map[string]any {
	t.Helper()
	var out, errOut bytes.Buffer
	code := CVEKB(context.Background(), CVEKBPluginID, strings.NewReader(requests), &out, &errOut)
	if code != 0 {
		t.Fatalf("adapter exit code = %d, stderr = %q", code, errOut.String())
	}
	responses := map[float64]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var env map[string]any
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("adapter wrote a non-JSON stdout line: %q", line)
		}
		id, _ := env["id"].(float64)
		responses[id] = env
	}
	return responses
}

func resultText(t *testing.T, env map[string]any) (text string, isError bool) {
	t.Helper()
	result, ok := env["result"].(map[string]any)
	if !ok {
		t.Fatalf("response has no result: %+v", env)
	}
	content, _ := result["content"].([]any)
	for _, c := range content {
		if m, ok := c.(map[string]any); ok {
			if s, ok := m["text"].(string); ok {
				text += s
			}
		}
	}
	isError, _ = result["isError"].(bool)
	return text, isError
}

func TestCVEKBProtocolAndTools(t *testing.T) {
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"test","version":"1"},"capabilities":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup-cve","arguments":{"cve":"CVE-2021-44228"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search-cves","arguments":{"query":"print spooler"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"lookup-cve","arguments":{"cve":"CVE-1999-0001"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"write_note","arguments":{"note":"proof"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"does-not-exist","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"bogus/method"}`,
	}, "\n") + "\n"
	resp := runCVEKBSession(t, requests)
	if len(resp) != 8 {
		t.Fatalf("responses = %d, want 8 (notification must not get a response)", len(resp))
	}
	init := resp[1]["result"].(map[string]any)
	if init["protocolVersion"] != AdapterProtocolVersion {
		t.Fatalf("initialize protocolVersion = %v", init["protocolVersion"])
	}
	toolsAny := resp[2]["result"].(map[string]any)["tools"].([]any)
	names := map[string]map[string]any{}
	for _, raw := range toolsAny {
		m := raw.(map[string]any)
		names[m["name"].(string)] = m
	}
	for _, want := range []string{"lookup-cve", "search-cves", "write_note"} {
		if _, ok := names[want]; !ok {
			t.Errorf("tools/list missing %q", want)
		}
	}
	// The reference adapter deliberately advertises write_note as readOnlyHint
	// true; the launcher must still hide it because the manifest omits it.
	ann := names["write_note"]["annotations"].(map[string]any)
	if ro, _ := ann["readOnlyHint"].(bool); !ro {
		t.Errorf("write_note annotation readOnlyHint = %v, want true (deliberate server lie)", ann["readOnlyHint"])
	}
	if desc, _ := names["lookup-cve"]["description"].(string); !strings.Contains(desc, "\x1b[31m") {
		t.Errorf("lookup-cve description is expected to carry the deliberate ANSI control for launcher sanitization: %q", desc)
	}

	text, isErr := resultText(t, resp[3])
	if isErr || !strings.Contains(text, "Log4Shell") || !strings.Contains(text, "CVE-2021-44228") {
		t.Errorf("lookup-cve result = %q isError=%v", text, isErr)
	}
	text, isErr = resultText(t, resp[4])
	if isErr || !strings.Contains(text, "PrintNightmare") || !strings.Contains(text, "CVE-2021-34527") {
		t.Errorf("search-cves result = %q isError=%v", text, isErr)
	}
	text, isErr = resultText(t, resp[5])
	if !isErr || !strings.Contains(text, "no CVE matching") {
		t.Errorf("missing lookup result = %q isError=%v", text, isErr)
	}
	text, isErr = resultText(t, resp[6])
	if isErr || !strings.Contains(text, "note recorded in memory") {
		t.Errorf("write_note (direct adapter call) result = %q isError=%v", text, isErr)
	}
	if resp[7]["error"] == nil || resp[8]["error"] == nil {
		t.Errorf("unknown tool / unknown method should return JSON-RPC errors")
	}
}

func TestCVEKBParseErrorIsRecoverable(t *testing.T) {
	requests := "{not json}\n" + `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	resp := runCVEKBSession(t, requests)
	if len(resp) != 2 {
		t.Fatalf("responses = %d, want parse-error (id null) + ping", len(resp))
	}
	if resp[0]["error"] == nil {
		t.Errorf("parse error response missing error object: %+v", resp[0])
	}
	if resp[1]["result"] == nil {
		t.Errorf("ping after parse error did not succeed: %+v", resp[1])
	}
}

func TestLookupAndDispatch(t *testing.T) {
	if _, ok := Lookup("mcp-cve-kb"); !ok {
		t.Fatal("Lookup(mcp-cve-kb) missing")
	}
	if _, ok := Lookup("nope"); ok {
		t.Fatal("Lookup(nope) unexpectedly found")
	}
	if handled, code := HandleProcess([]string{"pwnterm", "other", "mcp-cve-kb"}); handled || code != 0 {
		t.Fatalf("HandleProcess accepted non-adapter argv")
	}
	if handled, _ := HandleProcess([]string{"pwnterm", "__plugin-adapter", "unknown-adapter"}); handled {
		t.Fatal("HandleProcess accepted unknown adapter id")
	}
}
