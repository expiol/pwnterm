package main_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestBuiltinMCPAdapterSubcommandE2E runs the real built pwnterm binary as the
// hidden builtin adapter (`pwnterm __plugin-adapter mcp-cve-kb`) over a real
// NDJSON stdin/stdout pipe. This is the process the mcplauncher spawns with a
// clean env; the adapter must speak JSON-RPC 2.0 on stdout and never log there.
func TestBuiltinMCPAdapterSubcommandE2E(t *testing.T) {
	home := t.TempDir()
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"e2e","version":"1"},"capabilities":{}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"lookup-cve","arguments":{"cve":"CVE-2021-44228"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"write_note","arguments":{"note":"e2e"}}}`,
	}, "\n") + "\n"
	res := runCLIWithInput(t, home, input, nil, "__plugin-adapter", "mcp-cve-kb")
	if res.exitCode != 0 {
		t.Fatalf("__plugin-adapter mcp-cve-kb exit=%d stderr=%q", res.exitCode, res.stderr)
	}
	responses := map[float64]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(res.stdout), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var env map[string]any
		if err := json.Unmarshal([]byte(line), &env); err != nil {
			t.Fatalf("stdout is not pure NDJSON JSON-RPC (diagnostics leaked?): line=%q stderr=%q", line, res.stderr)
		}
		id, _ := env["id"].(float64)
		responses[id] = env
	}
	if len(responses) != 4 {
		t.Fatalf("responses = %d, want 4 (notification gets no response): %q", len(responses), res.stdout)
	}
	if responses[1]["result"] == nil {
		t.Fatalf("initialize failed: %v", responses[1])
	}
	listResult := responses[2]["result"].(map[string]any)
	tools := listResult["tools"].([]any)
	names := map[string]bool{}
	for _, raw := range tools {
		names[raw.(map[string]any)["name"].(string)] = true
	}
	for _, want := range []string{"lookup-cve", "search-cves", "write_note"} {
		if !names[want] {
			t.Errorf("real builtin adapter tools/list missing %q: %v", want, names)
		}
	}
	if got := responses[3]["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string); !strings.Contains(got, "Log4Shell") {
		t.Errorf("lookup-cve output missing Log4Shell: %q", got)
	}
	// The adapter deliberately still answers write_note if called directly; the
	// launcher (mcplauncher tests) must hide it from the host tool surface.
	if responses[4]["result"] == nil {
		t.Errorf("write_note was expected to be answerable by the reference adapter: %v", responses[4])
	}
}
