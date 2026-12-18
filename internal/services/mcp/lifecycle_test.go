package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMCPStdioHelperProcess is not a normal test: when re-executed with
// PWNTERM_MCP_HELPER=1 it acts as a stdio MCP server for lifecycle tests. It
// exits via os.Exit so the Go test framework never prints anything to stdout
// that could corrupt the JSON-RPC stream.
func TestMCPStdioHelperProcess(t *testing.T) {
	if os.Getenv("PWNTERM_MCP_HELPER") != "1" {
		t.Skip("helper process only")
	}
	mode := os.Getenv("PWNTERM_MCP_HELPER_MODE")
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMCPLineBytes)
	enc := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var req struct {
			ID     *int64         `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &req); err != nil || req.Method == "" {
			continue
		}
		switch req.Method {
		case "initialize":
			if mode == "hang" {
				continue // never answer handshake
			}
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0", "id": *req.ID,
				"result": map[string]any{
					"protocolVersion": "2024-11-05",
					"serverInfo":      map[string]any{"name": "helper-server", "version": "1.0"},
					"capabilities":    map[string]any{"tools": map[string]any{}},
				},
			})
		case "notifications/initialized":
			// notification: no response
		case "tools/list":
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0", "id": *req.ID,
				"result": map[string]any{"tools": []map[string]any{
					{"name": "scan", "description": "helper scan", "inputSchema": map[string]any{"type": "object"}},
				}},
			})
		case "tools/call":
			args, _ := req.Params["arguments"].(map[string]any)
			target, _ := args["target"].(string)
			switch target {
			case "crash":
				os.Exit(7) // simulate a crash before answering
			case "hang":
				continue
			}
			_ = enc.Encode(map[string]any{
				"jsonrpc": "2.0", "id": *req.ID,
				"result": map[string]any{"content": "helper:" + target},
			})
		}
	}
	os.Exit(0)
}

func helperStdioConfig(mode string) *McpStdioServerConfig {
	env := map[string]string{"PWNTERM_MCP_HELPER": "1"}
	if mode != "" {
		env["PWNTERM_MCP_HELPER_MODE"] = mode
	}
	return &McpStdioServerConfig{
		Type:    TransportStdio,
		Command: os.Args[0],
		Args:    []string{"-test.run=^TestMCPStdioHelperProcess$"},
		Env:     env,
	}
}

func newLifecycleManager(t *testing.T, mode string) *ConnectionManager {
	t.Helper()
	m := NewConnectionManager()
	m.configPath = filepath.Join(t.TempDir(), "mcp.json")
	if err := m.AddServer("stdio", helperStdioConfig(mode), ConfigScopeUser); err != nil {
		t.Fatalf("AddServer: %v", err)
	}
	return m
}

func TestStdioMCPProcessSurvivesHandshakeContextCancel(t *testing.T) {
	m := newLifecycleManager(t, "")
	defer m.DisconnectAll()

	ctx, cancel := context.WithCancel(context.Background())
	if err := m.Connect(ctx, "stdio"); err != nil {
		cancel()
		t.Fatalf("Connect: %v", err)
	}
	// This is what App.connectMCPTools does after its 15s connect timeout:
	// canceling the handshake context must NOT kill the stdio process.
	cancel()
	time.Sleep(150 * time.Millisecond)

	conns := m.GetConnections()
	if conns["stdio"] == nil || conns["stdio"].Type != ServerConnectionConnected {
		t.Fatalf("connection after handshake context cancel = %+v, want connected", conns["stdio"])
	}
	out, err := m.CallTool(context.Background(), "mcp__stdio__scan", map[string]any{"target": "alive"})
	if err != nil {
		t.Fatalf("CallTool after handshake context cancel: %v", err)
	}
	mp, ok := out.(map[string]any)
	if !ok || mp["content"] != "helper:alive" {
		t.Fatalf("CallTool result = %#v, want helper:alive", out)
	}
}

func TestStdioMCPCrashMarksFailedAndAutoReconnects(t *testing.T) {
	m := newLifecycleManager(t, "")
	defer m.DisconnectAll()
	if err := m.Connect(context.Background(), "stdio"); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// The helper exits (status 7) without answering this call.
	if _, err := m.CallTool(context.Background(), "mcp__stdio__scan", map[string]any{"target": "crash"}); err == nil {
		t.Fatal("CallTool against crashing helper unexpectedly succeeded")
	}

	// The exit handler must mark the connection failed and drop stale tools.
	deadline := time.Now().Add(3 * time.Second)
	for {
		conns := m.GetConnections()
		if conns["stdio"] != nil && conns["stdio"].Type == ServerConnectionFailed {
			if conns["stdio"].Error == "" || !strings.Contains(strings.ToLower(conns["stdio"].Error), "exit") {
				t.Fatalf("failed connection error = %q, want process exit detail", conns["stdio"].Error)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection was not marked failed after crash: %+v", conns["stdio"])
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, tool := range m.GetTools() {
		if tool.Name == "mcp__stdio__scan" {
			t.Fatalf("stale tool still registered after crash: %+v", tool)
		}
	}

	// A subsequent tool call should reconnect transparently and succeed.
	out, err := m.CallTool(context.Background(), "mcp__stdio__scan", map[string]any{"target": "after-crash"})
	if err != nil {
		t.Fatalf("CallTool did not auto-reconnect after crash: %v", err)
	}
	mp, ok := out.(map[string]any)
	if !ok || mp["content"] != "helper:after-crash" {
		t.Fatalf("CallTool after reconnect = %#v, want helper:after-crash", out)
	}
	conns := m.GetConnections()
	if conns["stdio"] == nil || conns["stdio"].Type != ServerConnectionConnected {
		t.Fatalf("connection after auto-reconnect = %+v, want connected", conns["stdio"])
	}
}

func TestStdioMCPHandshakeTimeoutKillsAndDoesNotLeakProcess(t *testing.T) {
	// A server that never answers initialize must fail the bounded handshake and
	// be torn down, while normal servers keep running after the context ends.
	m := newLifecycleManager(t, "hang")
	defer m.DisconnectAll()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := m.Connect(ctx, "stdio")
	if err == nil {
		t.Fatal("Connect against a hanging handshake unexpectedly succeeded")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("handshake timeout took too long: %v", time.Since(start))
	}
	conns := m.GetConnections()
	if conns["stdio"] == nil || conns["stdio"].Type != ServerConnectionFailed {
		t.Fatalf("hanging server connection = %+v, want failed", conns["stdio"])
	}
	if _, ok := m.GetClient("stdio"); ok {
		t.Fatal("failed handshake left a client registered")
	}
	if tools := m.GetTools(); len(tools) != 0 {
		t.Fatalf("failed handshake left tools: %+v", tools)
	}
}

func TestStdioMCPProcessExitWithoutConnectedClientIsCleanedUp(t *testing.T) {
	// Direct client lifecycle: Disconnect after a failed handshake must kill the
	// helper process instead of leaving it running.
	c := NewClient("stdio", helperStdioConfig("hang"))
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	if err := c.Connect(ctx); err == nil {
		t.Fatal("Connect unexpectedly succeeded")
	}
	if !c.TransportDead() {
		t.Fatal("client not marked dead after failed handshake")
	}
	// Disconnect must be idempotent and quick.
	done := make(chan struct{})
	go func() { _ = c.Disconnect(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Disconnect hung after failed handshake")
	}
}
