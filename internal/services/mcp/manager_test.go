package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// newHTTPMCPServer returns an httptest server that speaks enough of the
// streamable-HTTP MCP protocol (initialize / tools/list / tools/call) for the
// connection manager to complete a full connect + list + call cycle.
func newHTTPMCPServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env rpcEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch env.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(initializeResult(*env.ID))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(toolsListResult(*env.ID))
		case "tools/call":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": *env.ID,
				"result": map[string]any{"content": "done"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func writeMCPConfig(t *testing.T, contents string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoadConfigParsesConcreteTransportTypes guards the regression where
// LoadConfig unmarshalled into a map of the McpServerConfig interface, which
// encoding/json rejects, so no servers were ever registered from disk.
func TestLoadConfigParsesConcreteTransportTypes(t *testing.T) {
	cfg := `{
	  "mcpServers": {
	    "stdiosrv": {"type": "stdio", "command": "echo", "args": ["hi"]},
	    "httpsrv":  {"type": "http", "url": "https://example.test/mcp"}
	  }
	}`
	m := NewConnectionManager()
	m.configPath = writeMCPConfig(t, cfg)

	if err := m.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	conns := m.GetConnections()
	if len(conns) != 2 {
		t.Fatalf("GetConnections() = %d servers, want 2 (%+v)", len(conns), conns)
	}

	stdio, ok := conns["stdiosrv"]
	if !ok {
		t.Fatal("stdiosrv not registered")
	}
	if stdio.Type != ServerConnectionPending {
		t.Errorf("stdiosrv status = %q, want pending", stdio.Type)
	}
	if _, ok := stdio.Config.McpServerConfig.(*McpStdioServerConfig); !ok {
		t.Errorf("stdiosrv config = %T, want *McpStdioServerConfig", stdio.Config.McpServerConfig)
	}

	httpsrv := conns["httpsrv"]
	if httpsrv == nil {
		t.Fatal("httpsrv not registered")
	}
	if _, ok := httpsrv.Config.McpServerConfig.(*McpHTTPServerConfig); !ok {
		t.Errorf("httpsrv config = %T, want *McpHTTPServerConfig", httpsrv.Config.McpServerConfig)
	}
}

// TestLoadConfigSurfacesMalformedEntriesAsFailed verifies a single bad entry
// does not discard the whole file and is reported as a failed connection.
func TestLoadConfigSurfacesMalformedEntriesAsFailed(t *testing.T) {
	cfg := `{
	  "mcpServers": {
	    "good": {"type": "stdio", "command": "echo"},
	    "bad":  {"type": "nonsense-transport"}
	  }
	}`
	m := NewConnectionManager()
	m.configPath = writeMCPConfig(t, cfg)

	if err := m.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	conns := m.GetConnections()
	if conns["good"] == nil || conns["good"].Type != ServerConnectionPending {
		t.Errorf("good server = %+v, want pending", conns["good"])
	}
	if conns["bad"] == nil || conns["bad"].Type != ServerConnectionFailed {
		t.Errorf("bad server = %+v, want failed", conns["bad"])
	}
}

func TestLoadConfigMissingFileIsOK(t *testing.T) {
	m := NewConnectionManager()
	m.configPath = filepath.Join(t.TempDir(), "does-not-exist.json")
	if err := m.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() on missing file error = %v, want nil", err)
	}
	if len(m.GetConnections()) != 0 {
		t.Fatalf("expected no connections from missing file")
	}
}

// TestConnectRegistersToolsAndRoutesCalls exercises the full manager-driven
// connect cycle: LoadConfig -> Connect -> tool registration -> CallTool. This
// path had zero coverage and was fully broken (the Connect type switch never
// matched the ScopedMcpServerConfig wrapper stored on the connection).
func TestConnectRegistersToolsAndRoutesCalls(t *testing.T) {
	srv := newHTTPMCPServer(t)
	defer srv.Close()

	cfg := fmt.Sprintf(`{"mcpServers":{"httpsrv":{"type":"http","url":%q}}}`, srv.URL)
	m := NewConnectionManager()
	m.configPath = writeMCPConfig(t, cfg)
	if err := m.LoadConfig(); err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}

	ctx := context.Background()
	if err := m.Connect(ctx, "httpsrv"); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	defer m.DisconnectAll()

	conns := m.GetConnections()
	if conns["httpsrv"] == nil || !conns["httpsrv"].IsConnected() {
		t.Fatalf("httpsrv not connected: %+v", conns["httpsrv"])
	}

	tools := m.GetTools()
	if len(tools) != 1 || tools[0].Name != "mcp__httpsrv__scan" {
		t.Fatalf("GetTools() = %+v, want one tool mcp__httpsrv__scan", tools)
	}

	out, err := m.CallTool(ctx, "mcp__httpsrv__scan", map[string]any{"target": "example.test"})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if mp, ok := out.(map[string]any); !ok || mp["content"] != "done" {
		t.Fatalf("CallTool() = %#v, want content=done", out)
	}
}

// TestAddServerThenConnect covers programmatic server management (AddServer with
// a concrete config, then Connect). It specifically guards the scoped-config
// unwrap: AddServer stores a ScopedMcpServerConfig and Connect must hand the
// embedded transport config to the client.
func TestAddServerThenConnect(t *testing.T) {
	srv := newHTTPMCPServer(t)
	defer srv.Close()

	m := NewConnectionManager()
	m.configPath = filepath.Join(t.TempDir(), "mcp.json")

	if err := m.AddServer("httpsrv", &McpHTTPServerConfig{Type: TransportHTTP, URL: srv.URL}, ConfigScopeUser); err != nil {
		t.Fatalf("AddServer() error = %v", err)
	}
	if err := m.Connect(context.Background(), "httpsrv"); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	defer m.DisconnectAll()

	if tools := m.GetTools(); len(tools) != 1 || tools[0].Name != "mcp__httpsrv__scan" {
		t.Fatalf("GetTools() = %+v, want mcp__httpsrv__scan", tools)
	}
}
