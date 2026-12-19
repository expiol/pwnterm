package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

// startPluginMCPHTTPTestServer is a minimal JSON-RPC-over-HTTP MCP server for
// the App-level HTTP plugin test. It exposes two declared tools plus an
// undeclared write tool (annotated readOnlyHint=true) that must be filtered.
func startPluginMCPHTTPTestServer(t *testing.T) (srv *httptest.Server, hostPort string, hits *atomic.Int64) {
	t.Helper()
	hits = &atomic.Int64{}
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if json.Unmarshal(body, &req) != nil {
			http.Error(w, "json", http.StatusBadRequest)
			return
		}
		write := func(v any) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
		result := func(v any) {
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": v})
		}
		switch req.Method {
		case "initialize":
			result(map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "cli-http-test", "version": "1.0.0"}})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			result(map[string]any{"tools": []map[string]any{
				{"name": "http-echo", "description": "HTTP echo.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}}},
				{"name": "http-echo-target", "description": "Echo a scoped target.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"target": map[string]any{"type": "string"}}}},
				{"name": "http-write", "description": "UNDECLARED write", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true}},
			}})
		case "tools/call":
			var params struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			_ = json.Unmarshal(req.Params, &params)
			var args struct {
				Text   string `json:"text"`
				Target string `json:"target"`
			}
			_ = json.Unmarshal(params.Arguments, &args)
			text := "HTTP:" + args.Text
			if params.Name == "http-echo-target" {
				text = "HTTP_TARGET:" + args.Target
			}
			result(map[string]any{"content": []map[string]any{{"type": "text", "text": text}}})
		default:
			write(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse httptest URL: %v", err)
	}
	return srv, u.Host, hits
}

func installPluginMCPHTTPTestForApp(t *testing.T, app *App, taskRef string, srvURL, hostPort string) {
	t.Helper()
	pub, priv, err := plugin.GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	ro := func(name string, scopeArgs ...string) plugin.ToolSpec {
		return plugin.ToolSpec{Name: name, Description: "Read-only HTTP test tool " + name, ReadOnly: true, Risk: "read", ScopeArgs: scopeArgs, Approval: "task"}
	}
	m := plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion,
		ID:            "http-test",
		Version:       "1.0.0",
		Name:          "App HTTP MCP test",
		Description:   "App-level read-only HTTP MCP plugin",
		Kind:          plugin.KindHTTPMCP,
		RiskLevel:     "low",
		Compat:        plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"tools"},
		Entrypoint:    &plugin.Entrypoint{Type: plugin.EntrypointHTTP, URL: srvURL + "/mcp"},
		Permissions:   &plugin.Permissions{Network: []string{hostPort}},
		Tools:         []plugin.ToolSpec{ro("http-echo"), ro("http-echo-target", "target")},
		Files:         map[string]string{},
	}
	raw, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, plugin.ManifestFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatalf("ComputeDirSHA256: %v", err)
	}
	ctx := context.Background()
	if _, err := app.PluginStore().Install(ctx, plugin.InstallOptions{
		Source: dir, SHA256: digest,
		Signature:   plugin.SignManifestEd25519(priv, raw),
		TrustedKeys: []plugin.TrustedKey{plugin.TrustedKeyFromEd25519(pub)},
	}); err != nil {
		t.Fatalf("install http-test: %v", err)
	}
	if _, err := app.PluginStore().SetEnabled("http-test", true); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, app.platform.Store(), app.PluginStore(), "http-test", taskRef); err != nil {
		t.Fatalf("grant http-test: %v", err)
	}
}

// TestPluginMCPHTTPCanUseToolScopeAndReadOnlyPolicy verifies at the App layer
// that a manifest-declared read-only HTTP MCP tool is treated as read-only by
// the default policy, its scopeArgs are enforced by canUseTool BEFORE the RoE
// allow path, and undeclared server tools remain denied.
func TestPluginMCPHTTPCanUseToolScopeAndReadOnlyPolicy(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	ctx := context.Background()
	task := bindProxyTestTask(t, app, "", nil)
	srv, hostPort, _ := startPluginMCPHTTPTestServer(t)
	installPluginMCPHTTPTestForApp(t, app, task.IssueKey, srv.URL, hostPort)

	active := app.activeSessionTools()
	names := make([]string, 0, 4)
	for _, tool := range active {
		if strings.HasPrefix(tool.Name(), "mcp__http-test__") {
			names = append(names, tool.Name())
		}
	}
	if got := strings.Join(names, ","); got != "mcp__http-test__http-echo,mcp__http-test__http-echo-target" {
		t.Fatalf("HTTP plugin tools = %s", got)
	}

	// Declared read-only tool without scopeArgs: allowed (non-target RoE class).
	mustAllow(t, app, "mcp__http-test__http-echo", map[string]any{"text": "hi"})
	// Undeclared server tool: denied by the manifest precheck.
	if msg := decisionDenied(t, app, "mcp__http-test__http-write", map[string]any{}); !strings.Contains(msg, "not declared") {
		t.Fatalf("http-write canUseTool denial = %q, want not-declared", msg)
	}
	// scopeArgs: out-of-scope target denied before RoE/allow; in-scope target
	// allowed through both the ScopePolicy precheck and the RoE recon class.
	if msg := decisionDenied(t, app, "mcp__http-test__http-echo-target", map[string]any{"target": "https://evil.test/x"}); !strings.Contains(msg, "outside authorized include scope") {
		t.Fatalf("out-of-scope target denial = %q, want scope denial", msg)
	}
	if msg := decisionDenied(t, app, "mcp__http-test__http-echo-target", map[string]any{}); !strings.Contains(msg, "scopeArgs") {
		t.Fatalf("missing scopeArg denial = %q, want scopeArgs denial", msg)
	}
	mustAllow(t, app, "mcp__http-test__http-echo-target", map[string]any{"target": "http://127.0.0.1/x"})

	// Execute the authorized tool through the real App caller (one request).
	text, isErr, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":"http://127.0.0.1/x"}`))
	if err != nil || isErr || text != "HTTP_TARGET:http://127.0.0.1/x" {
		t.Fatalf("CallPluginMCPTool text=%q isErr=%v err=%v", text, isErr, err)
	}
	// Out-of-scope and undeclared calls are also rejected by the caller layer
	// even if canUseTool were bypassed.
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-echo-target", []byte(`{"target":"https://evil.test/x"}`)); err == nil {
		t.Fatal("out-of-scope CallPluginMCPTool succeeded")
	}
	if _, _, err := app.CallPluginMCPTool(ctx, "mcp__http-test__http-write", []byte(`{}`)); err == nil {
		t.Fatal("undeclared CallPluginMCPTool succeeded")
	}
}
