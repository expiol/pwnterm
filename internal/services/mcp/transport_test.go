package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

type rpcEnvelope struct {
	ID     *int64          `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

func initializeResult(id int64) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"serverInfo":   map[string]any{"name": "test-server", "version": "9.9"},
			"capabilities": map[string]any{"tools": map[string]any{"listChanged": true}},
		},
	}
}

func toolsListResult(id int64) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"tools": []map[string]any{
				{"name": "scan", "description": "run a scan", "inputSchema": map[string]any{"type": "object"}},
			},
		},
	}
}

func TestHTTPTransportInitializeListAndCall(t *testing.T) {
	var gotInitializedNotification bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env rpcEnvelope
		if err := json.Unmarshal(body, &env); err != nil {
			t.Errorf("server decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch env.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-1")
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(initializeResult(*env.ID))
		case "notifications/initialized":
			if env.ID != nil {
				t.Errorf("initialized notification must not carry an id, got %d", *env.ID)
			}
			if r.Header.Get("Mcp-Session-Id") != "sess-1" {
				t.Errorf("expected session id echoed on notification, got %q", r.Header.Get("Mcp-Session-Id"))
			}
			gotInitializedNotification = true
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			// Answer over SSE, interleaving a notification before the response.
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"level\":\"info\"}}\n\n")
			payload, _ := json.Marshal(toolsListResult(*env.ID))
			fmt.Fprintf(w, "data: %s\n\n", payload)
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
	defer srv.Close()

	client := NewClient("http-test", &McpHTTPServerConfig{URL: srv.URL})
	var gotNotification string
	client.SetNotificationHandler(func(method string, _ any) { gotNotification = method })

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	defer client.Disconnect()

	if !gotInitializedNotification {
		t.Fatal("server never received the initialized notification")
	}
	if info := client.GetServerInfo(); info == nil || info.Name != "test-server" {
		t.Fatalf("GetServerInfo() = %+v, want name test-server", info)
	}

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "scan" {
		t.Fatalf("ListTools() = %+v, want one tool named scan", tools)
	}
	if gotNotification != "notifications/message" {
		t.Fatalf("SSE notification not dispatched, got %q", gotNotification)
	}

	out, err := client.CallTool(ctx, "scan", map[string]any{"target": "example.test"})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if m, ok := out.(map[string]any); !ok || m["content"] != "done" {
		t.Fatalf("CallTool() = %#v, want content=done", out)
	}
}

func TestWebSocketTransportInitializeListAndCall(t *testing.T) {
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var env rpcEnvelope
			if err := json.Unmarshal(data, &env); err != nil {
				continue
			}
			switch env.Method {
			case "initialize":
				_ = conn.WriteJSON(initializeResult(*env.ID))
			case "notifications/initialized":
				// notifications get no reply
			case "tools/list":
				_ = conn.WriteJSON(toolsListResult(*env.ID))
			case "tools/call":
				_ = conn.WriteJSON(map[string]any{
					"jsonrpc": "2.0", "id": *env.ID,
					"result": map[string]any{"content": "done"},
				})
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	client := NewClient("ws-test", &McpWebSocketServerConfig{URL: wsURL})

	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect() error = %v", err)
	}
	defer client.Disconnect()

	if info := client.GetServerInfo(); info == nil || info.Name != "test-server" {
		t.Fatalf("GetServerInfo() = %+v, want name test-server", info)
	}

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools() error = %v", err)
	}
	if len(tools) != 1 || tools[0].Name != "scan" {
		t.Fatalf("ListTools() = %+v, want one tool named scan", tools)
	}

	out, err := client.CallTool(ctx, "scan", map[string]any{"target": "example.test"})
	if err != nil {
		t.Fatalf("CallTool() error = %v", err)
	}
	if m, ok := out.(map[string]any); !ok || m["content"] != "done" {
		t.Fatalf("CallTool() = %#v, want content=done", out)
	}
}
