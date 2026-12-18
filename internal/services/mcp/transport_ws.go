package mcp

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/gorilla/websocket"
)

// connectWebSocket dials a WebSocket MCP server and performs the initialize
// handshake. WebSocket is bidirectional, so it reuses the same background
// reader / handler dispatch as stdio.
func (c *Client) connectWebSocket(ctx context.Context, endpoint string, headers map[string]string) error {
	if strings.TrimSpace(endpoint) == "" {
		return fmt.Errorf("mcp websocket transport requires a url")
	}

	header := http.Header{}
	for k, v := range headers {
		header.Set(k, v)
	}

	dialer := *websocket.DefaultDialer
	dialer.Subprotocols = []string{"mcp"}
	conn, resp, err := dialer.DialContext(ctx, endpoint, header)
	if err != nil {
		if resp != nil {
			_ = resp.Body.Close()
			return fmt.Errorf("mcp websocket dial %s: %w (status %s)", endpoint, err, resp.Status)
		}
		return fmt.Errorf("mcp websocket dial %s: %w", endpoint, err)
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}

	c.wsConn = conn
	go c.readWSLoop(conn)

	if err := c.initialize(ctx); err != nil {
		_ = conn.Close()
		c.wsConn = nil
		return err
	}
	c.connected = true
	return nil
}

// readWSLoop reads discrete JSON-RPC frames from the websocket and dispatches
// each to the shared handler until the connection closes.
func (c *Client) readWSLoop(conn *websocket.Conn) {
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			c.markDisconnected(fmt.Sprintf("mcp websocket closed: %v", err))
			return
		}
		c.dispatchMessage(data)
	}
}
