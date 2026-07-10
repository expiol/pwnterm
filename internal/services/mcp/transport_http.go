package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
)

// httpTransport speaks the MCP Streamable HTTP transport: each JSON-RPC request
// is POSTed to a single endpoint, and the server answers either with a single
// application/json body or a text/event-stream (SSE) carrying the response
// (and possibly interleaved notifications). A server-assigned Mcp-Session-Id is
// echoed back on subsequent requests.
type httpTransport struct {
	endpoint string
	headers  map[string]string
	client   *http.Client

	mu        sync.Mutex
	sessionID string
}

func newHTTPTransport(endpoint string, headers map[string]string) *httpTransport {
	return &httpTransport{
		endpoint: strings.TrimSpace(endpoint),
		headers:  headers,
		// No client-level timeout: request lifetime is bounded by the caller's
		// context (Call applies a default deadline when none is supplied).
		client: &http.Client{},
	}
}

// connectHTTP wires an HTTP streamable transport onto the client and performs
// the initialize handshake.
func (c *Client) connectHTTP(ctx context.Context, endpoint string, headers map[string]string) error {
	if strings.TrimSpace(endpoint) == "" {
		return fmt.Errorf("mcp http transport requires a url")
	}
	c.httpTransport = newHTTPTransport(endpoint, headers)
	if err := c.initialize(ctx); err != nil {
		c.httpTransport = nil
		return err
	}
	c.connected = true
	return nil
}

// roundTrip POSTs a JSON-RPC request and returns the matching response,
// dispatching any notifications delivered on an SSE stream along the way.
func (t *httpTransport) roundTrip(ctx context.Context, req *Request, onNotification func(method string, params any)) (*Response, error) {
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	resp, err := t.do(ctx, data)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	t.captureSession(resp)

	if resp.StatusCode == http.StatusAccepted {
		return nil, fmt.Errorf("mcp http server returned 202 for request %q expecting a response", req.Method)
	}
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return nil, fmt.Errorf("mcp http %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}

	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return readSSEResponse(resp.Body, req.ID, onNotification)
	}

	var out Response
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("mcp http decode response: %w", err)
	}
	return &out, nil
}

// notify POSTs a JSON-RPC notification (no id) and expects the server to accept
// it without a response payload.
func (t *httpTransport) notify(ctx context.Context, method string, params any) error {
	data, err := json.Marshal(Notification{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return err
	}
	resp, err := t.do(ctx, data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	t.captureSession(resp)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode >= 400 {
		return fmt.Errorf("mcp http notify %s: %s", method, resp.Status)
	}
	return nil
}

func (t *httpTransport) do(ctx context.Context, body []byte) (*http.Response, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range t.headers {
		httpReq.Header.Set(k, v)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	t.mu.Lock()
	sid := t.sessionID
	t.mu.Unlock()
	if sid != "" {
		httpReq.Header.Set("Mcp-Session-Id", sid)
	}
	return t.client.Do(httpReq)
}

func (t *httpTransport) captureSession(resp *http.Response) {
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		t.mu.Lock()
		t.sessionID = sid
		t.mu.Unlock()
	}
}

// readSSEResponse consumes an SSE stream, dispatching notifications and
// returning the first response whose id matches reqID.
func readSSEResponse(body io.Reader, reqID int64, onNotification func(method string, params any)) (*Response, error) {
	scanner := bufio.NewScanner(body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMCPLineBytes)

	var payload strings.Builder
	consume := func() (*Response, bool) {
		if payload.Len() == 0 {
			return nil, false
		}
		raw := payload.String()
		payload.Reset()

		var probe struct {
			Method string `json:"method"`
		}
		if err := json.Unmarshal([]byte(raw), &probe); err != nil {
			return nil, false
		}
		if probe.Method != "" {
			// A server-initiated notification or request; forward notifications.
			var notif Notification
			if json.Unmarshal([]byte(raw), &notif) == nil && onNotification != nil {
				onNotification(notif.Method, notif.Params)
			}
			return nil, false
		}
		var resp Response
		if err := json.Unmarshal([]byte(raw), &resp); err != nil {
			return nil, false
		}
		if resp.ID == reqID {
			return &resp, true
		}
		return nil, false
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" { // event boundary
			if resp, ok := consume(); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") { // comment/heartbeat
			continue
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			payload.WriteString(strings.TrimPrefix(after, " "))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if resp, ok := consume(); ok { // stream ended without a trailing blank line
		return resp, nil
	}
	return nil, fmt.Errorf("mcp http stream closed without a response to request %d", reqID)
}
