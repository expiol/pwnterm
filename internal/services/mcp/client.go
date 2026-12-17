package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/expiol/pwnterm/internal/utils"
)

// =============================================================================
// MCP Client
// =============================================================================

// Client represents an MCP client.
type Client struct {
	name      string
	config    McpServerConfig
	connected bool
	// closed is set once Disconnect runs. Unlike !connected (which is also the
	// pre-handshake state), it lets Call reject work on a client that a
	// concurrent Disconnect tore down, instead of writing to a dead transport.
	closed bool

	// stdio transport
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.Reader
	stderr io.Reader

	// websocket transport
	wsConn *websocket.Conn

	// http (streamable) transport
	httpTransport *httpTransport

	// writeMu serializes writes to a streaming transport (stdio/ws) so gorilla's
	// single-writer requirement holds and stdin frames never interleave.
	writeMu sync.Mutex

	mu                  sync.Mutex
	requestID           int64
	handlers            map[int64]chan *Response
	notificationHandler func(method string, params any)
	capabilities        *ServerCapabilities
	serverInfo          *ServerInfo
	envHook             func([]string) []string
}

// SetEnvHook configures an environment mutator (e.g. egress proxy variables)
// applied when spawning stdio MCP subprocesses.
func (c *Client) SetEnvHook(hook func([]string) []string) {
	c.envHook = hook
}

// NewClient creates a new MCP client.
func NewClient(name string, config McpServerConfig) *Client {
	return &Client{
		name:     name,
		config:   config,
		handlers: make(map[int64]chan *Response),
	}
}

// Connect connects to the MCP server.
func (c *Client) Connect(ctx context.Context) error {
	c.mu.Lock()
	already := c.connected
	c.mu.Unlock()
	if already {
		return nil
	}

	// The transport connect + initialize handshake must run WITHOUT holding
	// c.mu: initialize -> Call re-acquires c.mu to allocate a request id, so
	// holding it here would self-deadlock. Connect is invoked once per client
	// before it is shared, so the field writes below are safe unlocked.
	switch cfg := c.config.(type) {
	case *McpStdioServerConfig:
		return c.connectStdio(ctx, cfg)
	case *McpHTTPServerConfig:
		return c.connectHTTP(ctx, cfg.URL, cfg.Headers)
	case *McpSSEServerConfig:
		// Modern MCP servers expose a single Streamable-HTTP endpoint that may
		// answer with an SSE stream; the HTTP transport handles both.
		return c.connectHTTP(ctx, cfg.URL, cfg.Headers)
	case *McpWebSocketServerConfig:
		return c.connectWebSocket(ctx, cfg.URL, cfg.Headers)
	default:
		return fmt.Errorf("unsupported transport type: %T", cfg)
	}
}

// connectStdio connects to a stdio-based MCP server.
func (c *Client) connectStdio(ctx context.Context, cfg *McpStdioServerConfig) error {
	// Create command
	cmd := exec.CommandContext(ctx, cfg.Command, cfg.Args...)

	// Set environment
	cmd.Env = os.Environ()
	if c.envHook != nil {
		cmd.Env = c.envHook(cmd.Env)
	}
	for k, v := range cfg.Env {
		cmd.Env = append(cmd.Env, fmt.Sprintf("%s=%s", k, v))
	}

	// Get pipes
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdin pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	// Start command
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start command: %w", err)
	}

	c.cmd = cmd
	c.stdin = stdin
	c.stdout = stdout
	c.stderr = stderr

	// Start reading responses
	go c.readResponses()
	go c.readStderr()

	// Initialize connection
	if err := c.initialize(ctx); err != nil {
		_ = c.Disconnect()
		return err
	}

	c.connected = true
	return nil
}

// Disconnect disconnects from the MCP server.
func (c *Client) Disconnect() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	// Mark closed first so any in-flight or racing Call fails fast with a clear
	// "disconnected" error instead of writing to a transport we are tearing down.
	c.closed = true

	if !c.connected {
		return nil
	}

	// Close stdin
	if c.stdin != nil {
		_ = c.stdin.Close()
	}

	// Kill process
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	}

	// Close websocket
	if c.wsConn != nil {
		_ = c.wsConn.Close()
	}

	c.connected = false
	return nil
}

// =============================================================================
// JSON-RPC Types
// =============================================================================

// Request represents a JSON-RPC request.
type Request struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// Response represents a JSON-RPC response.
type Response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      int64     `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC error.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

// Notification represents a JSON-RPC notification.
type Notification struct {
	JSONRPC string `json:"jsonrpc"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

// =============================================================================
// JSON-RPC Methods
// =============================================================================

// defaultMCPCallTimeout bounds a single JSON-RPC call when the caller did not
// supply its own context deadline.
const defaultMCPCallTimeout = 30 * time.Second

// maxMCPLineBytes is the maximum size of a single newline-delimited JSON-RPC
// message read from a stdio MCP server. The bufio.Scanner default (64KB) is too
// small for large tool results and would silently fail the stream.
const maxMCPLineBytes = 16 * 1024 * 1024

// Call makes a JSON-RPC call.
func (c *Client) Call(ctx context.Context, method string, params any) (any, error) {
	// Honor the caller's deadline when present; otherwise apply a default so a
	// stuck server cannot block the request indefinitely.
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultMCPCallTimeout)
		defer cancel()
	}

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, fmt.Errorf("mcp client %q is disconnected", c.name)
	}
	c.requestID++
	id := c.requestID
	c.mu.Unlock()

	// Create request
	req := &Request{
		JSONRPC: "2.0",
		ID:      id,
		Method:  method,
		Params:  params,
	}

	// HTTP is request/response per POST and does not use the background
	// reader/handler dispatch that stdio and websocket share.
	if c.httpTransport != nil {
		resp, err := c.httpTransport.roundTrip(ctx, req, c.dispatchNotification)
		if err != nil {
			return nil, err
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("RPC error: %s", resp.Error.Message)
		}
		return resp.Result, nil
	}

	// Create response channel
	respChan := make(chan *Response, 1)
	c.mu.Lock()
	c.handlers[id] = respChan
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.handlers, id)
		c.mu.Unlock()
	}()

	// Send request
	if err := c.sendRequest(req); err != nil {
		return nil, err
	}

	// Wait for response
	select {
	case resp := <-respChan:
		if resp.Error != nil {
			return nil, fmt.Errorf("RPC error: %s", resp.Error.Message)
		}
		return resp.Result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// sendRequest sends a JSON-RPC request over the active streaming transport
// (stdio or websocket). HTTP requests are handled directly in Call.
func (c *Client) sendRequest(req *Request) error {
	data, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return c.writeStream(data)
}

// sendNotification sends a JSON-RPC notification (a message with no id, per the
// spec) over whichever transport is active.
func (c *Client) sendNotification(ctx context.Context, method string, params any) error {
	if c.httpTransport != nil {
		return c.httpTransport.notify(ctx, method, params)
	}
	data, err := json.Marshal(Notification{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return err
	}
	return c.writeStream(data)
}

// writeStream writes one framed message to the active streaming transport.
func (c *Client) writeStream(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.wsConn != nil {
		return c.wsConn.WriteMessage(websocket.TextMessage, data)
	}
	if c.stdin == nil {
		return fmt.Errorf("not connected")
	}
	_, err := c.stdin.Write(append(data, '\n'))
	return err
}

// dispatchMessage routes a single decoded JSON-RPC line to the waiting caller
// (by id) or to the notification handler. Shared by the stdio and websocket
// readers.
func (c *Client) dispatchMessage(line []byte) {
	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return
	}
	if resp.ID != 0 {
		c.mu.Lock()
		handler, ok := c.handlers[resp.ID]
		c.mu.Unlock()
		if ok {
			// Non-blocking send: the handler channel is buffered (size 1) and
			// drained once by the waiting caller. A duplicate/late response for
			// an id whose caller already returned would otherwise block this
			// reader goroutine forever, stalling all traffic for the server.
			select {
			case handler <- &resp:
			default:
			}
		}
		return
	}
	var notif Notification
	if err := json.Unmarshal(line, &notif); err == nil {
		c.dispatchNotification(notif.Method, notif.Params)
	}
}

func (c *Client) dispatchNotification(method string, params any) {
	if method == "" {
		return
	}
	c.mu.Lock()
	handler := c.notificationHandler
	c.mu.Unlock()
	if handler != nil {
		handler(method, params)
	}
}

// readResponses reads newline-delimited responses from a stdio server.
func (c *Client) readResponses() {
	scanner := bufio.NewScanner(c.stdout)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMCPLineBytes)
	for scanner.Scan() {
		c.dispatchMessage(scanner.Bytes())
	}
}

// readStderr reads stderr output.
func (c *Client) readStderr() {
	scanner := bufio.NewScanner(c.stderr)
	scanner.Buffer(make([]byte, 0, 64*1024), maxMCPLineBytes)
	for scanner.Scan() {
		utils.Debugf("[MCP %s stderr] %s", c.name, scanner.Text())
	}
}

// SetNotificationHandler sets the notification handler.
func (c *Client) SetNotificationHandler(handler func(method string, params any)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.notificationHandler = handler
}

// GetCapabilities returns the server capabilities.
func (c *Client) GetCapabilities() *ServerCapabilities {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.capabilities
}

// GetServerInfo returns the server info.
func (c *Client) GetServerInfo() *ServerInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serverInfo
}

// =============================================================================
// MCP Protocol Methods
// =============================================================================

// initialize initializes the MCP connection.
func (c *Client) initialize(ctx context.Context) error {
	params := map[string]any{
		"protocolVersion": "2024-11-05",
		"clientInfo": map[string]any{
			"name":    "pwnterm",
			"version": "1.0.0",
		},
		"capabilities": map[string]any{},
	}

	result, err := c.Call(ctx, "initialize", params)
	if err != nil {
		return err
	}

	// Parse capabilities and server info
	if resultMap, ok := result.(map[string]any); ok {
		// Parse server info
		if serverInfo, ok := resultMap["serverInfo"].(map[string]any); ok {
			c.serverInfo = &ServerInfo{
				Name:    getString(serverInfo, "name"),
				Version: getString(serverInfo, "version"),
			}
		}

		// Parse capabilities
		if caps, ok := resultMap["capabilities"].(map[string]any); ok {
			c.capabilities = &ServerCapabilities{
				Tools:     parseToolsCapability(caps),
				Resources: parseResourcesCapability(caps),
				Prompts:   parsePromptsCapability(caps),
			}
		}
	}

	// Send initialized notification (a notification carries no id).
	return c.sendNotification(ctx, "notifications/initialized", nil)
}

// ListTools lists available tools.
func (c *Client) ListTools(ctx context.Context) ([]SerializedTool, error) {
	result, err := c.Call(ctx, "tools/list", nil)
	if err != nil {
		return nil, err
	}

	// Parse result
	var tools []SerializedTool
	if resultMap, ok := result.(map[string]any); ok {
		if toolsArray, ok := resultMap["tools"].([]any); ok {
			for _, t := range toolsArray {
				if toolMap, ok := t.(map[string]any); ok {
					tool := SerializedTool{
						Name:        getString(toolMap, "name"),
						Description: getString(toolMap, "description"),
						IsMCP:       true,
					}
					if schema, ok := toolMap["inputSchema"].(map[string]any); ok {
						tool.InputJSONSchema = schema
					}
					if annotations, ok := toolMap["annotations"].(map[string]any); ok {
						tool.ReadOnlyHint, _ = annotations["readOnlyHint"].(bool)
						tool.DestructiveHint, _ = annotations["destructiveHint"].(bool)
						tool.IdempotentHint, _ = annotations["idempotentHint"].(bool)
					}
					tools = append(tools, tool)
				}
			}
		}
	}

	return tools, nil
}

// CallTool calls a tool.
func (c *Client) CallTool(ctx context.Context, name string, args map[string]any) (any, error) {
	params := map[string]any{
		"name":      name,
		"arguments": args,
	}

	return c.Call(ctx, "tools/call", params)
}

// ListResources lists available resources.
func (c *Client) ListResources(ctx context.Context) ([]ServerResource, error) {
	result, err := c.Call(ctx, "resources/list", nil)
	if err != nil {
		return nil, err
	}

	var resources []ServerResource
	if resultMap, ok := result.(map[string]any); ok {
		if resArray, ok := resultMap["resources"].([]any); ok {
			for _, r := range resArray {
				if resMap, ok := r.(map[string]any); ok {
					resources = append(resources, ServerResource{
						URI:  getString(resMap, "uri"),
						Name: getString(resMap, "name"),
					})
				}
			}
		}
	}

	return resources, nil
}

// =============================================================================
// Helper Functions
// =============================================================================

func getString(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}

// parseToolsCapability parses the tools capability from server capabilities.
func parseToolsCapability(caps map[string]any) *ToolsCapabilities {
	tools, ok := caps["tools"].(map[string]any)
	if !ok {
		return nil
	}

	capability := &ToolsCapabilities{}
	if listChanged, ok := tools["listChanged"].(bool); ok {
		capability.ListChanged = listChanged
	}

	return capability
}

// parseResourcesCapability parses the resources capability from server capabilities.
func parseResourcesCapability(caps map[string]any) *ResourcesCapabilities {
	resources, ok := caps["resources"].(map[string]any)
	if !ok {
		return nil
	}

	capability := &ResourcesCapabilities{}
	if subscribe, ok := resources["subscribe"].(bool); ok {
		capability.Subscribe = subscribe
	}
	if listChanged, ok := resources["listChanged"].(bool); ok {
		capability.ListChanged = listChanged
	}

	return capability
}

// parsePromptsCapability parses the prompts capability from server capabilities.
func parsePromptsCapability(caps map[string]any) *PromptsCapabilities {
	prompts, ok := caps["prompts"].(map[string]any)
	if !ok {
		return nil
	}

	capability := &PromptsCapabilities{}
	if listChanged, ok := prompts["listChanged"].(bool); ok {
		capability.ListChanged = listChanged
	}

	return capability
}
