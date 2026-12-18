package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/expiol/pwnterm/internal/utils"
)

// ConnectionManager manages MCP server connections
type ConnectionManager struct {
	mu          sync.RWMutex
	clients     map[string]*Client
	connections map[string]*MCPServerConnection
	tools       map[string]SerializedTool
	configPath  string
	envHook     func([]string) []string
}

// SetEnvHook registers an environment mutator applied to every stdio MCP server subprocess.
func (m *ConnectionManager) SetEnvHook(hook func([]string) []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.envHook = hook
}

// NewConnectionManager creates a new MCP connection manager
func NewConnectionManager() *ConnectionManager {
	return &ConnectionManager{
		clients:     make(map[string]*Client),
		connections: make(map[string]*MCPServerConnection),
		tools:       make(map[string]SerializedTool),
		configPath:  utils.GetMCPConfigPath(),
	}
}

// LoadConfig loads MCP configuration from file.
//
// Parsing goes through McpConfigLoader.ParseConfig so each server entry is
// decoded into its concrete transport type (stdio/http/sse/ws/...). A plain
// json.Unmarshal into McpJsonConfig cannot do that: its map values are the
// McpServerConfig interface, which encoding/json refuses to unmarshal into, so
// every load previously failed with "cannot unmarshal object into ...
// McpServerConfig" and no servers were ever registered.
func (m *ConnectionManager) LoadConfig() error {
	servers, validationErrors, err := NewMcpConfigLoader().LoadFromFile(m.configPath, ConfigScopeUser)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	for name, scoped := range servers {
		m.connections[name] = &MCPServerConnection{
			Name:   name,
			Type:   ServerConnectionPending,
			Config: scoped,
		}
	}

	// Surface servers that failed to parse as failed connections instead of
	// discarding the whole file, so a single malformed entry never hides the
	// valid ones and the UI/CLI can show why it was skipped.
	for _, ve := range validationErrors {
		if ve.McpErrorMetadata == nil || ve.McpErrorMetadata.ServerName == "" {
			continue
		}
		name := ve.McpErrorMetadata.ServerName
		if _, ok := m.connections[name]; ok {
			continue
		}
		m.connections[name] = &MCPServerConnection{
			Name:  name,
			Type:  ServerConnectionFailed,
			Error: ve.Message,
		}
	}

	return nil
}

// ConnectAll connects to all configured MCP servers
func (m *ConnectionManager) ConnectAll(ctx context.Context) error {
	m.mu.RLock()
	names := make([]string, 0, len(m.connections))
	for name := range m.connections {
		names = append(names, name)
	}
	m.mu.RUnlock()

	var errors []error
	for _, name := range names {
		if err := m.Connect(ctx, name); err != nil {
			errors = append(errors, fmt.Errorf("%s: %w", name, err))
		}
	}

	if len(errors) > 0 {
		return fmt.Errorf("failed to connect to some MCP servers: %v", errors)
	}
	return nil
}

// Connect connects to a specific MCP server
func (m *ConnectionManager) Connect(ctx context.Context, name string) error {
	m.mu.RLock()
	conn, ok := m.connections[name]
	if !ok {
		m.mu.RUnlock()
		return fmt.Errorf("unknown MCP server: %s", name)
	}
	m.mu.RUnlock()

	// Tear down any existing client for this server before replacing it.
	// Reconnecting (settings UI, config reload) otherwise orphaned the previous
	// subprocess/socket and its reader goroutines, leaking FDs and memory.
	m.mu.Lock()
	old := m.clients[name]
	delete(m.clients, name)
	for toolName, tool := range m.tools {
		if tool.IsMCP && extractServerFromToolName(toolName) == name {
			delete(m.tools, toolName)
		}
	}
	m.mu.Unlock()
	if old != nil {
		_ = old.Disconnect()
	}

	// conn.Config is a ScopedMcpServerConfig (a struct embedding the
	// McpServerConfig interface). The client's transport type switch matches on
	// the concrete config types (*McpStdioServerConfig, ...), so pass the
	// embedded concrete value rather than the scoped wrapper — otherwise every
	// Connect fell through to "unsupported transport type: ScopedMcpServerConfig".
	transportConfig := conn.Config.McpServerConfig
	if transportConfig == nil {
		err := fmt.Errorf("MCP server %q has no transport configuration", name)
		m.mu.Lock()
		m.connections[name] = &MCPServerConnection{
			Name:   name,
			Type:   ServerConnectionFailed,
			Config: conn.Config,
			Error:  err.Error(),
		}
		m.mu.Unlock()
		return err
	}
	client := NewClient(name, transportConfig)
	m.mu.RLock()
	hook := m.envHook
	m.mu.RUnlock()
	if hook != nil {
		client.SetEnvHook(hook)
	}
	client.SetExitHandler(func(err error) {
		m.handleClientExit(name, client, err)
	})

	if err := client.Connect(ctx); err != nil {
		m.mu.Lock()
		m.connections[name] = &MCPServerConnection{
			Name:   name,
			Type:   ServerConnectionFailed,
			Config: conn.Config,
			Error:  err.Error(),
		}
		m.mu.Unlock()
		return err
	}

	// Get tools from server
	tools, err := client.ListTools(ctx)
	if err != nil {
		_ = client.Disconnect()
		m.mu.Lock()
		m.connections[name] = &MCPServerConnection{
			Name:   name,
			Type:   ServerConnectionFailed,
			Config: conn.Config,
			Error:  fmt.Sprintf("failed to list tools: %v", err),
		}
		m.mu.Unlock()
		return fmt.Errorf("failed to list tools: %w", err)
	}

	m.mu.Lock()
	// The server may have crashed between initialize and tools/list; never
	// publish a dead client as connected.
	if client.TransportDead() {
		m.connections[name] = &MCPServerConnection{
			Name:   name,
			Type:   ServerConnectionFailed,
			Config: conn.Config,
			Error:  "MCP server exited during handshake",
		}
		m.mu.Unlock()
		_ = client.Disconnect()
		return fmt.Errorf("MCP server %q exited during handshake", name)
	}
	m.clients[name] = client

	// Register tools with the mcp__<server>__<tool> prefix.
	for _, tool := range tools {
		mcpToolName := "mcp__" + name + "__" + tool.Name
		tool.OriginalToolName = tool.Name
		tool.Name = mcpToolName
		m.tools[mcpToolName] = tool
	}
	m.connections[name] = &MCPServerConnection{
		Name:         name,
		Type:         ServerConnectionConnected,
		Config:       conn.Config,
		Capabilities: client.GetCapabilities(),
		ServerInfo:   client.GetServerInfo(),
	}
	m.mu.Unlock()

	return nil
}

// handleClientExit updates manager state when a connected MCP transport exits
// unexpectedly: the connection becomes failed and its tools are removed so the
// model no longer sees stale tools and status never claims "connected" for a
// dead process.
func (m *ConnectionManager) handleClientExit(name string, client *Client, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.clients[name] != client {
		return
	}
	delete(m.clients, name)
	if conn, ok := m.connections[name]; ok {
		conn.Type = ServerConnectionFailed
		if err != nil {
			conn.Error = err.Error()
		} else {
			conn.Error = "MCP transport closed unexpectedly"
		}
	}
	for toolName, tool := range m.tools {
		if tool.IsMCP && extractServerFromToolName(toolName) == name {
			delete(m.tools, toolName)
		}
	}
}

// Disconnect disconnects from a specific MCP server. The client teardown runs
// outside the manager lock so a slow process wait never blocks status reads or
// other server disconnects.
func (m *ConnectionManager) Disconnect(name string) error {
	m.mu.Lock()
	client, ok := m.clients[name]
	if !ok {
		m.mu.Unlock()
		return nil
	}
	delete(m.clients, name)
	if conn, ok := m.connections[name]; ok {
		conn.Type = ServerConnectionDisabled
		conn.Error = ""
	}
	for toolName, tool := range m.tools {
		if tool.IsMCP && extractServerFromToolName(toolName) == name {
			delete(m.tools, toolName)
		}
	}
	m.mu.Unlock()
	return client.Disconnect()
}

// DisconnectAll disconnects from all MCP servers
func (m *ConnectionManager) DisconnectAll() {
	m.mu.Lock()
	clients := make([]*Client, 0, len(m.clients))
	for _, client := range m.clients {
		clients = append(clients, client)
	}
	m.clients = make(map[string]*Client)
	m.tools = make(map[string]SerializedTool)
	for _, conn := range m.connections {
		if conn.Type == ServerConnectionConnected {
			conn.Type = ServerConnectionDisabled
			conn.Error = ""
		}
	}
	m.mu.Unlock()
	for _, client := range clients {
		_ = client.Disconnect()
	}
}

// GetClient returns the client for a server
func (m *ConnectionManager) GetClient(name string) (*Client, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	client, ok := m.clients[name]
	return client, ok
}

// GetConnections returns all connections
func (m *ConnectionManager) GetConnections() map[string]*MCPServerConnection {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make(map[string]*MCPServerConnection, len(m.connections))
	for k, v := range m.connections {
		if v == nil {
			continue
		}
		// Return snapshots so callers (CLI status/UI) cannot race with the exit
		// handler mutating connection state under the manager lock.
		copy := *v
		result[k] = &copy
	}
	return result
}

// GetTools returns all available MCP tools
func (m *ConnectionManager) GetTools() []SerializedTool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	result := make([]SerializedTool, 0, len(m.tools))
	for _, tool := range m.tools {
		result = append(result, tool)
	}
	return result
}

// CallTool calls an MCP tool. If the stdio server process exited (crash or an
// external kill), it reconnects once and retries rather than surfacing a broken
// pipe while the manager still looks connected.
func (m *ConnectionManager) CallTool(ctx context.Context, toolName string, args map[string]any) (any, error) {
	serverName := extractServerFromToolName(toolName)
	if serverName == "" {
		return nil, fmt.Errorf("invalid MCP tool name: %s", toolName)
	}

	lookup := func() (*Client, string, bool) {
		m.mu.RLock()
		defer m.mu.RUnlock()
		client, ok := m.clients[serverName]
		originalName := ""
		if tool, exists := m.tools[toolName]; exists {
			originalName = tool.OriginalToolName
		}
		return client, originalName, ok
	}

	client, originalName, ok := lookup()
	if !ok || client.TransportDead() {
		if err := m.Connect(ctx, serverName); err != nil {
			return nil, fmt.Errorf("MCP server %q is not connected and reconnect failed: %w", serverName, err)
		}
		client, originalName, ok = lookup()
		if !ok {
			return nil, fmt.Errorf("MCP server not connected: %s", serverName)
		}
	}

	out, err := client.CallTool(ctx, originalName, args)
	if err == nil {
		return out, nil
	}
	// Only retry when the transport actually died; tool-level errors and context
	// cancellation must be returned unchanged.
	if ctx.Err() != nil || !client.TransportDead() {
		return nil, err
	}
	if rerr := m.Connect(ctx, serverName); rerr != nil {
		return nil, fmt.Errorf("MCP tool %s failed (%w) and reconnect failed: %w", toolName, err, rerr)
	}
	client, originalName, ok = lookup()
	if !ok {
		return nil, err
	}
	return client.CallTool(ctx, originalName, args)
}

// AddServer adds a new MCP server configuration
func (m *ConnectionManager) AddServer(name string, config McpServerConfig, scope ConfigScope) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	scoped := ScopedMcpServerConfig{
		McpServerConfig: config,
		Scope:           scope,
	}

	m.connections[name] = &MCPServerConnection{
		Name:   name,
		Type:   ServerConnectionPending,
		Config: scoped,
	}

	return m.saveConfig()
}

// RemoveServer removes an MCP server configuration
func (m *ConnectionManager) RemoveServer(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if client, ok := m.clients[name]; ok {
		_ = client.Disconnect()
		delete(m.clients, name)
	}

	delete(m.connections, name)

	// Remove tools
	for toolName, tool := range m.tools {
		if tool.IsMCP && utils.Contains([]string{name}, extractServerFromToolName(toolName)) {
			delete(m.tools, toolName)
		}
	}

	return m.saveConfig()
}

// saveConfig saves the current configuration to file
func (m *ConnectionManager) saveConfig() error {
	config := McpJsonConfig{
		MCPServers: make(map[string]McpServerConfig),
	}

	for name, conn := range m.connections {
		config.MCPServers[name] = conn.Config.McpServerConfig
	}

	data, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(m.configPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	// MCP config may embed server env/headers with tokens; keep it owner-only.
	return os.WriteFile(m.configPath, data, 0600)
}

// extractServerFromToolName extracts the server name from an MCP tool name.
// Uses McpInfoFromString for correct parsing (handles server names with single underscores).
func extractServerFromToolName(toolName string) string {
	info := McpInfoFromString(toolName)
	if info == nil {
		return ""
	}
	return info.ServerName
}
