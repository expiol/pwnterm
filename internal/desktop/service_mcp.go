package desktop

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"autopentest-go/internal/services/mcp"
)

// MCPServerInfo is a UI-friendly snapshot of a configured MCP server.
type MCPServerInfo struct {
	Name      string `json:"name"`
	Transport string `json:"transport"`
	Scope     string `json:"scope"`
	Status    string `json:"status"`
	Command   string `json:"command,omitempty"`
	URL       string `json:"url,omitempty"`
	ToolCount int    `json:"toolCount"`
	Error     string `json:"error,omitempty"`
}

// MCPServerInput describes a server the user wants to add from the settings UI.
type MCPServerInput struct {
	Name      string            `json:"name"`
	Transport string            `json:"transport"`
	Scope     string            `json:"scope,omitempty"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
}

// ensureMCPManager lazily constructs the MCP connection manager if startup
// initialization has not run yet (e.g. when the UI queries before Startup
// finishes wiring everything up).
func (a *Service) ensureMCPManager() *mcp.ConnectionManager {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.mcpManager == nil {
		a.mcpManager = mcp.NewConnectionManager()
		_ = a.mcpManager.LoadConfig()
	}
	return a.mcpManager
}

// ListMCPServers returns all configured MCP servers with live connection state
// and per-server tool counts.
func (a *Service) ListMCPServers() []MCPServerInfo {
	manager := a.ensureMCPManager()
	connections := manager.GetConnections()

	// Count tools per server (tool names are mcp__<server>__<tool>).
	toolCounts := make(map[string]int)
	for _, tool := range manager.GetTools() {
		if info := mcp.McpInfoFromString(tool.Name); info != nil {
			toolCounts[info.ServerName]++
		}
	}

	servers := make([]MCPServerInfo, 0, len(connections))
	for name, conn := range connections {
		if conn == nil {
			continue
		}
		info := MCPServerInfo{
			Name:      name,
			Scope:     string(conn.Config.Scope),
			Status:    string(conn.Type),
			ToolCount: toolCounts[name],
			Error:     conn.Error,
		}
		if cfg := conn.Config.McpServerConfig; cfg != nil {
			info.Transport = string(cfg.GetType())
			command, _ := mcp.GetServerCommand(cfg)
			info.Command = command
			info.URL = mcp.GetServerURL(cfg)
		}
		servers = append(servers, info)
	}
	sort.Slice(servers, func(i, j int) bool { return servers[i].Name < servers[j].Name })
	return servers
}

// AddMCPServer registers a new MCP server from the settings UI and attempts to
// connect to it immediately.
func (a *Service) AddMCPServer(input MCPServerInput) ([]MCPServerInfo, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return nil, fmt.Errorf("server name is required")
	}

	transport := strings.ToLower(strings.TrimSpace(input.Transport))
	if transport == "" {
		transport = string(mcp.TransportStdio)
	}

	var config mcp.McpServerConfig
	switch transport {
	case string(mcp.TransportStdio):
		command := strings.TrimSpace(input.Command)
		if command == "" {
			return nil, fmt.Errorf("command is required for a stdio server")
		}
		config = &mcp.McpStdioServerConfig{
			Type:    mcp.TransportStdio,
			Command: command,
			Args:    input.Args,
			Env:     input.Env,
		}
	case string(mcp.TransportHTTP):
		url := strings.TrimSpace(input.URL)
		if url == "" {
			return nil, fmt.Errorf("url is required for an http server")
		}
		config = &mcp.McpHTTPServerConfig{
			Type:    mcp.TransportHTTP,
			URL:     url,
			Headers: input.Headers,
		}
	case string(mcp.TransportSSE):
		url := strings.TrimSpace(input.URL)
		if url == "" {
			return nil, fmt.Errorf("url is required for an sse server")
		}
		config = &mcp.McpSSEServerConfig{
			Type:    mcp.TransportSSE,
			URL:     url,
			Headers: input.Headers,
		}
	default:
		return nil, fmt.Errorf("unsupported transport: %s", input.Transport)
	}

	scope := mcp.ConfigScopeUser
	if s := strings.TrimSpace(input.Scope); s != "" {
		scope = mcp.ConfigScope(s)
	}

	manager := a.ensureMCPManager()
	if err := manager.AddServer(name, config, scope); err != nil {
		return nil, err
	}

	// Best-effort connect; a connection failure is surfaced via the server's
	// status rather than failing the add.
	if err := manager.Connect(context.Background(), name); err != nil {
		a.appendAuditEvent(desktopAuditEvent{
			Timestamp: time.Now().UnixMilli(),
			Type:      "mcp_connect_error",
			ToolName:  name,
			Error:     err.Error(),
		})
	}
	return a.ListMCPServers(), nil
}

// RemoveMCPServer disconnects and removes an MCP server.
func (a *Service) RemoveMCPServer(name string) ([]MCPServerInfo, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("server name is required")
	}
	manager := a.ensureMCPManager()
	if err := manager.RemoveServer(name); err != nil {
		return nil, err
	}
	return a.ListMCPServers(), nil
}

// ReconnectMCPServer attempts to (re)connect to a configured MCP server.
func (a *Service) ReconnectMCPServer(name string) ([]MCPServerInfo, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("server name is required")
	}
	manager := a.ensureMCPManager()
	if err := manager.Connect(context.Background(), name); err != nil {
		return a.ListMCPServers(), err
	}
	return a.ListMCPServers(), nil
}
