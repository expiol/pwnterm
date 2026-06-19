package desktop

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"autopentest-go/internal/hooks"
	"autopentest-go/internal/services"
	"autopentest-go/internal/services/mcp"
	"autopentest-go/internal/tools"
	"autopentest-go/internal/types"
)

// mcpTool adapts an MCP SerializedTool exposed by a ConnectionManager into the
// types.Tool interface so MCP tools participate in the normal tool registry,
// model tool list, and execution batch like any built-in tool.
type mcpTool struct {
	*tools.BaseTool
	manager *mcp.ConnectionManager
	schema  types.ToolInputJSONSchema
}

func newMCPTool(manager *mcp.ConnectionManager, serialized mcp.SerializedTool) *mcpTool {
	return &mcpTool{
		BaseTool: tools.NewBaseTool(serialized.Name, serialized.Description),
		manager:  manager,
		schema:   convertMCPSchema(serialized.InputJSONSchema),
	}
}

func (t *mcpTool) InputSchema() types.ToolInputJSONSchema { return t.schema }

func (t *mcpTool) Call(ctx context.Context, args json.RawMessage, _ *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(progress interface{})) (*types.ToolResult, error) {
	var input map[string]any
	if len(args) > 0 {
		if err := json.Unmarshal(args, &input); err != nil {
			return &types.ToolResult{Error: fmt.Errorf("invalid MCP tool input: %w", err)}, nil
		}
	}
	output, err := t.manager.CallTool(ctx, t.Name(), input)
	if err != nil {
		return &types.ToolResult{Error: err}, nil
	}
	return &types.ToolResult{Output: stringifyMCPResult(output)}, nil
}

func stringifyMCPResult(output any) string {
	switch v := output.(type) {
	case nil:
		return ""
	case string:
		return v
	default:
		if data, err := json.Marshal(v); err == nil {
			return string(data)
		}
		return fmt.Sprintf("%v", v)
	}
}

// convertMCPSchema converts an MCP JSON schema (generic map) into the strongly
// typed ToolInputJSONSchema used by the tool registry.
func convertMCPSchema(raw map[string]interface{}) types.ToolInputJSONSchema {
	schema := types.ToolInputJSONSchema{Type: "object"}
	if raw == nil {
		return schema
	}
	if t, ok := raw["type"].(string); ok && t != "" {
		schema.Type = t
	}
	if props, ok := raw["properties"].(map[string]interface{}); ok {
		schema.Properties = make(map[string]map[string]interface{}, len(props))
		for name, def := range props {
			if defMap, ok := def.(map[string]interface{}); ok {
				schema.Properties[name] = defMap
			}
		}
	}
	if req, ok := raw["required"].([]interface{}); ok {
		for _, r := range req {
			if s, ok := r.(string); ok {
				schema.Required = append(schema.Required, s)
			}
		}
	}
	return schema
}

// initMCPAndPlugins loads MCP server configuration, connects to servers, and
// initializes the plugin subsystem. It is safe to call once at startup; network
// connections happen in the background so startup is never blocked.
func (a *Service) initMCPAndPlugins(ctx context.Context) {
	if a.mcpManager == nil {
		a.mcpManager = mcp.NewConnectionManager()
	}
	if a.hookRegistry == nil {
		a.hookRegistry = hooks.NewRegistry()
	}
	if a.pluginStore == nil {
		a.pluginStore = types.NewAppStateStore()
	}

	if err := a.mcpManager.LoadConfig(); err != nil {
		a.appendAuditEvent(desktopAuditEvent{
			Timestamp: time.Now().UnixMilli(),
			Type:      "mcp_load_config_error",
			Error:     err.Error(),
		})
	}

	// Connect to MCP servers in the background so a slow/unreachable server
	// never blocks the desktop from starting.
	go func() {
		if err := a.mcpManager.ConnectAll(ctx); err != nil {
			a.appendAuditEvent(desktopAuditEvent{
				Timestamp: time.Now().UnixMilli(),
				Type:      "mcp_connect_error",
				Error:     err.Error(),
			})
		}
	}()

	if _, err := services.InitializePlugins(ctx, a.pluginStore, a.mcpManager, a.hookRegistry); err != nil {
		a.appendAuditEvent(desktopAuditEvent{
			Timestamp: time.Now().UnixMilli(),
			Type:      "plugin_init_error",
			Error:     err.Error(),
		})
	}
}

// registerMCPTools adds all currently-available MCP tools to a per-turn
// registry so they are offered to the model and routed through CallTool on use.
func (a *Service) registerMCPTools(registry *tools.Registry) {
	if a.mcpManager == nil || registry == nil {
		return
	}
	for _, serialized := range a.mcpManager.GetTools() {
		registry.Register(newMCPTool(a.mcpManager, serialized))
	}
}
