package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/types"
)

// =============================================================================
// Helper Functions
// =============================================================================

// convertSchema converts a map[string]any to ToolInputJSONSchema
func convertSchema(schema map[string]any) types.ToolInputJSONSchema {
	result := types.ToolInputJSONSchema{}
	if t, ok := schema["type"].(string); ok {
		result.Type = t
	}
	if props, ok := schema["properties"].(map[string]any); ok {
		result.Properties = make(map[string]map[string]any)
		for k, v := range props {
			if m, ok := v.(map[string]any); ok {
				result.Properties[k] = m
			}
		}
	}
	if req, ok := schema["required"].([]string); ok {
		result.Required = req
	} else if req, ok := schema["required"].([]any); ok {
		result.Required = make([]string, 0, len(req))
		for _, r := range req {
			if s, ok := r.(string); ok {
				result.Required = append(result.Required, s)
			}
		}
	}
	return result
}

// =============================================================================
// Base Tool
// =============================================================================

// BaseTool provides common functionality for all tools.
type BaseTool struct {
	name              string
	aliases           []string
	description       string
	inputSchema       types.ToolInputJSONSchema
	isEnabled         bool
	isReadOnly        bool
	isDestructive     bool
	isConcurrencySafe bool
}

// NewBaseTool creates a new base tool.
func NewBaseTool(name string, description string) *BaseTool {
	return &BaseTool{
		name:        name,
		description: description,
		isEnabled:   true,
		isReadOnly:  false,
	}
}

func (t *BaseTool) Name() string      { return t.name }
func (t *BaseTool) Aliases() []string { return t.aliases }
func (t *BaseTool) Description(ctx context.Context, input json.RawMessage, options types.ToolOptions) (string, error) {
	return t.description, nil
}
func (t *BaseTool) InputSchema() types.ToolInputJSONSchema       { return t.inputSchema }
func (t *BaseTool) IsEnabled() bool                              { return t.isEnabled }
func (t *BaseTool) IsConcurrencySafe(input json.RawMessage) bool { return t.isConcurrencySafe }
func (t *BaseTool) IsReadOnly(input json.RawMessage) bool        { return t.isReadOnly }
func (t *BaseTool) IsDestructive(input json.RawMessage) bool     { return t.isDestructive }

func (t *BaseTool) CheckPermissions(ctx context.Context, input json.RawMessage, context *types.ToolContext) (*types.PermissionResult, error) {
	return &types.PermissionResult{
		Behavior: types.PermissionBehaviorAllow,
	}, nil
}

func (t *BaseTool) UserFacingName(input json.RawMessage) string {
	return t.name
}

func (t *BaseTool) MapToolResultToAPI(content any, toolUseID string) (any, error) {
	return map[string]any{
		"type":        "tool_result",
		"tool_use_id": toolUseID,
		"content":     content,
	}, nil
}

func (t *BaseTool) RenderToolUseMessage(input json.RawMessage, options types.ToolRenderOptions) string {
	return fmt.Sprintf("Using tool: %s", t.name)
}

func (t *BaseTool) MaxResultSizeChars() int {
	return constants.MaxResultSizeChars
}

// =============================================================================
// Tool Registry
// =============================================================================

// Registry manages all available tools.
type Registry struct {
	tools    map[string]types.Tool
	todoTool *TodoWriteTool
}

// NewToolRegistry creates a new tool registry.
func NewToolRegistry() *Registry {
	r := &Registry{
		tools: make(map[string]types.Tool),
	}

	// Register core file tools
	r.Register(NewBashTool())
	r.Register(NewFileReadTool())
	r.Register(NewFileWriteTool())
	r.Register(NewFileEditTool())
	r.Register(NewGlobTool())
	r.Register(NewGrepTool())

	// Register web tools
	r.Register(NewWebFetchTool())

	// Register todo tool
	todoTool := NewTodoWriteTool()
	r.todoTool = todoTool
	r.Register(todoTool)

	// Register background task retrieval tool. Hosts that do not inject a task
	// manager keep a stable tool surface but the tool reports unconfigured use.
	r.Register(NewTaskGetTool(nil))
	r.Register(NewTaskListTool(nil))
	r.Register(NewTaskKillTool(nil))

	// Register advanced editing tools
	r.Register(NewMultiEditTool())

	// Register skill tool
	r.Register(NewSkillTool())

	return r
}

// Register adds a tool to the registry.
func (r *Registry) Register(tool types.Tool) {
	r.tools[tool.Name()] = tool
	for _, alias := range tool.Aliases() {
		r.tools[alias] = tool
	}
}

// Get retrieves a tool by name.
func (r *Registry) Get(name string) (types.Tool, bool) {
	tool, ok := r.tools[name]
	return tool, ok
}

// List returns all registered tools.
func (r *Registry) List() []types.Tool {
	result := make([]types.Tool, 0, len(r.tools))
	seen := make(map[string]bool)
	for _, tool := range r.tools {
		if !seen[tool.Name()] {
			result = append(result, tool)
			seen[tool.Name()] = true
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name() < result[j].Name() })
	return result
}

// ListEnabled returns all enabled tools.
func (r *Registry) ListEnabled() []types.Tool {
	result := make([]types.Tool, 0)
	seen := make(map[string]bool)
	for _, tool := range r.tools {
		if !seen[tool.Name()] && tool.IsEnabled() {
			result = append(result, tool)
			seen[tool.Name()] = true
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name() < result[j].Name() })
	return result
}

// GetTodoTool returns the todo tool instance
func (r *Registry) GetTodoTool() *TodoWriteTool {
	return r.todoTool
}

func toolUseIDFromContext(toolCtx *types.ToolContext) string {
	if toolCtx == nil {
		return ""
	}
	return toolCtx.ToolUseId
}

// FilterToolsForAgent filters tools available to a sub-agent. There is one
// general-purpose sub-agent; the allowlist is deliberately independent of any
// caller-supplied type label.
func (r *Registry) FilterToolsForAgent() []types.Tool {
	allowedMap := constants.AsyncAgentAllowedTools
	result := make([]types.Tool, 0)

	for _, tool := range r.ListEnabled() {
		if allowedMap[tool.Name()] || strings.HasPrefix(tool.Name(), constants.ToolMCP) {
			result = append(result, tool)
		}
	}

	return result
}
