package tools

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/types"
)

// MCPToolSource is the subset of the MCP connection manager needed to expose
// remote MCP tools in the agent tool registry.
type MCPToolSource interface {
	GetTools() []mcp.SerializedTool
	CallTool(ctx context.Context, toolName string, args map[string]any) (any, error)
}

// NewMCPTools wraps connected MCP tools as agent tools named
// mcp__<server>__<tool>. Tools explicitly annotated readOnlyHint and not
// destructiveHint are marked read-only and concurrency-safe; everything else
// stays conservative.
func NewMCPTools(source MCPToolSource) []types.Tool {
	if source == nil {
		return nil
	}
	serialized := source.GetTools()
	out := make([]types.Tool, 0, len(serialized))
	for _, item := range serialized {
		if item.Name == "" {
			continue
		}
		base := NewBaseTool(item.Name, item.Description)
		base.inputSchema = convertSchema(item.InputJSONSchema)
		base.isReadOnly = item.ReadOnlyHint
		base.isConcurrencySafe = item.ReadOnlyHint && !item.DestructiveHint
		out = append(out, &mcpTool{
			BaseTool: base,
			source:   source,
			mcpName:  item.Name,
		})
	}
	return out
}

type mcpTool struct {
	*BaseTool
	source  MCPToolSource
	mcpName string
}

func (t *mcpTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, canUseTool types.CanUseToolFunc, parentMessage *types.Message, onProgress func(progress any)) (*types.ToolResult, error) {
	parsed := map[string]any{}
	if trimmed := string(args); trimmed != "" && trimmed != "null" {
		if err := json.Unmarshal(args, &parsed); err != nil {
			return nil, fmt.Errorf("invalid input for %s: %w", t.mcpName, err)
		}
	}
	result, err := t.source.CallTool(ctx, t.mcpName, parsed)
	if err != nil {
		return nil, fmt.Errorf("MCP tool %s failed: %w", t.mcpName, err)
	}
	return &types.ToolResult{
		Output:    mcpToolOutput(result),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

// mcpToolOutput flattens the common MCP `{"content": ...}` result envelope into
// a plain string when possible, otherwise returns compact JSON.
func mcpToolOutput(result any) string {
	if result == nil {
		return ""
	}
	if resultMap, ok := result.(map[string]any); ok {
		if content, exists := resultMap["content"]; exists {
			result = content
		}
	}
	if text, ok := result.(string); ok {
		return text
	}
	data, err := json.Marshal(result)
	if err != nil {
		return fmt.Sprint(result)
	}
	return string(data)
}
