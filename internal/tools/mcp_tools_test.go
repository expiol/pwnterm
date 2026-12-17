package tools

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/expiol/pwnterm/internal/services/mcp"
	"github.com/expiol/pwnterm/internal/types"
)

type fakeMCPToolSource struct {
	tools   []mcp.SerializedTool
	calls   []string
	args    []map[string]any
	result  any
	callErr error
}

func (f *fakeMCPToolSource) GetTools() []mcp.SerializedTool { return f.tools }

func (f *fakeMCPToolSource) CallTool(ctx context.Context, toolName string, args map[string]any) (any, error) {
	f.calls = append(f.calls, toolName)
	f.args = append(f.args, args)
	if f.callErr != nil {
		return nil, f.callErr
	}
	return f.result, nil
}

func TestNewMCPToolsWrapsSchemaAndFlattensResult(t *testing.T) {
	source := &fakeMCPToolSource{
		tools: []mcp.SerializedTool{{
			Name:            "mcp__srv__scan",
			Description:     "run a scan",
			InputJSONSchema: map[string]any{"type": "object", "properties": map[string]any{"target": map[string]any{"type": "string"}}, "required": []any{"target"}},
		}},
		result: map[string]any{"content": "done"},
	}
	tools := NewMCPTools(source)
	if len(tools) != 1 {
		t.Fatalf("tools = %d, want 1", len(tools))
	}
	tool := tools[0]
	if tool.Name() != "mcp__srv__scan" {
		t.Fatalf("name = %q", tool.Name())
	}
	desc, err := tool.Description(context.Background(), nil, types.ToolOptions{})
	if err != nil || desc != "run a scan" {
		t.Fatalf("description = %q err=%v", desc, err)
	}
	schema := tool.InputSchema()
	if schema.Type != "object" || len(schema.Required) != 1 || schema.Required[0] != "target" {
		t.Fatalf("schema = %+v", schema)
	}
	if _, ok := schema.Properties["target"]; !ok {
		t.Fatalf("schema properties missing target: %+v", schema.Properties)
	}
	if tool.IsConcurrencySafe(nil) || tool.IsReadOnly(nil) {
		t.Fatalf("MCP tool should be conservatively non-read-only/non-concurrent")
	}
	result, err := tool.Call(context.Background(), json.RawMessage(`{"target":"example.test"}`), nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if result.Output != "done" {
		t.Fatalf("output = %#v, want done", result.Output)
	}
	if len(source.calls) != 1 || source.calls[0] != "mcp__srv__scan" || source.args[0]["target"] != "example.test" {
		t.Fatalf("source calls=%v args=%v", source.calls, source.args)
	}
}

func TestNewMCPToolsHandlesNilAndErrors(t *testing.T) {
	if got := NewMCPTools(nil); got != nil {
		t.Fatalf("nil source tools = %v, want nil", got)
	}
	source := &fakeMCPToolSource{callErr: errors.New("boom"), tools: []mcp.SerializedTool{{Name: "mcp__srv__fail", Description: "fail"}}}
	tools := NewMCPTools(source)
	if len(tools) != 1 {
		t.Fatalf("tools = %d", len(tools))
	}
	if _, err := tools[0].Call(context.Background(), json.RawMessage(`{}`), nil, nil, nil, nil); err == nil {
		t.Fatal("expected MCP call error")
	}
	if _, err := tools[0].Call(context.Background(), json.RawMessage(`not-json`), nil, nil, nil, nil); err == nil {
		t.Fatal("expected invalid args error")
	}
}

func TestMCPToolsHonorReadOnlyAnnotations(t *testing.T) {
	source := &fakeMCPToolSource{tools: []mcp.SerializedTool{
		{Name: "mcp__srv__read", Description: "read", ReadOnlyHint: true},
		{Name: "mcp__srv__danger", Description: "danger", ReadOnlyHint: true, DestructiveHint: true},
		{Name: "mcp__srv__unknown", Description: "unknown"},
	}}
	tools := NewMCPTools(source)
	if len(tools) != 3 {
		t.Fatalf("tools = %d", len(tools))
	}
	if !tools[0].IsReadOnly(nil) || !tools[0].IsConcurrencySafe(nil) {
		t.Fatalf("readOnly/non-destructive MCP tool should be safe: RO=%v CS=%v", tools[0].IsReadOnly(nil), tools[0].IsConcurrencySafe(nil))
	}
	if !tools[1].IsReadOnly(nil) || tools[1].IsConcurrencySafe(nil) {
		t.Fatalf("destructive MCP tool must not be concurrency safe")
	}
	if tools[2].IsReadOnly(nil) || tools[2].IsConcurrencySafe(nil) {
		t.Fatalf("unannotated MCP tool must stay conservative")
	}
}
