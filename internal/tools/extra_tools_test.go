package tools

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"

	"autopentest-go/internal/types"
)

func TestToolSearchFindsByName(t *testing.T) {
	registry := NewToolRegistry()
	tool := NewToolSearchTool(registry)

	args, _ := json.Marshal(map[string]any{"query": "grep"})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "t1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	out := outputString(t, result.Output)
	if !strings.Contains(out, "Grep") {
		t.Fatalf("expected Grep in results, got: %q", out)
	}
}

func TestToolSearchNoMatch(t *testing.T) {
	registry := NewToolRegistry()
	tool := NewToolSearchTool(registry)

	args, _ := json.Marshal(map[string]any{"query": "nonexistenttoolxyz"})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if !strings.Contains(outputString(t, result.Output), "No tools found") {
		t.Fatalf("expected no-match message, got: %v", result.Output)
	}
}

func TestPowerShellPlatformGuard(t *testing.T) {
	tool := NewPowerShellTool()
	args, _ := json.Marshal(map[string]any{"command": "Get-Location"})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "p1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if runtime.GOOS != "windows" {
		if result.Error == nil {
			t.Fatal("expected platform-guard error on non-Windows")
		}
	}
}

func TestPowerShellRequiresCommand(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("command validation only reachable on Windows")
	}
	tool := NewPowerShellTool()
	args, _ := json.Marshal(map[string]any{"command": "  "})
	result, err := tool.Call(context.Background(), args, nil, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if result.Error == nil {
		t.Fatal("expected error for empty command")
	}
}
