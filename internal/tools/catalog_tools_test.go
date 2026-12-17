package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/catalog"
	"github.com/expiol/pwnterm/internal/types"
)

func newTestCatalogTool(t *testing.T) types.Tool {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	mgr, err := catalog.NewManager()
	if err != nil {
		t.Fatalf("catalog.NewManager() error = %v", err)
	}
	list := NewCatalogTools(mgr)
	if len(list) != 1 || list[0].Name() != toolCatalogName {
		t.Fatalf("NewCatalogTools = %+v, want single %s tool", list, toolCatalogName)
	}
	return list[0]
}

func TestUnifiedCatalogToolSearchShowAndList(t *testing.T) {
	tool := newTestCatalogTool(t)

	args, _ := json.Marshal(map[string]any{"action": "search", "query": "nuclei"})
	if !tool.IsReadOnly(args) || !tool.IsConcurrencySafe(args) {
		t.Fatal("search action should be read-only and concurrency-safe")
	}
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "t1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("search Call() error = %v", err)
	}
	if out, _ := result.Output.(string); !strings.Contains(out, "nuclei") {
		t.Fatalf("search output = %q, want nuclei", out)
	}

	showArgs, _ := json.Marshal(map[string]any{"action": "show", "name": "nuclei"})
	showRes, err := tool.Call(context.Background(), showArgs, &types.ToolContext{ToolUseId: "t2"}, nil, nil, nil)
	if err != nil || !strings.Contains(showRes.Output.(string), "nuclei") {
		t.Fatalf("show Call() = %+v err=%v", showRes, err)
	}
}

func TestUnifiedCatalogToolInstallWritesSkill(t *testing.T) {
	tool := newTestCatalogTool(t)
	args, _ := json.Marshal(map[string]any{"action": "install", "names": []string{"httpx"}})
	if tool.IsReadOnly(args) || tool.IsConcurrencySafe(args) {
		t.Fatal("install action must not report read-only or concurrency-safe")
	}
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "t3"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("install Call() error = %v", err)
	}
	if out, _ := result.Output.(string); !strings.Contains(out, "adapter skill installed") {
		t.Fatalf("output = %q", out)
	}
	desc, _ := NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if !strings.Contains(desc, "httpx") {
		t.Fatalf("installed skill not discoverable: %q", desc)
	}
}
