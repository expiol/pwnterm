package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"autopentest-go/internal/catalog"
	"autopentest-go/internal/types"
)

func newTestCatalogTools(t *testing.T) map[string]types.Tool {
	t.Helper()
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	mgr, err := catalog.NewManager()
	if err != nil {
		t.Fatalf("catalog.NewManager() error = %v", err)
	}
	out := map[string]types.Tool{}
	for _, tool := range NewCatalogTools(mgr) {
		out[tool.Name()] = tool
	}
	return out
}

func TestSearchCatalogToolFindsNuclei(t *testing.T) {
	toolsMap := newTestCatalogTools(t)
	tool := toolsMap[toolSearchCatalog]
	if tool == nil {
		t.Fatal("search_tool_catalog not registered")
	}
	args, _ := json.Marshal(map[string]any{"query": "nuclei"})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "t1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if out, _ := result.Output.(string); !strings.Contains(out, "nuclei") {
		t.Fatalf("output = %q, want nuclei", out)
	}
}

func TestInstallCatalogToolWritesSkill(t *testing.T) {
	toolsMap := newTestCatalogTools(t)
	tool := toolsMap[toolInstallCatalog]
	if tool == nil {
		t.Fatal("install_tool_pack not registered")
	}
	args, _ := json.Marshal(map[string]any{"names": []string{"httpx"}})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "t2"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Call() error = %v", err)
	}
	if out, _ := result.Output.(string); !strings.Contains(out, "adapter skill installed") {
		t.Fatalf("output = %q", out)
	}
	// Skill tool should now discover the installed adapter.
	desc, _ := NewSkillTool().Description(context.Background(), nil, types.ToolOptions{Cwd: t.TempDir()})
	if !strings.Contains(desc, "httpx") {
		t.Fatalf("installed skill not discoverable: %q", desc)
	}
}
