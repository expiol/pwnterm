package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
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

// v3.3 plugin core: the model-side install/uninstall backdoor is closed.
// tool_catalog is read-only: an install action must be rejected and must never
// write a SKILL.md into the operator's home directory.
func TestUnifiedCatalogToolCannotInstallSkill(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	mgr, err := catalog.NewManager()
	if err != nil {
		t.Fatalf("catalog.NewManager() error = %v", err)
	}
	tool := NewCatalogTools(mgr)[0]
	args, _ := json.Marshal(map[string]any{"action": "install", "names": []string{"httpx"}, "run": false})
	if !tool.IsReadOnly(args) {
		t.Fatal("tool_catalog must always report read-only after install/uninstall were removed")
	}
	result, err := tool.Call(context.Background(), args, &types.ToolContext{ToolUseId: "t3"}, nil, nil, nil)
	if err == nil {
		t.Fatalf("install action must be rejected; result=%+v", result)
	}
	if !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("install error = %v, want read-only operator-only explanation", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, "skills", "httpx", "SKILL.md")); !os.IsNotExist(statErr) {
		t.Fatalf("model-side install wrote a SKILL.md: %v", statErr)
	}

	// Uninstall is equally rejected.
	rmArgs, _ := json.Marshal(map[string]any{"action": "uninstall", "names": []string{"httpx"}})
	if _, err := tool.Call(context.Background(), rmArgs, &types.ToolContext{ToolUseId: "t4"}, nil, nil, nil); err == nil {
		t.Fatal("uninstall action must be rejected")
	}
}

func TestUnifiedCatalogToolSchemaHasNoInstallActions(t *testing.T) {
	tool := newTestCatalogTool(t)
	schema := tool.InputSchema()
	raw, _ := json.Marshal(schema)
	for _, forbidden := range []string{`"install"`, `"uninstall"`, `"run"`, `"names"`} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("tool_catalog schema still exposes %s: %s", forbidden, string(raw))
		}
	}
	if !strings.Contains(string(raw), `"show"`) {
		t.Fatalf("tool_catalog schema lost read-only actions: %s", string(raw))
	}
}
