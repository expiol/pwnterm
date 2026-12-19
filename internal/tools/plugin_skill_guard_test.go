package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/types"
)

func writeToolsSkillFile(t *testing.T, dir, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeToolsManifest(t *testing.T, dir string, m plugin.Manifest) {
	t.Helper()
	raw, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeToolsSkillFile(t, dir, plugin.ManifestFileName, raw)
}

// TestPluginSkillSidecarReadsAreManifestWhitelisted proves plugin:<id> playbook
// sidecar reads are restricted to manifest.files: undeclared files in the
// package dir (including pwnterm-plugin.json) are neither listed nor readable.
func TestPluginSkillSidecarReadsAreManifestWhitelisted(t *testing.T) {
	ResetPluginSkillProvider()
	t.Cleanup(ResetPluginSkillProvider)

	dir := t.TempDir()
	skillBody := "---\nname: demo-playbook\ndescription: demo\n---\n\n# Demo\n"
	writeToolsSkillFile(t, dir, "SKILL.md", []byte(skillBody))
	writeToolsSkillFile(t, dir, "references/notes.md", []byte("NOTES_BODY"))
	writeToolsSkillFile(t, dir, "secret.txt", []byte("SECRET_BODY"))
	m := plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion, ID: "demo-playbook", Version: "1.0.0", Name: "Demo",
		Kind: plugin.KindPlaybook, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"playbook"}, Playbook: &plugin.PlaybookSpec{Skill: "SKILL.md"},
		Files: map[string]string{
			"SKILL.md":            plugin.SHA256Bytes([]byte(skillBody)),
			"references/notes.md": plugin.SHA256Bytes([]byte("NOTES_BODY")),
		},
	}
	writeToolsManifest(t, dir, m)

	// Case A: explicit AllowedFiles whitelist (as set by the task-aware resolver).
	sd := SkillDefinition{
		Name: "plugin:demo-playbook", Description: "demo",
		Path: filepath.Join(dir, "SKILL.md"), Source: "plugin:demo-playbook",
		Content: skillBody, AllowedFiles: []string{"SKILL.md", "references/notes.md"},
	}
	// Case B: AllowedFiles nil, Source=plugin:* -> whitelist derived from the
	// manifest in the package dir (App provider path does not set AllowedFiles).
	sdManifest := sd
	sdManifest.AllowedFiles = nil

	for name, s := range map[string]SkillDefinition{"explicit": sd, "manifest-derived": sdManifest} {
		t.Run(name, func(t *testing.T) {
			SetPluginSkillProvider(func() []SkillDefinition { return []SkillDefinition{s} })
			t.Cleanup(ResetPluginSkillProvider)
			tool := NewSkillTool()
			ctx := &types.ToolContext{ToolUseId: "tu", Options: types.ToolOptions{Cwd: t.TempDir()}}

			// SKILL.md load: bundled list only exposes whitelisted sidecars.
			res, err := tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "plugin:demo-playbook"}), ctx, nil, nil, nil)
			if err != nil || res == nil || res.Error != nil {
				t.Fatalf("load skill: res=%+v err=%v", res, err)
			}
			body, _ := res.Output.(string)
			if !strings.Contains(body, "references/notes.md") {
				t.Fatalf("declared sidecar not listed: %s", body)
			}
			if strings.Contains(body, "secret.txt") || strings.Contains(body, "pwnterm-plugin.json") {
				t.Fatalf("undeclared/manifest file leaked into bundled list: %s", body)
			}

			// Declared sidecar is readable.
			res, err = tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "plugin:demo-playbook", "file": "references/notes.md"}), ctx, nil, nil, nil)
			if err != nil || res == nil || res.Error != nil {
				t.Fatalf("read declared sidecar: res=%+v err=%v", res, err)
			}
			if out, _ := res.Output.(string); !strings.Contains(out, "NOTES_BODY") {
				t.Fatalf("declared sidecar body missing: %q", out)
			}

			// Undeclared file in package dir must be denied.
			res, err = tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "plugin:demo-playbook", "file": "secret.txt"}), ctx, nil, nil, nil)
			if err != nil || res == nil || res.Error == nil || !strings.Contains(res.Error.Error(), "not declared") {
				t.Fatalf("undeclared sidecar read: res=%+v err=%v, want not-declared error", res, err)
			}

			// The manifest itself must never be exposed.
			res, err = tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "plugin:demo-playbook", "file": plugin.ManifestFileName}), ctx, nil, nil, nil)
			if err != nil || res == nil || res.Error == nil {
				t.Fatalf("pwnterm-plugin.json read: res=%+v err=%v, want error", res, err)
			}

			// Traversal still rejected.
			res, _ = tool.Call(context.Background(), mustSkillJSON(t, map[string]any{"skill_name": "plugin:demo-playbook", "file": "../secret.txt"}), ctx, nil, nil, nil)
			if res == nil || res.Error == nil {
				t.Fatal("traversal read should be rejected")
			}
		})
	}
}

// TestPluginSkillsForContextUsesRunTask proves the Skill tool resolves plugin
// playbooks for the run's explicit task id (tools.ProxyRunScope.TaskID) instead
// of the App's global active task, and fails closed (never falls back to the
// active-task provider) when that run task has no grant or does not exist.
func TestPluginSkillsForContextUsesRunTask(t *testing.T) {
	ResetPluginSkillProvider()
	t.Cleanup(ResetPluginSkillProvider)
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	ctx := context.Background()

	ps, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	task, err := ps.CreateTask(ctx, platform.CreateTaskInput{Goal: "run task A", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	taskB, err := ps.CreateTask(ctx, platform.CreateTaskInput{Goal: "run task B", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatal(err)
	}

	// Install + enable a plugin playbook and grant it to task A only.
	dir := t.TempDir()
	skillBody := "---\nname: ctx-tools-playbook\ndescription: ctx playbook\n---\n\nTOOLS_PLAYBOOK_BODY\n"
	writeToolsSkillFile(t, dir, "SKILL.md", []byte(skillBody))
	writeToolsManifest(t, dir, plugin.Manifest{
		SchemaVersion: plugin.ManifestSchemaVersion, ID: "ctx-tools-playbook", Version: "1.0.0", Name: "Ctx playbook",
		Kind: plugin.KindPlaybook, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"playbook"}, Playbook: &plugin.PlaybookSpec{Skill: "SKILL.md"},
		Files: map[string]string{"SKILL.md": plugin.SHA256Bytes([]byte(skillBody))},
	})
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}
	store := plugin.NewStore(home)
	if _, err := store.Install(ctx, plugin.InstallOptions{Source: dir, SHA256: digest}); err != nil {
		t.Fatalf("install playbook: %v", err)
	}
	if _, err := store.SetEnabled("ctx-tools-playbook", true); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.GrantPluginForTask(ctx, ps, store, "ctx-tools-playbook", task.IssueKey); err != nil {
		t.Fatal(err)
	}

	// Simulate the App's active-task provider (task B happens to be "active").
	SetPluginSkillProvider(func() []SkillDefinition {
		return []SkillDefinition{{Name: "plugin:active-task-only", Description: "active provider skill", Source: "plugin:active-task-only"}}
	})

	// No run task id: interactive fallback provider is used.
	if got := pluginSkillsForContext(context.Background()); len(got) != 1 || got[0].Name != "plugin:active-task-only" {
		t.Fatalf("background fallback = %+v, want provider skill", got)
	}

	// Explicit run task A: DB-resolved playbook, not the provider.
	runCtxA := WithProxyRunScope(context.Background(), ProxyRunScope{TaskID: task.IssueKey})
	got := pluginSkillsForContext(runCtxA)
	if len(got) != 1 || got[0].Name != "plugin:ctx-tools-playbook" {
		t.Fatalf("run task A skills = %+v, want task-A playbook only", got)
	}
	if got[0].Content == "" || len(got[0].AllowedFiles) == 0 {
		t.Fatalf("task-aware skill missing content/whitelist: %+v", got[0])
	}
	tool := NewSkillTool()
	res, err := tool.Call(runCtxA, mustSkillJSON(t, map[string]any{"skill_name": "plugin:ctx-tools-playbook"}), &types.ToolContext{ToolUseId: "t", Options: types.ToolOptions{Cwd: t.TempDir()}}, nil, nil, nil)
	if err != nil || res == nil || res.Error != nil {
		t.Fatalf("Skill.Call with run task A: res=%+v err=%v", res, err)
	}
	if out, _ := res.Output.(string); !strings.Contains(out, "TOOLS_PLAYBOOK_BODY") {
		t.Fatalf("run task A output = %q", out)
	}

	// Explicit run task B (no grant): fail closed, NOT the active-task provider.
	runCtxB := WithProxyRunScope(context.Background(), ProxyRunScope{TaskID: taskB.IssueKey})
	if got := pluginSkillsForContext(runCtxB); len(got) != 0 {
		t.Fatalf("run task B must not see any playbook (got %+v)", got)
	}
	res, err = tool.Call(runCtxB, mustSkillJSON(t, map[string]any{"skill_name": "plugin:active-task-only"}), &types.ToolContext{ToolUseId: "t2", Options: types.ToolOptions{Cwd: t.TempDir()}}, nil, nil, nil)
	if err != nil || res == nil || res.Error == nil {
		t.Fatalf("task B loaded the active-task provider skill: res=%+v err=%v", res, err)
	}

	// Unknown run task id: fail closed, no fallback.
	runCtxUnknown := WithProxyRunScope(context.Background(), ProxyRunScope{TaskID: "PWN-9999"})
	if got := pluginSkillsForContext(runCtxUnknown); len(got) != 0 {
		t.Fatalf("unknown run task saw playbooks: %+v", got)
	}
}
