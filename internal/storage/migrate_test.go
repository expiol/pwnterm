package storage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestMigrateLegacyGlobalMovesUnifiedFilesAndSQLiteSidecars(t *testing.T) {
	home, layout := defaultTestLayout(t)
	oldConfig := filepath.Join(home, ".config", "autopentest")
	oldCache := filepath.Join(home, ".cache", "autopentest")

	writeTestFile(t, filepath.Join(oldConfig, "desktop.json"), `{"language":"zh-CN"}`)
	writeTestFile(t, filepath.Join(oldConfig, "audit.log"), "audit\n")
	writeTestFile(t, filepath.Join(oldConfig, "usage", "usage.db"), "database")
	writeTestFile(t, filepath.Join(oldConfig, "usage", "usage.db-wal"), "wal")
	writeTestFile(t, filepath.Join(oldConfig, "usage", "usage.db-shm"), "shm")
	writeTestFile(t, filepath.Join(oldCache, "state.json"), `{"session_id":"test"}`)

	if err := MigrateLegacyGlobal(layout); err != nil {
		t.Fatal(err)
	}

	assertTestFile(t, layout.SettingsFile, `{"language":"zh-CN"}`)
	assertTestFile(t, layout.AuditLogFile, "audit\n")
	assertTestFile(t, layout.DatabaseFile, "database")
	assertTestFile(t, layout.DatabaseFile+"-wal", "wal")
	assertTestFile(t, layout.DatabaseFile+"-shm", "shm")
	assertTestFile(t, layout.StateFile, `{"session_id":"test"}`)
	assertNotExist(t, filepath.Join(home, ".config", "autopentest"))
	assertNotExist(t, filepath.Join(home, ".cache", "autopentest"))
}

func TestMigrateLegacyGlobalDoesNotConsumeRealHomeForCustomLayout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(HomeEnv, "")
	t.Setenv("AUTOPENTEST_CONFIG_HOME", "")

	source := filepath.Join(home, ".config", "autopentest", "desktop.json")
	writeTestFile(t, source, `{"keep":true}`)
	custom := New(filepath.Join(home, "isolated-test-home"))

	if err := MigrateLegacyGlobal(custom); err != nil {
		t.Fatal(err)
	}

	assertTestFile(t, source, `{"keep":true}`)
	assertNotExist(t, custom.Home)
}

func TestMigrateLegacyGlobalDoesNotAttachOldSidecarsToExistingDatabase(t *testing.T) {
	home, layout := defaultTestLayout(t)
	oldDatabase := filepath.Join(home, ".config", "autopentest", "usage", "usage.db")
	writeTestFile(t, oldDatabase, "old")
	writeTestFile(t, oldDatabase+"-wal", "old-wal")
	writeTestFile(t, oldDatabase+"-shm", "old-shm")
	writeTestFile(t, layout.DatabaseFile, "new")

	if err := MigrateLegacyGlobal(layout); err != nil {
		t.Fatal(err)
	}

	assertTestFile(t, layout.DatabaseFile, "new")
	assertNotExist(t, layout.DatabaseFile+"-wal")
	assertNotExist(t, layout.DatabaseFile+"-shm")
	assertTestFile(t, oldDatabase, "old")
	assertTestFile(t, oldDatabase+"-wal", "old-wal")
	assertTestFile(t, oldDatabase+"-shm", "old-shm")
}

func TestMigrateLegacyProjectCentralizesStateAndMergesSettings(t *testing.T) {
	home, layout := defaultTestLayout(t)
	projectRoot := filepath.Join(home, "src", "example")
	if err := os.MkdirAll(filepath.Join(projectRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}

	writeTestFile(t, layout.SettingsFile, `{
  "provider": "destination",
  "toolRepositories": [
    {"id":"builtin-one","name":"One","enabled":true}
  ]
}`)
	legacyDesktop := filepath.Join(projectRoot, ".autopentest-go")
	writeTestFile(t, filepath.Join(legacyDesktop, "config.json"), `{
  "provider": "source",
  "apiKey": "preserved-secret",
  "toolRepositories": [
    {"id":"builtin-one","name":"One","installed":true},
    {"id":"custom-two","name":"Two","enabled":true}
  ]
}`)
	writeTestFile(t, filepath.Join(legacyDesktop, "audit.log"), "legacy-audit\n")
	writeTestFile(t, filepath.Join(projectRoot, ".agents", "skills", "example-skill", "SKILL.md"), "skill")
	writeTestFile(t, filepath.Join(projectRoot, ".agents", "tool-repos", "example-tool", "README.md"), "repo")
	writeTestFile(t, filepath.Join(projectRoot, ".autopentest", "project.json"), `{"model":"project-model"}`)
	writeTestFile(t, filepath.Join(projectRoot, ".autopentest", "rules", "project.md"), "rules")
	writeTestFile(t, filepath.Join(projectRoot, ".autopentest", "plugins", "example", "plugin.json"), "{}")
	writeTestFile(t, filepath.Join(projectRoot, ".mcp.json"), `{"mcpServers":{}}`)
	writeTestFile(t, filepath.Join(projectRoot, ".claude", "worktrees", "task", "marker"), "worktree")

	if err := MigrateLegacyProject(layout, filepath.Join(projectRoot, "nested")); err != nil {
		t.Fatal(err)
	}

	project := layout.Project(projectRoot)
	assertTestFile(t, filepath.Join(layout.SkillsDir, "example-skill", "SKILL.md"), "skill")
	assertTestFile(t, filepath.Join(layout.ToolRepositoriesDir, "example-tool", "README.md"), "repo")
	assertTestFile(t, project.ConfigFile, `{"model":"project-model"}`)
	assertTestFile(t, filepath.Join(project.RulesDir, "project.md"), "rules")
	assertTestFile(t, filepath.Join(project.PluginsDir, "example", "plugin.json"), "{}")
	assertTestFile(t, project.MCPFile, `{"mcpServers":{}}`)
	assertTestFile(t, filepath.Join(project.WorktreesDir, "task", "marker"), "worktree")
	assertTestFile(t, layout.AuditLogFile, "legacy-audit\n")
	assertNotExist(t, filepath.Join(projectRoot, ".agents"))
	assertNotExist(t, filepath.Join(projectRoot, ".autopentest"))
	assertNotExist(t, filepath.Join(projectRoot, ".autopentest-go"))
	assertNotExist(t, filepath.Join(projectRoot, ".mcp.json"))
	assertNotExist(t, filepath.Join(projectRoot, ".claude"))

	data, err := os.ReadFile(layout.SettingsFile)
	if err != nil {
		t.Fatal(err)
	}
	var settings struct {
		Provider         string `json:"provider"`
		APIKey           string `json:"apiKey"`
		ToolRepositories []struct {
			ID        string `json:"id"`
			Installed bool   `json:"installed"`
		} `json:"toolRepositories"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	if settings.Provider != "destination" {
		t.Fatalf("provider = %q, want destination", settings.Provider)
	}
	if settings.APIKey != "preserved-secret" {
		t.Fatalf("apiKey was not preserved")
	}
	if len(settings.ToolRepositories) != 2 {
		t.Fatalf("toolRepositories length = %d, want 2", len(settings.ToolRepositories))
	}
	if settings.ToolRepositories[0].ID != "builtin-one" || !settings.ToolRepositories[0].Installed {
		t.Fatalf("matching repository was not deep-merged: %#v", settings.ToolRepositories[0])
	}
}

func TestMigrateLegacyProjectSkipsCustomLayout(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(HomeEnv, "")
	t.Setenv("AUTOPENTEST_CONFIG_HOME", "")
	projectRoot := filepath.Join(home, "src", "example")
	if err := os.MkdirAll(filepath.Join(projectRoot, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(projectRoot, ".agents", "skills", "keep", "SKILL.md")
	writeTestFile(t, source, "keep")
	custom := New(filepath.Join(home, "custom"))

	if err := MigrateLegacyProject(custom, projectRoot); err != nil {
		t.Fatal(err)
	}

	assertTestFile(t, source, "keep")
	assertNotExist(t, custom.Home)
}

func defaultTestLayout(t *testing.T) (string, Layout) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(HomeEnv, "")
	t.Setenv("AUTOPENTEST_CONFIG_HOME", "")
	t.Setenv("AUTOPENTEST_DATA_HOME", "")
	t.Setenv("AUTOPENTEST_CACHE_HOME", "")
	return home, New(filepath.Join(home, defaultHomeName))
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertTestFile(t *testing.T, path, want string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if string(data) != want {
		t.Fatalf("%s = %q, want %q", path, data, want)
	}
}

func assertNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("%s still exists or stat failed: %v", path, err)
	}
}
