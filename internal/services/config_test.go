package services

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigManagerUsesAutoPentestConfigDir(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg-config"))

	dir, err := GetConfigDir()
	if err != nil {
		t.Fatalf("GetConfigDir error: %v", err)
	}
	if want := filepath.Join(tmp, "config"); dir != want {
		t.Fatalf("config dir = %q, want %q", dir, want)
	}
	if _, err := os.Stat(filepath.Join(tmp, ".claude")); !os.IsNotExist(err) {
		t.Fatalf(".claude path exists or stat failed unexpectedly: %v", err)
	}
}

func TestProjectConfigUsesDotAutoPentestOnly(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_CONFIG_HOME", filepath.Join(tmp, "config"))
	oldCwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("get cwd: %v", err)
	}
	t.Cleanup(func() {
		if err := os.Chdir(oldCwd); err != nil {
			t.Fatalf("restore cwd: %v", err)
		}
	})
	if err := os.Chdir(tmp); err != nil {
		t.Fatalf("chdir: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(tmp, ".claude"), 0755); err != nil {
		t.Fatalf("mkdir .claude: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".claude", "project.json"), []byte(`{"model":"from-claude"}`), 0644); err != nil {
		t.Fatalf("write .claude project: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, ".autopentest"), 0755); err != nil {
		t.Fatalf("mkdir .autopentest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, ".autopentest", "project.json"), []byte(`{"model":"from-autopentest"}`), 0644); err != nil {
		t.Fatalf("write .autopentest project: %v", err)
	}

	manager, err := NewConfigManager()
	if err != nil {
		t.Fatalf("NewConfigManager error: %v", err)
	}
	if got := manager.Get().Model; got != "from-autopentest" {
		t.Fatalf("model = %q, want project config from .autopentest", got)
	}
}
