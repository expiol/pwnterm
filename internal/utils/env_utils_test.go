package utils

import (
	"path/filepath"
	"testing"
)

func TestAutoPentestHomePathsUseUnifiedDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AUTOPENTEST_HOME", "")
	t.Setenv("AUTOPENTEST_CONFIG_HOME", "")
	t.Setenv("AUTOPENTEST_DATA_HOME", "")
	t.Setenv("AUTOPENTEST_CACHE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	want := filepath.Join(home, ".autopentest-go")
	if got := GetAutoPentestHome(); got != want {
		t.Fatalf("home = %q, want %q", got, want)
	}
	if got := GetAutoPentestConfigHome(); got != want {
		t.Fatalf("config home = %q, want %q", got, want)
	}
	if got := GetAutoPentestDataHome(); got != want {
		t.Fatalf("data home = %q, want %q", got, want)
	}
	if got := GetAutoPentestCacheHome(); got != want {
		t.Fatalf("cache home = %q, want %q", got, want)
	}
}

func TestAutoPentestHomePathsHonorOverrides(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", filepath.Join(tmp, "home"))
	t.Setenv("AUTOPENTEST_CONFIG_HOME", filepath.Join(tmp, "legacy-config"))
	t.Setenv("AUTOPENTEST_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("AUTOPENTEST_CACHE_HOME", filepath.Join(tmp, "cache"))

	want := filepath.Join(tmp, "home")
	if got := GetAutoPentestConfigHome(); got != want {
		t.Fatalf("config home = %q, want %q", got, want)
	}
	if got := GetAutoPentestDataHome(); got != want {
		t.Fatalf("data home = %q, want %q", got, want)
	}
	if got := GetAutoPentestCacheHome(); got != want {
		t.Fatalf("cache home = %q, want %q", got, want)
	}
}

func TestMCPConfigPathUsesAutoPentestConfig(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", tmp)
	t.Setenv("AUTOPENTEST_MCP_CONFIG", "")

	if got, want := GetMCPConfigPath(), filepath.Join(tmp, "mcp.json"); got != want {
		t.Fatalf("MCP config path = %q, want %q", got, want)
	}
}
