package utils

import (
	"path/filepath"
	"testing"
)

func TestAutoPentestHomePathsUseXDGDefaults(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("AUTOPENTEST_CONFIG_HOME", "")
	t.Setenv("AUTOPENTEST_DATA_HOME", "")
	t.Setenv("AUTOPENTEST_CACHE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	if got, want := GetAutoPentestConfigHome(), filepath.Join(home, ".config", "autopentest"); got != want {
		t.Fatalf("config home = %q, want %q", got, want)
	}
	if got, want := GetAutoPentestDataHome(), filepath.Join(home, ".local", "share", "autopentest"); got != want {
		t.Fatalf("data home = %q, want %q", got, want)
	}
	if got, want := GetAutoPentestCacheHome(), filepath.Join(home, ".cache", "autopentest"); got != want {
		t.Fatalf("cache home = %q, want %q", got, want)
	}
}

func TestAutoPentestHomePathsHonorOverrides(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_CONFIG_HOME", filepath.Join(tmp, "config"))
	t.Setenv("AUTOPENTEST_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("AUTOPENTEST_CACHE_HOME", filepath.Join(tmp, "cache"))

	if got, want := GetAutoPentestConfigHome(), filepath.Join(tmp, "config"); got != want {
		t.Fatalf("config home = %q, want %q", got, want)
	}
	if got, want := GetAutoPentestDataHome(), filepath.Join(tmp, "data"); got != want {
		t.Fatalf("data home = %q, want %q", got, want)
	}
	if got, want := GetAutoPentestCacheHome(), filepath.Join(tmp, "cache"); got != want {
		t.Fatalf("cache home = %q, want %q", got, want)
	}
}

func TestMCPConfigPathUsesAutoPentestConfig(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("AUTOPENTEST_CONFIG_HOME", tmp)
	t.Setenv("AUTOPENTEST_MCP_CONFIG", "")

	if got, want := GetMCPConfigPath(), filepath.Join(tmp, "mcp.json"); got != want {
		t.Fatalf("MCP config path = %q, want %q", got, want)
	}
}
