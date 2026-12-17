package utils

import (
	"path/filepath"
	"testing"
)

func TestPwnTermHomePathsUseUnifiedDefault(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("PWNTERM_HOME", "")
	t.Setenv("PWNTERM_CONFIG_HOME", "")
	t.Setenv("PWNTERM_DATA_HOME", "")
	t.Setenv("PWNTERM_CACHE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")

	want := filepath.Join(home, ".pwnterm")
	if got := GetPwnTermHome(); got != want {
		t.Fatalf("home = %q, want %q", got, want)
	}
	if got := GetPwnTermConfigHome(); got != want {
		t.Fatalf("config home = %q, want %q", got, want)
	}
	if got := GetPwnTermDataHome(); got != want {
		t.Fatalf("data home = %q, want %q", got, want)
	}
	if got := GetPwnTermCacheHome(); got != want {
		t.Fatalf("cache home = %q, want %q", got, want)
	}
}

func TestPwnTermHomePathsHonorOverrides(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PWNTERM_HOME", filepath.Join(tmp, "home"))
	t.Setenv("PWNTERM_CONFIG_HOME", filepath.Join(tmp, "legacy-config"))
	t.Setenv("PWNTERM_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("PWNTERM_CACHE_HOME", filepath.Join(tmp, "cache"))

	want := filepath.Join(tmp, "home")
	if got := GetPwnTermConfigHome(); got != want {
		t.Fatalf("config home = %q, want %q", got, want)
	}
	if got := GetPwnTermDataHome(); got != want {
		t.Fatalf("data home = %q, want %q", got, want)
	}
	if got := GetPwnTermCacheHome(); got != want {
		t.Fatalf("cache home = %q, want %q", got, want)
	}
}

func TestMCPConfigPathUsesPwnTermConfig(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("PWNTERM_HOME", tmp)
	t.Setenv("PWNTERM_MCP_CONFIG", "")

	if got, want := GetMCPConfigPath(), filepath.Join(tmp, "mcp.json"); got != want {
		t.Fatalf("MCP config path = %q, want %q", got, want)
	}
}
