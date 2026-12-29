package storage

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
)

func TestCurrentUsesUnifiedHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(HomeEnv, "")

	layout := Current()
	if want := filepath.Join(home, ".pwnterm"); layout.Home != want {
		t.Fatalf("Home = %q, want %q", layout.Home, want)
	}
	if layout.SettingsFile != filepath.Join(layout.Home, "settings.json") {
		t.Fatalf("SettingsFile = %q", layout.SettingsFile)
	}
	if layout.DatabaseFile != filepath.Join(layout.Home, "usage.db") {
		t.Fatalf("DatabaseFile = %q", layout.DatabaseFile)
	}
	if layout.SkillsDir != filepath.Join(layout.Home, "skills") {
		t.Fatalf("SkillsDir = %q", layout.SkillsDir)
	}
	if layout.ScratchpadDir != filepath.Join(filepath.Dir(layout.Home), "pwnterm-scratchpad") {
		t.Fatalf("ScratchpadDir = %q", layout.ScratchpadDir)
	}
}

func TestCurrentHonorsCanonicalHomeOverride(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom-home")
	t.Setenv(HomeEnv, custom)

	if got := Current().Home; got != custom {
		t.Fatalf("Home = %q, want %q", got, custom)
	}
}

func TestCurrentFallsBackToAccountHomeWhenHOMEUnset(t *testing.T) {
	t.Setenv(HomeEnv, "")
	t.Setenv("HOME", "")

	layout := Current()
	if !filepath.IsAbs(layout.Home) {
		t.Fatalf("Home = %q, want an absolute path when HOME is unset", layout.Home)
	}
	if current, err := user.Current(); err == nil && current.HomeDir != "" {
		if want := filepath.Join(current.HomeDir, ".pwnterm"); layout.Home != want {
			t.Fatalf("Home = %q, want %q", layout.Home, want)
		}
	}
}

func TestLayoutEnsureCreatesManagedScratchpad(t *testing.T) {
	layout := New(filepath.Join(t.TempDir(), "home"))
	if err := layout.Ensure(); err != nil {
		t.Fatalf("Ensure() error = %v", err)
	}
	info, err := os.Stat(layout.ScratchpadDir)
	if err != nil {
		t.Fatalf("Stat() scratchpad error = %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("scratchpad %q is not a directory", layout.ScratchpadDir)
	}
}

func TestScratchpadDirForIsolatesTaskAndSessionScopes(t *testing.T) {
	layout := New(filepath.Join(t.TempDir(), "home"))
	taskA := layout.ScratchpadDirFor("tsk_a")
	taskB := layout.ScratchpadDirFor("tsk_b")
	if taskA == taskB {
		t.Fatalf("task scratchpads are not isolated: %q", taskA)
	}
	if !strings.HasPrefix(taskA, layout.ScratchpadDir+string(os.PathSeparator)) {
		t.Fatalf("task scratchpad %q is outside root %q", taskA, layout.ScratchpadDir)
	}
	if strings.Contains(taskA, "..") {
		t.Fatalf("scratchpad scope allowed path traversal: %q", taskA)
	}
	if got := layout.ScratchpadDirFor("../../escape"); strings.Contains(got, "..") || !strings.HasPrefix(got, layout.ScratchpadDir+string(os.PathSeparator)) {
		t.Fatalf("unsafe scope produced %q", got)
	}
}

func TestProjectLayoutIsStableForRepositoryChildren(t *testing.T) {
	home := t.TempDir()
	repository := filepath.Join(t.TempDir(), "Example Project")
	if err := os.MkdirAll(filepath.Join(repository, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(repository, "internal", "nested")
	if err := os.MkdirAll(child, 0755); err != nil {
		t.Fatal(err)
	}

	layout := New(home)
	fromRoot := layout.Project(repository)
	fromChild := layout.Project(child)
	if fromRoot != fromChild {
		t.Fatalf("project layout differs by cwd:\nroot:  %#v\nchild: %#v", fromRoot, fromChild)
	}
	if !strings.HasPrefix(fromRoot.Root, filepath.Join(home, "projects")+string(os.PathSeparator)) {
		t.Fatalf("project root %q is outside centralized projects directory", fromRoot.Root)
	}
	if !strings.HasPrefix(fromRoot.WorktreesDir, filepath.Join(home, "worktrees")+string(os.PathSeparator)) {
		t.Fatalf("worktree root %q is outside centralized worktrees directory", fromRoot.WorktreesDir)
	}
}
