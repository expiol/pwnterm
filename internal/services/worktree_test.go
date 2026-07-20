package services

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestWorktreeManagerCreateListRemove(t *testing.T) {
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	repo := initTempGitRepo(t)
	manager := NewWorktreeManager("")

	info, err := manager.Create(context.Background(), repo, "HEAD", "feature one")
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if info.Path == "" || info.Branch != "codex/feature-one" {
		t.Fatalf("info = %+v", info)
	}
	if _, err := os.Stat(info.Path); err != nil {
		t.Fatalf("worktree path missing: %v", err)
	}

	infos, err := manager.List(context.Background(), repo)
	if err != nil {
		t.Fatalf("List error: %v", err)
	}
	var found bool
	for _, wt := range infos {
		if wt.Path == info.Path {
			found = true
		}
	}
	if !found {
		t.Fatalf("created worktree not found in list: %+v", infos)
	}

	if err := manager.Remove(context.Background(), repo, info.Path, false); err != nil {
		t.Fatalf("Remove error: %v", err)
	}
	if _, err := os.Stat(info.Path); !os.IsNotExist(err) {
		t.Fatalf("worktree still exists or stat failed: %v", err)
	}
}

func TestWorktreeManagerRefusesDirtyRemove(t *testing.T) {
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	repo := initTempGitRepo(t)
	manager := NewWorktreeManager("")
	info, err := manager.Create(context.Background(), repo, "HEAD", "dirty")
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if err := os.WriteFile(filepath.Join(info.Path, "dirty.txt"), []byte("dirty\n"), 0644); err != nil {
		t.Fatalf("write dirty file: %v", err)
	}
	if err := manager.Remove(context.Background(), repo, info.Path, false); err == nil {
		t.Fatal("Remove succeeded for dirty worktree, want error")
	}
	if err := manager.Remove(context.Background(), repo, info.Path, true); err != nil {
		t.Fatalf("force Remove error: %v", err)
	}
}

func TestWorktreeManagerSupportsExplicitExternalRoot(t *testing.T) {
	repo := initTempGitRepo(t)
	externalRoot := filepath.Join(t.TempDir(), "managed-worktrees")
	manager := NewWorktreeManager(externalRoot)

	info, err := manager.Create(context.Background(), repo, "HEAD", "external")
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if err := manager.Remove(context.Background(), repo, info.Path, false); err != nil {
		t.Fatalf("Remove error: %v", err)
	}
}

func TestPathWithinRootRejectsSymlinkEscape(t *testing.T) {
	managedRoot := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(managedRoot, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("Symlink error: %v", err)
	}

	if resolved, ok := pathWithinRoot(managedRoot, link); ok {
		t.Fatalf("pathWithinRoot(%q) = %q, true; want rejected symlink escape", link, resolved)
	}
}

func initTempGitRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGitForTest(t, repo, "init")
	runGitForTest(t, repo, "config", "user.email", "test@example.com")
	runGitForTest(t, repo, "config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hello\n"), 0644); err != nil {
		t.Fatalf("write readme: %v", err)
	}
	runGitForTest(t, repo, "add", "README.md")
	runGitForTest(t, repo, "commit", "-m", "initial")
	return repo
}

func runGitForTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, output)
	}
}
