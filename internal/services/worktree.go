package services

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"autopentest-go/internal/storage"
)

// WorktreeManager manages git worktrees under the unified AutoPentest Go home.
type WorktreeManager struct {
	RootDir string
}

// WorktreeInfo describes one git worktree.
type WorktreeInfo struct {
	Path   string `json:"path"`
	Head   string `json:"head,omitempty"`
	Branch string `json:"branch,omitempty"`
	Bare   bool   `json:"bare,omitempty"`
}

// NewWorktreeManager creates a worktree manager.
func NewWorktreeManager(rootDir string) *WorktreeManager {
	return &WorktreeManager{RootDir: strings.TrimSpace(rootDir)}
}

// Create adds a new git worktree and branch.
func (m *WorktreeManager) Create(ctx context.Context, cwd, baseRef, name string) (WorktreeInfo, error) {
	root, err := gitRoot(ctx, cwd)
	if err != nil {
		return WorktreeInfo{}, err
	}
	baseRef = strings.TrimSpace(baseRef)
	if baseRef == "" {
		baseRef = "HEAD"
	}
	name = sanitizeWorktreeName(name)
	if name == "" {
		name = fmt.Sprintf("worktree-%d", time.Now().UnixNano())
	}
	rootDir := m.RootDir
	if rootDir == "" {
		rootDir = storage.Current().Project(root).WorktreesDir
	}
	if !filepath.IsAbs(rootDir) {
		rootDir = filepath.Join(root, rootDir)
	}
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		return WorktreeInfo{}, fmt.Errorf("create worktree root: %w", err)
	}
	rootDir, err = filepath.EvalSymlinks(rootDir)
	if err != nil {
		return WorktreeInfo{}, fmt.Errorf("resolve worktree root: %w", err)
	}

	path := filepath.Join(rootDir, name)
	branch := "codex/" + name
	if _, err := os.Stat(path); err == nil {
		return WorktreeInfo{}, fmt.Errorf("worktree path already exists: %s", path)
	}
	if _, err := runGit(ctx, root, "worktree", "add", path, "-b", branch, baseRef); err != nil {
		return WorktreeInfo{}, err
	}
	return WorktreeInfo{Path: path, Branch: branch}, nil
}

// Remove removes a git worktree. Dirty worktrees are refused unless force is true.
func (m *WorktreeManager) Remove(ctx context.Context, cwd, path string, force bool) error {
	root, err := gitRoot(ctx, cwd)
	if err != nil {
		return err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("worktree path is required")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	managedRoot, err := m.managedRoot(root)
	if err != nil {
		return err
	}
	resolvedPath, ok := pathWithinRoot(managedRoot, path)
	if !ok {
		return fmt.Errorf("worktree path is outside the managed worktree root: %s", path)
	}
	path = resolvedPath
	if !force {
		status, err := runGit(ctx, path, "status", "--porcelain=v1")
		if err != nil {
			return err
		}
		if strings.TrimSpace(status) != "" {
			return fmt.Errorf("worktree has uncommitted changes; use force to remove")
		}
	}
	args := []string{"worktree", "remove"}
	if force {
		args = append(args, "--force")
	}
	args = append(args, path)
	_, err = runGit(ctx, root, args...)
	return err
}

func (m *WorktreeManager) managedRoot(repoRoot string) (string, error) {
	rootDir := m.RootDir
	if rootDir == "" {
		rootDir = storage.Current().Project(repoRoot).WorktreesDir
	}
	if !filepath.IsAbs(rootDir) {
		rootDir = filepath.Join(repoRoot, rootDir)
	}
	if err := os.MkdirAll(rootDir, 0755); err != nil {
		return "", fmt.Errorf("create worktree root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", fmt.Errorf("resolve worktree root: %w", err)
	}
	return resolved, nil
}

// pathWithinRoot resolves symlinks and reports whether target is inside
// managedRoot (or equals it). Returning the resolved target prevents a link
// under the managed directory from redirecting git to an unrelated path.
func pathWithinRoot(managedRoot, target string) (string, bool) {
	absRoot, err := filepath.Abs(managedRoot)
	if err != nil {
		return "", false
	}
	absRoot, err = filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", false
	}
	absTarget, err = filepath.EvalSymlinks(absTarget)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return "", false
	}
	inside := rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..")
	return absTarget, inside
}

// List returns all git worktrees for the repository.
func (m *WorktreeManager) List(ctx context.Context, cwd string) ([]WorktreeInfo, error) {
	root, err := gitRoot(ctx, cwd)
	if err != nil {
		return nil, err
	}
	output, err := runGit(ctx, root, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	var infos []WorktreeInfo
	var current *WorktreeInfo
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			if current != nil {
				infos = append(infos, *current)
				current = nil
			}
			continue
		}
		key, value, _ := strings.Cut(line, " ")
		switch key {
		case "worktree":
			if current != nil {
				infos = append(infos, *current)
			}
			current = &WorktreeInfo{Path: value}
		case "HEAD":
			if current != nil {
				current.Head = value
			}
		case "branch":
			if current != nil {
				current.Branch = strings.TrimPrefix(value, "refs/heads/")
			}
		case "bare":
			if current != nil {
				current.Bare = true
			}
		}
	}
	if current != nil {
		infos = append(infos, *current)
	}
	return infos, scanner.Err()
}

func gitRoot(ctx context.Context, cwd string) (string, error) {
	if strings.TrimSpace(cwd) == "" {
		var err error
		cwd, err = os.Getwd()
		if err != nil {
			return "", err
		}
	}
	out, err := runGit(ctx, cwd, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("not a git repository: %w", err)
	}
	return strings.TrimSpace(out), nil
}

func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir
	output, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s failed: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(output)))
	}
	return strings.TrimSpace(string(output)), nil
}

var invalidWorktreeNameChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func sanitizeWorktreeName(name string) string {
	name = strings.TrimSpace(name)
	name = invalidWorktreeNameChars.ReplaceAllString(name, "-")
	name = strings.Trim(name, ".-_/")
	if len(name) > 64 {
		name = name[:64]
		name = strings.Trim(name, ".-_/")
	}
	return name
}
