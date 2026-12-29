// Package storage owns the filesystem layout used by PwnTerm.
//
// All durable application-owned files live below one home directory. Callers
// should use Layout rather than constructing paths from cwd, XDG directories,
// or platform-specific application-support locations.
package storage

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
)

const (
	// HomeEnv overrides the default ~/.pwnterm home.
	HomeEnv = "PWNTERM_HOME"

	defaultHomeName = ".pwnterm"
)

// Layout is the complete global PwnTerm filesystem layout.
type Layout struct {
	Home                string
	SettingsFile        string
	CLIConfigFile       string
	DatabaseFile        string
	PlatformFile        string
	AuditLogFile        string
	UpdateCheckFile     string
	ScheduledTasksFile  string
	StateFile           string
	MCPFile             string
	PromptHistoryFile   string
	CredentialsFile     string
	OAuthLockFile       string
	SkillsDir           string
	ToolsDir            string
	ToolsStateFile      string
	DisabledSkillsDir   string
	ToolRepositoriesDir string
	PluginsDir          string
	PluginCacheDir      string
	// PluginPackagesDir holds immutable extracted plugin packages at
	// <home>/plugins/packages/<id>/<version>/. PluginLockFile is the operator
	// lockfile (<home>/plugin-lock.json, 0600) and PluginArchivesDir keeps
	// original zip archives + detached signatures for audit/verify.
	PluginPackagesDir string
	PluginArchivesDir string
	PluginLockFile    string
	ScratchpadDir     string
	EngagementsDir    string
	ConfigDir         string
	LogsDir           string
	RunsDir           string
	SessionsDir       string
	TasksDir          string
	RulesDir          string
	GlobalRulesFile   string
	ProjectsDir       string
	WorktreesDir      string
}

// ProjectLayout contains project-scoped files while keeping them under the
// global PwnTerm home instead of writing application state into cwd.
type ProjectLayout struct {
	ID           string
	Root         string
	ConfigFile   string
	MCPFile      string
	RulesDir     string
	PluginsDir   string
	WorktreesDir string
}

// Current resolves the process-wide layout.
func Current() Layout {
	if home := strings.TrimSpace(os.Getenv(HomeEnv)); home != "" {
		return New(home)
	}
	home := UserHomeDir()
	if home == "" {
		return New(defaultHomeName)
	}
	return New(filepath.Join(home, defaultHomeName))
}

// UserHomeDir resolves the operator account home. os.UserHomeDir only reads
// $HOME on Unix; services and minimal containers may omit it, so fall back to
// the OS account record instead of treating the cwd as home.
func UserHomeDir() string {
	if resolved, err := os.UserHomeDir(); err == nil {
		if resolved = strings.TrimSpace(resolved); resolved != "" {
			return resolved
		}
	}
	if current, err := user.Current(); err == nil {
		return strings.TrimSpace(current.HomeDir)
	}
	return ""
}

// New builds a layout rooted at home.
func New(home string) Layout {
	home = strings.TrimSpace(home)
	if home == "" {
		home = defaultHomeName
	}
	home = filepath.Clean(home)
	return Layout{
		Home:                home,
		SettingsFile:        filepath.Join(home, "settings.json"),
		CLIConfigFile:       filepath.Join(home, "config.json"),
		DatabaseFile:        filepath.Join(home, "usage.db"),
		PlatformFile:        filepath.Join(home, "platform.db"),
		AuditLogFile:        filepath.Join(home, "audit.log"),
		UpdateCheckFile:     filepath.Join(home, "update-check.json"),
		ScheduledTasksFile:  filepath.Join(home, "scheduled_tasks.json"),
		StateFile:           filepath.Join(home, "state.json"),
		MCPFile:             filepath.Join(home, "mcp.json"),
		PromptHistoryFile:   filepath.Join(home, "prompt-history.jsonl"),
		CredentialsFile:     filepath.Join(home, ".credentials.json"),
		OAuthLockFile:       filepath.Join(home, ".oauth.lock"),
		SkillsDir:           filepath.Join(home, "skills"),
		ToolsDir:            filepath.Join(home, "tools"),
		ToolsStateFile:      filepath.Join(home, "tools", "installed.json"),
		DisabledSkillsDir:   filepath.Join(home, "disabled-skills"),
		ToolRepositoriesDir: filepath.Join(home, "tool-repos"),
		PluginsDir:          filepath.Join(home, "plugins"),
		PluginCacheDir:      filepath.Join(home, "plugin-cache"),
		PluginPackagesDir:   filepath.Join(home, "plugins", "packages"),
		PluginArchivesDir:   filepath.Join(home, "plugins", "archives"),
		PluginLockFile:      filepath.Join(home, "plugin-lock.json"),
		// Keep the agent-writable scratchpad outside PWNTERM_HOME: the host
		// guard intentionally blocks the whole PwnTerm home (credentials,
		// proxy profiles, platform.db) from Read/Write/Bash. A scratchpad
		// inside it would make the prompt advertise an unusable path.
		ScratchpadDir:   scratchpadDirFor(home),
		EngagementsDir:  filepath.Join(home, "engagements"),
		ConfigDir:       filepath.Join(home, "config"),
		LogsDir:         filepath.Join(home, "logs"),
		RunsDir:         filepath.Join(home, "runs"),
		SessionsDir:     filepath.Join(home, "sessions"),
		TasksDir:        filepath.Join(home, "tasks"),
		RulesDir:        filepath.Join(home, "rules"),
		GlobalRulesFile: filepath.Join(home, "rules", "global.md"),
		ProjectsDir:     filepath.Join(home, "projects"),
		WorktreesDir:    filepath.Join(home, "worktrees"),
	}
}

func scratchpadDirFor(home string) string {
	base := strings.TrimPrefix(filepath.Base(filepath.Clean(home)), ".")
	if base == "" {
		base = "pwnterm"
	}
	return filepath.Join(filepath.Dir(filepath.Clean(home)), base+"-scratchpad")
}

// ScratchpadDirFor returns an isolated scratchpad subdirectory for a task or
// session. Keeping concurrent runs out of one shared directory prevents one
// task from seeing or deleting another task's temporary artifacts.
func (l Layout) ScratchpadDirFor(scope string) string {
	scope = strings.TrimSpace(scope)
	if scope == "" {
		return l.ScratchpadDir
	}
	var b strings.Builder
	for _, r := range scope {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return l.ScratchpadDir
	}
	return filepath.Join(l.ScratchpadDir, b.String())
}

// Ensure creates the global home with private permissions.
func (l Layout) Ensure() error {
	if strings.TrimSpace(l.Home) == "" {
		return fmt.Errorf("pwnterm home is empty")
	}
	if err := os.MkdirAll(l.Home, 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(l.ToolsDir, 0700); err != nil {
		return err
	}
	if err := os.MkdirAll(l.EngagementsDir, 0700); err != nil {
		return err
	}
	return os.MkdirAll(l.ScratchpadDir, 0700)
}

// Project returns the centralized layout for cwd's repository/project.
func (l Layout) Project(cwd string) ProjectLayout {
	root := canonicalProjectRoot(cwd)
	id := projectID(root)
	projectRoot := filepath.Join(l.ProjectsDir, id)
	return ProjectLayout{
		ID:           id,
		Root:         projectRoot,
		ConfigFile:   filepath.Join(projectRoot, "project.json"),
		MCPFile:      filepath.Join(projectRoot, "mcp.json"),
		RulesDir:     filepath.Join(projectRoot, "rules"),
		PluginsDir:   filepath.Join(projectRoot, "plugins"),
		WorktreesDir: filepath.Join(l.WorktreesDir, id),
	}
}

func canonicalProjectRoot(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		cwd, _ = os.Getwd()
	}
	if abs, err := filepath.Abs(cwd); err == nil {
		cwd = abs
	}
	for dir := cwd; dir != ""; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			cwd = dir
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	if resolved, err := filepath.EvalSymlinks(cwd); err == nil {
		cwd = resolved
	}
	return filepath.Clean(cwd)
}

func projectID(root string) string {
	base := strings.ToLower(filepath.Base(root))
	base = strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, base)
	base = strings.Trim(base, "-")
	if base == "" {
		base = "project"
	}
	sum := sha256.Sum256([]byte(root))
	return fmt.Sprintf("%s-%x", base, sum[:6])
}
