package catalog

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
)

// InstalledRecord tracks one installed adapter pack.
type InstalledRecord struct {
	Name             string    `json:"name"`
	SkillPath        string    `json:"skillPath"`
	InstalledAt      time.Time `json:"installedAt"`
	PackageInstalled bool      `json:"packageInstalled"`
	InstallCommand   string    `json:"installCommand,omitempty"`
}

type installedState struct {
	Version int                        `json:"version"`
	Packs   map[string]InstalledRecord `json:"packs"`
}

// Manager operates on the catalog plus the installed state file.
// mu guards m.state across concurrent subagent reads (tool_catalog) and main
// session installs (tool_install / /tools install).
type Manager struct {
	cat   *Catalog
	mu    sync.RWMutex
	state installedState
}

// NewManager loads the catalog and installed state.
func NewManager() (*Manager, error) {
	cat, err := Load()
	if err != nil {
		return nil, err
	}
	m := &Manager{cat: cat, state: installedState{Version: 1, Packs: map[string]InstalledRecord{}}}
	if data, err := os.ReadFile(storage.Current().ToolsStateFile); err == nil && len(data) > 0 {
		_ = json.Unmarshal(data, &m.state)
		if m.state.Packs == nil {
			m.state.Packs = map[string]InstalledRecord{}
		}
	}
	return m, nil
}

// Catalog returns the merged catalog.
func (m *Manager) Catalog() *Catalog { return m.cat }

// Installed reports whether a pack's adapter skill is recorded as installed.
func (m *Manager) Installed(name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	m.mu.RLock()
	_, ok := m.state.Packs[key]
	m.mu.RUnlock()
	return ok
}

// InstalledOnDisk reports whether a pack is recorded as installed AND its
// SKILL.md file actually exists on disk (avoiding stale state if deleted).
func (m *Manager) InstalledOnDisk(name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	if !m.Installed(key) {
		return false
	}
	skillPath := filepath.Join(storage.Current().SkillsDir, key, "SKILL.md")
	info, err := os.Stat(skillPath)
	return err == nil && !info.IsDir()
}

// InstalledNames returns sorted installed pack names.
func (m *Manager) InstalledNames() []string {
	m.mu.RLock()
	names := make([]string, 0, len(m.state.Packs))
	for name := range m.state.Packs {
		names = append(names, name)
	}
	m.mu.RUnlock()
	sort.Strings(names)
	return names
}

// InstallOptions controls adapter installation.
type InstallOptions struct {
	// Context bounds package-manager execution when Run is true (defaults to
	// context.Background when nil).
	Context context.Context
	// Run executes the package-manager install recipe. Without Run only the
	// adapter skill document is installed.
	Run bool
	// Manager restricts recipe selection (brew, apt, go, pipx, ...). Empty
	// selects the first recipe compatible with the current OS.
	Manager string
	// NonInteractive detaches /dev/tty, sets DEBIAN_FRONTEND=noninteractive,
	// and uses `sudo -n` for non-root sudo recipes so an agent-initiated TUI
	// install never blocks on an invisible terminal password/debconf prompt.
	NonInteractive bool
	// Env optionally overrides the child process environment (e.g. stripped of
	// proxy-profile secret env vars). Defaults to os.Environ() when empty.
	Env []string
	// Confirm is called before executing a package-manager command.
	Confirm func(command string) bool
}

// InstallResult reports what happened for one pack.
type InstallResult struct {
	Name           string
	SkillPath      string
	RanCommand     string
	CommandOutput  string
	PackageSuccess bool
}

// Install writes the adapter skill and optionally runs an install recipe.
func (m *Manager) Install(name string, opts InstallOptions) (InstallResult, error) {
	pack, ok := m.cat.Find(name)
	if !ok {
		return InstallResult{}, fmt.Errorf("tool pack %q not found; run `pwnterm tools search %s`", name, name)
	}
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		return InstallResult{}, err
	}
	skillDir := filepath.Join(layout.SkillsDir, pack.Name)
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		return InstallResult{}, err
	}
	skillPath := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte(pack.SkillMarkdown()), 0o600); err != nil {
		return InstallResult{}, err
	}

	record := InstalledRecord{
		Name:        pack.Name,
		SkillPath:   skillPath,
		InstalledAt: time.Now(),
	}
	m.mu.RLock()
	prev, hadPrev := m.state.Packs[pack.Name]
	m.mu.RUnlock()
	if hadPrev {
		record.PackageInstalled = prev.PackageInstalled
		record.InstallCommand = prev.InstallCommand
	}
	result := InstallResult{Name: pack.Name, SkillPath: skillPath}

	if opts.Run {
		method, found := selectInstallMethod(pack, opts.Manager)
		if !found {
			_ = m.saveState(record)
			if opts.Manager != "" {
				return result, fmt.Errorf("adapter skill installed at %s, but install recipe %q for %s is not available or not listed on %s; run `pwnterm tools show %s` to inspect recipes", skillPath, opts.Manager, pack.Name, runtime.GOOS, pack.Name)
			}
			return result, fmt.Errorf("adapter skill installed at %s, but no supported install recipe for %s on %s; run `pwnterm tools show %s` to inspect recipes", skillPath, pack.Name, runtime.GOOS, pack.Name)
		}
		command := NormalizeInstallCommand(method, opts.NonInteractive)
		if opts.Confirm != nil && !opts.Confirm(command) {
			_ = m.saveState(record)
			return result, fmt.Errorf("adapter skill installed at %s; installation command declined for %s", skillPath, pack.Name)
		}
		execCtx := opts.Context
		if execCtx == nil {
			execCtx = context.Background()
		}
		cmd := exec.CommandContext(execCtx, "sh", "-c", command)
		configureInstallSubprocess(cmd, opts.NonInteractive)
		cmd.Env = buildInstallSubprocessEnv(opts.Env, opts.NonInteractive)
		output, err := cmd.CombinedOutput()
		result.RanCommand = command
		result.CommandOutput = strings.TrimSpace(string(output))
		if err != nil {
			_ = m.saveState(record)
			if opts.NonInteractive && strings.HasPrefix(command, "sudo -n ") {
				return result, fmt.Errorf("install command failed for %s (non-interactive sudo requires cached/passwordless credentials; run `sudo -v` or `pwnterm tools install %s --run` in a shell): %w\n%s", pack.Name, pack.Name, err, result.CommandOutput)
			}
			return result, fmt.Errorf("install command failed for %s: %w\n%s", pack.Name, err, result.CommandOutput)
		}
		record.PackageInstalled = true
		record.InstallCommand = command
		result.PackageSuccess = true
	}

	if err := m.saveState(record); err != nil {
		return result, err
	}
	return result, nil
}

func (m *Manager) saveState(record InstalledRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Packs == nil {
		m.state.Packs = map[string]InstalledRecord{}
	}
	m.state.Packs[record.Name] = record
	layout := storage.Current()
	if err := os.MkdirAll(layout.ToolsDir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(layout.ToolsStateFile, data, 0o600)
}

// Uninstall removes the adapter skill and state record.
func (m *Manager) Uninstall(name string) error {
	name = strings.ToLower(strings.TrimSpace(name))
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.state.Packs[name]; !ok {
		return fmt.Errorf("tool pack %q is not installed", name)
	}
	skillDir := filepath.Join(storage.Current().SkillsDir, name)
	if err := os.RemoveAll(skillDir); err != nil {
		return err
	}
	delete(m.state.Packs, name)
	layout := storage.Current()
	data, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(layout.ToolsStateFile, data, 0o600)
}

// NormalizeInstallCommandForHost normalizes a catalog install command for an
// interactive CLI operator run (stripping redundant leading "sudo " as root).
func NormalizeInstallCommandForHost(m InstallMethod) string {
	return NormalizeInstallCommand(m, false)
}

// NormalizeInstallCommand normalizes a catalog install command for the current
// host. When nonInteractive is true (agent tool_install), a leading "sudo " on
// non-root POSIX hosts becomes "sudo -n " so sudo fails fast instead of trying
// to read a password from /dev/tty while the TUI is in raw mode.
func NormalizeInstallCommand(m InstallMethod, nonInteractive bool) string {
	cmd := strings.TrimSpace(m.Command)
	if runtime.GOOS != "windows" && strings.HasPrefix(cmd, "sudo ") {
		rest := strings.TrimSpace(strings.TrimPrefix(cmd, "sudo "))
		if os.Geteuid() == 0 {
			return rest
		}
		if nonInteractive && !strings.HasPrefix(rest, "-n ") {
			return "sudo -n " + rest
		}
	}
	return cmd
}

func buildInstallSubprocessEnv(base []string, nonInteractive bool) []string {
	if len(base) == 0 {
		base = os.Environ()
	}
	out := make([]string, 0, len(base)+4)
	hasPath := false
	for _, entry := range base {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(k, "PATH") {
			hasPath = true
			out = append(out, k+"="+supplementPathValue(v))
			continue
		}
		if nonInteractive && (k == "DEBIAN_FRONTEND" || k == "NEEDRESTART_MODE") {
			continue
		}
		out = append(out, entry)
	}
	if !hasPath {
		out = append(out, "PATH="+supplementPathValue(os.Getenv("PATH")))
	}
	if nonInteractive {
		out = append(out, "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a")
	}
	return out
}

func supplementPathValue(current string) string {
	if os.Getenv("PWNTERM_STRICT_PATH") == "1" {
		return current
	}
	parts := filepath.SplitList(current)
	seen := make(map[string]bool, len(parts)+12)
	var merged []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			merged = append(merged, p)
		}
	}
	for _, dir := range supplementalToolBinDirs() {
		if !seen[dir] {
			seen[dir] = true
			merged = append(merged, dir)
		}
	}
	return strings.Join(merged, string(os.PathListSeparator))
}

var agentAllowedManagers = map[string]bool{
	"brew":  true,
	"apt":   true,
	"go":    true,
	"pipx":  true,
	"cargo": true,
}

// IsAgentAllowedManager reports whether manager is an explicit package-manager
// backend permitted for live-operator-approved tool_install proposals. Raw
// "url" or ad-hoc installers are never permitted through tool_install.
func IsAgentAllowedManager(manager string) bool {
	return agentAllowedManagers[strings.ToLower(strings.TrimSpace(manager))]
}

// SelectAgentInstallMethod resolves the deterministic embedded package-manager
// recipe for an operator-approved tool_install call on this host. It fails
// closed before any prompt if the requested or available recipes are not
// supported by a present, whitelisted package manager on this OS.
func SelectAgentInstallMethod(pack Pack, requested string) (InstallMethod, error) {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req != "" && !IsAgentAllowedManager(req) {
		return InstallMethod{}, fmt.Errorf("unsupported package manager %q for tool_install (allowed: brew, apt, go, pipx, cargo)", requested)
	}
	var listed []string
	for _, m := range pack.Install {
		mgr := strings.ToLower(strings.TrimSpace(m.Manager))
		if !IsAgentAllowedManager(mgr) {
			continue
		}
		listed = append(listed, mgr)
		if req != "" && mgr != req {
			continue
		}
		if managerAvailable(mgr) {
			return InstallMethod{
				Manager: mgr,
				Command: NormalizeInstallCommand(m, true),
			}, nil
		}
	}
	if req != "" {
		return InstallMethod{}, fmt.Errorf("package manager %q is not available on %s (or %s has no %q recipe; pack recipes: %s)", req, runtime.GOOS, pack.Name, req, strings.Join(listed, ", "))
	}
	if len(listed) == 0 {
		return InstallMethod{}, fmt.Errorf("%s has no supported package-manager install recipe for tool_install", pack.Name)
	}
	return InstallMethod{}, fmt.Errorf("no compatible package manager found on %s for %s (pack supports: %s); install one of those package managers or pass install_binary=false to install only the SKILL.md adapter", runtime.GOOS, pack.Name, strings.Join(listed, ", "))
}

func selectInstallMethod(pack Pack, requested string) (InstallMethod, bool) {
	requested = strings.ToLower(strings.TrimSpace(requested))
	for _, m := range pack.Install {
		manager := strings.ToLower(strings.TrimSpace(m.Manager))
		if requested != "" {
			if manager == requested && managerAvailable(manager) {
				return m, true
			}
			continue
		}
		if managerAvailable(manager) {
			return m, true
		}
	}
	return InstallMethod{}, false
}

// managerAvailable reports whether the package manager can run on this host.
// A recipe is never returned speculatively (e.g. brew on Windows) so --run
// fails with a clear message instead of executing an incompatible command.
func managerAvailable(manager string) bool {
	switch manager {
	case "brew":
		if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
			return false
		}
		_, err := LookPathWithSupplemental("brew")
		return err == nil
	case "apt":
		if runtime.GOOS != "linux" {
			return false
		}
		if _, err := LookPathWithSupplemental("apt-get"); err == nil {
			return true
		}
		_, err := LookPathWithSupplemental("apt")
		return err == nil
	case "go":
		_, err := LookPathWithSupplemental("go")
		return err == nil
	case "pipx", "cargo", "git", "gem":
		_, err := LookPathWithSupplemental(manager)
		return err == nil
	case "url":
		return true
	default:
		return false
	}
}
