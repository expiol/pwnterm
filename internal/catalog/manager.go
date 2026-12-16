package catalog

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"autopentest-go/internal/storage"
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
type Manager struct {
	cat   *Catalog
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

// Installed reports whether a pack's adapter skill is installed.
func (m *Manager) Installed(name string) bool {
	_, ok := m.state.Packs[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// InstalledNames returns sorted installed pack names.
func (m *Manager) InstalledNames() []string {
	names := make([]string, 0, len(m.state.Packs))
	for name := range m.state.Packs {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// InstallOptions controls adapter installation.
type InstallOptions struct {
	// Run executes the package-manager install recipe. Without Run only the
	// adapter skill document is installed.
	Run bool
	// Manager restricts recipe selection (brew, apt, go, pipx, ...). Empty
	// selects the first recipe compatible with the current OS.
	Manager string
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
		return InstallResult{}, fmt.Errorf("tool pack %q not found; run `autopentest tools search %s`", name, name)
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
	if prev, ok := m.state.Packs[pack.Name]; ok {
		record.PackageInstalled = prev.PackageInstalled
		record.InstallCommand = prev.InstallCommand
	}
	result := InstallResult{Name: pack.Name, SkillPath: skillPath}

	if opts.Run {
		method, found := selectInstallMethod(pack, opts.Manager)
		if !found {
			_ = m.saveState(record)
			if opts.Manager != "" {
				return result, fmt.Errorf("adapter skill installed at %s, but install recipe %q for %s is not available or not listed on %s; run `autopentest tools show %s` to inspect recipes", skillPath, opts.Manager, pack.Name, runtime.GOOS, pack.Name)
			}
			return result, fmt.Errorf("adapter skill installed at %s, but no supported install recipe for %s on %s; run `autopentest tools show %s` to inspect recipes", skillPath, pack.Name, runtime.GOOS, pack.Name)
		}
		if opts.Confirm != nil && !opts.Confirm(method.Command) {
			_ = m.saveState(record)
			return result, fmt.Errorf("adapter skill installed at %s; installation command declined for %s", skillPath, pack.Name)
		}
		cmd := exec.Command("sh", "-c", method.Command)
		output, err := cmd.CombinedOutput()
		result.RanCommand = method.Command
		result.CommandOutput = strings.TrimSpace(string(output))
		if err != nil {
			_ = m.saveState(record)
			return result, fmt.Errorf("install command failed for %s: %w\n%s", pack.Name, err, result.CommandOutput)
		}
		record.PackageInstalled = true
		record.InstallCommand = method.Command
		result.PackageSuccess = true
	}

	if err := m.saveState(record); err != nil {
		return result, err
	}
	return result, nil
}

func (m *Manager) saveState(record InstalledRecord) error {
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
		_, err := exec.LookPath("brew")
		return err == nil
	case "apt":
		if runtime.GOOS != "linux" {
			return false
		}
		if _, err := exec.LookPath("apt-get"); err == nil {
			return true
		}
		_, err := exec.LookPath("apt")
		return err == nil
	case "go":
		_, err := exec.LookPath("go")
		return err == nil
	case "pipx", "cargo", "git", "gem":
		_, err := exec.LookPath(manager)
		return err == nil
	case "url":
		return true
	default:
		return false
	}
}
