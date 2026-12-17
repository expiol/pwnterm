package tools

import (
	"context"
	"github.com/expiol/pwnterm/internal/storage"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// commandEnvHook lets the host mutate every tool subprocess environment.
var commandEnvHook func([]string) []string

// commandDistillHook lets the host distill large or structured CLI outputs into
// the engagement World Graph and cold Artifact Store before returning to the LLM.
var commandDistillHook func(ctx context.Context, command string, raw []byte) string

// SetCommandEnvHook installs the process-wide environment mutator.
func SetCommandEnvHook(hook func([]string) []string) {
	commandEnvHook = hook
}

// SetCommandDistillHook installs the process-wide command output distiller.
func SetCommandDistillHook(hook func(ctx context.Context, command string, raw []byte) string) {
	commandDistillHook = hook
}

func distillCommandOutput(ctx context.Context, command string, raw []byte) string {
	if commandDistillHook != nil && len(raw) > 0 {
		return commandDistillHook(ctx, command, raw)
	}
	return string(raw)
}

// commandEnvironment supplements the sparse PATH inherited by desktop
// applications with common user-level tool locations. A configured PATH keeps
// its existing precedence; only the system-only desktop PATH gets user tool
// directories prepended so security CLIs remain discoverable.
func commandEnvironment(base []string) []string {
	pathKey := "PATH"
	currentPath := ""
	env := make([]string, 0, len(base)+1)
	for _, entry := range base {
		key, value, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, "PATH") {
			pathKey = key
			currentPath = value
			continue
		}
		env = append(env, entry)
	}

	currentPaths := filepath.SplitList(currentPath)
	supplementalPaths := make([]string, 0, 12)
	supplementalPaths = appendExecutablePath(supplementalPaths, environmentValue(base, "GOBIN"))
	for _, goPath := range filepath.SplitList(environmentValue(base, "GOPATH")) {
		supplementalPaths = appendExecutablePath(supplementalPaths, filepath.Join(goPath, "bin"))
	}
	home := environmentValue(base, "HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	if home != "" {
		supplementalPaths = appendExecutablePath(supplementalPaths, filepath.Join(home, "go", "bin"))
		supplementalPaths = appendExecutablePath(supplementalPaths, filepath.Join(home, ".local", "bin"))
	}
	if runtime.GOOS == "darwin" {
		supplementalPaths = appendExecutablePath(supplementalPaths,
			"/opt/homebrew/bin",
			"/opt/homebrew/sbin",
			"/usr/local/bin",
			"/usr/local/sbin",
		)
	} else if runtime.GOOS != "windows" {
		supplementalPaths = appendExecutablePath(supplementalPaths, "/usr/local/bin", "/usr/local/sbin")
	}

	paths := make([]string, 0, len(currentPaths)+len(supplementalPaths)+4)
	if desktopPathIsSparse(currentPaths) {
		paths = appendExecutablePath(paths, supplementalPaths...)
		paths = appendExecutablePath(paths, currentPaths...)
	} else {
		paths = appendExecutablePath(paths, currentPaths...)
		paths = appendExecutablePath(paths, supplementalPaths...)
	}
	if runtime.GOOS != "windows" {
		paths = appendExecutablePath(paths, "/usr/bin", "/bin", "/usr/sbin", "/sbin")
	}

	env = append(env, pathKey+"="+strings.Join(paths, string(os.PathListSeparator)))
	layout := storage.Current()
	if err := layout.Ensure(); err == nil {
		for _, name := range []string{"PWNTERM_SCRATCHPAD", "TMPDIR", "TMP", "TEMP"} {
			env = replaceEnvironmentValue(env, name, layout.ScratchpadDir)
		}
	}
	// Suppress out-of-scope telemetry/update checks from ProjectDiscovery CLIs
	// (subfinder, nuclei, naabu, httpx, katana) hitting api.pdtm.sh unless the
	// user explicitly configured the variable.
	if environmentValue(env, "PDCP_DISABLE_UPDATE_CHECK") == "" {
		env = append(env, "PDCP_DISABLE_UPDATE_CHECK=true")
	}
	if environmentValue(env, "DISABLE_UPDATE_CHECK") == "" {
		env = append(env, "DISABLE_UPDATE_CHECK=true")
	}
	if commandEnvHook != nil {
		env = commandEnvHook(env)
	}
	return env
}

func environmentValue(env []string, name string) string {
	for _, entry := range env {
		key, value, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, name) {
			return value
		}
	}
	return ""
}

func replaceEnvironmentValue(env []string, name, value string) []string {
	filtered := env[:0]
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if ok && strings.EqualFold(key, name) {
			continue
		}
		filtered = append(filtered, entry)
	}
	return append(filtered, name+"="+value)
}

func desktopPathIsSparse(paths []string) bool {
	if runtime.GOOS == "windows" {
		return len(paths) == 0
	}
	systemPaths := map[string]bool{
		"/usr/bin":  true,
		"/bin":      true,
		"/usr/sbin": true,
		"/sbin":     true,
	}
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path != "" && !systemPaths[filepath.Clean(path)] {
			return false
		}
	}
	return true
}

func appendExecutablePath(paths []string, candidates ...string) []string {
	for _, candidate := range candidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		candidate = filepath.Clean(candidate)
		duplicate := false
		for _, existing := range paths {
			if existing == candidate {
				duplicate = true
				break
			}
		}
		if !duplicate {
			paths = append(paths, candidate)
		}
	}
	return paths
}
