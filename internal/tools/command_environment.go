package tools

import (
	"context"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/storage"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

var (
	hookMu sync.RWMutex
	// commandEnvHook lets the host mutate every tool subprocess environment.
	commandEnvHook func([]string) []string
	// commandDistillHook lets the host distill large or structured CLI outputs into
	// the engagement World Graph and cold Artifact Store before returning to the LLM.
	commandDistillHook func(ctx context.Context, command string, raw []byte) string
	// egressPinnedHook reports whether an upstream egress proxy or kill-switch is active.
	egressPinnedHook func() bool
	// egressDialHook routes native Go tool HTTP sockets through the Egress Scope Gateway
	// when an upstream proxy is pinned or the kill-switch is locked.
	egressDialHook func(ctx context.Context, targetForScope, addr string) (net.Conn, error)
	// scopedDialHook routes WebFetch (and other scope-aware native tools) through
	// the Egress Scope Gateway even when no upstream proxy is pinned, so task
	// scope and private/metadata IP guards always apply.
	scopedDialHook func(ctx context.Context, targetForScope, addr string) (net.Conn, error)
	// webFetchScopeHook performs pre-request URL scope validation for WebFetch
	// (including redirect hops and the no-task case).
	webFetchScopeHook func(ctx context.Context, rawURL string) error

	epochMu sync.Mutex
	epochCh = make(chan struct{})
)

// SetCommandEnvHook installs the process-wide environment mutator.
func SetCommandEnvHook(hook func([]string) []string) {
	hookMu.Lock()
	commandEnvHook = hook
	hookMu.Unlock()
}

// SetCommandDistillHook installs the process-wide command output distiller.
func SetCommandDistillHook(hook func(ctx context.Context, command string, raw []byte) string) {
	hookMu.Lock()
	commandDistillHook = hook
	hookMu.Unlock()
}

// SetScopedDialHook installs a scope-aware gateway dialer used by WebFetch even
// when no upstream proxy is pinned.
func SetScopedDialHook(dial func(ctx context.Context, targetForScope, addr string) (net.Conn, error)) {
	hookMu.Lock()
	scopedDialHook = dial
	hookMu.Unlock()
}

// SetWebFetchScopeHook installs the pre-request WebFetch URL scope validator.
func SetWebFetchScopeHook(hook func(ctx context.Context, rawURL string) error) {
	hookMu.Lock()
	webFetchScopeHook = hook
	hookMu.Unlock()
}

// SetEgressTransportHook installs the unified egress dialer used by native Go
// HTTP tools (http_request, traffic_replay_matrix, WebFetch) whenever an
// upstream proxy is pinned or the egress kill-switch is locked.
func SetEgressTransportHook(hasPinned func() bool, dial func(ctx context.Context, targetForScope, addr string) (net.Conn, error)) {
	hookMu.Lock()
	egressPinnedHook = hasPinned
	egressDialHook = dial
	hookMu.Unlock()
}

func dialScopedIfActive(ctx context.Context, targetForScope, addr string) (net.Conn, bool, error) {
	hookMu.RLock()
	dial := scopedDialHook
	hookMu.RUnlock()
	if dial == nil {
		return nil, false, nil
	}
	conn, err := dial(ctx, targetForScope, addr)
	return conn, true, err
}

func webFetchScopeError(ctx context.Context, rawURL string) error {
	hookMu.RLock()
	hook := webFetchScopeHook
	hookMu.RUnlock()
	if hook == nil {
		return nil
	}
	return hook(ctx, rawURL)
}

func dialPinnedEgressIfActive(ctx context.Context, targetForScope, addr string) (net.Conn, bool, error) {
	hookMu.RLock()
	hasPinned := egressPinnedHook
	dial := egressDialHook
	hookMu.RUnlock()
	if hasPinned == nil || dial == nil || !hasPinned() {
		return nil, false, nil
	}
	conn, err := dial(ctx, targetForScope, addr)
	return conn, true, err
}

// AbortAllSubprocesses immediately cancels all in-flight child subprocesses
// (Bash, Grep) and rotates a fresh epoch for future runs.
func AbortAllSubprocesses() {
	epochMu.Lock()
	old := epochCh
	epochCh = make(chan struct{})
	epochMu.Unlock()
	close(old)
}

func withSubprocessEpoch(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	epochMu.Lock()
	ch := epochCh
	epochMu.Unlock()

	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go func() {
		select {
		case <-ch:
			cancel()
		case <-ctx.Done():
		case <-done:
		}
	}()
	return ctx, func() {
		close(done)
		cancel()
	}
}

func distillCommandOutput(ctx context.Context, command string, raw []byte) string {
	hookMu.RLock()
	hook := commandDistillHook
	hookMu.RUnlock()
	if hook != nil && len(raw) > 0 {
		return hook(ctx, command, raw)
	}
	return string(raw)
}

// CommandEnvironment builds the managed subprocess environment (PATH, scratchpad,
// update-check suppression, and egress proxy overrides).
func CommandEnvironment(base []string) []string {
	return commandEnvironment(base)
}

// commandEnvironment supplements the sparse PATH inherited by desktop
// applications with common user-level tool locations. A configured PATH keeps
// its existing precedence; only the system-only desktop PATH gets user tool
// directories prepended so security CLIs remain discoverable.
func commandEnvironment(base []string) []string {
	return commandEnvironmentWithScratchpad(base, storage.Current().ScratchpadDir)
}

func commandEnvironmentWithScratchpad(base []string, scratchpad string) []string {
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
		if ok && strings.EqualFold(key, "PWNTERM_AUDIT_HMAC_KEY") {
			// Strip operator bundle-signing HMAC secret so agent subprocesses cannot
			// forge chain-of-custody.jsonl signatures.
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
		home = storage.UserHomeDir()
	}
	if home != "" {
		supplementalPaths = appendExecutablePath(supplementalPaths, filepath.Join(home, "go", "bin"))
		supplementalPaths = appendExecutablePath(supplementalPaths, filepath.Join(home, ".local", "bin"))
		supplementalPaths = appendExecutablePath(supplementalPaths, filepath.Join(home, ".cargo", "bin"))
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
		if strings.TrimSpace(scratchpad) == "" {
			scratchpad = layout.ScratchpadDir
		}
		if err := os.MkdirAll(scratchpad, 0700); err != nil {
			scratchpad = layout.ScratchpadDir
		}
		for _, name := range []string{"PWNTERM_SCRATCHPAD", "TMPDIR", "TMP", "TEMP"} {
			env = replaceEnvironmentValue(env, name, scratchpad)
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
	hookMu.RLock()
	envHook := commandEnvHook
	hookMu.RUnlock()
	if envHook != nil {
		env = envHook(env)
	}
	// v3.3 plugin/operator boundary: mark every agent-spawned Bash/session child
	// so operator-only CLI paths (`pwnterm plugin ...`, `pwnterm tools
	// install|uninstall|ai`, `pwnterm __plugin-adapter`) fail closed even when
	// the command is wrapped in `sh -c`, `$(which pwnterm)` or a scripting
	// language. Applied AFTER the host env hook so it cannot be stripped by
	// proxy/env rewriting. The first-party MCP/C2 launcher removes it again for
	// adapter subprocesses via plugin.AdapterEnvironment.
	env = replaceEnvironmentValue(env, plugin.AgentSubprocessEnv, "1")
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
