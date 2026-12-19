package plugin

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
)

// BuiltinAdapterCommand is the hidden PwnTerm subcommand that runs a builtin
// (first-party self-subcommand) plugin adapter:
//
//	pwnterm __plugin-adapter <plugin-id>
//
// MCP/C2 launchers must spawn os.Executable() with
// BuiltinAdapterArgs(id) — never a shell, never a manifest-provided command.
const BuiltinAdapterCommand = "__plugin-adapter"

// BuiltinAdapterArgs returns the argv tail (without argv[0]) for a builtin
// self-subcommand adapter.
func BuiltinAdapterArgs(id string) []string {
	return []string{BuiltinAdapterCommand, NormalizePluginID(id)}
}

// BuiltinAdapterArgv returns the full argv for a builtin self-subcommand
// adapter using the current os.Executable().
func BuiltinAdapterArgv(id string) ([]string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve pwnterm executable: %w", err)
	}
	return append([]string{exe}, BuiltinAdapterArgs(id)...), nil
}

// LaunchMode is the resolved entrypoint class of an installed plugin.
type LaunchMode string

const (
	// LaunchModeNone is a content-only plugin (playbook/report): nothing to launch.
	LaunchModeNone LaunchMode = "none"
	// LaunchModeBuiltin runs os.Executable() with BuiltinAdapterCommand.
	LaunchModeBuiltin LaunchMode = "builtin"
	// LaunchModeSandboxedBinary is a package-shipped binary entrypoint. It is
	// accepted when signed by a compiled-in official key OR an operator
	// --pubkey trusted key, and is only ever launched through the OS sandbox
	// (macOS Seatbelt / Linux bubblewrap).
	LaunchModeSandboxedBinary LaunchMode = "sandboxed-binary"
	// LaunchModeOfficialBinary is a deprecated alias for
	// LaunchModeSandboxedBinary. The mode no longer implies an official key.
	LaunchModeOfficialBinary = LaunchModeSandboxedBinary
	// LaunchModeHTTP is a remote MCP endpoint (https or loopback http).
	LaunchModeHTTP LaunchMode = "http"
)

// LaunchPolicy is the fully resolved, verified launch contract for one plugin.
// MCP launchers and the C2 broker should call Store.PrepareLaunch (or
// PrepareLaunchForTask) and consume this struct instead of re-reading the
// manifest/lockfile themselves.
//
// v3.4 policy:
//   - builtin: allowed; argv = [os.Executable(), "__plugin-adapter", id].
//   - http: allowed; URL must be https or loopback http and its host:port must
//     appear in Network (the MCP client must pin its dialer to this allowlist).
//   - sandboxed-binary: allowed when a usable OS sandbox backend exists;
//     PrepareLaunch fails closed with ErrThirdPartyExecRequiresSandbox
//     otherwise. Raw Argv() refuses to return the binary; callers must use
//     SandboxArgv(privateDir)/LaunchArgv(privateDir), which wrap it with
//     sandbox.Wrap (macOS seatbelt / Linux bubblewrap).
type LaunchPolicy struct {
	PluginID        string        `json:"pluginId"`
	Version         string        `json:"version"`
	Kind            Kind          `json:"kind"`
	Mode            LaunchMode    `json:"mode"`
	Entrypoint      Entrypoint    `json:"entrypoint"`
	BuiltinArgv     []string      `json:"builtinArgv,omitempty"`
	BinaryPath      string        `json:"binaryPath,omitempty"`
	HTTPURL         string        `json:"httpUrl,omitempty"`
	Network         []string      `json:"network,omitempty"`
	SecretRefs      []string      `json:"secretRefs,omitempty"`
	SecretEnvNames  []string      `json:"secretEnvNames,omitempty"`
	Tools           []ToolSpec    `json:"tools,omitempty"`
	C2              *C2Spec       `json:"c2,omitempty"`
	Permissions     Permissions   `json:"permissions"`
	Signature       SignatureInfo `json:"signature"`
	ManifestSHA256  string        `json:"manifestSha256"`
	ArchiveSHA256   string        `json:"archiveSha256"`
	SandboxRequired bool          `json:"sandboxRequired,omitempty"`
	// SandboxKind names the OS sandbox backend that will wrap a sandboxed
	// binary launch ("seatbelt" or "bubblewrap"); empty for non-binary modes
	// and when no sandbox backend is available.
	SandboxKind string `json:"sandboxKind,omitempty"`
	PackageDir  string `json:"packageDir,omitempty"`
}

// ExecutesCode reports whether the policy launches local executable code
// (builtin adapter or sandboxed binary).
func (p LaunchPolicy) ExecutesCode() bool {
	return p.Mode == LaunchModeBuiltin || p.Mode == LaunchModeSandboxedBinary
}

// Argv returns the exact argv to spawn for the first-party builtin adapter.
// It never uses a shell. For a sandboxed binary it deliberately fails closed
// with ErrThirdPartyExecRequiresSandbox: the raw binary argv is never
// returned, so callers cannot spawn a third-party executable without going
// through SandboxArgv/LaunchArgv (which call sandbox.Wrap).
func (p LaunchPolicy) Argv() ([]string, error) {
	switch p.Mode {
	case LaunchModeBuiltin:
		if len(p.BuiltinArgv) == 0 {
			return BuiltinAdapterArgv(p.PluginID)
		}
		return append([]string(nil), p.BuiltinArgv...), nil
	case LaunchModeSandboxedBinary:
		return nil, fmt.Errorf("%w: binary plugin %s must be launched via SandboxArgv (raw argv is never returned)", ErrThirdPartyExecRequiresSandbox, p.PluginID)
	default:
		return nil, fmt.Errorf("%w: launch mode %q has no process argv", ErrUnsupportedEntrypoint, p.Mode)
	}
}

// ResolveLaunchPolicy validates the entrypoint policy for a manifest whose
// signature has been verified. It is pure (no filesystem access beyond
// metadata), so callers can inspect the policy before spawning anything.
func ResolveLaunchPolicy(m *Manifest, sig SignatureInfo) (LaunchPolicy, error) {
	if m == nil {
		return LaunchPolicy{}, fmt.Errorf("nil plugin manifest")
	}
	policy := LaunchPolicy{
		PluginID:  m.ID,
		Version:   m.Version,
		Kind:      m.Kind,
		Signature: sig,
		Tools:     append([]ToolSpec(nil), m.Tools...),
		C2:        m.C2,
	}
	if m.Permissions != nil {
		policy.Permissions = *m.Permissions
		policy.Network = NetworkAllowlist(m.Permissions.Network)
		policy.SecretRefs = append([]string(nil), m.Permissions.Secrets...)
		policy.SecretEnvNames = m.SecretEnvNames()
	}
	if m.Entrypoint != nil {
		policy.Entrypoint = *m.Entrypoint
	}
	switch m.Kind {
	case KindPlaybook, KindReport:
		policy.Mode = LaunchModeNone
		return policy, nil
	case KindStdioMCP, KindC2Adapter:
		if m.Entrypoint == nil {
			return LaunchPolicy{}, fmt.Errorf("%w: missing entrypoint", ErrUnsupportedEntrypoint)
		}
		if sig.Status != SignatureVerified {
			return LaunchPolicy{}, fmt.Errorf("%w: kind %s requires a verified signature", ErrSignatureRequired, m.Kind)
		}
		switch m.Entrypoint.Type {
		case EntrypointBuiltin:
			policy.Mode = LaunchModeBuiltin
			policy.BuiltinArgv = append([]string{"<pwnterm>"}, BuiltinAdapterArgs(m.ID)...)
			return policy, nil
		case EntrypointBinary:
			// Any verified signature (compiled-in official key OR operator
			// --pubkey trusted key) satisfies the binary entrypoint. Launch
			// still requires the OS sandbox: PrepareLaunch fails closed when
			// no backend is usable, and the binary is only spawned through
			// SandboxArgv (never a raw argv path).
			policy.Mode = LaunchModeSandboxedBinary
			policy.SandboxRequired = true
			return policy, nil
		default:
			return LaunchPolicy{}, fmt.Errorf("%w: entrypoint type %q not allowed for kind %s", ErrUnsupportedEntrypoint, m.Entrypoint.Type, m.Kind)
		}
	case KindHTTPMCP:
		if sig.Status != SignatureVerified {
			return LaunchPolicy{}, fmt.Errorf("%w: kind %s requires a verified signature", ErrSignatureRequired, m.Kind)
		}
		if m.Entrypoint == nil || m.Entrypoint.Type != EntrypointHTTP {
			return LaunchPolicy{}, fmt.Errorf("%w: kind http-mcp requires entrypoint.type=http", ErrUnsupportedEntrypoint)
		}
		hostPort, err := ValidateHTTPMCPURL(m.Entrypoint.URL)
		if err != nil {
			return LaunchPolicy{}, err
		}
		if !networkAllows(m.Permissions.Network, hostPort) {
			return LaunchPolicy{}, fmt.Errorf("http-mcp url host %q is not in permissions.network", hostPort)
		}
		policy.Mode = LaunchModeHTTP
		policy.HTTPURL = m.Entrypoint.URL
		return policy, nil
	default:
		return LaunchPolicy{}, fmt.Errorf("%w: kind %q", ErrUnsupportedEntrypoint, m.Kind)
	}
}

// PrepareLaunch verifies the on-disk package and resolves launch policy for an
// installed plugin. It checks the global enabled switch and package integrity
// but NOT task authorization — call PrepareLaunchForTask (recommended) or
// PluginAuthorizedForTask first. MCP/C2 callers must additionally enforce
// per-call policy (tool allowlist, readOnly, approvals).
func (s *Store) PrepareLaunch(id string) (LaunchPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return LaunchPolicy{}, err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return LaunchPolicy{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	if !entry.Enabled {
		return LaunchPolicy{}, fmt.Errorf("%w: %s", ErrNotEnabled, key)
	}
	report := s.verifyLocked(entry)
	if !report.OK {
		return LaunchPolicy{}, fmt.Errorf("%w: %s", ErrPackageTampered, strings.Join(report.Problems, "; "))
	}
	return s.buildLaunchPolicyLocked(entry)
}

// PrepareLaunchForTask enforces the full four-layer gate
// (installed → enabled → task allowlist + plugin allowedTasks → launch policy)
// before returning a launch policy. It re-verifies the package hashes and the
// recorded signature at launch time.
func (s *Store) PrepareLaunchForTask(id string, task platform.Task) (LaunchPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return LaunchPolicy{}, err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return LaunchPolicy{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	if err := entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins); err != nil {
		return LaunchPolicy{}, err
	}
	report := s.verifyLocked(entry)
	if !report.OK {
		return LaunchPolicy{}, fmt.Errorf("%w: %s", ErrPackageTampered, strings.Join(report.Problems, "; "))
	}
	return s.buildLaunchPolicyLocked(entry)
}

func (s *Store) buildLaunchPolicyLocked(entry LockEntry) (LaunchPolicy, error) {
	pkgDir, err := s.PackageDir(entry.ID, entry.Version)
	if err != nil {
		return LaunchPolicy{}, err
	}
	manifestBytes, rerr := os.ReadFile(filepath.Join(pkgDir, ManifestFileName))
	if rerr != nil {
		return LaunchPolicy{}, fmt.Errorf("%w: read manifest: %w", ErrPackageTampered, rerr)
	}
	manifest, perr := ParseManifest(manifestBytes)
	if perr != nil {
		return LaunchPolicy{}, fmt.Errorf("%w: %w", ErrPackageTampered, perr)
	}
	sig := SignatureInfo{
		Status:          entry.SignatureStatus,
		Algorithm:       entry.SignatureAlgorithm,
		KeyID:           entry.SignerKeyID,
		SignerPublicKey: entry.SignerPublicKey,
		TrustedComment:  entry.TrustedComment,
		Official:        entry.SignatureOfficial,
	}
	policy, lerr := ResolveLaunchPolicy(&manifest, sig)
	if lerr != nil {
		return LaunchPolicy{}, lerr
	}
	policy.ManifestSHA256 = entry.ManifestSHA256
	policy.ArchiveSHA256 = entry.ArchiveSHA256
	policy.PackageDir = pkgDir
	switch policy.Mode {
	case LaunchModeBuiltin:
		argv, aerr := BuiltinAdapterArgv(entry.ID)
		if aerr != nil {
			return LaunchPolicy{}, aerr
		}
		policy.BuiltinArgv = argv
	case LaunchModeSandboxedBinary:
		full, jerr := safeJoin(pkgDir, manifest.Entrypoint.Path)
		if jerr != nil {
			return LaunchPolicy{}, jerr
		}
		policy.BinaryPath = full
		// Fail closed when no OS sandbox backend is usable on this host: a
		// third-party executable is never launched unsandboxed.
		info, serr := sandbox.Detect()
		if serr != nil {
			return policy, fmt.Errorf("%w: %w", ErrThirdPartyExecRequiresSandbox, serr)
		}
		policy.SandboxKind = string(info.Backend)
		return policy, nil
	case LaunchModeHTTP:
		// HTTP MCP is remote: no local process, no sandbox needed. The MCP
		// client MUST pin its dialer to policy.Network.
	}
	return policy, nil
}

// AuthorizedForTask enforces the authorization half of the plugin gate for one
// lock entry:
//
//	lock.enabled && id ∈ task.AllowedPlugins &&
//	(!lock.TaskRestricted || task matches lock.AllowedTasks)
//
// TaskRestricted=true with an empty AllowedTasks list means NO task may use the
// plugin (not "all"). Task-side grants (`plugin task allow|deny`,
// configure_engagement allowed_plugins) never modify the plugin-side
// restriction.
//
// It does not re-verify package hashes (call Verify/PrepareLaunch for that) and
// does not replace per-call MCP/C2 approval policy.
func (e LockEntry) AuthorizedForTask(taskID, issueKey string, allowedPlugins []string) error {
	if !e.Enabled {
		return fmt.Errorf("%w: plugin %s is disabled (operator: `pwnterm plugin enable %s`)", ErrNotEnabled, e.ID, e.ID)
	}
	taskLabel := strings.TrimSpace(issueKey)
	if taskLabel == "" {
		taskLabel = strings.TrimSpace(taskID)
	}
	if taskLabel == "" {
		taskLabel = "(no task)"
	}
	if !containsFold(allowedPlugins, e.ID) {
		return fmt.Errorf("%w: task %s allowedPlugins does not include plugin %s; operator must grant it (`pwnterm plugin task allow %s %s` or configure_engagement allowed_plugins) — the model cannot grant itself plugins", ErrNotAuthorized, taskLabel, e.ID, e.ID, taskLabel)
	}
	if e.TaskRestricted && !taskRefAllowed(e.AllowedTasks, taskID, issueKey) {
		if len(e.AllowedTasks) == 0 {
			return fmt.Errorf("%w: plugin %s is restricted by the operator plugin-side allowedTasks list to NO tasks (`pwnterm plugin task restrict %s --clear` removes the restriction)", ErrNotAuthorized, e.ID, e.ID)
		}
		return fmt.Errorf("%w: plugin %s is restricted by the operator plugin-side allowedTasks list and does not permit task %s", ErrNotAuthorized, e.ID, taskLabel)
	}
	return nil
}

// PluginAuthorizedForTask is the central task-authorization check for MCP/C2
// tool surfaces and content-pack loading. It returns nil only when the plugin
// is installed, globally enabled, listed in task.AllowedPlugins and permitted
// by the lockfile's plugin-side allowedTasks restriction.
func (s *Store) PluginAuthorizedForTask(id string, task platform.Task) error {
	lock, err := s.LoadLock()
	if err != nil {
		return err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	return entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins)
}

// AuthorizedForTaskRef is the platform.Task-free variant of
// PluginAuthorizedForTask for callers that only carry IDs.
func (s *Store) AuthorizedForTaskRef(id, taskID, issueKey string, allowedPlugins []string) error {
	lock, err := s.LoadLock()
	if err != nil {
		return err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	return entry.AuthorizedForTask(taskID, issueKey, allowedPlugins)
}

// AuthorizedPluginsForTask returns the sorted lock entries currently authorized
// for task (already-enabled + task-allowed + plugin-allowedTasks). MCP/C2
// tool registries should filter their per-task visible tool surface with this.
func (s *Store) AuthorizedPluginsForTask(task platform.Task) ([]LockEntry, error) {
	lock, err := s.LoadLock()
	if err != nil {
		return nil, err
	}
	out := make([]LockEntry, 0, len(lock.Plugins))
	for _, entry := range lock.Plugins {
		if entry.AuthorizedForTask(task.ID, task.IssueKey, task.AllowedPlugins) == nil {
			out = append(out, entry)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func containsFold(list []string, want string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(want)) {
			return true
		}
	}
	return false
}

func taskRefAllowed(refs []string, taskID, issueKey string) bool {
	taskID = strings.TrimSpace(taskID)
	issueKey = strings.TrimSpace(issueKey)
	normIssue := normalizeIssueKey(issueKey)
	for _, raw := range refs {
		for _, ref := range splitTaskRefs(raw) {
			if taskID != "" && strings.EqualFold(ref, taskID) {
				return true
			}
			if issueKey != "" && strings.EqualFold(ref, issueKey) {
				return true
			}
			// Normalized issue-key comparison (#1 / pwn-1 / 1 => PWN-1).
			if normIssue != "" && strings.EqualFold(normalizeIssueKey(ref), normIssue) {
				return true
			}
		}
	}
	return false
}

// splitTaskRefs splits a comma-separated task reference list ("PWN-1,PWN-2").
func splitTaskRefs(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func normalizeIssueKey(raw string) string {
	raw = strings.ToUpper(strings.TrimSpace(raw))
	raw = strings.TrimPrefix(raw, "#")
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "PWN-") {
		if _, err := fmt.Sscanf(raw, "%d", new(int)); err == nil {
			return "PWN-" + raw
		}
	}
	return raw
}
