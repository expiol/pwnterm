package mcplauncher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

// pluginSlot is the per-plugin lifecycle state. crashes counts consecutive
// stdio adapter failures (a successful handshake resets it); circuitOpen stops
// any further automatic reopen until an operator lifecycle change resets it.
type pluginSlot struct {
	mu          sync.Mutex
	sess        *session
	crashes     int
	circuitOpen bool
	// archiveSHA records the archive digest of the last verified launch
	// policy. A different digest (reinstall/new version) resets the crash
	// circuit — an operator lifecycle change.
	archiveSHA string
}

// session is one live adapter connection (builtin subprocess or HTTP endpoint)
// with its filtered, sanitized read-only tool catalogue.
type session struct {
	pluginID string
	kind     plugin.Kind
	policy   plugin.LaunchPolicy
	tr       transport
	tools    []DiscoveredTool
	byName   map[string]DiscoveredTool
	sem      chan struct{}

	cleanup        func()
	failureCounted bool
	closeOnce      sync.Once
	discoveryErr   error
}

func (s *session) close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		if s.tr != nil {
			s.tr.Close()
		}
		if s.cleanup != nil {
			s.cleanup()
		}
	})
}

func (s *session) isDead() bool {
	if s == nil || s.tr == nil {
		return true
	}
	return s.tr.Dead()
}

// Manager owns the lifecycle of all task-authorized read-only plugin MCP
// sessions. It is safe for concurrent use.
type Manager struct {
	store *plugin.Store
	opt   Options

	mu     sync.Mutex
	slots  map[string]*pluginSlot
	closed bool
}

// NewManager builds a launcher with the compiled defaults (30s timeout, 1 MiB
// frame cap, 256 KiB result cap, 4 concurrent calls per plugin, crash circuit
// threshold 3).
func NewManager(store *plugin.Store) *Manager {
	return NewManagerWithOptions(store, Options{})
}

// NewManagerWithOptions is NewManager with explicit (test) limits.
func NewManagerWithOptions(store *plugin.Store, opt Options) *Manager {
	return &Manager{
		store: store,
		opt:   opt.withDefaults(),
		slots: make(map[string]*pluginSlot),
	}
}

func (m *Manager) slot(id string) *pluginSlot {
	id = plugin.NormalizePluginID(id)
	m.mu.Lock()
	defer m.mu.Unlock()
	slot := m.slots[id]
	if slot == nil {
		slot = &pluginSlot{}
		m.slots[id] = slot
	}
	return slot
}

func (m *Manager) lookupSlot(id string) (*pluginSlot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	slot, ok := m.slots[plugin.NormalizePluginID(id)]
	return slot, ok
}

func (m *Manager) isClosed() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.closed
}

// Close kills every adapter process and releases all sessions. It does not
// count as a crash.
func (m *Manager) Close() {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	slots := make([]*pluginSlot, 0, len(m.slots))
	for _, slot := range m.slots {
		slots = append(slots, slot)
	}
	m.mu.Unlock()
	for _, slot := range slots {
		slot.mu.Lock()
		if slot.sess != nil {
			sess := slot.sess
			slot.sess = nil
			sess.close()
		}
		slot.mu.Unlock()
	}
}

// CloseSessions kills every live adapter process without closing the manager
// itself (the manager can still launch sessions for a later task/binding).
func (m *Manager) CloseSessions() {
	m.mu.Lock()
	slots := make([]*pluginSlot, 0, len(m.slots))
	for _, slot := range m.slots {
		slots = append(slots, slot)
	}
	m.mu.Unlock()
	for _, slot := range slots {
		slot.mu.Lock()
		if slot.sess != nil {
			sess := slot.sess
			slot.sess = nil
			sess.close()
		}
		slot.mu.Unlock()
	}
}

// SyncAuthorization reconciles live sessions with the task's current plugin
// authorization (installed+enabled+task-allowed): no-longer-authorized
// adapters are killed immediately and their crash circuits reset (an operator
// grant/revoke is a lifecycle change). It never launches anything.
func (m *Manager) SyncAuthorization(task platform.Task) error {
	entries, err := m.store.AuthorizedPluginsForTask(task)
	if err != nil {
		return err
	}
	authorized := make(map[string]bool, len(entries))
	for _, e := range entries {
		authorized[e.ID] = true
	}
	m.retireUnauthorized(authorized)
	return nil
}

// ClosePlugin kills the adapter process (if any) for one plugin. Used on
// disable/remove so a disabled plugin never keeps running.
func (m *Manager) ClosePlugin(id string) {
	slot, ok := m.lookupSlot(id)
	if !ok {
		return
	}
	slot.mu.Lock()
	if slot.sess != nil {
		sess := slot.sess
		slot.sess = nil
		sess.close()
	}
	slot.mu.Unlock()
}

// ResetCircuit clears the crash counter and circuit breaker for one plugin and
// kills any live adapter. Operator lifecycle changes (re-enable / reinstall /
// explicit reset) call this; the model has no path to it.
func (m *Manager) ResetCircuit(id string) {
	slot := m.slot(id)
	slot.mu.Lock()
	if slot.sess != nil {
		sess := slot.sess
		slot.sess = nil
		sess.close()
	}
	slot.crashes = 0
	slot.circuitOpen = false
	slot.mu.Unlock()
}

// ActiveSessions returns the sorted ids of plugins with a live session. Used by
// tests and diagnostics; no tool or model path exposes it.
func (m *Manager) ActiveSessions() []string {
	m.mu.Lock()
	slots := make(map[string]*pluginSlot, len(m.slots))
	for id, slot := range m.slots {
		slots[id] = slot
	}
	m.mu.Unlock()
	out := make([]string, 0, len(slots))
	for id, slot := range slots {
		slot.mu.Lock()
		live := slot.sess != nil && !slot.sess.isDead()
		slot.mu.Unlock()
		if live {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// CrashCount reports the current consecutive crash count for a plugin (test /
// diagnostics only).
func (m *Manager) CrashCount(id string) int {
	slot, ok := m.lookupSlot(id)
	if !ok {
		return 0
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return slot.crashes
}

// CircuitOpen reports whether automatic reopen is disabled for a plugin.
func (m *Manager) CircuitOpen(id string) bool {
	slot, ok := m.lookupSlot(id)
	if !ok {
		return false
	}
	slot.mu.Lock()
	defer slot.mu.Unlock()
	return slot.circuitOpen
}

// validateLaunchPolicy fails closed on any launch mode outside the v3.4
// read-only MCP policy. plugin.Store.PrepareLaunchForTask already blocks
// binary entrypoints when no OS sandbox backend is usable
// (ErrThirdPartyExecRequiresSandbox); this second gate exists so a future
// policy regression cannot turn into a raw third-party exec or a C2 adapter
// launched through the MCP surface.
func validateLaunchPolicy(policy plugin.LaunchPolicy) error {
	switch policy.Kind {
	case plugin.KindStdioMCP:
		switch policy.Mode {
		case plugin.LaunchModeBuiltin:
			return validateBuiltinArgv(policy)
		case plugin.LaunchModeSandboxedBinary:
			return validateSandboxedBinaryPolicy(policy)
		default:
			return fmt.Errorf("%w: stdio-mcp plugin %s resolved to launch mode %q; only first-party builtin adapters and OS-sandboxed binaries may launch in v3.4", ErrLaunchDenied, policy.PluginID, policy.Mode)
		}
	case plugin.KindHTTPMCP:
		if policy.Mode != plugin.LaunchModeHTTP {
			return fmt.Errorf("%w: http-mcp plugin %s resolved to launch mode %q", ErrLaunchDenied, policy.PluginID, policy.Mode)
		}
		return nil
	default:
		return fmt.Errorf("%w: plugin %s kind %q is not a read-only MCP plugin", ErrLaunchDenied, policy.PluginID, policy.Kind)
	}
}

// validateSandboxedBinaryPolicy is the second gate for entrypoint.type=binary
// stdio MCP plugins. Store.PrepareLaunchForTask has already verified the
// package and confirmed that an OS sandbox backend is usable. This check pins
// the exact contract the connect path relies on and refuses any policy that
// could be spawned raw:
//
//   - LaunchModeSandboxedBinary with SandboxRequired=true;
//   - entrypoint.type=binary;
//   - an absolute BinaryPath inside the verified PackageDir;
//   - no BuiltinArgv (a binary policy must never carry a first-party argv).
//
// The raw binary argv is never used by this package: connectStdio always
// builds it through policy.SandboxArgv(root), which calls sandbox.Wrap.
func validateSandboxedBinaryPolicy(policy plugin.LaunchPolicy) error {
	if !policy.SandboxRequired {
		return fmt.Errorf("%w: sandboxed binary plugin %s does not require the OS sandbox", ErrLaunchDenied, policy.PluginID)
	}
	if policy.Entrypoint.Type != plugin.EntrypointBinary {
		return fmt.Errorf("%w: sandboxed binary plugin %s has entrypoint type %q", ErrLaunchDenied, policy.PluginID, policy.Entrypoint.Type)
	}
	if policy.BinaryPath == "" || !filepath.IsAbs(policy.BinaryPath) {
		return fmt.Errorf("%w: sandboxed binary plugin %s has no absolute binaryPath", ErrLaunchDenied, policy.PluginID)
	}
	if policy.PackageDir == "" || !filepath.IsAbs(policy.PackageDir) {
		return fmt.Errorf("%w: sandboxed binary plugin %s has no absolute packageDir", ErrLaunchDenied, policy.PluginID)
	}
	if len(policy.BuiltinArgv) != 0 {
		return fmt.Errorf("%w: sandboxed binary plugin %s must not carry a builtin argv", ErrLaunchDenied, policy.PluginID)
	}
	rel, err := filepath.Rel(policy.PackageDir, policy.BinaryPath)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: sandboxed binary plugin %s binaryPath escapes the package directory", ErrLaunchDenied, policy.PluginID)
	}
	return nil
}

// validateBuiltinArgv pins the exact first-party argv contract: the running
// pwnterm executable followed by `__plugin-adapter <id>`, nothing else. The
// manifest can never supply argv, a shell string or an alternate executable.
func validateBuiltinArgv(policy plugin.LaunchPolicy) error {
	argv := policy.BuiltinArgv
	id := plugin.NormalizePluginID(policy.PluginID)
	if len(argv) != 3 || argv[1] != plugin.BuiltinAdapterCommand || argv[2] != id || argv[0] == "" {
		return fmt.Errorf("%w: builtin adapter argv must be [os.Executable(), %q, %q]", ErrLaunchDenied, plugin.BuiltinAdapterCommand, id)
	}
	if strings.ContainsAny(argv[0], "\x00\n\r") || !filepath.IsAbs(argv[0]) {
		return fmt.Errorf("%w: builtin adapter argv[0] must be an absolute executable path", ErrLaunchDenied)
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("%w: resolve running executable: %w", ErrLaunchDenied, err)
	}
	if filepath.Clean(argv[0]) != filepath.Clean(exe) {
		return fmt.Errorf("%w: builtin adapter argv[0] is not the running pwnterm executable", ErrLaunchDenied)
	}
	info, serr := os.Stat(argv[0])
	if serr != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
		return fmt.Errorf("%w: builtin adapter executable is not a runnable regular file", ErrLaunchDenied)
	}
	return nil
}

// ensureSession returns the live session for a plugin, launching/handshaking
// it if needed. It re-verifies the full four-layer gate via
// PrepareLaunchForTask on EVERY discovery and EVERY call — even when a session
// is cached — so operator disable/revoke/uninstall and package tampering fail
// closed and kill the live adapter immediately (not only at the next discovery
// pass). It also enforces the crash circuit.
func (m *Manager) ensureSession(ctx context.Context, task platform.Task, id string) (*session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	slot := m.slot(id)
	slot.mu.Lock()
	defer slot.mu.Unlock()

	if m.isClosed() {
		return nil, ErrClosed
	}
	// dropCached closes a cached session without counting a crash. Used when a
	// gate (auth/launch policy/egress policy) now refuses the plugin.
	dropCached := func() {
		if slot.sess != nil {
			sess := slot.sess
			slot.sess = nil
			sess.close()
		}
	}
	if slot.sess != nil && slot.sess.isDead() {
		m.recordFailureLocked(slot, slot.sess)
	}

	// Full gate (installed → enabled → task allowlist + plugin allowedTasks →
	// package integrity/signature → launch policy). Failures never launch and
	// tear down any cached session for this plugin.
	policy, err := m.store.PrepareLaunchForTask(id, task)
	if err != nil {
		dropCached()
		return nil, err
	}
	if err := validateLaunchPolicy(policy); err != nil {
		dropCached()
		return nil, err
	}
	// HTTP MCP is a direct dial. The host egress guard is consulted on EVERY
	// discovery and EVERY call (before any cached session is reused) so a
	// locked kill-switch, pinned global proxy or task/run proxy profile blocks
	// the endpoint before it is contacted. A missing guard fails closed.
	if policy.Kind == plugin.KindHTTPMCP {
		if gerr := m.checkHTTPEgress(ctx, task, policy.HTTPURL); gerr != nil {
			dropCached()
			return nil, gerr
		}
	}
	// A network-enabled third-party binary adapter makes its own connections
	// from the child process and cannot be routed through the host egress
	// gateway. Like HTTP MCP, refuse it while the host egress kill-switch is
	// locked / an upstream proxy is pinned / a proxy profile applies. A nil
	// guard fails closed here as well.
	if policy.Mode == plugin.LaunchModeSandboxedBinary && len(policy.Network) > 0 {
		if gerr := m.checkBinaryNetworkEgress(ctx, task, policy); gerr != nil {
			dropCached()
			return nil, gerr
		}
	}
	// A reinstall / new package version is an operator lifecycle change: give
	// the plugin a fresh crash circuit.
	if slot.archiveSHA != "" && slot.archiveSHA != policy.ArchiveSHA256 {
		slot.crashes = 0
		slot.circuitOpen = false
	}
	slot.archiveSHA = policy.ArchiveSHA256
	if slot.circuitOpen {
		return nil, fmt.Errorf("%w: plugin %s failed %d consecutive times; operator must re-enable or reset the plugin after investigating", ErrCircuitOpen, id, slot.crashes)
	}
	if slot.sess != nil {
		if sameLaunchPolicy(slot.sess.policy, policy) {
			return slot.sess, nil
		}
		// Reinstalled/updated package: the old adapter must not serve the new
		// policy's tools. Drop it and reconnect below.
		sess := slot.sess
		slot.sess = nil
		sess.close()
	}

	sess, cerr := m.connect(ctx, policy)
	if cerr != nil {
		// Count stdio startup/handshake failures toward the crash circuit.
		// Policy/config/cancellation failures are not crashes.
		if policy.Kind == plugin.KindStdioMCP && !errors.Is(cerr, ErrLaunchDenied) && !errors.Is(cerr, context.Canceled) {
			slot.crashes++
			if slot.crashes >= m.opt.CrashThreshold {
				slot.circuitOpen = true
			}
		}
		return nil, cerr
	}
	slot.sess = sess
	// Note: crashes is NOT reset here. A handshake alone does not prove the
	// adapter can serve tools/call (a timeout/crash adapter handshakes fine);
	// consecutive failures are only cleared by a successful tool call or an
	// operator lifecycle reset.
	slot.circuitOpen = false
	return sess, nil
}

// closeSessionsForToolName kills any cached adapter whose plugin namespace
// matches namespacedName. It is used when the plugin is no longer installed
// (so the id cannot be resolved from the lockfile) to guarantee uninstall kills
// a live adapter even before the next discovery pass.
func (m *Manager) closeSessionsForToolName(namespacedName string) {
	m.mu.Lock()
	slots := make(map[string]*pluginSlot, len(m.slots))
	for id, slot := range m.slots {
		slots[id] = slot
	}
	m.mu.Unlock()
	for id, slot := range slots {
		if !strings.HasPrefix(namespacedName, ToolNameFor(id, "")) {
			continue
		}
		slot.mu.Lock()
		if slot.sess != nil {
			sess := slot.sess
			slot.sess = nil
			sess.close()
		}
		slot.mu.Unlock()
	}
}

// sameLaunchPolicy reports whether a cached session still matches the freshly
// verified launch policy. A version/hash/url/network/argv change reconnects.
func sameLaunchPolicy(a, b plugin.LaunchPolicy) bool {
	return a.PluginID == b.PluginID && a.Version == b.Version && a.Kind == b.Kind &&
		a.Mode == b.Mode && a.HTTPURL == b.HTTPURL &&
		a.ManifestSHA256 == b.ManifestSHA256 && a.ArchiveSHA256 == b.ArchiveSHA256 &&
		a.Signature.Status == b.Signature.Status && a.Signature.KeyID == b.Signature.KeyID &&
		strings.Join(a.Network, ",") == strings.Join(b.Network, ",") &&
		a.BinaryPath == b.BinaryPath && a.PackageDir == b.PackageDir && a.SandboxKind == b.SandboxKind &&
		strings.Join(a.BuiltinArgv, "\x00") == strings.Join(b.BuiltinArgv, "\x00")
}

// recordFailureLocked tears down a failed session and (for stdio) advances the
// crash circuit. Callers must hold slot.mu.
func (m *Manager) recordFailureLocked(slot *pluginSlot, sess *session) {
	if sess == nil {
		return
	}
	if slot.sess == sess {
		slot.sess = nil
	}
	counted := !sess.failureCounted
	if counted {
		sess.failureCounted = true
	}
	sess.close()
	if counted && sess.kind == plugin.KindStdioMCP {
		slot.crashes++
		if slot.crashes >= m.opt.CrashThreshold {
			slot.circuitOpen = true
		}
	}
}

// failSession records a transport failure observed by a tool call.
func (m *Manager) failSession(id string, sess *session) {
	slot, ok := m.lookupSlot(id)
	if !ok {
		sess.close()
		return
	}
	slot.mu.Lock()
	if slot.sess == sess {
		m.recordFailureLocked(slot, sess)
	} else {
		// Another goroutine already replaced/closed this session.
		sess.close()
	}
	slot.mu.Unlock()
}

// closeSession intentionally closes a session (caller cancellation) without
// counting a crash.
func (m *Manager) closeSession(id string, sess *session) {
	slot, ok := m.lookupSlot(id)
	if !ok {
		sess.close()
		return
	}
	slot.mu.Lock()
	if slot.sess == sess {
		slot.sess = nil
	}
	sess.close()
	slot.mu.Unlock()
}

// retireUnauthorized closes sessions (and resets their crash circuits) for
// plugins that are no longer installed+enabled+task-authorized. This is the
// kill-on-disable/uninstall/revoke path: an operator lifecycle change both
// stops the process and gives the plugin a fresh circuit if it is re-enabled.
func (m *Manager) retireUnauthorized(authorized map[string]bool) {
	m.mu.Lock()
	slots := make(map[string]*pluginSlot, len(m.slots))
	for id, slot := range m.slots {
		slots[id] = slot
	}
	m.mu.Unlock()
	for id, slot := range slots {
		if authorized[id] {
			continue
		}
		slot.mu.Lock()
		if slot.sess != nil {
			sess := slot.sess
			slot.sess = nil
			sess.close()
		}
		slot.crashes = 0
		slot.circuitOpen = false
		slot.mu.Unlock()
	}
}

// DiscoverForTask returns the task-authorized, manifest-filtered, sanitized
// read-only MCP tool catalogue. It is called on every turn so enable/disable,
// task grants, package tampering and uninstall changes take effect without a
// restart. Per-plugin failures are joined into the error while healthy plugins
// still contribute tools.
func (m *Manager) DiscoverForTask(ctx context.Context, task platform.Task) ([]DiscoveredTool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries, err := m.store.AuthorizedPluginsForTask(task)
	if err != nil {
		return nil, err
	}
	authorized := make(map[string]bool, len(entries))
	for _, e := range entries {
		authorized[e.ID] = true
	}
	m.retireUnauthorized(authorized)

	var out []DiscoveredTool
	var errs []error
	for _, e := range entries {
		if e.Kind != plugin.KindStdioMCP && e.Kind != plugin.KindHTTPMCP {
			continue
		}
		sess, serr := m.ensureSession(ctx, task, e.ID)
		if serr != nil {
			errs = append(errs, fmt.Errorf("plugin %s: %w", e.ID, serr))
			continue
		}
		if sess.discoveryErr != nil {
			errs = append(errs, fmt.Errorf("plugin %s: %w", e.ID, sess.discoveryErr))
		}
		out = append(out, sess.tools...)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, errors.Join(errs...)
}

// checkTargetGate enforces the operator new-host approval gate for every
// manifest scopeArgs target. The scope and RoE gates run before it, so an
// approved target can never widen the authorized scope. A task with the target
// gate disabled (or no scopeArgs) is not gated; a task with the gate enabled
// and no injected checker fails closed.
func (m *Manager) checkTargetGate(ctx context.Context, task platform.Task, spec plugin.ToolSpec, args map[string]any) error {
	if len(spec.ScopeArgs) == 0 || !task.TargetGateEnabled {
		return nil
	}
	targets, err := validateScopeArgs(spec, args)
	if err != nil {
		// The strict scopeArgs validation has normally already rejected this.
		return err
	}
	if m.opt.TargetGate == nil {
		return fmt.Errorf("%w: task %s has target_gate_enabled but no target-gate checker is configured; refusing target-bearing MCP tool %q", ErrTargetGateDenied, task.IssueKey, spec.Name)
	}
	for _, target := range targets {
		if gerr := m.opt.TargetGate(ctx, task, target); gerr != nil {
			return fmt.Errorf("%w: %w", ErrTargetGateDenied, gerr)
		}
	}
	return nil
}

// checkBinaryNetworkEgress enforces the host-injected egress policy guard for
// a network-enabled OS-sandboxed binary stdio plugin. The OS sandbox only
// enforces on/off (macOS: declared ports) network access; it is not a proxy
// tunnel, so a locked kill-switch / pinned proxy profile must block the
// launch. It is fail-closed: a nil guard refuses the launch as well.
func (m *Manager) checkBinaryNetworkEgress(ctx context.Context, task platform.Task, policy plugin.LaunchPolicy) error {
	if m.opt.EgressGuard == nil {
		return fmt.Errorf("%w: no egress guard is configured; refusing network-enabled sandboxed plugin %s", ErrEgressBlocked, policy.PluginID)
	}
	endpoint := "plugin-binary:" + policy.PluginID + ":" + strings.Join(policy.Network, ",")
	if gerr := m.opt.EgressGuard(ctx, task, endpoint); gerr != nil {
		return fmt.Errorf("%w: %w", ErrEgressBlocked, gerr)
	}
	return nil
}

// checkHTTPEgress enforces the host-injected egress policy guard for HTTP MCP
// direct dials. It is fail-closed: a nil guard refuses the dial as well.
func (m *Manager) checkHTTPEgress(ctx context.Context, task platform.Task, endpoint string) error {
	if m.opt.EgressGuard == nil {
		return fmt.Errorf("%w: no egress guard is configured; refusing direct HTTP MCP dial to %s", ErrEgressBlocked, endpoint)
	}
	if gerr := m.opt.EgressGuard(ctx, task, endpoint); gerr != nil {
		return fmt.Errorf("%w: %w", ErrEgressBlocked, gerr)
	}
	return nil
}

// PrecheckForTask is the canUseTool-side validation for one plugin MCP tool
// call: it re-verifies the plugin gate and manifest tool declaration and
// enforces scopeArgs against the task's ScopePolicy without launching anything
// or retrying. The real call re-checks everything again.
func (m *Manager) PrecheckForTask(ctx context.Context, task platform.Task, namespacedName string, args json.RawMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	id, err := m.resolveInstalledPlugin(namespacedName)
	if err != nil {
		m.closeSessionsForToolName(namespacedName)
		return err
	}
	policy, err := m.store.PrepareLaunchForTask(id, task)
	if err != nil {
		return err
	}
	if err := validateLaunchPolicy(policy); err != nil {
		return err
	}
	spec, err := declaredSpecFor(policy, namespacedName)
	if err != nil {
		return err
	}
	obj, err := parseArgumentObject(args)
	if err != nil {
		return err
	}
	if err := checkScopeArgs(task, spec, obj); err != nil {
		return err
	}
	return m.checkTargetGate(ctx, task, spec, obj)
}

// CallForTask invokes one manifest-declared read-only tool for a task. It
// re-verifies the full plugin gate, rejects undeclared tools, enforces
// scopeArgs, bounds concurrency/time/size and NEVER retries the tools/call
// request: one call produces at most one request on the server, even on error,
// timeout or crash.
func (m *Manager) CallForTask(ctx context.Context, task platform.Task, namespacedName string, args json.RawMessage) (*CallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	id, err := m.resolveInstalledPlugin(namespacedName)
	if err != nil {
		// The plugin may have been uninstalled since the session started:
		// fail closed and kill any adapter still serving this namespace.
		m.closeSessionsForToolName(namespacedName)
		return nil, err
	}
	// Validate the manifest declaration, argument shape, scopeArgs and target
	// gate BEFORE ensureSession/connect: a rejected call must not launch a
	// stdio adapter, nor contact an HTTP MCP endpoint (handshake), nor consume a
	// concurrency slot. ensureSession below re-verifies the full plugin gate.
	policy, err := m.store.PrepareLaunchForTask(id, task)
	if err != nil {
		m.closeSessionsForToolName(namespacedName)
		return nil, err
	}
	if err := validateLaunchPolicy(policy); err != nil {
		m.closeSessionsForToolName(namespacedName)
		return nil, err
	}
	spec, err := declaredSpecFor(policy, namespacedName)
	if err != nil {
		return nil, err
	}
	obj, err := parseArgumentObject(args)
	if err != nil {
		return nil, err
	}
	if err := checkScopeArgs(task, spec, obj); err != nil {
		return nil, err
	}
	// Target-bearing tools must also pass the operator new-host approval gate.
	// This runs after the scope check, so an approved target never widens the
	// authorized scope; pending/denied hosts are refused before the server
	// request (and before any connect/handshake).
	if err := m.checkTargetGate(ctx, task, spec, obj); err != nil {
		return nil, err
	}
	sess, err := m.ensureSession(ctx, task, id)
	if err != nil {
		return nil, err
	}
	if _, ok := sess.byName[namespacedName]; !ok {
		return nil, fmt.Errorf("%w: %s", ErrToolUnavailable, namespacedName)
	}

	callCtx, cancel := context.WithTimeout(ctx, m.opt.RPCTimeout)
	defer cancel()
	select {
	case sess.sem <- struct{}{}:
		defer func() { <-sess.sem }()
	case <-callCtx.Done():
		if errors.Is(callCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("plugin MCP tool %s: %w: waiting for a concurrency slot", namespacedName, ErrRPCTimeout)
		}
		return nil, fmt.Errorf("plugin MCP tool %s: %w", namespacedName, context.Canceled)
	}

	var raw json.RawMessage
	err = sess.tr.Call(callCtx, "tools/call", map[string]any{"name": spec.Name, "arguments": obj}, &raw)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) {
			return nil, fmt.Errorf("plugin MCP tool %s: %w", namespacedName, rpcErr)
		}
		if ctx.Err() != nil {
			// Host cancellation (task switch / shutdown): kill the adapter
			// without counting a crash and without retrying.
			m.closeSession(id, sess)
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("plugin MCP tool %s: %w", namespacedName, ErrRPCTimeout)
			}
			return nil, fmt.Errorf("plugin MCP tool %s: %w", namespacedName, context.Canceled)
		}
		m.failSession(id, sess)
		return nil, fmt.Errorf("plugin MCP tool %s: %w", namespacedName, err)
	}

	parsed, perr := flattenToolCallResult(raw)
	if perr != nil {
		return nil, fmt.Errorf("plugin MCP tool %s: %w", namespacedName, perr)
	}
	text := sanitizeResultText(toolCallText(parsed))
	trimmed, truncated := TrimResult(text, m.opt.MaxResultBytes)
	// A completed tools/call (even an MCP isError result) proves the adapter is
	// healthy: clear the consecutive-failure counter.
	m.noteSuccess(id, sess)
	return &CallResult{
		Text:          trimmed,
		IsError:       parsed.IsError,
		Truncated:     truncated,
		OriginalBytes: len(text),
	}, nil
}

// noteSuccess clears the consecutive crash counter after a completed tools/call.
func (m *Manager) noteSuccess(id string, sess *session) {
	slot, ok := m.lookupSlot(id)
	if !ok {
		return
	}
	slot.mu.Lock()
	if slot.sess == sess {
		slot.crashes = 0
	}
	slot.mu.Unlock()
}

// DeclaredTool returns the manifest-declared read-only ToolSpec for a
// namespaced plugin MCP tool of an installed plugin. It is a metadata lookup
// for the host permission/RoE policy (so an authorized read-only plugin tool is
// not treated as an unannotated/mutating MCP tool); it performs NO authorization
// or launch check and must never be used as a gate by itself. The canUseTool
// plugin precheck and CallForTask still enforce the four-layer gate.
func (m *Manager) DeclaredTool(namespacedName string) (plugin.ToolSpec, bool) {
	id, err := m.resolveInstalledPlugin(namespacedName)
	if err != nil {
		return plugin.ToolSpec{}, false
	}
	entry, err := m.store.Get(id)
	if err != nil {
		return plugin.ToolSpec{}, false
	}
	if entry.Kind != plugin.KindStdioMCP && entry.Kind != plugin.KindHTTPMCP {
		return plugin.ToolSpec{}, false
	}
	pkgDir, err := m.store.PackageDir(entry.ID, entry.Version)
	if err != nil {
		return plugin.ToolSpec{}, false
	}
	raw, err := os.ReadFile(filepath.Join(pkgDir, plugin.ManifestFileName))
	if err != nil {
		return plugin.ToolSpec{}, false
	}
	manifest, err := plugin.ParseManifest(raw)
	if err != nil {
		return plugin.ToolSpec{}, false
	}
	for _, spec := range manifest.Tools {
		if ToolNameFor(manifest.ID, spec.Name) != namespacedName {
			continue
		}
		if spec.ReadOnly && (spec.Risk == "" || spec.Risk == "read") {
			return spec, true
		}
		return plugin.ToolSpec{}, false
	}
	return plugin.ToolSpec{}, false
}

// IsDeclaredReadOnly reports whether namespacedName is a manifest-declared
// read-only MCP tool of an installed plugin (metadata only; see DeclaredTool).
func (m *Manager) IsDeclaredReadOnly(namespacedName string) bool {
	_, ok := m.DeclaredTool(namespacedName)
	return ok
}

// resolveInstalledPlugin maps mcp__<plugin-id>__<tool> to an installed plugin
// id. It matches only against installed ids (never server- or model-supplied
// ids) using the same `mcp__<id>__` prefix rule as plugin-core's precheck.
func (m *Manager) resolveInstalledPlugin(namespacedName string) (string, error) {
	if !strings.HasPrefix(namespacedName, constants.ToolMCP) {
		return "", fmt.Errorf("%w: %s", ErrToolNotDeclared, namespacedName)
	}
	entries, err := m.store.List()
	if err != nil {
		return "", err
	}
	best := ""
	for _, e := range entries {
		prefix := ToolNameFor(e.ID, "")
		if strings.HasPrefix(namespacedName, prefix) && len(e.ID) > len(best) {
			best = e.ID
		}
	}
	if best == "" {
		return "", fmt.Errorf("%w: %s does not belong to an installed plugin", ErrToolNotDeclared, namespacedName)
	}
	return best, nil
}

// declaredSpecFor finds a manifest-declared read-only tool by its namespaced
// agent name.
func declaredSpecFor(policy plugin.LaunchPolicy, namespacedName string) (plugin.ToolSpec, error) {
	for _, spec := range policy.Tools {
		if ToolNameFor(policy.PluginID, spec.Name) != namespacedName {
			continue
		}
		if !spec.ReadOnly || (spec.Risk != "" && spec.Risk != "read") {
			return plugin.ToolSpec{}, fmt.Errorf("%w: %s", ErrToolNotDeclared, namespacedName)
		}
		return spec, nil
	}
	return plugin.ToolSpec{}, fmt.Errorf("%w: %s", ErrToolNotDeclared, namespacedName)
}

// connect builds the transport for a validated launch policy and performs the
// MCP handshake (initialize → notifications/initialized → tools/list).
func (m *Manager) connect(ctx context.Context, policy plugin.LaunchPolicy) (*session, error) {
	switch policy.Kind {
	case plugin.KindStdioMCP:
		return m.connectStdio(ctx, policy)
	case plugin.KindHTTPMCP:
		return m.connectHTTP(ctx, policy)
	default:
		return nil, fmt.Errorf("%w: unsupported plugin kind %q", ErrLaunchDenied, policy.Kind)
	}
}

func (m *Manager) connectStdio(ctx context.Context, policy plugin.LaunchPolicy) (*session, error) {
	root, err := os.MkdirTemp("", "pwnterm-plugin-mcp-")
	if err != nil {
		return nil, fmt.Errorf("%w: create private adapter directory: %w", ErrAdapterStart, err)
	}
	// Use the canonical temp path for HOME/TMPDIR/cwd and for the OS sandbox
	// spec: the sandbox mounts real paths (macOS /var -> /private/var); the
	// same path must resolve inside and outside the sandbox.
	if real, rerr := filepath.EvalSymlinks(root); rerr == nil {
		root = real
	}
	cleanup := func() { _ = os.RemoveAll(root) }
	homeDir := filepath.Join(root, "home")
	tmpDir := filepath.Join(root, "tmp")
	for _, dir := range []string{homeDir, tmpDir} {
		if mkerr := os.MkdirAll(dir, 0o700); mkerr != nil {
			cleanup()
			return nil, fmt.Errorf("%w: prepare private adapter directory: %w", ErrAdapterStart, mkerr)
		}
	}
	pwnHome := ""
	if m.store != nil {
		pwnHome = m.store.Layout().Home
	}
	env, err := buildLaunchEnvWithHome(policy, homeDir, tmpDir, pwnHome, m.opt.LookupEnv)
	if err != nil {
		cleanup()
		return nil, err
	}
	// First-party builtin adapters keep their exact argv contract. A
	// third-party binary is ONLY ever spawned through the OS sandbox wrapper:
	// policy.SandboxArgv calls sandbox.Wrap and fails closed on any error.
	argv := policy.BuiltinArgv
	if policy.Mode == plugin.LaunchModeSandboxedBinary {
		argv, err = policy.SandboxArgv(root)
		if err != nil {
			cleanup()
			return nil, fmt.Errorf("%w: %w", ErrLaunchDenied, err)
		}
	}
	tr, err := startStdioTransport(argv, env, root, m.opt.MaxFrameBytes)
	if err != nil {
		cleanup()
		return nil, err
	}
	return m.finishConnect(ctx, policy, tr, cleanup)
}

func (m *Manager) connectHTTP(ctx context.Context, policy plugin.LaunchPolicy) (*session, error) {
	tr, err := newHTTPTransport(policy, m.opt.MaxFrameBytes)
	if err != nil {
		return nil, err
	}
	return m.finishConnect(ctx, policy, tr, nil)
}

func (m *Manager) finishConnect(ctx context.Context, policy plugin.LaunchPolicy, tr transport, cleanup func()) (*session, error) {
	sess := &session{
		pluginID: policy.PluginID,
		kind:     policy.Kind,
		policy:   policy,
		tr:       tr,
		sem:      make(chan struct{}, m.opt.MaxConcurrentCalls),
		cleanup:  cleanup,
	}
	if err := m.handshake(ctx, sess); err != nil {
		sess.close()
		return nil, err
	}
	return sess, nil
}

// handshake performs initialize → notifications/initialized → tools/list and
// builds the filtered catalogue. Invalid/rejected declared tool names are
// recorded as discoveryErr (valid tools remain usable); transport failures
// fail the whole connect so the crash circuit sees them.
func (m *Manager) handshake(ctx context.Context, sess *session) error {
	var initResult json.RawMessage
	if err := m.rpc(ctx, sess.tr, "initialize", map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"clientInfo": map[string]any{
			"name":    "pwnterm",
			"version": constants.Version,
		},
		"capabilities": map[string]any{},
	}, &initResult); err != nil {
		return fmt.Errorf("plugin MCP initialize failed: %w", err)
	}
	if err := sess.tr.Notify(ctx, "notifications/initialized", nil); err != nil {
		return fmt.Errorf("plugin MCP initialized notification failed: %w", err)
	}
	var listed rawToolsListResult
	if err := m.rpc(ctx, sess.tr, "tools/list", map[string]any{}, &listed); err != nil {
		return fmt.Errorf("plugin MCP tools/list failed: %w", err)
	}
	tools, derr := buildDiscoveredTools(sess.policy, listed.Tools)
	sess.tools = tools
	sess.byName = make(map[string]DiscoveredTool, len(tools))
	for _, t := range tools {
		sess.byName[t.Name] = t
	}
	sess.discoveryErr = derr
	return nil
}

// rpc performs one MCP request with the configured per-request timeout. The
// transport maps its own deadline to ErrRPCTimeout and kills a wedged adapter.
func (m *Manager) rpc(ctx context.Context, tr transport, method string, params any, result any) error {
	callCtx, cancel := context.WithTimeout(ctx, m.opt.RPCTimeout)
	defer cancel()
	return tr.Call(callCtx, method, params, result)
}
