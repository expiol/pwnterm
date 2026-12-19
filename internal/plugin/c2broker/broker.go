// Package c2broker implements the PwnTerm side of the narrow pwnterm-c2/1
// protocol: adapter selection (four-layer plugin gate), the c2_actions state
// machine, per-call operator approval tickets, the no-retry / unknown_crash
// crash semantics, and Activity/RunEvent/artifact/evidence auditing.
//
// Threat-model invariants enforced here (see task-27 / agy-plugin-review §4):
//
//   - Adapter selection: the specific plugin must be installed, enabled, in
//     task.AllowedPlugins and within the lockfile allowedTasks restriction
//     (plugin.Store.PrepareLaunchForTask), of kind c2-adapter, and must have
//     declared the requested operation in manifest c2.operations.
//   - Only the fixed six operations exist. There is no generic RPC passthrough.
//   - execute and stop require a one-shot Approval ticket issued by the CLI
//     after App.confirmInteractiveOnly (never --yes/AutoApprove/bypass;
//     non-interactive runs deny). A missing/mismatched/expired ticket fails
//     closed. A replay of an existing action_id needs no new ticket and NEVER
//     executes again.
//   - c2_actions (task_id, action_id) is unique (schema v19 partial index);
//     pending → accepted → completed/failed/stopped, with unknown_crash when
//     the adapter pipe fails after the request frame was written. Nothing is
//     ever auto-retried.
//   - Command text is never persisted: only the canonical SHA-256 goes into
//     c2_actions / Activity / RunEvent / evidence metadata.
//   - Adapter output is untrusted: sanitized, stored as a CAS artifact plus a
//     TrustAgent evidence row with SourceTool "plugin:<id>" and
//     verificationStatus "unverified". No finding, asset, graph edge, or
//     deterministic_rule verification is ever created automatically.
package c2broker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// Fixed broker tool names. These are the ONLY c2_* tools registered with the
// agent; there is no arbitrary method / RPC passthrough tool.
const (
	ToolListSessions   = "c2_list_sessions"
	ToolListListeners  = "c2_list_listeners"
	ToolListOperations = "c2_list_operations"
	ToolTaskExecute    = "c2_task_execute"
	ToolTaskOutput     = "c2_task_output"
	ToolTaskStop       = "c2_task_stop"
)

// ToolNames returns the six fixed C2 broker tool names.
func ToolNames() []string {
	return []string{ToolListSessions, ToolListListeners, ToolListOperations, ToolTaskExecute, ToolTaskOutput, ToolTaskStop}
}

// OperationForTool maps a broker tool name to its fixed pwnterm-c2/1 operation.
func OperationForTool(tool string) (string, bool) {
	switch strings.TrimSpace(tool) {
	case ToolListSessions:
		return c2protocol.OpListSessions, true
	case ToolListListeners:
		return c2protocol.OpListListeners, true
	case ToolListOperations:
		return c2protocol.OpListOperations, true
	case ToolTaskExecute:
		return c2protocol.OpTaskExecute, true
	case ToolTaskOutput:
		return c2protocol.OpTaskOutput, true
	case ToolTaskStop:
		return c2protocol.OpTaskStop, true
	}
	return "", false
}

// IsMutatingTool reports whether the tool changes remote state and therefore
// requires a one-shot interactive operator approval ticket.
func IsMutatingTool(tool string) bool {
	return tool == ToolTaskExecute || tool == ToolTaskStop
}

// IsReadOnlyTool reports whether the tool is a remote read (task auth only).
func IsReadOnlyTool(tool string) bool {
	switch tool {
	case ToolListSessions, ToolListListeners, ToolListOperations, ToolTaskOutput:
		return true
	}
	return false
}

// Request parameter structs (JSON field names match the c2_* tool schemas).
type (
	// ListRequest is the shared input of the three read-only list tools.
	ListRequest struct {
		PluginID string `json:"plugin_id,omitempty"`
		Limit    int    `json:"limit,omitempty"`
	}
	// ExecuteRequest is the c2_task_execute input. ActionID is an optional
	// client idempotency key; when omitted the broker generates one.
	ExecuteRequest struct {
		PluginID    string   `json:"plugin_id,omitempty"`
		ActionID    string   `json:"action_id,omitempty"`
		SessionID   string   `json:"session_id"`
		OperationID string   `json:"operation_id,omitempty"`
		CommandKind string   `json:"command_kind,omitempty"`
		Command     string   `json:"command"`
		Args        []string `json:"args,omitempty"`
		TimeoutSec  int      `json:"timeout_sec,omitempty"`
	}
	// OutputRequest is the c2_task_output input.
	OutputRequest struct {
		PluginID   string `json:"plugin_id,omitempty"`
		C2ActionID string `json:"c2_action_id"`
	}
	// StopRequest is the c2_task_stop input.
	StopRequest struct {
		PluginID   string `json:"plugin_id,omitempty"`
		C2ActionID string `json:"c2_action_id"`
		Reason     string `json:"reason,omitempty"`
		TimeoutSec int    `json:"timeout_sec,omitempty"`
	}
)

// Approval is a one-shot operator approval ticket for one exact mutating tool
// call. It is created by the CLI permission precheck after
// confirmInteractiveOnly returns true and consumed by Execute/Stop.
type Approval struct {
	ID             string
	InputKey       string
	Tool           string
	TaskID         string
	PluginID       string
	PluginVersion  string
	ManifestSHA256 string
	Provider       string
	Operation      string
	SessionID      string
	Target         string
	CommandKind    string
	CommandHash    string
	// OperationID / TimeoutSec are bound explicitly in addition to being
	// covered by CommandHash, so a ticket can never be replayed with a
	// modified provider operation id or execution timeout.
	OperationID string
	TimeoutSec  int
	ActionID    string
	C2ActionID  string
	Replay      bool
	IssuedAt    time.Time
	ExpiresAt   time.Time
}

// Resolution is the side-effect-free plan of one C2 tool call: which
// authorized plugin/adapter would run which operation against which session,
// plus the canonical command hash shown to the operator. The CLI precheck
// resolves first (validation + approval detail), then prompts and grants an
// Approval; Execute/Stop re-resolve fresh and verify the ticket against it.
type Resolution struct {
	Tool           string
	Operation      string
	Task           platform.Task
	Policy         plugin.LaunchPolicy
	InputKey       string
	SessionID      string
	Target         string
	CommandKind    string
	Command        string
	Args           []string
	CommandHash    string
	TimeoutSec     int
	OperationID    string
	ActionID       string
	Limit          int
	Reason         string
	Action         *platform.C2Action
	Existing       *platform.C2Action
	Replay         bool
	ApprovalID     string
	Detail         string
	AuditDetail    string
	ApprovalReason string
}

// List result types.
type (
	ListSessionsResult struct {
		PluginID       string
		PluginVersion  string
		Provider       string
		ManifestSHA256 string
		Sessions       []c2protocol.Session
	}
	ListListenersResult struct {
		PluginID       string
		PluginVersion  string
		Provider       string
		ManifestSHA256 string
		Listeners      []c2protocol.Listener
	}
	ListOperationsResult struct {
		PluginID       string
		PluginVersion  string
		Provider       string
		ManifestSHA256 string
		Operations     []c2protocol.Operation
	}
	ExecuteResult struct {
		Action         platform.C2Action
		Target         string
		ProviderTaskID string
		Output         string
		ArtifactID     string
		EvidenceID     string
		ApprovalID     string
		Replay         bool
	}
	OutputResult struct {
		Action         platform.C2Action
		Output         string
		ArtifactID     string
		EvidenceID     string
		StatusChanged  bool
		ProviderStatus string
	}
	StopResult struct {
		Action     platform.C2Action
		ApprovalID string
		Stopped    bool
	}
)
type (
	// Options configures a Broker. Store/Plugins are required for any call.
	Options struct {
		Plugins *plugin.Store
		Store   *platform.Store
		Service *platform.Service
		// SessionID is recorded on c2_actions evidence/Activity rows only; it
		// is NOT used to resolve the authorizing task (see TaskResolver).
		SessionID string
		Version   string
		// RunID returns the active run id for the audit RunEvent (may be "").
		RunID func(ctx context.Context) string
		// Runner executes adapter calls; defaults to ProcessRunner.
		Runner Runner
		// RPCTimeout is the per-adapter-call budget (handshake + one method).
		// Defaults to c2protocol.DefaultRPCTimeout (30s).
		RPCTimeout time.Duration
		Now        func() time.Time
		// EgressGuard is the host kill-switch / pinned-egress guard, invoked
		// before EVERY adapter call (which may perform direct HTTP from a
		// child process that cannot be routed through the host egress
		// gateway). Returning an error blocks the call before any request
		// frame is written. nil means "no host egress policy to enforce".
		EgressGuard func(ctx context.Context, task platform.Task, provider string) error
		// TaskResolver resolves the task a C2 call is executing for from the
		// EXECUTION context (a sub-agent run carries its delegated task on
		// ProxyRunScope.TaskID; main-session calls resolve the UI-active
		// task). It must load the task fresh and fail closed when an explicit
		// run task cannot be loaded — the broker NEVER falls back to the
		// session_id database lookup, so a background run for task B can never
		// borrow the UI-active task A's C2 authorization/attribution. The App
		// installs its unified resolver here at construction. nil means "no
		// task resolver configured" and every C2 call fails closed (tests).
		TaskResolver func(ctx context.Context) (*platform.Task, error)
	}
	// Broker owns the C2 broker state for one App session.
	Broker struct {
		plugins     *plugin.Store
		store       *platform.Store
		service     *platform.Service
		sessionID   string
		version     string
		runID       func(ctx context.Context) string
		Runner      Runner
		now         func() time.Time
		egressGuard func(ctx context.Context, task platform.Task, provider string) error
		taskFor     func(ctx context.Context) (*platform.Task, error)

		mu        sync.Mutex
		timeout   time.Duration
		approvals map[string]Approval
		closed    bool
		execMu    sync.Mutex
	}
)

// New builds a C2 broker. It never spawns anything until an operation runs.
func New(o Options) *Broker {
	b := &Broker{
		plugins: o.Plugins, store: o.Store, service: o.Service,
		sessionID: strings.TrimSpace(o.SessionID), version: strings.TrimSpace(o.Version),
		runID: o.RunID, Runner: o.Runner, now: o.Now, egressGuard: o.EgressGuard,
		taskFor: o.TaskResolver,
		timeout: c2protocol.DefaultRPCTimeout, approvals: map[string]Approval{},
	}
	if b.Runner == nil {
		b.Runner = &ProcessRunner{Version: b.version}
	}
	if b.now == nil {
		b.now = time.Now
	}
	if b.timeout <= 0 {
		b.timeout = c2protocol.DefaultRPCTimeout
	}
	return b
}

// SetTaskResolver replaces the execution-task resolver (tests / host wiring).
// Passing nil makes every C2 call fail closed.
func (b *Broker) SetTaskResolver(fn func(ctx context.Context) (*platform.Task, error)) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.taskFor = fn
	b.mu.Unlock()
}

// Close invalidates the broker: pending one-shot approval tickets are dropped
// and every later Resolve/Execute/Output/Stop fails closed. The broker owns no
// long-lived adapter process (each adapter call is a bounded child process), so
// there is no session to terminate here; the App cancels its context on
// Shutdown. Calling Close twice is safe.
func (b *Broker) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.closed = true
	b.approvals = map[string]Approval{}
	b.mu.Unlock()
}

// DropApprovalsForTask removes pending one-shot approval tickets granted for
// taskID (task switch/unbind), so a stale ticket can never be consumed by a
// later call under a different task.
func (b *Broker) DropApprovalsForTask(taskID string) {
	if b == nil {
		return
	}
	taskID = strings.TrimSpace(taskID)
	b.mu.Lock()
	for k, a := range b.approvals {
		if taskID == "" || a.TaskID == taskID {
			delete(b.approvals, k)
		}
	}
	b.mu.Unlock()
}

// DropApprovalsForPlugin removes pending one-shot approval tickets for
// pluginID (operator disable/remove), so a disabled plugin's pending approval
// cannot linger.
func (b *Broker) DropApprovalsForPlugin(pluginID string) {
	if b == nil {
		return
	}
	pluginID = strings.ToLower(strings.TrimSpace(pluginID))
	if pluginID == "" {
		return
	}
	b.mu.Lock()
	for k, a := range b.approvals {
		if strings.EqualFold(a.PluginID, pluginID) {
			delete(b.approvals, k)
		}
	}
	b.mu.Unlock()
}

func (b *Broker) isClosed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.closed
}

// SetRPCTimeout overrides the per-adapter-call budget (tests / operator tuning).
func (b *Broker) SetRPCTimeout(d time.Duration) {
	if b == nil || d <= 0 {
		return
	}
	b.mu.Lock()
	b.timeout = d
	b.mu.Unlock()
}

// SetRunner replaces the adapter runner (tests only; must not retry).
func (b *Broker) SetRunner(r Runner) {
	if b != nil && r != nil {
		b.Runner = r
	}
}

// SetEgressGuard installs (or clears, with nil) the host egress guard invoked
// before every adapter call. See Options.EgressGuard.
func (b *Broker) SetEgressGuard(fn func(ctx context.Context, task platform.Task, provider string) error) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.egressGuard = fn
	b.mu.Unlock()
}

func (b *Broker) currentEgressGuard() func(ctx context.Context, task platform.Task, provider string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.egressGuard
}

func (b *Broker) rpcTimeout() time.Duration {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.timeout <= 0 {
		return c2protocol.DefaultRPCTimeout
	}
	return b.timeout
}

// ---------------------------------------------------------------------------
// Approval tickets

// GrantApproval stores a one-shot approval ticket for the exact resolved call.
// Called only by the CLI permission precheck after the operator approved.
func (b *Broker) GrantApproval(res Resolution) Approval {
	if b == nil {
		return Approval{}
	}
	now := b.now()
	id := res.ApprovalID
	if strings.TrimSpace(id) == "" {
		id = platform.NewID("apv")
	}
	a := Approval{
		ID: id, InputKey: res.InputKey, Tool: res.Tool, TaskID: res.Task.ID,
		PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version,
		ManifestSHA256: res.Policy.ManifestSHA256, Provider: providerOf(res.Policy),
		Operation: res.Operation, SessionID: res.SessionID, Target: res.Target,
		CommandKind: res.CommandKind, CommandHash: res.CommandHash, OperationID: res.OperationID,
		TimeoutSec: res.TimeoutSec, ActionID: res.ActionID,
		Replay: res.Replay, IssuedAt: now, ExpiresAt: now.Add(c2protocol.ApprovalTTL),
	}
	if res.Action != nil {
		a.C2ActionID = res.Action.ID
		if a.ActionID == "" {
			a.ActionID = res.Action.ActionID
		}
	}
	b.mu.Lock()
	for k, existing := range b.approvals {
		if now.After(existing.ExpiresAt) {
			delete(b.approvals, k)
		}
	}
	b.approvals[res.InputKey] = a
	b.mu.Unlock()
	return a
}

// takeApproval consumes the one-shot ticket matching this exact tool call.
func (b *Broker) takeApproval(tool string, raw json.RawMessage) (Approval, bool) {
	key := inputKey(tool, raw)
	b.mu.Lock()
	a, ok := b.approvals[key]
	if ok {
		delete(b.approvals, key)
	}
	b.mu.Unlock()
	if !ok || b.now().After(a.ExpiresAt) {
		return Approval{}, false
	}
	if a.Tool != tool || a.InputKey != key {
		return Approval{}, false
	}
	return a, true
}

// matches verifies a ticket against a freshly resolved call. Field drift
// (plugin version, command hash, session, target, action id) rejects.
func (a Approval) matches(res Resolution) error {
	if a.TaskID != res.Task.ID || a.Tool != res.Tool {
		return fmt.Errorf("ticket is for a different task/tool")
	}
	if a.PluginID != res.Policy.PluginID || a.PluginVersion != res.Policy.Version || a.ManifestSHA256 != res.Policy.ManifestSHA256 {
		return fmt.Errorf("ticket plugin identity no longer matches the installed plugin")
	}
	if a.Operation != res.Operation || a.CommandHash != res.CommandHash {
		return fmt.Errorf("ticket operation/command hash no longer matches")
	}
	switch res.Tool {
	case ToolTaskExecute:
		if a.ActionID != res.ActionID || a.SessionID != res.SessionID || a.Target != res.Target {
			return fmt.Errorf("ticket action/session/target no longer matches")
		}
		if a.OperationID != res.OperationID || a.TimeoutSec != res.TimeoutSec {
			return fmt.Errorf("ticket operation id/timeout no longer matches")
		}
		if a.Replay != res.Replay {
			return fmt.Errorf("ticket replay state no longer matches")
		}
	case ToolTaskStop:
		if res.Action == nil || a.C2ActionID != res.Action.ID || a.ActionID != res.Action.ActionID {
			return fmt.Errorf("ticket stop target no longer matches")
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Resolve (side-effect-free validation + approval plan)

// Resolve validates one C2 tool call without performing it: it resolves the
// bound task, the specific authorized c2-adapter plugin and its declared
// operation, validates arguments, and for execute resolves the target session
// + canonical command hash. For an existing execute action_id it reports
// Replay=true (no approval needed; Execute returns the existing row without
// contacting the adapter).
func (b *Broker) Resolve(ctx context.Context, tool string, raw json.RawMessage) (Resolution, error) {
	return b.resolve(ctx, tool, raw, "")
}

// resolve is Resolve with an optional override for a broker-generated execute
// action id. When the model omits action_id, the precheck's Resolve generates
// one and the operator approves THAT id; Execute consumes the approval ticket
// first and passes ticket.ActionID as the override so the re-resolution uses
// the approved id (raw args cannot carry it). Explicit action_ids are never
// overridden.
func (b *Broker) resolve(ctx context.Context, tool string, raw json.RawMessage, executeActionIDOverride string) (Resolution, error) {
	if b == nil || b.plugins == nil || b.store == nil {
		return Resolution{}, fmt.Errorf("C2 broker is unavailable: plugin registry or engagement workspace is not initialized")
	}
	if b.isClosed() {
		return Resolution{}, fmt.Errorf("C2 broker is closed; C2 tools are unavailable until a new session starts")
	}
	if _, ok := OperationForTool(tool); !ok {
		return Resolution{}, fmt.Errorf("unknown C2 tool %q: only the fixed c2_* broker tools exist", tool)
	}
	task, err := b.boundTask(ctx)
	if err != nil {
		return Resolution{}, err
	}
	switch tool {
	case ToolListSessions, ToolListListeners, ToolListOperations:
		return b.resolveList(task, tool, raw)
	case ToolTaskExecute:
		return b.resolveExecute(ctx, task, raw, executeActionIDOverride)
	case ToolTaskOutput, ToolTaskStop:
		return b.resolveActionTool(ctx, task, tool, raw)
	}
	return Resolution{}, fmt.Errorf("unknown C2 tool %q", tool)
}

// explicitExecuteActionID returns the client-supplied action_id from raw args
// ("" when omitted). Used to decide whether the approval ticket's generated
// action id must be carried into Execute's re-resolution.
func explicitExecuteActionID(raw json.RawMessage) string {
	var probe struct {
		ActionID string `json:"action_id"`
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return ""
	}
	_ = json.Unmarshal(raw, &probe)
	return strings.TrimSpace(probe.ActionID)
}

func (b *Broker) boundTask(ctx context.Context) (platform.Task, error) {
	if b.store == nil {
		return platform.Task{}, fmt.Errorf("C2 tools require the engagement workspace database")
	}
	b.mu.Lock()
	resolver := b.taskFor
	b.mu.Unlock()
	if resolver == nil {
		return platform.Task{}, fmt.Errorf("C2 tools require a bound task; no task resolver is configured")
	}
	task, err := resolver(ctx)
	if err != nil {
		return platform.Task{}, fmt.Errorf("C2 tools require a bound task that authorizes a c2-adapter plugin: %w", err)
	}
	if task == nil || strings.TrimSpace(task.ID) == "" {
		return platform.Task{}, fmt.Errorf("C2 tools require a bound task that authorizes a c2-adapter plugin (no task is bound to this run)")
	}
	// Reload the resolved task fresh so grants/revokes applied after the
	// caller captured its copy are honored, and a run task that cannot be
	// loaded fails closed (never degrade to the UI-active task).
	fresh, gerr := b.store.GetTask(ctx, task.ID)
	if gerr != nil {
		return platform.Task{}, fmt.Errorf("C2 tools require a bound task that authorizes a c2-adapter plugin (load task %s): %w", task.ID, gerr)
	}
	return fresh, nil
}

func (b *Broker) resolveList(task platform.Task, tool string, raw json.RawMessage) (Resolution, error) {
	var req ListRequest
	if err := decodeArgs(raw, &req); err != nil {
		return Resolution{}, err
	}
	op, _ := OperationForTool(tool)
	pol, err := b.resolvePolicy(task, req.PluginID, op)
	if err != nil {
		return Resolution{}, err
	}
	limit := req.Limit
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	return Resolution{Tool: tool, Operation: op, Task: task, Policy: pol, InputKey: inputKey(tool, raw), Limit: limit}, nil
}

func (b *Broker) resolveExecute(ctx context.Context, task platform.Task, raw json.RawMessage, actionIDOverride string) (Resolution, error) {
	var req ExecuteRequest
	if err := decodeArgs(raw, &req); err != nil {
		return Resolution{}, err
	}
	actionID := strings.TrimSpace(req.ActionID)
	if actionID == "" {
		// Reuse the approved broker-generated id on Execute's re-resolution;
		// otherwise generate one (precheck's Resolve).
		actionID = strings.TrimSpace(actionIDOverride)
		if actionID == "" {
			actionID = platform.NewID("act")
		}
	} else if err := validateRefToken("action_id", actionID); err != nil {
		return Resolution{}, err
	}
	sessionID := strings.TrimSpace(req.SessionID)
	operationID := strings.TrimSpace(req.OperationID)
	effectiveTimeout := c2protocol.ClampTimeout(req.TimeoutSec)
	params := c2protocol.TaskExecuteParams{
		PwntermTaskID: task.ID, ActionID: actionID, SessionID: sessionID, OperationID: operationID,
		CommandKind: req.CommandKind, Command: req.Command, Args: req.Args, TimeoutSec: effectiveTimeout,
	}
	// The hash covers EVERY executed field: commandKind, operationId, command,
	// args and the effective timeoutSec. The approval card renders the same
	// fields (with an explicit truncation marker when oversized).
	params.CommandHash = c2protocol.CanonicalCommandHash(req.CommandKind, operationID, req.Command, req.Args, effectiveTimeout)
	if err := c2protocol.ValidateExecute(&params); err != nil {
		return Resolution{}, err
	}
	pol, err := b.resolvePolicy(task, req.PluginID, c2protocol.OpTaskExecute)
	if err != nil {
		return Resolution{}, err
	}
	kind, cmd, args := c2protocol.NormalizeCommand(req.CommandKind, req.Command, req.Args)
	res := Resolution{
		Tool: ToolTaskExecute, Operation: c2protocol.OpTaskExecute, Task: task, Policy: pol,
		InputKey: inputKey(ToolTaskExecute, raw), SessionID: sessionID, CommandKind: kind,
		Command: cmd, Args: args, CommandHash: params.CommandHash,
		TimeoutSec: c2protocol.ClampTimeout(req.TimeoutSec), OperationID: operationID, ActionID: actionID,
	}

	// Idempotency: an existing (task_id, action_id) row is a replay. Never
	// re-execute; mismatching parameters fail closed.
	if existing, gerr := b.store.GetC2ActionByActionID(ctx, task.ID, actionID); gerr == nil {
		if err := executeReplayMatches(&existing, pol, params); err != nil {
			return Resolution{}, err
		}
		ec := existing
		res.Existing = &ec
		res.Replay = true
		res.SessionID = existing.SessionID
		res.Target = existing.Target
		res.CommandHash = existing.CommandHash
		res.ApprovalID = existing.ApprovalID
		return res, nil
	} else if !errors.Is(gerr, platform.ErrNotFound) {
		return Resolution{}, fmt.Errorf("look up c2 action by action_id: %w", gerr)
	}

	// Resolve the target session host for the approval card via a read-only
	// list_sessions call. A missing session fails before any approval prompt.
	sessions, err := b.listSessionsWithPolicy(ctx, task, pol, 200)
	if err != nil {
		return Resolution{}, fmt.Errorf("cannot resolve C2 session %q before approval: %w", sessionID, err)
	}
	canonicalID, target := "", ""
	for _, s := range sessions {
		if s.ID == sessionID || s.Session == sessionID || s.Target == sessionID {
			canonicalID, target = s.ID, s.Target
			break
		}
	}
	if canonicalID == "" {
		return Resolution{}, fmt.Errorf("C2 session %q was not found in the %s adapter's c2.list_sessions; call %s first and use a returned session id", sessionID, providerOf(pol), ToolListSessions)
	}
	res.SessionID = canonicalID
	res.Target = target
	res.ApprovalID = platform.NewID("apv")
	res.Detail = executeApprovalDetail(res)
	res.AuditDetail = hashOnlyDetail(res)
	res.ApprovalReason = "C2 task_execute dispatches a command to a remote C2 session through the authorized adapter; every execute needs live interactive operator approval. --yes/AutoApprove/bypassPermissions cannot bypass it and non-interactive runs are denied."
	return res, nil
}

func executeReplayMatches(a *platform.C2Action, pol plugin.LaunchPolicy, p c2protocol.TaskExecuteParams) error {
	if a.Operation != c2protocol.OpTaskExecute {
		return fmt.Errorf("action_id %q is already used by a different C2 operation", p.ActionID)
	}
	if !strings.EqualFold(a.PluginID, pol.PluginID) || a.CommandHash != p.CommandHash {
		return fmt.Errorf("action_id %q was already used for a different C2 plugin/command; use a new action_id", p.ActionID)
	}
	if a.SessionID != p.SessionID && a.Target != p.SessionID {
		return fmt.Errorf("action_id %q was already used for a different C2 session; use a new action_id", p.ActionID)
	}
	return nil
}

func (b *Broker) resolveActionTool(ctx context.Context, task platform.Task, tool string, raw json.RawMessage) (Resolution, error) {
	op, _ := OperationForTool(tool)
	var pluginID, c2ActionID, reason string
	var timeoutSec int
	switch tool {
	case ToolTaskOutput:
		var req OutputRequest
		if err := decodeArgs(raw, &req); err != nil {
			return Resolution{}, err
		}
		pluginID, c2ActionID = req.PluginID, req.C2ActionID
	case ToolTaskStop:
		var req StopRequest
		if err := decodeArgs(raw, &req); err != nil {
			return Resolution{}, err
		}
		pluginID, c2ActionID, reason, timeoutSec = req.PluginID, req.C2ActionID, req.Reason, req.TimeoutSec
	}
	c2ActionID = strings.TrimSpace(c2ActionID)
	if c2ActionID == "" || len(c2ActionID) > 128 {
		return Resolution{}, fmt.Errorf("c2_action_id is required (the c2_action_id returned by %s)", ToolTaskExecute)
	}
	action, err := b.store.GetC2Action(ctx, c2ActionID)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			return Resolution{}, fmt.Errorf("unknown c2_action_id %q", c2ActionID)
		}
		return Resolution{}, fmt.Errorf("load c2 action: %w", err)
	}
	if action.TaskID != task.ID {
		return Resolution{}, fmt.Errorf("c2_action_id %q does not belong to the active task", c2ActionID)
	}
	if strings.TrimSpace(pluginID) != "" && !strings.EqualFold(strings.TrimSpace(pluginID), action.PluginID) {
		return Resolution{}, fmt.Errorf("plugin_id %q does not match the plugin that created c2_action_id %q (%s)", pluginID, c2ActionID, action.PluginID)
	}
	pol, err := b.resolvePolicy(task, action.PluginID, op)
	if err != nil {
		return Resolution{}, err
	}
	ac := action
	res := Resolution{
		Tool: tool, Operation: op, Task: task, Policy: pol, InputKey: inputKey(tool, raw),
		SessionID: ac.SessionID, Target: ac.Target, CommandHash: ac.CommandHash,
		ActionID: ac.ActionID, TimeoutSec: c2protocol.ClampTimeout(timeoutSec),
		Reason: strings.TrimSpace(reason), Action: &ac,
	}
	switch tool {
	case ToolTaskStop:
		switch ac.Status {
		case platform.C2ActionAccepted, platform.C2ActionUnknownCrash:
		default:
			return Resolution{}, fmt.Errorf("c2_action_id %q is %s and cannot be stopped (only accepted or unknown_crash actions can be stopped)", c2ActionID, ac.Status)
		}
		res.ApprovalID = platform.NewID("apv")
		res.Detail = stopApprovalDetail(res)
		res.AuditDetail = hashOnlyDetail(res)
		res.ApprovalReason = "C2 task_stop asks the provider to stop a previously accepted C2 task/session; every stop needs live interactive operator approval. --yes/AutoApprove/bypassPermissions cannot bypass it and non-interactive runs are denied."
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// Plugin / operation resolution

func (b *Broker) resolvePolicy(task platform.Task, requested, op string) (plugin.LaunchPolicy, error) {
	if b.plugins == nil {
		return plugin.LaunchPolicy{}, fmt.Errorf("C2 broker: plugin registry is unavailable")
	}
	if _, ok := c2protocol.MethodForOperation(op); !ok {
		return plugin.LaunchPolicy{}, fmt.Errorf("unsupported C2 operation %q", op)
	}
	requested = strings.ToLower(strings.TrimSpace(requested))
	if requested != "" {
		pol, err := b.plugins.PrepareLaunchForTask(requested, task)
		if err != nil {
			return plugin.LaunchPolicy{}, err
		}
		if err := checkC2Policy(pol, op); err != nil {
			return plugin.LaunchPolicy{}, err
		}
		return pol, nil
	}
	entries, err := b.plugins.AuthorizedPluginsForTask(task)
	if err != nil {
		return plugin.LaunchPolicy{}, fmt.Errorf("list authorized plugins for task: %w", err)
	}
	var candidates []plugin.LaunchPolicy
	var firstErr error
	for _, e := range entries {
		if e.Kind != plugin.KindC2Adapter {
			continue
		}
		pol, perr := b.plugins.PrepareLaunchForTask(e.ID, task)
		if perr != nil {
			if firstErr == nil {
				firstErr = perr
			}
			continue
		}
		if cerr := checkC2Policy(pol, op); cerr != nil {
			// Keep the specific reason (undeclared operation, reserved secret
			// ref, unsupported mode, ...) so a fail-closed denial is explained.
			if firstErr == nil {
				firstErr = cerr
			}
			continue
		}
		candidates = append(candidates, pol)
	}
	switch len(candidates) {
	case 0:
		if firstErr != nil {
			return plugin.LaunchPolicy{}, fmt.Errorf("no usable c2-adapter plugin is authorized for task %s operation %q: %w", taskLabel(task), op, firstErr)
		}
		return plugin.LaunchPolicy{}, fmt.Errorf("no installed, enabled c2-adapter plugin authorized for task %s declares the %q operation in c2.operations", taskLabel(task), op)
	case 1:
		return candidates[0], nil
	default:
		ids := make([]string, 0, len(candidates))
		for _, c := range candidates {
			ids = append(ids, c.PluginID)
		}
		return plugin.LaunchPolicy{}, fmt.Errorf("multiple c2-adapter plugins authorized for task %s declare %q (%s); pass plugin_id to choose one", taskLabel(task), op, strings.Join(ids, ", "))
	}
}

// checkC2Policy enforces the per-plugin gates: kind c2-adapter, a v3.4
// allowed launch mode (first-party builtin OR OS-sandboxed binary), known
// provider, and the requested operation explicitly declared in
// c2.operations. A sandboxed-binary policy must be complete: the raw binary
// is only ever spawned through ProcessRunner -> policy.SandboxArgv.
func checkC2Policy(pol plugin.LaunchPolicy, op string) error {
	if pol.Kind != plugin.KindC2Adapter {
		return fmt.Errorf("plugin %s is kind %q, not c2-adapter", pol.PluginID, pol.Kind)
	}
	if pol.C2 == nil {
		return fmt.Errorf("plugin %s has no c2 declaration", pol.PluginID)
	}
	switch pol.Mode {
	case plugin.LaunchModeBuiltin:
	case plugin.LaunchModeSandboxedBinary:
		if !pol.SandboxRequired || strings.TrimSpace(pol.BinaryPath) == "" || strings.TrimSpace(pol.PackageDir) == "" {
			return fmt.Errorf("plugin %s: sandboxed binary c2-adapter policy is incomplete (sandboxRequired/binaryPath/packageDir are required)", pol.PluginID)
		}
	default:
		return fmt.Errorf("plugin %s: c2-adapter launch mode %q is not supported in v3.4 (first-party builtin adapters and OS-sandboxed binaries only)", pol.PluginID, pol.Mode)
	}
	if op == "" || !containsString(pol.C2.Operations, op) {
		return fmt.Errorf("plugin %s does not declare c2 operation %q in manifest c2.operations", pol.PluginID, op)
	}
	switch pol.C2.Provider {
	case "mock", "caldera", "sliver":
	default:
		return fmt.Errorf("plugin %s declares unsupported c2 provider %q", pol.PluginID, pol.C2.Provider)
	}
	// A manifest's permissions.secrets must never be able to override
	// launcher-owned or code-loading/TLS/egress environment variables.
	if err := validateAdapterSecretRefs(pol); err != nil {
		return err
	}
	return nil
}

func providerOf(pol plugin.LaunchPolicy) string {
	if pol.C2 != nil {
		return pol.C2.Provider
	}
	return ""
}

func taskLabel(task platform.Task) string {
	if strings.TrimSpace(task.IssueKey) != "" {
		return task.IssueKey
	}
	return task.ID
}

// ---------------------------------------------------------------------------
// Low-level adapter call (never retried)

func (b *Broker) callAdapter(ctx context.Context, task platform.Task, pol plugin.LaunchPolicy, method string, params any) (c2protocol.Envelope, error) {
	op, ok := c2protocol.OperationForMethod(method)
	if !ok {
		return c2protocol.Envelope{}, fmt.Errorf("C2 method %q is not a fixed pwnterm-c2/1 operation", method)
	}
	if err := checkC2Policy(pol, op); err != nil {
		return c2protocol.Envelope{}, err
	}
	// Host egress guard (kill-switch / pinned upstream / task proxy profile):
	// the adapter makes its own HTTP calls from a child process and cannot be
	// routed through the host egress gateway, so ANY locked or pinned egress
	// policy blocks the call before a request frame is written. The message is
	// explicit about the policy that blocked it.
	//
	// A network-enabled OS-sandboxed binary adapter is subject to the same
	// rule and additionally fails closed when no guard is configured at all:
	// the OS sandbox only enforces network on/off (macOS: declared ports), it
	// does not tunnel through the host proxy.
	guard := b.currentEgressGuard()
	if guard == nil && pol.Mode == plugin.LaunchModeSandboxedBinary && len(pol.Network) > 0 {
		return c2protocol.Envelope{}, &CallError{Stage: "egress", Code: "egress_guard_blocked",
			Message: "no host egress guard is configured; refusing network-enabled sandboxed C2 adapter " + pol.PluginID, Unknown: false}
	}
	if guard != nil {
		if gerr := guard(ctx, task, providerOf(pol)); gerr != nil {
			return c2protocol.Envelope{}, &CallError{Stage: "egress", Code: "egress_guard_blocked",
				Message: redactAdapterText(gerr.Error()), Unknown: false}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, b.rpcTimeout())
	defer cancel()
	env, err := b.Runner.Call(cctx, pol, method, params)
	if err != nil {
		return c2protocol.Envelope{}, err
	}
	// The wire contract forbids automatic retries; normalise defensively.
	env.Retryable = false
	return env, nil
}

// redactAdapterText is the single choke point for adapter/guard error text
// that may be stored in c2_actions.error or written to the audit trail: strip
// terminal controls, collapse to one bounded line and redact credential-like
// shapes (platform.RedactText).
func redactAdapterText(msg string) string {
	return platform.RedactText(c2protocol.SanitizeSingleLine(msg, 400))
}

func classifyCallError(err error) (code string, unknown bool, message string) {
	var ce *CallError
	if errors.As(err, &ce) {
		return ce.ErrorCode(), ce.Unknown, redactAdapterText(ce.Message)
	}
	return "adapter_error", false, redactAdapterText(err.Error())
}

// ---------------------------------------------------------------------------
// read-only operations

func (b *Broker) listSessionsWithPolicy(ctx context.Context, task platform.Task, pol plugin.LaunchPolicy, limit int) ([]c2protocol.Session, error) {
	env, err := b.callAdapter(ctx, task, pol, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: task.ID, Limit: limit})
	if err != nil {
		return nil, err
	}
	if env.Status != c2protocol.StatusOK {
		return nil, fmt.Errorf("c2.list_sessions returned unexpected status %q", env.Status)
	}
	var data c2protocol.ListSessionsData
	if err := decodeEnvelopeData(env, &data); err != nil {
		return nil, err
	}
	out := make([]c2protocol.Session, 0, len(data.Sessions))
	for _, s := range data.Sessions {
		out = append(out, c2protocol.SanitizeSession(s))
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListSessions runs c2.list_sessions through the selected authorized adapter.
func (b *Broker) ListSessions(ctx context.Context, raw json.RawMessage) (ListSessionsResult, error) {
	res, err := b.Resolve(ctx, ToolListSessions, raw)
	if err != nil {
		return ListSessionsResult{}, err
	}
	sessions, err := b.listSessionsWithPolicy(ctx, res.Task, res.Policy, res.Limit)
	if err != nil {
		return ListSessionsResult{}, fmt.Errorf("c2_list_sessions failed: %w", err)
	}
	return ListSessionsResult{PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, Provider: providerOf(res.Policy),
		ManifestSHA256: res.Policy.ManifestSHA256, Sessions: sessions}, nil
}

// ListListeners runs c2.list_listeners.
func (b *Broker) ListListeners(ctx context.Context, raw json.RawMessage) (ListListenersResult, error) {
	res, err := b.Resolve(ctx, ToolListListeners, raw)
	if err != nil {
		return ListListenersResult{}, err
	}
	env, err := b.callAdapter(ctx, res.Task, res.Policy, c2protocol.MethodListListeners, c2protocol.ListParams{PwntermTaskID: res.Task.ID, Limit: res.Limit})
	if err != nil {
		return ListListenersResult{}, fmt.Errorf("c2_list_listeners failed: %w", err)
	}
	if env.Status != c2protocol.StatusOK {
		return ListListenersResult{}, fmt.Errorf("c2.list_listeners returned unexpected status %q", env.Status)
	}
	var data c2protocol.ListListenersData
	if err := decodeEnvelopeData(env, &data); err != nil {
		return ListListenersResult{}, err
	}
	out := make([]c2protocol.Listener, 0, len(data.Listeners))
	for _, l := range data.Listeners {
		out = append(out, c2protocol.SanitizeListener(l))
	}
	if res.Limit > 0 && len(out) > res.Limit {
		out = out[:res.Limit]
	}
	return ListListenersResult{PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, Provider: providerOf(res.Policy),
		ManifestSHA256: res.Policy.ManifestSHA256, Listeners: out}, nil
}

// ListOperations runs c2.list_operations.
func (b *Broker) ListOperations(ctx context.Context, raw json.RawMessage) (ListOperationsResult, error) {
	res, err := b.Resolve(ctx, ToolListOperations, raw)
	if err != nil {
		return ListOperationsResult{}, err
	}
	env, err := b.callAdapter(ctx, res.Task, res.Policy, c2protocol.MethodListOperations, c2protocol.ListParams{PwntermTaskID: res.Task.ID, Limit: res.Limit})
	if err != nil {
		return ListOperationsResult{}, fmt.Errorf("c2_list_operations failed: %w", err)
	}
	if env.Status != c2protocol.StatusOK {
		return ListOperationsResult{}, fmt.Errorf("c2.list_operations returned unexpected status %q", env.Status)
	}
	var data c2protocol.ListOperationsData
	if err := decodeEnvelopeData(env, &data); err != nil {
		return ListOperationsResult{}, err
	}
	out := make([]c2protocol.Operation, 0, len(data.Operations))
	for _, o := range data.Operations {
		out = append(out, c2protocol.SanitizeOperation(o))
	}
	if res.Limit > 0 && len(out) > res.Limit {
		out = out[:res.Limit]
	}
	return ListOperationsResult{PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, Provider: providerOf(res.Policy),
		ManifestSHA256: res.Policy.ManifestSHA256, Operations: out}, nil
}

func decodeEnvelopeData(env c2protocol.Envelope, out any) error {
	if len(bytes.TrimSpace(env.Data)) == 0 {
		return fmt.Errorf("adapter returned no data (status %q)", env.Status)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("adapter returned malformed data: %w", err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// task_execute

// Execute performs an approved c2_task_execute. The approval ticket is
// mandatory and one-shot (except for an idempotent replay of an existing
// action_id, which never executes again).
func (b *Broker) Execute(ctx context.Context, raw json.RawMessage) (ExecuteResult, error) {
	// Consume the one-shot approval ticket first: even if the fresh Resolve
	// below fails (plugin disabled/revoked after approval), the ticket is
	// burned and a later call needs a fresh live approval.
	ticket, hasTicket := b.takeApproval(ToolTaskExecute, raw)
	override := ""
	if hasTicket && ticket.ActionID != "" && explicitExecuteActionID(raw) == "" {
		// The model omitted action_id: the operator approved the id generated
		// by the precheck's Resolve, so re-resolve with exactly that id.
		override = ticket.ActionID
	}
	res, err := b.resolve(ctx, ToolTaskExecute, raw, override)
	if err != nil {
		return ExecuteResult{}, err
	}
	if res.Replay && res.Existing != nil {
		// Idempotent replay: return the existing row/outcome. No adapter call.
		return b.executeOutcome(ctx, res, *res.Existing, "", "", true), nil
	}
	if !hasTicket {
		b.auditDenial(ctx, res, "approval_required", nil)
		return ExecuteResult{}, fmt.Errorf("%s requires live interactive operator approval for this exact call; there is no valid approval ticket (non-interactive and --yes runs cannot approve C2 execute/stop)", ToolTaskExecute)
	}
	if err := ticket.matches(res); err != nil {
		b.auditDenial(ctx, res, "approval_mismatch", nil)
		return ExecuteResult{}, fmt.Errorf("C2 execute approval ticket rejected: %w", err)
	}

	b.execMu.Lock()
	defer b.execMu.Unlock()

	if existing, gerr := b.store.GetC2ActionByActionID(ctx, res.Task.ID, res.ActionID); gerr == nil {
		// Another process/tool call created the action between Resolve and
		// here. Never execute twice: return the existing row.
		return b.executeOutcome(ctx, res, existing, "", "", true), nil
	}
	row, cerr := b.store.CreateC2Action(ctx, platform.C2Action{
		TaskID: res.Task.ID, PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version,
		ActionID: res.ActionID, Provider: providerOf(res.Policy), Operation: c2protocol.OpTaskExecute,
		SessionID: res.SessionID, Target: res.Target, CommandHash: res.CommandHash,
		Status: platform.C2ActionPending, ApprovalID: ticket.ID, Retryable: false,
	})
	if cerr != nil {
		if existing, gerr := b.store.GetC2ActionByActionID(ctx, res.Task.ID, res.ActionID); gerr == nil {
			return b.executeOutcome(ctx, res, existing, "", "", true), nil
		}
		return ExecuteResult{}, fmt.Errorf("persist pending c2 action: %w", cerr)
	}

	params := c2protocol.TaskExecuteParams{
		PwntermTaskID: res.Task.ID, ActionID: res.ActionID, SessionID: res.SessionID,
		OperationID: res.OperationID, CommandKind: res.CommandKind, Command: res.Command,
		Args: res.Args, TimeoutSec: res.TimeoutSec, CommandHash: res.CommandHash,
	}
	env, callErr := b.callAdapter(ctx, res.Task, res.Policy, c2protocol.MethodTaskExecute, params)
	if callErr != nil {
		code, unknown, msg := classifyCallError(callErr)
		now := b.now()
		if unknown {
			// The request frame was written and no definitive answer arrived:
			// the provider may have accepted it. NEVER resend.
			upd, uerr := b.store.UpdateC2Action(ctx, row.ID, platform.C2ActionUpdate{
				Status: strPtr(platform.C2ActionUnknownCrash), ErrorCode: strPtr(code), Error: strPtr(msg), Retryable: boolPtr(false),
			})
			if uerr != nil {
				return ExecuteResult{}, fmt.Errorf("record unknown_crash: %w", uerr)
			}
			b.audit(ctx, auditRecord{
				TaskID: res.Task.ID, Tool: ToolTaskExecute, Operation: c2protocol.OpTaskExecute,
				PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
				Provider: providerOf(res.Policy), ActionRowID: upd.ID, ActionID: upd.ActionID, SessionID: upd.SessionID,
				Target: upd.Target, CommandHash: upd.CommandHash, ApprovalID: ticket.ID, Status: upd.Status,
				ErrorCode: code, ErrorMessage: msg, Decision: "approved",
			})
			return ExecuteResult{Action: upd, Target: upd.Target, ProviderTaskID: upd.ProviderTaskID, ApprovalID: ticket.ID}, nil
		}
		// Known-safe failure before/at the adapter (spawn, handshake, explicit
		// JSON-RPC error): the command was NOT accepted.
		completed := now
		upd, uerr := b.store.UpdateC2Action(ctx, row.ID, platform.C2ActionUpdate{
			Status: strPtr(platform.C2ActionFailed), ErrorCode: strPtr(code), Error: strPtr(msg), CompletedAt: &completed, Retryable: boolPtr(false),
		})
		if uerr != nil {
			return ExecuteResult{}, fmt.Errorf("record failed c2 action: %w", uerr)
		}
		b.audit(ctx, auditRecord{
			TaskID: res.Task.ID, Tool: ToolTaskExecute, Operation: c2protocol.OpTaskExecute,
			PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
			Provider: providerOf(res.Policy), ActionRowID: upd.ID, ActionID: upd.ActionID, SessionID: upd.SessionID,
			Target: upd.Target, CommandHash: upd.CommandHash, ApprovalID: ticket.ID, Status: upd.Status,
			ErrorCode: code, ErrorMessage: msg, Decision: "approved",
		})
		return ExecuteResult{Action: upd, Target: upd.Target, ProviderTaskID: upd.ProviderTaskID, ApprovalID: ticket.ID}, nil
	}

	return b.applyExecuteEnvelope(ctx, res, row, ticket, env)
}

func (b *Broker) applyExecuteEnvelope(ctx context.Context, res Resolution, row platform.C2Action, ticket Approval, env c2protocol.Envelope) (ExecuteResult, error) {
	status := strings.ToLower(strings.TrimSpace(env.Status))
	// Defensive: retryable must never be recorded true for execute.
	env.Retryable = false
	var data c2protocol.TaskExecuteData
	if len(bytes.TrimSpace(env.Data)) > 0 {
		_ = json.Unmarshal(env.Data, &data)
	}
	acceptedAt := b.parseTime(data.AcceptedAt, b.now())
	recordAudit := func(upd platform.C2Action, artifactID, evidenceID, decision string) {
		b.audit(ctx, auditRecord{
			TaskID: res.Task.ID, Tool: ToolTaskExecute, Operation: c2protocol.OpTaskExecute,
			PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
			Provider: providerOf(res.Policy), ActionRowID: upd.ID, ActionID: upd.ActionID, ProviderTaskID: upd.ProviderTaskID,
			SessionID: upd.SessionID, Target: upd.Target, CommandHash: upd.CommandHash, ApprovalID: ticket.ID,
			Status: upd.Status, ErrorCode: upd.ErrorCode, ErrorMessage: upd.Error, Decision: decision,
			ArtifactID: artifactID, EvidenceID: evidenceID,
		})
	}
	switch status {
	case c2protocol.StatusAccepted:
		if strings.TrimSpace(data.ProviderTaskID) == "" {
			return b.markExecuteUnknown(ctx, res, row, ticket, "adapter_invalid_response", "adapter accepted the command but returned no providerTaskId")
		}
		upd, uerr := b.store.UpdateC2Action(ctx, row.ID, platform.C2ActionUpdate{
			Status: strPtr(platform.C2ActionAccepted), ProviderTaskID: strPtr(data.ProviderTaskID),
			AcceptedAt: &acceptedAt, Retryable: boolPtr(false),
		})
		if uerr != nil {
			return ExecuteResult{}, fmt.Errorf("record accepted c2 action: %w", uerr)
		}
		recordAudit(upd, "", "", "approved")
		out := ExecuteResult{Action: upd, Target: upd.Target, ProviderTaskID: upd.ProviderTaskID, ApprovalID: ticket.ID}
		if strings.TrimSpace(data.Output) != "" {
			out.Output = c2protocol.SanitizeOutput(data.Output, c2protocol.MaxOutputBytes)
		}
		return out, nil
	case c2protocol.StatusCompleted:
		// Synchronous completion (some adapters can return output inline).
		if strings.TrimSpace(data.ProviderTaskID) == "" {
			return b.markExecuteUnknown(ctx, res, row, ticket, "adapter_invalid_response", "adapter reported completion without a providerTaskId")
		}
		completed := b.now()
		output := c2protocol.SanitizeOutput(data.Output, c2protocol.MaxOutputBytes)
		artID, evID, summary, serr := b.saveActionOutput(ctx, res, &row, output)
		if serr != nil {
			return ExecuteResult{}, serr
		}
		upd := platform.C2ActionUpdate{
			Status: strPtr(platform.C2ActionCompleted), ProviderTaskID: strPtr(data.ProviderTaskID),
			AcceptedAt: &acceptedAt, CompletedAt: &completed, Retryable: boolPtr(false),
		}
		if artID != "" {
			upd.OutputArtifactID = &artID
			upd.OutputSummary = &summary
		}
		updated, uerr := b.store.UpdateC2Action(ctx, row.ID, upd)
		if uerr != nil {
			return ExecuteResult{}, fmt.Errorf("record completed c2 action: %w", uerr)
		}
		recordAudit(updated, artID, evID, "approved")
		return ExecuteResult{Action: updated, Target: updated.Target, ProviderTaskID: updated.ProviderTaskID, Output: output, ArtifactID: artID, EvidenceID: evID, ApprovalID: ticket.ID}, nil
	case c2protocol.StatusStopped:
		completed := b.now()
		updated, uerr := b.store.UpdateC2Action(ctx, row.ID, platform.C2ActionUpdate{
			Status: strPtr(platform.C2ActionStopped), ProviderTaskID: strPtr(data.ProviderTaskID),
			AcceptedAt: &acceptedAt, CompletedAt: &completed, Retryable: boolPtr(false),
		})
		if uerr != nil {
			return ExecuteResult{}, fmt.Errorf("record stopped c2 action: %w", uerr)
		}
		recordAudit(updated, "", "", "approved")
		return ExecuteResult{Action: updated, Target: updated.Target, ProviderTaskID: updated.ProviderTaskID, ApprovalID: ticket.ID}, nil
	case c2protocol.StatusFailed:
		completed := b.now()
		errCode := "provider_failed"
		msg := "adapter reported the task failed"
		if strings.TrimSpace(env.ErrorCode) != "" {
			errCode = strings.TrimSpace(env.ErrorCode)
		}
		if strings.TrimSpace(env.Error) != "" {
			msg = redactAdapterText(env.Error)
		}
		updated, uerr := b.store.UpdateC2Action(ctx, row.ID, platform.C2ActionUpdate{
			Status: strPtr(platform.C2ActionFailed), ProviderTaskID: strPtr(data.ProviderTaskID),
			AcceptedAt: &acceptedAt, CompletedAt: &completed, ErrorCode: &errCode, Error: &msg, Retryable: boolPtr(false),
		})
		if uerr != nil {
			return ExecuteResult{}, fmt.Errorf("record failed c2 action: %w", uerr)
		}
		recordAudit(updated, "", "", "approved")
		return ExecuteResult{Action: updated, Target: updated.Target, ProviderTaskID: updated.ProviderTaskID, ApprovalID: ticket.ID}, nil
	default:
		// An unexpected/empty status after the execute frame was sent is an
		// ambiguous outcome: unknown_crash, never retried.
		return b.markExecuteUnknown(ctx, res, row, ticket, "adapter_unexpected_status",
			"adapter returned unexpected execute status "+c2protocol.SanitizeSingleLine(status, 40))
	}
}

func (b *Broker) markExecuteUnknown(ctx context.Context, res Resolution, row platform.C2Action, ticket Approval, code, msg string) (ExecuteResult, error) {
	upd, uerr := b.store.UpdateC2Action(ctx, row.ID, platform.C2ActionUpdate{
		Status: strPtr(platform.C2ActionUnknownCrash), ErrorCode: strPtr(code), Error: strPtr(msg), Retryable: boolPtr(false),
	})
	if uerr != nil {
		return ExecuteResult{}, fmt.Errorf("record unknown_crash: %w", uerr)
	}
	b.audit(ctx, auditRecord{
		TaskID: res.Task.ID, Tool: ToolTaskExecute, Operation: c2protocol.OpTaskExecute,
		PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
		Provider: providerOf(res.Policy), ActionRowID: upd.ID, ActionID: upd.ActionID, SessionID: upd.SessionID,
		Target: upd.Target, CommandHash: upd.CommandHash, ApprovalID: ticket.ID, Status: upd.Status,
		ErrorCode: code, ErrorMessage: msg, Decision: "approved",
	})
	return ExecuteResult{Action: upd, Target: upd.Target, ProviderTaskID: upd.ProviderTaskID, ApprovalID: ticket.ID}, nil
}

func (b *Broker) executeOutcome(ctx context.Context, res Resolution, a platform.C2Action, output, evidenceID string, replay bool) ExecuteResult {
	if output == "" && a.OutputArtifactID != "" {
		output = b.loadActionOutput(ctx, a)
	}
	return ExecuteResult{
		Action: a, Target: a.Target, ProviderTaskID: a.ProviderTaskID,
		Output:     c2protocol.SanitizeOutput(output, c2protocol.MaxOutputBytes),
		ArtifactID: a.OutputArtifactID, EvidenceID: evidenceID, ApprovalID: a.ApprovalID, Replay: replay,
	}
}

// ---------------------------------------------------------------------------
// task_output

// Output polls c2.task_output for one existing action, updates the durable
// state machine, and (on a terminal result with output) saves the output
// artifact + TrustAgent evidence. It is a read-side operation: task auth is
// enforced, no approval ticket is needed, and nothing is re-sent to execute.
func (b *Broker) Output(ctx context.Context, raw json.RawMessage) (OutputResult, error) {
	res, err := b.Resolve(ctx, ToolTaskOutput, raw)
	if err != nil {
		return OutputResult{}, err
	}
	if res.Action == nil {
		return OutputResult{}, fmt.Errorf("c2_task_output: missing action context")
	}
	action := *res.Action

	// Terminal rows are answered from the stored artifact without another
	// adapter call. Optional: an operator may still poll for reconciliation.
	if action.Status == platform.C2ActionCompleted || action.Status == platform.C2ActionStopped || action.Status == platform.C2ActionFailed {
		out := b.loadActionOutput(ctx, action)
		b.auditPoll(ctx, res, action, action.Status, "none")
		return OutputResult{Action: action, Output: out, ArtifactID: action.OutputArtifactID}, nil
	}

	params := c2protocol.TaskOutputParams{
		PwntermTaskID: res.Task.ID, ActionID: action.ActionID, ProviderTaskID: action.ProviderTaskID,
		SessionID: action.SessionID, CommandHash: action.CommandHash,
	}
	env, callErr := b.callAdapter(ctx, res.Task, res.Policy, c2protocol.MethodTaskOutput, params)
	if callErr != nil {
		code, _, msg := classifyCallError(callErr)
		b.audit(ctx, auditRecord{
			TaskID: res.Task.ID, Tool: ToolTaskOutput, Operation: c2protocol.OpTaskOutput,
			PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
			Provider: providerOf(res.Policy), ActionRowID: action.ID, ActionID: action.ActionID, ProviderTaskID: action.ProviderTaskID,
			SessionID: action.SessionID, Target: action.Target, CommandHash: action.CommandHash, ApprovalID: action.ApprovalID,
			Status: action.Status, ErrorCode: code, ErrorMessage: msg, Decision: "none",
		})
		return OutputResult{Action: action, ProviderStatus: "poll_failed"},
			fmt.Errorf("c2_task_output poll failed (%s): %s — action remains %s; never resend execute, poll again or reconcile in the provider", code, msg, action.Status)
	}

	var data c2protocol.TaskOutputData
	if len(bytes.TrimSpace(env.Data)) > 0 {
		if jerr := json.Unmarshal(env.Data, &data); jerr != nil {
			return OutputResult{Action: action}, fmt.Errorf("c2_task_output: adapter returned malformed output data")
		}
	}
	providerStatus := strings.ToLower(strings.TrimSpace(data.Status))
	if providerStatus == "" {
		providerStatus = strings.ToLower(strings.TrimSpace(env.Status))
	}
	output := c2protocol.SanitizeOutput(data.Output, c2protocol.MaxOutputBytes)

	var targetStatus string
	switch providerStatus {
	case c2protocol.StatusCompleted:
		targetStatus = platform.C2ActionCompleted
	case c2protocol.StatusFailed:
		targetStatus = platform.C2ActionFailed
	case c2protocol.StatusStopped:
		targetStatus = platform.C2ActionStopped
	}

	if targetStatus == "" {
		// Still running / not yet known: keep the current durable status
		// (accepted, or unknown_crash if we are reconciling a crash).
		b.auditPoll(ctx, res, action, action.Status, "none")
		return OutputResult{Action: action, Output: output, ProviderStatus: providerStatus}, nil
	}

	completedAt := b.parseTime(data.CompletedAt, b.now())
	upd := platform.C2ActionUpdate{Status: &targetStatus, CompletedAt: &completedAt, Retryable: boolPtr(false)}
	if strings.TrimSpace(data.ProviderTaskID) != "" && action.ProviderTaskID == "" {
		upd.ProviderTaskID = strPtr(data.ProviderTaskID)
	}
	if targetStatus == platform.C2ActionFailed {
		ec := "provider_failed"
		msg := "provider reported the C2 task failed"
		if strings.TrimSpace(env.ErrorCode) != "" {
			ec = strings.TrimSpace(env.ErrorCode)
		}
		if strings.TrimSpace(env.Error) != "" {
			msg = redactAdapterText(env.Error)
		}
		upd.ErrorCode = &ec
		upd.Error = &msg
	}

	artID, evID, summary, serr := b.saveActionOutput(ctx, res, res.Action, output)
	if serr != nil {
		return OutputResult{Action: action}, serr
	}
	if artID != "" {
		upd.OutputArtifactID = &artID
		upd.OutputSummary = &summary
	}
	updated, uerr := b.store.UpdateC2Action(ctx, action.ID, upd)
	if uerr != nil {
		return OutputResult{}, fmt.Errorf("update c2 action from task_output: %w", uerr)
	}
	b.audit(ctx, auditRecord{
		TaskID: res.Task.ID, Tool: ToolTaskOutput, Operation: c2protocol.OpTaskOutput,
		PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
		Provider: providerOf(res.Policy), ActionRowID: updated.ID, ActionID: updated.ActionID, ProviderTaskID: updated.ProviderTaskID,
		SessionID: updated.SessionID, Target: updated.Target, CommandHash: updated.CommandHash, ApprovalID: updated.ApprovalID,
		Status: updated.Status, ErrorCode: updated.ErrorCode, ErrorMessage: updated.Error, Decision: "none",
		ArtifactID: artID, EvidenceID: evID,
	})
	return OutputResult{Action: updated, Output: output, ArtifactID: artID, EvidenceID: evID, StatusChanged: true, ProviderStatus: providerStatus}, nil
}

// ---------------------------------------------------------------------------
// task_stop

// Stop performs an approved c2_task_stop against an accepted (or
// crash-unknown) action. A transport failure after the stop frame is written
// records unknown_crash and is never retried.
func (b *Broker) Stop(ctx context.Context, raw json.RawMessage) (StopResult, error) {
	ticket, hasTicket := b.takeApproval(ToolTaskStop, raw)
	res, err := b.Resolve(ctx, ToolTaskStop, raw)
	if err != nil {
		return StopResult{}, err
	}
	if res.Action == nil {
		return StopResult{}, fmt.Errorf("c2_task_stop: missing action context")
	}
	if !hasTicket {
		b.auditDenial(ctx, res, "approval_required", nil)
		return StopResult{}, fmt.Errorf("%s requires live interactive operator approval for this exact call; there is no valid approval ticket (non-interactive and --yes runs cannot approve C2 execute/stop)", ToolTaskStop)
	}
	if err := ticket.matches(res); err != nil {
		b.auditDenial(ctx, res, "approval_mismatch", nil)
		return StopResult{}, fmt.Errorf("C2 stop approval ticket rejected: %w", err)
	}
	action := *res.Action
	switch action.Status {
	case platform.C2ActionAccepted, platform.C2ActionUnknownCrash:
	default:
		return StopResult{}, fmt.Errorf("c2_action_id %q is %s and cannot be stopped (only accepted or unknown_crash actions can be stopped)", action.ID, action.Status)
	}

	params := c2protocol.TaskStopParams{
		PwntermTaskID: res.Task.ID, ActionID: action.ActionID, ProviderTaskID: action.ProviderTaskID,
		SessionID: action.SessionID, Reason: c2protocol.SanitizeSingleLine(res.Reason, 200), TimeoutSec: res.TimeoutSec,
	}
	env, callErr := b.callAdapter(ctx, res.Task, res.Policy, c2protocol.MethodTaskStop, params)
	if callErr != nil {
		code, unknown, msg := classifyCallError(callErr)
		if unknown {
			upd, uerr := b.store.UpdateC2Action(ctx, action.ID, platform.C2ActionUpdate{
				Status: strPtr(platform.C2ActionUnknownCrash), ErrorCode: strPtr(code), Error: strPtr(msg), Retryable: boolPtr(false),
			})
			if uerr != nil {
				return StopResult{}, fmt.Errorf("record unknown_crash for stop: %w", uerr)
			}
			b.audit(ctx, auditRecord{
				TaskID: res.Task.ID, Tool: ToolTaskStop, Operation: c2protocol.OpTaskStop,
				PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
				Provider: providerOf(res.Policy), ActionRowID: upd.ID, ActionID: upd.ActionID, ProviderTaskID: upd.ProviderTaskID,
				SessionID: upd.SessionID, Target: upd.Target, CommandHash: upd.CommandHash, ApprovalID: ticket.ID,
				Status: upd.Status, ErrorCode: code, ErrorMessage: msg, Decision: "approved",
			})
			return StopResult{Action: upd, ApprovalID: ticket.ID}, nil
		}
		b.audit(ctx, auditRecord{
			TaskID: res.Task.ID, Tool: ToolTaskStop, Operation: c2protocol.OpTaskStop,
			PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
			Provider: providerOf(res.Policy), ActionRowID: action.ID, ActionID: action.ActionID, ProviderTaskID: action.ProviderTaskID,
			SessionID: action.SessionID, Target: action.Target, CommandHash: action.CommandHash, ApprovalID: ticket.ID,
			Status: action.Status, ErrorCode: code, ErrorMessage: msg, Decision: "approved",
		})
		return StopResult{Action: action, ApprovalID: ticket.ID}, fmt.Errorf("c2_task_stop failed (%s): %s — action remains %s; it was not retried", code, msg, action.Status)
	}

	status := strings.ToLower(strings.TrimSpace(env.Status))
	var data c2protocol.TaskStopData
	if len(bytes.TrimSpace(env.Data)) > 0 {
		_ = json.Unmarshal(env.Data, &data)
	}
	if strings.TrimSpace(data.Status) != "" {
		status = strings.ToLower(strings.TrimSpace(data.Status))
	}
	var target string
	switch status {
	case c2protocol.StatusStopped:
		target = platform.C2ActionStopped
	case c2protocol.StatusCompleted:
		target = platform.C2ActionCompleted
	case c2protocol.StatusFailed:
		target = platform.C2ActionFailed
	default:
		// Ambiguous stop outcome: never assume success, never retry.
		upd, uerr := b.store.UpdateC2Action(ctx, action.ID, platform.C2ActionUpdate{
			Status: strPtr(platform.C2ActionUnknownCrash), ErrorCode: strPtr("stop_unknown_outcome"),
			Error: strPtr("adapter returned unexpected stop status " + c2protocol.SanitizeSingleLine(status, 40)), Retryable: boolPtr(false),
		})
		if uerr != nil {
			return StopResult{}, fmt.Errorf("record unknown_crash for stop: %w", uerr)
		}
		b.audit(ctx, auditRecord{
			TaskID: res.Task.ID, Tool: ToolTaskStop, Operation: c2protocol.OpTaskStop,
			PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
			Provider: providerOf(res.Policy), ActionRowID: upd.ID, ActionID: upd.ActionID, ProviderTaskID: upd.ProviderTaskID,
			SessionID: upd.SessionID, Target: upd.Target, CommandHash: upd.CommandHash, ApprovalID: ticket.ID,
			Status: upd.Status, ErrorCode: upd.ErrorCode, ErrorMessage: upd.Error, Decision: "approved",
		})
		return StopResult{Action: upd, ApprovalID: ticket.ID}, nil
	}
	completed := b.parseTime(data.StoppedAt, b.now())
	upd := platform.C2ActionUpdate{Status: &target, CompletedAt: &completed, Retryable: boolPtr(false)}
	updated, uerr := b.store.UpdateC2Action(ctx, action.ID, upd)
	if uerr != nil {
		return StopResult{}, fmt.Errorf("update c2 action after stop: %w", uerr)
	}
	b.audit(ctx, auditRecord{
		TaskID: res.Task.ID, Tool: ToolTaskStop, Operation: c2protocol.OpTaskStop,
		PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
		Provider: providerOf(res.Policy), ActionRowID: updated.ID, ActionID: updated.ActionID, ProviderTaskID: updated.ProviderTaskID,
		SessionID: updated.SessionID, Target: updated.Target, CommandHash: updated.CommandHash, ApprovalID: ticket.ID,
		Status: updated.Status, Decision: "approved",
	})
	return StopResult{Action: updated, ApprovalID: ticket.ID, Stopped: target == platform.C2ActionStopped}, nil
}

// ---------------------------------------------------------------------------
// Denials

// RecordDenied persists an audit trail for a mutating C2 call the operator (or
// non-interactive policy) declined. For an execute it creates the
// c2_actions row in the "failed" state with errorCode approval_required /
// operator_denied, so the action_id is consumed and a replay cannot execute.
// The request is never sent to the adapter. For a stop only the audit trail is
// written (the existing action keeps its state).
func (b *Broker) RecordDenied(ctx context.Context, res Resolution, errorCode string) {
	if b == nil || b.store == nil {
		return
	}
	if res.Tool == ToolTaskExecute {
		var row *platform.C2Action
		if existing, err := b.store.GetC2ActionByActionID(ctx, res.Task.ID, res.ActionID); err == nil {
			row = &existing
		} else if errors.Is(err, platform.ErrNotFound) {
			now := b.now()
			created, cerr := b.store.CreateC2Action(ctx, platform.C2Action{
				TaskID: res.Task.ID, PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version,
				ActionID: res.ActionID, Provider: providerOf(res.Policy), Operation: c2protocol.OpTaskExecute,
				SessionID: res.SessionID, Target: res.Target, CommandHash: res.CommandHash,
				Status: platform.C2ActionFailed, ErrorCode: errorCode, Error: denialMessage(errorCode),
				ApprovalID: res.ApprovalID, CompletedAt: &now, Retryable: false,
			})
			if cerr == nil {
				row = &created
			} else if again, gerr := b.store.GetC2ActionByActionID(ctx, res.Task.ID, res.ActionID); gerr == nil {
				row = &again
			}
		}
		b.auditDenial(ctx, res, errorCode, row)
		return
	}
	b.auditDenial(ctx, res, errorCode, nil)
}

func denialMessage(code string) string {
	switch code {
	case "approval_required":
		return "C2 execute/stop requires live interactive operator approval; non-interactive / --yes runs cannot approve it; the request was never sent to the adapter"
	case "operator_denied":
		return "operator declined the C2 execute/stop approval; the request was never sent to the adapter"
	default:
		return "C2 execute/stop approval unavailable; the request was never sent to the adapter"
	}
}

// auditDenial writes Activity + RunEvent for a declined/missing approval.
func (b *Broker) auditDenial(ctx context.Context, res Resolution, errorCode string, row *platform.C2Action) {
	rec := auditRecord{
		TaskID: res.Task.ID, Tool: res.Tool, Operation: res.Operation,
		PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
		Provider: providerOf(res.Policy), ActionID: res.ActionID, SessionID: res.SessionID, Target: res.Target,
		CommandHash: res.CommandHash, ApprovalID: res.ApprovalID, Status: "denied", ErrorCode: errorCode,
		ErrorMessage: denialMessage(errorCode), Decision: "denied",
	}
	if row != nil {
		rec.ActionRowID = row.ID
		rec.ActionID = row.ActionID
		rec.Status = row.Status
		rec.ProviderTaskID = row.ProviderTaskID
	}
	if res.Action != nil {
		rec.ActionRowID = res.Action.ID
		rec.ActionID = res.Action.ActionID
		rec.ProviderTaskID = res.Action.ProviderTaskID
	}
	b.audit(ctx, rec)
}

func (b *Broker) auditPoll(ctx context.Context, res Resolution, action platform.C2Action, status, decision string) {
	b.audit(ctx, auditRecord{
		TaskID: res.Task.ID, Tool: res.Tool, Operation: res.Operation,
		PluginID: res.Policy.PluginID, PluginVersion: res.Policy.Version, ManifestSHA256: res.Policy.ManifestSHA256,
		Provider: providerOf(res.Policy), ActionRowID: action.ID, ActionID: action.ActionID,
		ProviderTaskID: action.ProviderTaskID, SessionID: action.SessionID, Target: action.Target,
		CommandHash: action.CommandHash, ApprovalID: action.ApprovalID, Status: status, Decision: decision,
	})
}

// ---------------------------------------------------------------------------
// Output artifacts / TrustAgent evidence

// saveActionOutput stores a bounded, sanitized C2 output as a CAS artifact plus
// a TrustAgent evidence candidate. It NEVER creates findings/assets/edges and
// NEVER writes a deterministic_rule verification. When the action already has
// an output artifact the existing IDs are reused (idempotent polling).
func (b *Broker) saveActionOutput(ctx context.Context, res Resolution, action *platform.C2Action, output string) (artifactID, evidenceID, summary string, err error) {
	output = c2protocol.SanitizeOutput(output, c2protocol.MaxOutputBytes)
	if strings.TrimSpace(output) == "" {
		return "", "", "", nil
	}
	if action != nil && action.OutputArtifactID != "" {
		return action.OutputArtifactID, "", "", nil
	}
	art, aerr := b.store.SaveArtifact(ctx, platform.Artifact{
		TaskID: res.Task.ID, ToolName: "plugin:" + res.Policy.PluginID, Kind: "c2_output",
		DistilledSummary: c2protocol.SanitizeSingleLine(output, 240),
	}, []byte(output))
	if aerr != nil {
		return "", "", "", fmt.Errorf("save C2 output artifact: %w", aerr)
	}
	head := c2protocol.SanitizeOutput(output, 8*1024)
	runID := ""
	if b.runID != nil {
		runID = b.runID(ctx)
	}
	target := res.Target
	if target == "" {
		target = res.SessionID
	}
	ev, eerr := b.store.AddEvidence(ctx, platform.Evidence{
		TaskID: res.Task.ID, RunID: runID, SessionID: b.sessionID, ArtifactID: art.ID,
		Kind: platform.EvidenceCommand, Category: platform.EvidenceCategorySurfaceProof,
		Title: fmt.Sprintf("C2 output: %s on %s", res.Policy.PluginID, target),
		Claim: fmt.Sprintf("Untrusted output returned by C2 adapter plugin %s@%s (command sha256 %s). Recorded as an agent-trust candidate only: not verified, not promoted to a finding or asset.",
			res.Policy.PluginID, res.Policy.Version, res.CommandHash),
		Content: head,
		Meta: &platform.EvidenceMeta{Command: &platform.EvidenceCommandMeta{
			Command: fmt.Sprintf("c2:%s %s sha256:%s", res.Policy.PluginID, kindLabel(res.CommandKind), res.CommandHash),
			Output:  head,
		}},
		SourceTool: "plugin:" + res.Policy.PluginID,
		Host:       target,
		Trust:      platform.TrustAgent,
		// Explicit: C2 output is never authoritative verification.
		RedactionState: "redacted", VerificationStatus: "unverified",
	})
	if eerr != nil {
		// The artifact is already saved; surface the evidence error so the
		// caller does not report a completed action without its evidence.
		return art.ID, "", "", fmt.Errorf("add C2 output evidence: %w", eerr)
	}
	summary = fmt.Sprintf("sha256=%s bytes=%d %s", art.SHA256, len(output), c2protocol.SanitizeSingleLine(output, 200))
	return art.ID, ev.ID, summary, nil
}

func (b *Broker) loadActionOutput(ctx context.Context, action platform.C2Action) string {
	if strings.TrimSpace(action.OutputArtifactID) == "" {
		return ""
	}
	text, _, err := b.store.ReadArtifactSlice(ctx, action.OutputArtifactID, 0, c2protocol.MaxOutputBytes)
	if err != nil {
		return ""
	}
	return c2protocol.SanitizeOutput(text, c2protocol.MaxOutputBytes)
}

// ---------------------------------------------------------------------------
// Small helpers

func inputKey(tool string, raw json.RawMessage) string {
	h := sha256.New()
	h.Write([]byte(tool))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))
}

func decodeArgs(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid C2 tool arguments: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("invalid C2 tool arguments: trailing data after the JSON object")
	}
	return nil
}

var refTokenRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)

func validateRefToken(name, value string) error {
	if !refTokenRE.MatchString(strings.TrimSpace(value)) {
		return fmt.Errorf("%s must be 1-128 characters of [A-Za-z0-9_.:-] and start with an alphanumeric character", name)
	}
	return nil
}

func (b *Broker) parseTime(raw string, fallback time.Time) time.Time {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t
		}
	}
	if fallback.IsZero() {
		return b.now()
	}
	return fallback
}

func displayKind(kind string) string {
	if strings.TrimSpace(kind) == "" {
		return "shell"
	}
	return kind
}

func kindLabel(kind string) string {
	if strings.TrimSpace(kind) == "" {
		return "command"
	}
	return kind
}

// ApprovalDetailMaxBytes is the hard upper bound of the execute approval card
// built by the broker. The CLI approval preview capacity is set above this
// value so the rendered card never silently cuts the detail. When the full
// executed identity does not fit, command/args are rendered as explicit
// "TRUNCATED PREVIEW"s with their exact byte lengths; the full values are
// always bound by the command hash shown in full on the same card.
const ApprovalDetailMaxBytes = 3600

func argsTotalBytes(args []string) int {
	total := 0
	for _, a := range args {
		total += len(a)
	}
	return total
}

// previewJSON trims a JSON-encoded value to at most budget bytes (on a valid
// UTF-8 boundary) and marks the cut with an ellipsis. Only used for the
// explicitly truncated fallback; full values are shown verbatim when they fit.
func previewJSON(s string, budget int) string {
	if budget < 16 {
		budget = 16
	}
	if len(s) <= budget {
		return s
	}
	cut := s[:budget-3]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut + "…"
}

// executeApprovalDetail renders the operator approval card for c2_task_execute.
// It must show the SAME fields the broker hashes and the adapter executes:
// command kind, full provider operation id, command text, ALL argv entries and
// the effective timeout. command/args are rendered as lossless JSON (newlines
// and control characters escaped) so the operator sees the exact bytes rather
// than a possibly-misleading raw preview. Oversized identities are never
// silently cut: they become explicit "TRUNCATED PREVIEW" lines with exact byte
// lengths, and the full values remain bound by the command hash.
func executeApprovalDetail(res Resolution) string {
	opID := res.OperationID
	if opID == "" {
		opID = "(none)"
	}
	args := res.Args
	if args == nil {
		args = []string{}
	}
	cmdJSON, _ := json.Marshal(res.Command)
	argsJSON, _ := json.Marshal(args)
	header := []string{
		"C2 task_execute — operator approval required",
		"plugin: " + res.Policy.PluginID + " v" + res.Policy.Version + " | provider: " + providerOf(res.Policy),
		"manifest sha256: " + res.Policy.ManifestSHA256,
		"action id: " + res.ActionID + " | session: " + res.SessionID + " | host: " + res.Target,
		"command kind: " + displayKind(res.CommandKind) + " | timeout sec: " + strconv.Itoa(res.TimeoutSec),
		"operation id: " + opID,
	}
	hashLine := "command hash (sha256): " + res.CommandHash
	noteLine := "hash covers commandKind+operationId+command+args+timeoutSec; verify it independently before approving. command/args are shown as lossless JSON."
	fullLines := append([]string{}, header...)
	fullLines = append(fullLines,
		fmt.Sprintf("command (%d bytes, JSON string): %s", len(res.Command), cmdJSON),
		fmt.Sprintf("args (%d, %d bytes, JSON array): %s", len(args), argsTotalBytes(args), argsJSON),
		hashLine, noteLine)
	full := strings.Join(fullLines, "\n")
	if len(full) <= ApprovalDetailMaxBytes {
		return full
	}

	// Oversized: explicit truncated previews. The full exact values remain
	// bound by the command hash; lengths and truncation are stated explicitly.
	cmdLabel := fmt.Sprintf("command (%d bytes, JSON string; TRUNCATED PREVIEW — exact bytes bound by command hash): ", len(res.Command))
	argLabel := fmt.Sprintf("args (%d, %d bytes, JSON array; TRUNCATED PREVIEW — exact args bound by command hash): ", len(args), argsTotalBytes(args))
	baseLen := len(strings.Join(header, "\n")) + 1 + len(cmdLabel) + 1 + len(argLabel) + 1 + len(hashLine) + 1 + len(noteLine)
	budget := ApprovalDetailMaxBytes - baseLen - 16
	if budget < 64 {
		budget = 64
	}
	cmdBudget := budget / 2
	if len(args) == 0 {
		cmdBudget = budget
	}
	argBudget := budget - cmdBudget
	lines := append([]string{}, header...)
	lines = append(lines, cmdLabel+previewJSON(string(cmdJSON), cmdBudget))
	if len(args) > 0 {
		lines = append(lines, argLabel+previewJSON(string(argsJSON), argBudget))
	} else {
		lines = append(lines, "args (0): []")
	}
	lines = append(lines, hashLine, noteLine)
	out := strings.Join(lines, "\n")
	if len(out) > ApprovalDetailMaxBytes {
		// Extremely defensive: drop preview text entirely, keep explicit
		// markers + lengths + hash.
		lines = append([]string{}, header...)
		lines = append(lines,
			fmt.Sprintf("command (%d bytes; TRUNCATED PREVIEW omitted for length — exact bytes bound by command hash)", len(res.Command)),
			fmt.Sprintf("args (%d, %d bytes; TRUNCATED PREVIEW omitted for length — exact args bound by command hash)", len(args), argsTotalBytes(args)),
			hashLine, noteLine)
		out = strings.Join(lines, "\n")
	}
	return out
}

func stopApprovalDetail(res Resolution) string {
	lines := []string{
		"C2 task_stop — operator approval required",
		"plugin: " + res.Policy.PluginID + " v" + res.Policy.Version,
		"provider: " + providerOf(res.Policy),
		"manifest sha256: " + res.Policy.ManifestSHA256,
	}
	if res.Action != nil {
		lines = append(lines,
			"c2_action_id: "+res.Action.ID,
			"action id: "+res.Action.ActionID,
			"provider task id: "+res.Action.ProviderTaskID,
			"action status: "+res.Action.Status,
		)
	}
	lines = append(lines,
		"session: "+res.SessionID,
		"host: "+res.Target,
		"command hash (sha256): "+res.CommandHash,
	)
	if strings.TrimSpace(res.Reason) != "" {
		lines = append(lines, "reason: "+c2protocol.SanitizeSingleLine(res.Reason, 160))
	}
	return strings.Join(lines, "\n")
}

// hashOnlyDetail is the audit-safe summary (never includes command text).
func hashOnlyDetail(res Resolution) string {
	return fmt.Sprintf("plugin=%s@%s op=%s session=%s target=%s command_hash=%s approval=%s",
		res.Policy.PluginID, res.Policy.Version, res.Operation, res.SessionID, res.Target, res.CommandHash, res.ApprovalID)
}

func strPtr(s string) *string { return &s }
func boolPtr(b bool) *bool    { return &b }
