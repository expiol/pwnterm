package tools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/sanitize"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolSessionSend       = "session_send"
	toolSessionRead       = "session_read"
	toolSessionResize     = "session_resize"
	toolSessionAttachInfo = "session_attach_info"
	toolListenerOpen      = "listener_open"
	toolListenerList      = "listener_list"
	toolListenerClose     = "listener_close"
)

const maxRemoteListenerListOutputBytes = 96 << 10

// NewSessionV2Tools builds the 2.0 interactive session and async listener tool
// surface. Every operation is strictly scoped to the active task ID supplied
// by activeTaskID; an empty/unbound task is rejected.
func NewSessionV2Tools(mgr *runtime.SessionManager, activeTaskID func() string) []types.Tool {
	return NewSessionV2ToolsWithFleet(mgr, activeTaskID, nil, "", "")
}

func NewSessionV2ToolsWithFleet(mgr *runtime.SessionManager, activeTaskID func() string, fleetExec fleet.FleetExecutor, pinnedNode, pinnedVia string) []types.Tool {
	return []types.Tool{
		&sessionOpenV2Tool{
			BaseTool: newPlatformBase(toolSessionOpen,
				"Open a persistent interactive session (pipe/pty/tmux) for the current task locally or on a fleet `node`.", sessionOpenV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec, pinnedNode: pinnedNode, pinnedVia: pinnedVia,
		},
		&sessionSendV2Tool{
			BaseTool: newPlatformBase(toolSessionSend,
				"Send input to a persistent session and, in a single call, wait and return the incremental output (wrapped in an <untrusted_target_data> fence) plus the new monotonic cursor.", sessionSendV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec,
		},
		&sessionReadV2Tool{
			BaseTool: newPlatformBase(toolSessionRead,
				"Read incremental output chunks after cursor from a persistent session, optionally waiting for new output.", sessionReadV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec,
		},
		&sessionResizeV2Tool{
			BaseTool: newPlatformBase(toolSessionResize,
				"Resize the terminal geometry of a PTY or tmux-backed session.", sessionResizeV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec,
		},
		&sessionListV2Tool{
			BaseTool: newReadOnlyPlatformBase(toolSessionList,
				"List persistent sessions owned by the current task.", map[string]any{"type": "object", "properties": map[string]any{}}),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionCloseV2Tool{
			BaseTool: newPlatformBase(toolSessionClose,
				"Terminate and close a persistent session owned by the current task.", sessionCloseSchema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec,
		},
		&sessionAttachInfoV2Tool{
			BaseTool: newReadOnlyPlatformBase(toolSessionAttachInfo,
				"Return read-only attach/takeover metadata (backend, tmux session name, PID, status) for one or all sessions of the current task.", sessionAttachInfoSchema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&listenerOpenV2Tool{
			BaseTool: newPlatformBase(toolListenerOpen,
				"Open an async callback TCP/HTTP listener owned by the current task locally (loopback) or on a remote OOB `node`.", listenerOpenSchema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec, pinnedNode: pinnedNode,
		},
		&listenerListV2Tool{
			BaseTool: newReadOnlyPlatformBase(toolListenerList,
				"List active async listeners owned by the current task (optionally on a remote `node`).", listenerListSchema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec, pinnedNode: pinnedNode,
		},
		&listenerCloseV2Tool{
			BaseTool: newPlatformBase(toolListenerClose,
				"Close an async listener and any sessions accepted through it.", listenerCloseSchema()),
			mgr: mgr, activeTaskID: activeTaskID, fleet: fleetExec,
		},
	}
}

func sessionV2TaskID(activeTaskID func() string) (string, error) {
	if activeTaskID == nil {
		return "", fmt.Errorf("persistent session tools require an active task context")
	}
	taskID := strings.TrimSpace(activeTaskID())
	if taskID == "" {
		return "", fmt.Errorf("persistent session tools require an active task context")
	}
	return taskID, nil
}

// localSessionProxyProfile returns the proxy profile bound to a local session
// owned by taskID ("" when not found or the default route).
func localSessionProxyProfile(mgr *runtime.SessionManager, taskID, sessionID string) string {
	if mgr == nil {
		return ""
	}
	for _, info := range mgr.List(taskID) {
		if info.ID == sessionID {
			return strings.TrimSpace(info.ProxyProfile)
		}
	}
	return ""
}

func sessionV2Manager(mgr *runtime.SessionManager) error {
	if mgr == nil {
		return fmt.Errorf("session manager is not configured")
	}
	return nil
}

func wrapSessionOutput(sessionID, text string) string {
	sum := sha256.Sum256([]byte(text))
	return sanitize.WrapUntrustedDataWithNonce("session:"+sessionID, hex.EncodeToString(sum[:]), text, sanitize.ProcessNonce())
}

func truncateOutputBytes(text string, maxBytes int) string {
	if maxBytes <= 0 || len(text) <= maxBytes {
		return text
	}
	cut := text[:maxBytes]
	for len(cut) > 0 && !utf8.ValidString(cut) {
		cut = cut[:len(cut)-1]
	}
	return cut
}

func wrapListenerEventText(source, text string) string {
	sum := sha256.Sum256([]byte(text))
	return sanitize.WrapUntrustedDataWithNonce(source, hex.EncodeToString(sum[:]), text, sanitize.ProcessNonce())
}

func formatRemoteListenerEvent(scopedID string, ev fleet.RemoteListenerEvent) string {
	source := "listener:" + scopedID
	var b strings.Builder
	fmt.Fprintf(&b, "    callback from %s at %s:\n", ev.RemoteAddr, ev.Timestamp.Format(time.RFC3339))
	fmt.Fprintf(&b, "      summary: %s\n", wrapListenerEventText(source, ev.Summary))
	if ev.Payload != "" {
		payload := truncateOutputBytes(ev.Payload, fleet.MaxRemoteListenerPayloadBytes)
		if len(payload) < len(ev.Payload) {
			payload += "\n...[listener payload truncated]"
		}
		fmt.Fprintf(&b, "      payload (%d bytes captured):\n%s\n", len(ev.Payload), wrapListenerEventText(source, payload))
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// Schemas

func sessionOpenV2Schema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"backend":       map[string]any{"type": "string", "enum": []string{"auto", "pipe", "pty", "tmux"}, "description": "session backend (default auto)"},
			"name":          map[string]any{"type": "string", "description": "human label for the session"},
			"purpose":       map[string]any{"type": "string", "description": "why this session exists"},
			"command":       map[string]any{"type": "string", "description": "interactive command to start (default /bin/sh)"},
			"cwd":           map[string]any{"type": "string", "description": "working directory"},
			"target_scope":  map[string]any{"type": "string", "enum": []string{"local", "remote_target"}, "description": "scope marker (default local)"},
			"rows":          map[string]any{"type": "integer", "description": "terminal rows (default 24)"},
			"cols":          map[string]any{"type": "integer", "description": "terminal columns (default 80)"},
			"node":          map[string]any{"type": "string", "description": "optional fleet node ID, @name, or role to open the session on"},
			"via":           map[string]any{"type": "string", "description": "optional relay/gateway node ID or @name for outbound traffic"},
			"proxy_profile": map[string]any{"type": "string", "description": "Optional operator-defined egress proxy profile id bound to this persistent session's child env (task allowlist applies; not with node/via)."},
		},
	}
}

func sessionSendV2Schema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id":   map[string]any{"type": "string"},
			"input":        map[string]any{"type": "string", "description": "text to send to stdin (may be empty to read queued output)"},
			"append_enter": map[string]any{"type": "boolean", "description": "append newline/Enter to input (default true)"},
			"wait_ms":      map[string]any{"type": "integer", "description": "milliseconds to wait for output (default 1200, max 30000)"},
			"read_limit":   map[string]any{"type": "integer", "description": "max output bytes returned (default 16384)"},
		},
		"required": []string{"session_id"},
	}
}

func sessionReadV2Schema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id": map[string]any{"type": "string"},
			"cursor":     map[string]any{"type": "integer", "description": "last seen chunk sequence (0 for from beginning)"},
			"wait_ms":    map[string]any{"type": "integer", "description": "milliseconds to wait for new output (default 0)"},
			"limit":      map[string]any{"type": "integer", "description": "max chunk records (default 64, max 256)"},
		},
		"required": []string{"session_id"},
	}
}

func sessionResizeV2Schema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id": map[string]any{"type": "string"},
			"rows":       map[string]any{"type": "integer"},
			"cols":       map[string]any{"type": "integer"},
		},
		"required": []string{"session_id", "rows", "cols"},
	}
}

func sessionAttachInfoSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"session_id": map[string]any{"type": "string", "description": "optional session id; omit to list attach info for all task sessions"},
		},
	}
}

func listenerOpenSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"protocol":  map[string]any{"type": "string", "enum": []string{"tcp", "http"}, "description": "listener protocol (default tcp; http supported on remote OOB nodes)"},
			"bind_addr": map[string]any{"type": "string", "description": "bind host/address (default 127.0.0.1 locally; 0.0.0.0 allowed on remote OOB nodes)"},
			"port":      map[string]any{"type": "integer", "description": "port (0 = ephemeral)"},
			"node":      map[string]any{"type": "string", "description": "optional remote OOB fleet node ID, @name, or role"},
		},
	}
}

func listenerListSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"node": map[string]any{"type": "string", "description": "optional remote OOB fleet node ID, @name, or role"},
		},
	}
}

func listenerCloseSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"listener_id": map[string]any{"type": "string"},
		},
		"required": []string{"listener_id"},
	}
}

// ---------------------------------------------------------------------------
// Implementations

type sessionOpenV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
	pinnedNode   string
	pinnedVia    string
}

func (t *sessionOpenV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Backend      string `json:"backend"`
		Name         string `json:"name"`
		Purpose      string `json:"purpose"`
		Command      string `json:"command"`
		Cwd          string `json:"cwd"`
		TargetScope  string `json:"target_scope"`
		Rows         int    `json:"rows"`
		Cols         int    `json:"cols"`
		Node         string `json:"node,omitempty"`
		Via          string `json:"via,omitempty"`
		ProxyProfile string `json:"proxy_profile,omitempty"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	targetNode, targetVia := effectiveNodeAndVia(in.Node, in.Via, t.pinnedNode, t.pinnedVia)
	ctx = WithProxyTaskScope(ctx, taskID)
	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, toolSessionOpen, in.ProxyProfile, taskID, targetNode != "" || targetVia != "")
	if proxyErr != nil {
		return nil, proxyErr
	}
	if !proxyRoute.IsDefault() && (targetNode != "" || targetVia != "") {
		return nil, fmt.Errorf("proxy_profile %q cannot be combined with node/via (node=%q via=%q); remote Fleet/drone proxy profiles are not supported in this slice", proxyRoute.ProfileID, targetNode, targetVia)
	}
	if targetNode != "" {
		if t.fleet == nil {
			return nil, fmt.Errorf("fleet node %q requested, but no fleet coordinator is active", targetNode)
		}
		res, rerr := t.fleet.OpenRemoteSession(ctx, targetNode, targetVia, fleet.RemoteSessionOpenRequest{
			TaskID:       taskID,
			Name:         in.Name,
			Purpose:      in.Purpose,
			Command:      in.Command,
			Backend:      in.Backend,
			Rows:         in.Rows,
			Cols:         in.Cols,
			ViaRuntimeID: targetVia,
		})
		if rerr != nil {
			return nil, rerr
		}
		rtID := firstNonEmptyString(res.RuntimeID, targetNode)
		scopedID := encodeRemoteScopedID(rtID, res.Session.ID)
		out := fmt.Sprintf("%sSession opened: id=%s session_id=%s node=%s name=%q backend=%s status=%s cursor=%d rows=%d cols=%d",
			formatFleetRouteTag(rtID, firstNonEmptyString(res.ViaRuntimeID, targetVia)),
			scopedID, scopedID, rtID, res.Session.Name, res.Session.Backend, res.Session.Status, res.LastSeq, res.Session.Rows, res.Session.Cols)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	cwd := strings.TrimSpace(in.Cwd)
	if cwd == "" && toolCtx != nil {
		cwd = strings.TrimSpace(toolCtx.Options.Cwd)
	}
	backend := runtime.BackendKind(strings.ToLower(strings.TrimSpace(in.Backend)))
	if backend == "" {
		backend = runtime.BackendAuto
	}
	openOpts := runtime.OpenOptions{
		TaskID:      taskID,
		Name:        in.Name,
		Command:     in.Command,
		Cwd:         cwd,
		Backend:     backend,
		Purpose:     in.Purpose,
		TargetScope: in.TargetScope,
		Rows:        in.Rows,
		Cols:        in.Cols,
	}
	if haveProxyRoute && !proxyRoute.IsDefault() {
		resolver := currentProxyRouteResolver()
		openOpts.ProxyProfile = proxyRoute.ProfileID
		openOpts.EnvFn = func(env []string) ([]string, error) {
			return resolver.ProxyRouteEnv(ctx, proxyRoute, env)
		}
	}
	info, err := t.mgr.OpenSession(ctx, openOpts)
	if err != nil {
		return nil, err
	}
	out := fmt.Sprintf("Session opened: id=%s session_id=%s name=%q backend=%s status=%s running=%v cursor=%d rows=%d cols=%d tmux_session=%q",
		info.ID, info.ID, info.Name, info.Backend, info.Status, info.Running, info.LastSeq, info.Rows, info.Cols, info.TmuxSession)
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type sessionSendV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
}

func (t *sessionSendV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		SessionID   string `json:"session_id"`
		Input       string `json:"input"`
		AppendEnter *bool  `json:"append_enter"`
		WaitMS      *int   `json:"wait_ms"`
		ReadLimit   *int   `json:"read_limit"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	// A persistent session's proxy profile is bound at open, but the task
	// allowlist (and global /proxy lock) can change while it is open. Re-check
	// before sending input so a revoked profile cannot keep executing commands
	// through the old session.
	if profile := localSessionProxyProfile(t.mgr, taskID, in.SessionID); profile != "" {
		if resolver := currentProxyRouteResolver(); resolver != nil {
			if _, rerr := resolver.ResolveProxyRoute(ctx, ProxyRouteRequest{
				ToolName:  toolSessionSend,
				Inherited: profile,
				TaskID:    taskID,
			}); rerr != nil {
				return nil, fmt.Errorf("session %s uses proxy profile %q which is no longer authorized: %w; close the session and reopen it after re-authorizing", in.SessionID, profile, rerr)
			}
		}
	}
	appendEnter := true
	if in.AppendEnter != nil {
		appendEnter = *in.AppendEnter
	}
	waitMS := 1200
	if in.WaitMS != nil {
		waitMS = *in.WaitMS
	}
	if waitMS < 0 {
		waitMS = 0
	}
	if waitMS > 30000 {
		waitMS = 30000
	}
	readLimit := 16384
	if in.ReadLimit != nil && *in.ReadLimit > 0 {
		readLimit = *in.ReadLimit
	}
	if readLimit > 1<<20 {
		readLimit = 1 << 20
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if rtID, remoteSesID, isRemote := decodeRemoteScopedID(in.SessionID); isRemote && t.fleet != nil {
		res, rerr := t.fleet.SendRemoteSession(ctx, rtID, fleet.RemoteSessionSendRequest{
			SessionID: remoteSesID,
			Input:     in.Input,
			AppendNL:  appendEnter,
			WaitMS:    waitMS,
		})
		if rerr != nil {
			return nil, rerr
		}
		scopedID := encodeRemoteScopedID(rtID, remoteSesID)
		text := truncateOutputBytes(res.Output, readLimit)
		fenced := wrapSessionOutput(scopedID, text)
		running := res.Session.Status == "running"
		out := fmt.Sprintf("%s[session_id=%s id=%s status=%s running=%v exit_code=%d cursor=%d next_seq=%d]\n%s",
			formatFleetRouteTag(rtID, res.ViaRuntimeID), scopedID, scopedID, res.Session.Status, running, res.Session.ExitCode, res.LastSeq, res.LastSeq, fenced)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	res, err := t.mgr.Send(ctx, taskID, in.SessionID, in.Input, appendEnter, time.Duration(waitMS)*time.Millisecond, 256)
	if err != nil {
		return nil, err
	}
	text := truncateOutputBytes(res.Text, readLimit)
	fenced := wrapSessionOutput(res.SessionID, text)
	out := fmt.Sprintf("[session_id=%s id=%s status=%s running=%v exit_code=%d cursor=%d next_seq=%d]\n%s",
		res.SessionID, res.SessionID, res.Status, res.Running, res.ExitCode, res.Cursor, res.NextSeq, fenced)
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type sessionReadV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
}

func (t *sessionReadV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
		Cursor    int64  `json:"cursor"`
		WaitMS    *int   `json:"wait_ms"`
		Limit     int    `json:"limit"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	waitMS := 0
	if in.WaitMS != nil {
		waitMS = *in.WaitMS
	}
	if waitMS < 0 {
		waitMS = 0
	}
	if waitMS > 30000 {
		waitMS = 30000
	}
	limit := in.Limit
	if limit <= 0 {
		limit = 64
	}
	if limit > 256 {
		limit = 256
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if rtID, remoteSesID, isRemote := decodeRemoteScopedID(in.SessionID); isRemote && t.fleet != nil {
		res, rerr := t.fleet.ReadRemoteSession(ctx, rtID, fleet.RemoteSessionReadRequest{
			SessionID: remoteSesID,
			AfterSeq:  in.Cursor,
			WaitMS:    waitMS,
		})
		if rerr != nil {
			return nil, rerr
		}
		scopedID := encodeRemoteScopedID(rtID, remoteSesID)
		fenced := wrapSessionOutput(scopedID, res.Output)
		running := res.Session.Status == "running"
		out := fmt.Sprintf("%s[session_id=%s id=%s status=%s running=%v exit_code=%d cursor=%d next_seq=%d]\n%s",
			formatFleetRouteTag(rtID, res.ViaRuntimeID), scopedID, scopedID, res.Session.Status, running, res.Session.ExitCode, res.LastSeq, res.LastSeq, fenced)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	res, err := t.mgr.Read(ctx, taskID, in.SessionID, in.Cursor, limit, time.Duration(waitMS)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	fenced := wrapSessionOutput(res.SessionID, res.Text)
	out := fmt.Sprintf("[session_id=%s id=%s status=%s running=%v exit_code=%d cursor=%d next_seq=%d]\n%s",
		res.SessionID, res.SessionID, res.Status, res.Running, res.ExitCode, res.Cursor, res.NextSeq, fenced)
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type sessionResizeV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
}

func (t *sessionResizeV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
		Rows      int    `json:"rows"`
		Cols      int    `json:"cols"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	if in.Rows <= 0 || in.Cols <= 0 {
		return nil, fmt.Errorf("rows and cols must be positive")
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if rtID, remoteSesID, isRemote := decodeRemoteScopedID(in.SessionID); isRemote && t.fleet != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if err := t.fleet.ResizeRemoteSession(ctx, rtID, fleet.RemoteSessionResizeRequest{SessionID: remoteSesID, Rows: in.Rows, Cols: in.Cols}); err != nil {
			return nil, err
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Session resized: session_id=%s id=%s rows=%d cols=%d", in.SessionID, in.SessionID, in.Rows, in.Cols),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	if err := t.mgr.Resize(taskID, in.SessionID, in.Rows, in.Cols); err != nil {
		return nil, err
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Session resized: session_id=%s id=%s rows=%d cols=%d", in.SessionID, in.SessionID, in.Rows, in.Cols),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

type sessionListV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
}

func (t *sessionListV2Tool) Call(_ context.Context, _ json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	list := t.mgr.List(taskID)
	if len(list) == 0 {
		return &types.ToolResult{Output: "No persistent sessions open for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d session(s):\n", len(list))
	for _, info := range list {
		fmt.Fprintf(&b, "- session_id=%s id=%s name=%q backend=%s status=%s running=%v rows=%d cols=%d cursor=%d tmux_session=%q\n",
			info.ID, info.ID, info.Name, info.Backend, info.Status, info.Running, info.Rows, info.Cols, info.LastSeq, info.TmuxSession)
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type sessionCloseV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
}

func (t *sessionCloseV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if rtID, remoteSesID, isRemote := decodeRemoteScopedID(in.SessionID); isRemote && t.fleet != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if _, err := t.fleet.CloseRemoteSession(ctx, rtID, remoteSesID); err != nil {
			return nil, err
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Session closed: session_id=%s id=%s", in.SessionID, in.SessionID),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	if err := t.mgr.Close(taskID, in.SessionID); err != nil {
		return nil, err
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Session closed: session_id=%s id=%s", in.SessionID, in.SessionID),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}

type sessionAttachInfoV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
}

func (t *sessionAttachInfoV2Tool) Call(_ context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal(args, &in)
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	wantID := strings.TrimSpace(in.SessionID)
	list := t.mgr.List(taskID)
	var matched []runtime.SessionInfo
	for _, info := range list {
		if wantID != "" && info.ID != wantID {
			continue
		}
		matched = append(matched, info)
	}
	if wantID != "" && len(matched) == 0 {
		return nil, fmt.Errorf("session %q not found in current task", wantID)
	}
	if len(matched) == 0 {
		return &types.ToolResult{Output: "No persistent sessions open for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	for _, info := range matched {
		attachHint := fmt.Sprintf("operator takeover via TUI for session %s", info.ID)
		if info.Backend == string(runtime.BackendTmux) && strings.TrimSpace(info.TmuxSession) != "" {
			attachHint = "tmux attach -t " + info.TmuxSession
		}
		fmt.Fprintf(&b, "- session_id=%s id=%s name=%q backend=%s status=%s running=%v takeover=%v tmux_session=%q pid=%d pgid=%d rows=%d cols=%d target_scope=%s command=%q attach_hint=%q\n",
			info.ID, info.ID, info.Name, info.Backend, info.Status, info.Running, info.Takeover,
			info.TmuxSession, info.PID, info.PGID, info.Rows, info.Cols, info.TargetScope, info.Command, attachHint)
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type listenerOpenV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
	pinnedNode   string
}

func (t *listenerOpenV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Protocol string `json:"protocol"`
		BindAddr string `json:"bind_addr"`
		Port     int    `json:"port"`
		Node     string `json:"node,omitempty"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	if in.Port < 0 || in.Port > 65535 {
		return nil, fmt.Errorf("invalid listener port %d", in.Port)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	targetNode, _ := effectiveNodeAndVia(in.Node, "", t.pinnedNode, "")
	if targetNode != "" {
		if t.fleet == nil {
			return nil, fmt.Errorf("fleet node %q requested, but no fleet coordinator is active", targetNode)
		}
		res, rerr := t.fleet.OpenRemoteListener(ctx, targetNode, fleet.RemoteListenerOpenRequest{
			TaskID:   taskID,
			Protocol: protocol,
			BindAddr: strings.TrimSpace(in.BindAddr),
			Port:     in.Port,
		})
		if rerr != nil {
			return nil, rerr
		}
		rtID := firstNonEmptyString(res.RuntimeID, targetNode)
		if res.Listener == nil {
			return nil, fmt.Errorf("remote node %s returned empty listener metadata", rtID)
		}
		scopedID := encodeRemoteScopedID(rtID, res.Listener.ID)
		out := fmt.Sprintf("%sListener opened: listener_id=%s id=%s node=%s protocol=%s bind_addr=%s port=%d status=%s",
			formatFleetRouteTag(rtID, ""), scopedID, scopedID, rtID, res.Listener.Protocol, res.Listener.BindAddr, res.Listener.Port, res.Listener.Status)
		return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	bindAddr := strings.TrimSpace(in.BindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	host := bindAddr
	if h, _, splitErr := net.SplitHostPort(bindAddr); splitErr == nil {
		host = h
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	ip := net.ParseIP(host)
	isLoopback := strings.EqualFold(host, "localhost") || (ip != nil && ip.IsLoopback())
	if !isLoopback {
		return nil, fmt.Errorf("listener bind address %q is not loopback; public binding requires explicit operator approval", bindAddr)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	info, err := t.mgr.OpenListener(ctx, runtime.OpenListenerOptions{
		TaskID:   taskID,
		Protocol: protocol,
		BindAddr: bindAddr,
		Port:     in.Port,
	})
	if err != nil {
		return nil, err
	}
	out := fmt.Sprintf("Listener opened: listener_id=%s id=%s protocol=%s bind_addr=%s port=%d status=%s",
		info.ID, info.ID, info.Protocol, info.BindAddr, info.Port, info.Status)
	return &types.ToolResult{Output: out, ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type listenerListV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
	pinnedNode   string
}

func (t *listenerListV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Node string `json:"node,omitempty"`
	}
	_ = json.Unmarshal(args, &in)
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	targetNode, _ := effectiveNodeAndVia(in.Node, "", t.pinnedNode, "")
	if targetNode != "" {
		if t.fleet == nil {
			return nil, fmt.Errorf("fleet node %q requested, but no fleet coordinator is active", targetNode)
		}
		if ctx == nil {
			ctx = context.Background()
		}
		res, rerr := t.fleet.ListRemoteListeners(ctx, targetNode, taskID)
		if rerr != nil {
			return nil, rerr
		}
		rtID := firstNonEmptyString(res.RuntimeID, targetNode)
		if len(res.Listeners) == 0 {
			return &types.ToolResult{Output: formatFleetRouteTag(rtID, "") + "No async listeners open on this node.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
		}
		var b strings.Builder
		b.WriteString(formatFleetRouteTag(rtID, ""))
		fmt.Fprintf(&b, "%d listener(s):\n", len(res.Listeners))
		outputLimited := false
		for _, l := range res.Listeners {
			scopedID := encodeRemoteScopedID(rtID, l.ID)
			line := fmt.Sprintf("- listener_id=%s id=%s node=%s protocol=%s bind_addr=%s port=%d status=%s events=%d\n",
				scopedID, scopedID, rtID, l.Protocol, l.BindAddr, l.Port, l.Status, len(l.Events))
			if b.Len()+len(line) > maxRemoteListenerListOutputBytes {
				outputLimited = true
				break
			}
			b.WriteString(line)
			for _, ev := range l.Events {
				block := formatRemoteListenerEvent(scopedID, ev)
				if b.Len()+len(block) > maxRemoteListenerListOutputBytes {
					outputLimited = true
					break
				}
				b.WriteString(block)
			}
			if outputLimited {
				break
			}
		}
		if outputLimited {
			b.WriteString("    ...[remaining listener callbacks omitted due to output limit]\n")
		}
		return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	list := t.mgr.ListListeners(taskID)
	if len(list) == 0 {
		return &types.ToolResult{Output: "No async listeners open for this task.", ToolUseID: toolUseIDFromContext(toolCtx)}, nil
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d listener(s):\n", len(list))
	for _, info := range list {
		fmt.Fprintf(&b, "- listener_id=%s id=%s protocol=%s bind_addr=%s port=%d status=%s session_id=%s events=%d\n",
			info.ID, info.ID, info.Protocol, info.BindAddr, info.Port, info.Status, info.SessionID, len(info.Events))
	}
	return &types.ToolResult{Output: strings.TrimRight(b.String(), "\n"), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

type listenerCloseV2Tool struct {
	*BaseTool
	mgr          *runtime.SessionManager
	activeTaskID func() string
	fleet        fleet.FleetExecutor
}

func (t *listenerCloseV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		ListenerID string `json:"listener_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.ListenerID) == "" {
		return nil, fmt.Errorf("listener_id is required")
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if rtID, remoteLisID, isRemote := decodeRemoteScopedID(in.ListenerID); isRemote && t.fleet != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		if err := t.fleet.CloseRemoteListener(ctx, rtID, taskID, remoteLisID); err != nil {
			return nil, err
		}
		return &types.ToolResult{
			Output:    fmt.Sprintf("Listener closed: listener_id=%s id=%s", in.ListenerID, in.ListenerID),
			ToolUseID: toolUseIDFromContext(toolCtx),
		}, nil
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	if err := t.mgr.CloseListener(taskID, in.ListenerID); err != nil {
		return nil, err
	}
	return &types.ToolResult{
		Output:    fmt.Sprintf("Listener closed: listener_id=%s id=%s", in.ListenerID, in.ListenerID),
		ToolUseID: toolUseIDFromContext(toolCtx),
	}, nil
}
