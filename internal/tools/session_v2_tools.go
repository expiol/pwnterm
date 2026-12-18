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

// NewSessionV2Tools builds the 2.0 interactive session and async listener tool
// surface. Every operation is strictly scoped to the active task ID supplied
// by activeTaskID; an empty/unbound task is rejected.
func NewSessionV2Tools(mgr *runtime.SessionManager, activeTaskID func() string) []types.Tool {
	return []types.Tool{
		&sessionOpenV2Tool{
			BaseTool: newPlatformBase(toolSessionOpen,
				"Open a persistent interactive session (pipe/pty/tmux) for the current task. Supports backend, target_scope, rows and cols for PTY/tmux.", sessionOpenV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionSendV2Tool{
			BaseTool: newPlatformBase(toolSessionSend,
				"Send input to a persistent session and, in a single call, wait and return the incremental output (wrapped in an <untrusted_target_data> fence) plus the new monotonic cursor.", sessionSendV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionReadV2Tool{
			BaseTool: newPlatformBase(toolSessionRead,
				"Read incremental output chunks after cursor from a persistent session, optionally waiting for new output.", sessionReadV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionResizeV2Tool{
			BaseTool: newPlatformBase(toolSessionResize,
				"Resize the terminal geometry of a PTY or tmux-backed session.", sessionResizeV2Schema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionListV2Tool{
			BaseTool: newReadOnlyPlatformBase(toolSessionList,
				"List persistent sessions owned by the current task.", map[string]any{"type": "object", "properties": map[string]any{}}),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionCloseV2Tool{
			BaseTool: newPlatformBase(toolSessionClose,
				"Terminate and close a persistent session owned by the current task.", sessionCloseSchema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&sessionAttachInfoV2Tool{
			BaseTool: newReadOnlyPlatformBase(toolSessionAttachInfo,
				"Return read-only attach/takeover metadata (backend, tmux session name, PID, status) for one or all sessions of the current task.", sessionAttachInfoSchema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&listenerOpenV2Tool{
			BaseTool: newPlatformBase(toolListenerOpen,
				"Open an async loopback TCP listener (for callbacks/reverse shells) owned by the current task.", listenerOpenSchema()),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&listenerListV2Tool{
			BaseTool: newReadOnlyPlatformBase(toolListenerList,
				"List active async listeners owned by the current task.", map[string]any{"type": "object", "properties": map[string]any{}}),
			mgr: mgr, activeTaskID: activeTaskID,
		},
		&listenerCloseV2Tool{
			BaseTool: newPlatformBase(toolListenerClose,
				"Close an async listener and any sessions accepted through it.", listenerCloseSchema()),
			mgr: mgr, activeTaskID: activeTaskID,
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

func sessionV2Manager(mgr *runtime.SessionManager) error {
	if mgr == nil {
		return fmt.Errorf("session manager is not configured")
	}
	return nil
}

func wrapSessionOutput(sessionID, text string) string {
	sum := sha256.Sum256([]byte(text))
	return sanitize.WrapUntrustedData("session:"+sessionID, hex.EncodeToString(sum[:]), text)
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

// ---------------------------------------------------------------------------
// Schemas

func sessionOpenV2Schema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"backend":      map[string]any{"type": "string", "enum": []string{"auto", "pipe", "pty", "tmux"}, "description": "session backend (default auto)"},
			"name":         map[string]any{"type": "string", "description": "human label for the session"},
			"purpose":      map[string]any{"type": "string", "description": "why this session exists"},
			"command":      map[string]any{"type": "string", "description": "interactive command to start (default /bin/sh)"},
			"cwd":          map[string]any{"type": "string", "description": "working directory"},
			"target_scope": map[string]any{"type": "string", "enum": []string{"local", "remote_target"}, "description": "scope marker (default local)"},
			"rows":         map[string]any{"type": "integer", "description": "terminal rows (default 24)"},
			"cols":         map[string]any{"type": "integer", "description": "terminal columns (default 80)"},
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
			"protocol":  map[string]any{"type": "string", "enum": []string{"tcp"}, "description": "listener protocol (default tcp)"},
			"bind_addr": map[string]any{"type": "string", "description": "bind host/address (default 127.0.0.1; loopback only)"},
			"port":      map[string]any{"type": "integer", "description": "port (0 = ephemeral)"},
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
}

func (t *sessionOpenV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Backend     string `json:"backend"`
		Name        string `json:"name"`
		Purpose     string `json:"purpose"`
		Command     string `json:"command"`
		Cwd         string `json:"cwd"`
		TargetScope string `json:"target_scope"`
		Rows        int    `json:"rows"`
		Cols        int    `json:"cols"`
	}
	_ = json.Unmarshal(args, &in)
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cwd := strings.TrimSpace(in.Cwd)
	if cwd == "" && toolCtx != nil {
		cwd = strings.TrimSpace(toolCtx.Options.Cwd)
	}
	backend := runtime.BackendKind(strings.ToLower(strings.TrimSpace(in.Backend)))
	if backend == "" {
		backend = runtime.BackendAuto
	}
	info, err := t.mgr.OpenSession(ctx, runtime.OpenOptions{
		TaskID:      taskID,
		Name:        in.Name,
		Command:     in.Command,
		Cwd:         cwd,
		Backend:     backend,
		Purpose:     in.Purpose,
		TargetScope: in.TargetScope,
		Rows:        in.Rows,
		Cols:        in.Cols,
	})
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
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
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
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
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
}

func (t *sessionResizeV2Tool) Call(_ context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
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
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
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
}

func (t *sessionCloseV2Tool) Call(_ context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.SessionID) == "" {
		return nil, fmt.Errorf("session_id is required")
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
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
}

func (t *listenerOpenV2Tool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		Protocol string `json:"protocol"`
		BindAddr string `json:"bind_addr"`
		Port     int    `json:"port"`
	}
	_ = json.Unmarshal(args, &in)
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
		return nil, err
	}
	protocol := strings.ToLower(strings.TrimSpace(in.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	bindAddr := strings.TrimSpace(in.BindAddr)
	if bindAddr == "" {
		bindAddr = "127.0.0.1"
	}
	if in.Port < 0 || in.Port > 65535 {
		return nil, fmt.Errorf("invalid listener port %d", in.Port)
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
}

func (t *listenerListV2Tool) Call(_ context.Context, _ json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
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
}

func (t *listenerCloseV2Tool) Call(_ context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	var in struct {
		ListenerID string `json:"listener_id"`
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return nil, fmt.Errorf("invalid input: %w", err)
	}
	if strings.TrimSpace(in.ListenerID) == "" {
		return nil, fmt.Errorf("listener_id is required")
	}
	if err := sessionV2Manager(t.mgr); err != nil {
		return nil, err
	}
	taskID, err := sessionV2TaskID(t.activeTaskID)
	if err != nil {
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
