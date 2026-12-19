// Package c2protocol defines the narrow pwnterm-c2/1 wire contract used between
// the PwnTerm C2 broker and a first-party C2 adapter process.
//
// The protocol is deliberately tiny and intentionally NOT a generic RPC
// passthrough:
//
//   - Transport: NDJSON JSON-RPC 2.0 over a child process's stdin/stdout.
//     One JSON object per line; a frame (including its trailing newline) is
//     capped at MaxFrameBytes (1 MiB). Diagnostics go to stderr only.
//   - Methods: exactly the seven c2.* methods below. Adapters can only
//     advertise a subset of the fixed six operations in manifest.c2.operations.
//   - Framing: every result is a JSON-RPC "result" object whose payload is the
//     uniform Envelope {taskId, actionId, status, acceptedAt, data, errorCode,
//     error, retryable}. Request-level failures use a JSON-RPC "error".
//   - Semantics: the broker performs the handshake on every adapter process
//     it spawns, then issues exactly one operation. There is NO automatic
//     retry anywhere in this stack; a transport failure after the request
//     frame was written is recorded as c2_actions.status="unknown_crash".
//   - Secrets: the protocol never carries C2 credentials. Adapters receive
//     declared env: secrets through the broker's clean environment and keep
//     them out of frames, logs and error messages.
package c2protocol

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// ProtocolName is the only accepted protocol version string.
	ProtocolName = "pwnterm-c2/1"
	// MaxFrameBytes is the hard per-frame limit (including the newline).
	MaxFrameBytes = 1 << 20
	// DefaultRPCTimeout is the broker's per-adapter-call budget (handshake +
	// one operation). Long-running C2 work is polled via c2.task_output.
	DefaultRPCTimeout = 30 * time.Second
	// MaxCommandBytes caps the command text accepted by task_execute.
	MaxCommandBytes = 16 * 1024
	// MaxCommandArgs caps the number of argv entries accepted by task_execute.
	MaxCommandArgs = 64
	// MaxCommandArgBytes caps one argv entry.
	MaxCommandArgBytes = 4 * 1024
	// MaxOutputBytes caps an adapter's output payload (still bounded by the
	// frame limit; the broker keeps evidence/artifacts bounded too).
	MaxOutputBytes = 512 * 1024
	// DefaultTimeoutSec / MaxTimeoutSec bound the adapter-side execution
	// timeout hint carried by task_execute / task_stop.
	DefaultTimeoutSec = 60
	MaxTimeoutSec     = 300
	// MaxOperationIDBytes caps an optional provider operation identifier.
	MaxOperationIDBytes = 256
	// MaxSessionIDBytes caps a provider session/agent identifier.
	MaxSessionIDBytes = 256
	// ApprovalTTL is how long a one-shot operator approval stays valid between
	// the permission precheck and the tool call consuming it.
	ApprovalTTL = 2 * time.Minute
)

// Fixed pwnterm-c2/1 method names (the "c2." wire prefix + operation).
const (
	MethodHandshake      = "c2.handshake"
	MethodListSessions   = "c2.list_sessions"
	MethodListListeners  = "c2.list_listeners"
	MethodListOperations = "c2.list_operations"
	MethodTaskExecute    = "c2.task_execute"
	MethodTaskOutput     = "c2.task_output"
	MethodTaskStop       = "c2.task_stop"
)

// Fixed operation names (mirrors plugin.C2AllowedOperations and the subset a
// manifest may declare in c2.operations).
const (
	OpListSessions   = "list_sessions"
	OpListListeners  = "list_listeners"
	OpListOperations = "list_operations"
	OpTaskExecute    = "task_execute"
	OpTaskOutput     = "task_output"
	OpTaskStop       = "task_stop"
)

// Operations returns the fixed six-operation set in stable order.
func Operations() []string {
	return []string{OpListSessions, OpListListeners, OpListOperations, OpTaskExecute, OpTaskOutput, OpTaskStop}
}

// Methods returns the fixed seven-method set in stable order.
func Methods() []string {
	return []string{MethodHandshake, MethodListSessions, MethodListListeners, MethodListOperations, MethodTaskExecute, MethodTaskOutput, MethodTaskStop}
}

// OperationForMethod maps a c2.* method to its operation name.
func OperationForMethod(method string) (string, bool) {
	op := strings.TrimPrefix(strings.TrimSpace(method), "c2.")
	switch op {
	case OpListSessions, OpListListeners, OpListOperations, OpTaskExecute, OpTaskOutput, OpTaskStop:
		return op, true
	}
	return "", false
}

// MethodForOperation maps an operation name to its c2.* method.
func MethodForOperation(op string) (string, bool) {
	switch strings.TrimSpace(op) {
	case OpListSessions:
		return MethodListSessions, true
	case OpListListeners:
		return MethodListListeners, true
	case OpListOperations:
		return MethodListOperations, true
	case OpTaskExecute:
		return MethodTaskExecute, true
	case OpTaskOutput:
		return MethodTaskOutput, true
	case OpTaskStop:
		return MethodTaskStop, true
	}
	return "", false
}

// IsKnownMethod reports whether method is one of the fixed seven methods.
func IsKnownMethod(method string) bool {
	for _, m := range Methods() {
		if m == method {
			return true
		}
	}
	return false
}

// JSON-RPC 2.0 error codes plus pwnterm-c2/1 specific ones in the
// implementation-defined server error range (-32000..-32099).
const (
	CodeParseError          = -32700
	CodeInvalidRequest      = -32600
	CodeMethodNotFound      = -32601
	CodeInvalidParams       = -32602
	CodeInternalError       = -32603
	CodeHandshakeRequired   = -32001
	CodeProtocolMismatch    = -32002
	CodeOperationNotAllowed = -32003
	CodeAdapterError        = -32010
	CodeUpstreamError       = -32011
	CodeTimeout             = -32012
)

// ErrorData is the optional structured data on a JSON-RPC error. ErrorCode is
// a stable machine-readable token (for example "unauthorized", "not_found",
// "unsupported_command_kind", "adapter_eof"); Retryable is always false.
type ErrorData struct {
	ErrorCode string `json:"errorCode,omitempty"`
	Retryable bool   `json:"retryable"`
}

// RPCError is the JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int        `json:"code"`
	Message string     `json:"message"`
	Data    *ErrorData `json:"data,omitempty"`
}

func (e *RPCError) Error() string {
	if e == nil {
		return ""
	}
	if e.Data != nil && e.Data.ErrorCode != "" {
		return fmt.Sprintf("c2 rpc error %d (%s): %s", e.Code, e.Data.ErrorCode, e.Message)
	}
	return fmt.Sprintf("c2 rpc error %d: %s", e.Code, e.Message)
}

// NewRPCError builds an RPCError carrying a stable errorCode.
func NewRPCError(code int, errorCode, message string) *RPCError {
	return &RPCError{Code: code, Message: message, Data: &ErrorData{ErrorCode: errorCode, Retryable: false}}
}

// Request is one JSON-RPC 2.0 request frame.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is one JSON-RPC 2.0 response frame (exactly one of Result/Error).
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// Envelope status values. "ok" is used by handshake and list methods;
// "accepted" / "running" / "completed" / "failed" / "stopped" / "unknown"
// describe provider task state.
const (
	StatusOK        = "ok"
	StatusAccepted  = "accepted"
	StatusRunning   = "running"
	StatusCompleted = "completed"
	StatusFailed    = "failed"
	StatusStopped   = "stopped"
	StatusUnknown   = "unknown"
)

// Envelope is the uniform result payload for every pwnterm-c2/1 method. The
// broker injects taskId and actionId into every request; the adapter echoes
// them so a response can be correlated with the c2_actions row. Retryable is
// always false: the broker never automatically re-sends execute/stop.
type Envelope struct {
	TaskID     string          `json:"taskId,omitempty"`
	ActionID   string          `json:"actionId,omitempty"`
	Status     string          `json:"status"`
	AcceptedAt string          `json:"acceptedAt,omitempty"`
	Data       json.RawMessage `json:"data,omitempty"`
	ErrorCode  string          `json:"errorCode,omitempty"`
	Error      string          `json:"error,omitempty"`
	Retryable  bool            `json:"retryable"`
}

// HandshakeParams is sent as c2.handshake params on every adapter process.
type HandshakeParams struct {
	Protocol       string `json:"protocol"`
	PwnTermVersion string `json:"pwntermVersion,omitempty"`
	PwntermTaskID  string `json:"pwntermTaskId,omitempty"`
}

// HandshakeData is the handshake result.data payload.
type HandshakeData struct {
	Protocol       string   `json:"protocol"`
	Provider       string   `json:"provider"`
	Adapter        string   `json:"adapter"`
	AdapterVersion string   `json:"adapterVersion,omitempty"`
	Operations     []string `json:"operations"`
	PwnTermVersion string   `json:"pwntermVersion,omitempty"`
	HandshakeAt    string   `json:"handshakeAt"`
}

// ListParams is shared by the three read-only list methods.
type ListParams struct {
	PwntermTaskID string `json:"pwntermTaskId"`
	ActionID      string `json:"actionId,omitempty"`
	Limit         int    `json:"limit,omitempty"`
}

// TaskExecuteParams is the structured task_execute request. The broker fills
// pwntermTaskId/actionId/commandHash; the command text itself is never
// persisted by the broker in c2_actions (only its canonical SHA-256).
type TaskExecuteParams struct {
	PwntermTaskID string   `json:"pwntermTaskId"`
	ActionID      string   `json:"actionId"`
	SessionID     string   `json:"sessionId"`
	OperationID   string   `json:"operationId,omitempty"`
	CommandKind   string   `json:"commandKind"`
	Command       string   `json:"command"`
	Args          []string `json:"args,omitempty"`
	TimeoutSec    int      `json:"timeoutSec,omitempty"`
	CommandHash   string   `json:"commandHash"`
}

// TaskOutputParams polls one accepted task. CommandHash lets stateless mock
// adapters reconcile a task whose providerTaskId was lost in a crash.
type TaskOutputParams struct {
	PwntermTaskID  string `json:"pwntermTaskId"`
	ActionID       string `json:"actionId"`
	ProviderTaskID string `json:"providerTaskId,omitempty"`
	SessionID      string `json:"sessionId,omitempty"`
	CommandHash    string `json:"commandHash,omitempty"`
}

// TaskStopParams stops an accepted task/session.
type TaskStopParams struct {
	PwntermTaskID  string `json:"pwntermTaskId"`
	ActionID       string `json:"actionId"`
	ProviderTaskID string `json:"providerTaskId,omitempty"`
	SessionID      string `json:"sessionId,omitempty"`
	Reason         string `json:"reason,omitempty"`
	TimeoutSec     int    `json:"timeoutSec,omitempty"`
}

// Session is the normalized read-only session view returned by list_sessions.
// Adapter-supplied strings are untrusted: the broker sanitizes them (control
// characters stripped, length capped) and wraps rendered output in the
// canonical <untrusted_target_data> fence.
type Session struct {
	ID       string `json:"id"`
	Target   string `json:"target,omitempty"`
	Session  string `json:"session,omitempty"`
	Status   string `json:"status,omitempty"`
	LastSeen string `json:"lastSeen,omitempty"`
	Provider string `json:"provider,omitempty"`
	Platform string `json:"platform,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Username string `json:"username,omitempty"`
	Group    string `json:"group,omitempty"`
}

// Listener is the normalized listener/contact view returned by list_listeners.
type Listener struct {
	ID       string `json:"id"`
	Target   string `json:"target,omitempty"`
	Address  string `json:"address,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Status   string `json:"status,omitempty"`
	LastSeen string `json:"lastSeen,omitempty"`
}

// Operation is the normalized provider operation view returned by
// list_operations.
type Operation struct {
	ID          string `json:"id"`
	Name        string `json:"name,omitempty"`
	Status      string `json:"status,omitempty"`
	Target      string `json:"target,omitempty"`
	SessionID   string `json:"sessionId,omitempty"`
	StartedAt   string `json:"startedAt,omitempty"`
	CompletedAt string `json:"completedAt,omitempty"`
}

// ListSessionsData is the result.data payload of c2.list_sessions.
type ListSessionsData struct {
	Sessions []Session `json:"sessions"`
}

// ListListenersData is the result.data payload of c2.list_listeners.
type ListListenersData struct {
	Listeners []Listener `json:"listeners"`
}

// ListOperationsData is the result.data payload of c2.list_operations.
type ListOperationsData struct {
	Operations []Operation `json:"operations"`
}

// TaskExecuteData is the result.data payload of c2.task_execute. It mirrors
// the agy-review contract: {providerTaskId, status, acceptedAt, output,
// retryable:false}.
type TaskExecuteData struct {
	ProviderTaskID string `json:"providerTaskId"`
	Status         string `json:"status"`
	AcceptedAt     string `json:"acceptedAt,omitempty"`
	Output         string `json:"output,omitempty"`
	Retryable      bool   `json:"retryable"`
	CommandHash    string `json:"commandHash,omitempty"`
	SessionID      string `json:"sessionId,omitempty"`
	Target         string `json:"target,omitempty"`
}

// TaskOutputData is the result.data payload of c2.task_output.
type TaskOutputData struct {
	ProviderTaskID string `json:"providerTaskId,omitempty"`
	Status         string `json:"status"`
	Output         string `json:"output,omitempty"`
	CompletedAt    string `json:"completedAt,omitempty"`
	ExitCode       *int   `json:"exitCode,omitempty"`
	Retryable      bool   `json:"retryable"`
}

// TaskStopData is the result.data payload of c2.task_stop.
type TaskStopData struct {
	ProviderTaskID string `json:"providerTaskId,omitempty"`
	Status         string `json:"status"`
	StoppedAt      string `json:"stoppedAt,omitempty"`
}

// ---------------------------------------------------------------------------
// NDJSON framing

// ErrFrameTooLarge is returned when a single line exceeds MaxFrameBytes.
var ErrFrameTooLarge = errors.New("pwnterm-c2/1: frame exceeds 1 MiB limit")

// FrameReader reads newline-delimited JSON frames with a hard size cap.
type FrameReader struct {
	br *bufio.Reader
}

// NewFrameReader wraps r for NDJSON frame reads.
func NewFrameReader(r io.Reader) *FrameReader {
	return &FrameReader{br: bufio.NewReaderSize(r, 64*1024)}
}

// ReadFrame returns the next non-empty frame without its trailing newline.
// It returns io.EOF when the stream ends cleanly.
func (f *FrameReader) ReadFrame() ([]byte, error) {
	for {
		var buf []byte
		for {
			chunk, err := f.br.ReadSlice('\n')
			if len(buf)+len(chunk) > MaxFrameBytes+1 {
				return nil, ErrFrameTooLarge
			}
			buf = append(buf, chunk...)
			if err == nil {
				break
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(err, io.EOF) {
				if len(bytes.TrimSpace(buf)) == 0 {
					return nil, io.EOF
				}
				// Tolerate a final frame without a trailing newline.
				break
			}
			return nil, err
		}
		line := bytes.TrimSpace(buf)
		if len(line) == 0 {
			continue // ignore blank keepalive lines
		}
		if len(line) > MaxFrameBytes {
			return nil, ErrFrameTooLarge
		}
		return append([]byte(nil), line...), nil
	}
}

// WriteFrame marshals v as one compact JSON line and writes it in a single
// Write call. Frames larger than MaxFrameBytes are rejected.
func WriteFrame(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("marshal pwnterm-c2/1 frame: %w", err)
	}
	if len(data)+1 > MaxFrameBytes {
		return ErrFrameTooLarge
	}
	data = append(data, '\n')
	if _, err := w.Write(data); err != nil {
		return err
	}
	return nil
}

// ReadFrame is the package-level helper mirroring FrameReader.ReadFrame.
func ReadFrame(r io.Reader) ([]byte, error) { return NewFrameReader(r).ReadFrame() }

// ---------------------------------------------------------------------------
// Canonical command hashing

// NormalizeCommand canonicalizes the command identity used for hashing and
// approval display: kind is lower-cased/trimmed, the command text has leading
// and trailing whitespace removed with CRLF normalized to LF, and argv entries
// are trimmed. Internal command whitespace is preserved (it can be semantic).
func NormalizeCommand(commandKind, command string, args []string) (kind, cmd string, normArgs []string) {
	kind = strings.ToLower(strings.TrimSpace(commandKind))
	cmd = strings.TrimSpace(strings.ReplaceAll(command, "\r\n", "\n"))
	normArgs = make([]string, 0, len(args))
	for _, a := range args {
		normArgs = append(normArgs, strings.TrimSpace(a))
	}
	return kind, cmd, normArgs
}

// executeIdentity is the canonical, hashed identity of one task_execute. It
// covers EVERY field that changes what the adapter is asked to execute:
// command kind, provider operation id (an operation/ability selector for
// adapters that use it), the command text, argv and the effective execution
// timeout. The session/target, plugin id+version+manifest hash and action id
// are bound separately by the approval ticket, the c2_actions row and the
// replay checks.
//
// The approval card MUST render this same identity: operation id, command and
// every arg (bounded with an explicit truncation marker when oversized). A
// hash that omitted an executed field would let an operator approve one thing
// while a different thing executes.
type executeIdentity struct {
	CommandKind string   `json:"commandKind"`
	OperationID string   `json:"operationId"`
	Command     string   `json:"command"`
	Args        []string `json:"args"`
	TimeoutSec  int      `json:"timeoutSec"`
}

// CanonicalCommandHash is the SHA-256 over the canonical JSON form of the full
// executed command identity (kind + operationId + command + args + effective
// timeoutSec). Both the broker/approval card and the adapter-side validation
// use this value; the raw command text is never stored in c2_actions.
//
// Normalization: kind lower-cased/trimmed, operationId trimmed, command text
// trimmed with CRLF→LF (internal whitespace preserved), args trimmed, args []
// (never null). The timeout passed here must be the effective timeout that is
// actually sent to the adapter (see ClampTimeout).
func CanonicalCommandHash(commandKind, operationID, command string, args []string, timeoutSec int) string {
	kind, cmd, normArgs := NormalizeCommand(commandKind, command, args)
	payload, _ := json.Marshal(executeIdentity{
		CommandKind: kind,
		OperationID: strings.TrimSpace(operationID),
		Command:     cmd,
		Args:        normArgs,
		TimeoutSec:  timeoutSec,
	})
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------------------
// Validation helpers

// ValidateCommandKind rejects control characters / separators in an adapter-
// specific command kind. An empty kind is allowed (adapters pick their native
// default) and is normalized to "shell" by DefaultCommandKind for hashing.
func ValidateCommandKind(kind string) error {
	k := strings.TrimSpace(kind)
	if k == "" {
		return nil
	}
	if len(k) > 32 {
		return fmt.Errorf("command_kind is too long (max 32 bytes)")
	}
	for _, r := range k {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-' {
			return fmt.Errorf("command_kind contains unsupported character %q", r)
		}
	}
	return nil
}

// DefaultCommandKind returns "shell" for an empty kind. Adapters that are
// natively ability-based (c2-caldera) treat "shell" as "use my native default"
// only when the caller did not specify a kind; the broker keeps "" distinct
// before hashing, so both sides agree on the canonical value.
//
// It only exists for display; hashing uses NormalizeCommand directly.
func DefaultCommandKind(kind string) string {
	if strings.TrimSpace(kind) == "" {
		return "shell"
	}
	return strings.ToLower(strings.TrimSpace(kind))
}

// ValidateExecute checks the task_execute parameters that are not adapter
// specific (sizes/limits only; the adapter decides which command kinds exist).
func ValidateExecute(p *TaskExecuteParams) error {
	if strings.TrimSpace(p.PwntermTaskID) == "" {
		return fmt.Errorf("pwntermTaskId is required")
	}
	if strings.TrimSpace(p.ActionID) == "" {
		return fmt.Errorf("actionId is required")
	}
	if strings.TrimSpace(p.SessionID) == "" {
		return fmt.Errorf("sessionId is required")
	}
	if len(p.SessionID) > MaxSessionIDBytes {
		return fmt.Errorf("sessionId is too long (max %d bytes)", MaxSessionIDBytes)
	}
	if len(p.OperationID) > MaxOperationIDBytes {
		return fmt.Errorf("operationId is too long (max %d bytes)", MaxOperationIDBytes)
	}
	if err := ValidateCommandKind(p.CommandKind); err != nil {
		return err
	}
	if strings.TrimSpace(p.Command) == "" {
		return fmt.Errorf("command is required")
	}
	if len(p.Command) > MaxCommandBytes {
		return fmt.Errorf("command is too long (max %d bytes)", MaxCommandBytes)
	}
	if len(p.Args) > MaxCommandArgs {
		return fmt.Errorf("too many args (max %d)", MaxCommandArgs)
	}
	for i, a := range p.Args {
		if len(a) > MaxCommandArgBytes {
			return fmt.Errorf("args[%d] is too long (max %d bytes)", i, MaxCommandArgBytes)
		}
	}
	if p.TimeoutSec < 0 || p.TimeoutSec > MaxTimeoutSec {
		return fmt.Errorf("timeoutSec must be between 0 and %d", MaxTimeoutSec)
	}
	// The adapter must receive the same canonical identity the broker stored.
	// The hash covers commandKind + operationId + command + args + timeoutSec,
	// so an approval for one operation/argv/timeout can never be replayed with
	// a modified executed field.
	if p.CommandHash != "" && p.CommandHash != CanonicalCommandHash(p.CommandKind, p.OperationID, p.Command, p.Args, p.TimeoutSec) {
		return fmt.Errorf("commandHash does not match the canonical execute identity (commandKind+operationId+command+args+timeoutSec)")
	}
	return nil
}

// ClampTimeout returns the effective timeout hint (0 → default, capped).
func ClampTimeout(sec int) int {
	if sec <= 0 {
		return DefaultTimeoutSec
	}
	if sec > MaxTimeoutSec {
		return MaxTimeoutSec
	}
	return sec
}

// ---------------------------------------------------------------------------
// Sanitization (adapter output is untrusted)

// SanitizeSingleLine strips terminal controls and control characters, collapses
// whitespace to single spaces, then truncates to max runes.
func SanitizeSingleLine(s string, max int) string {
	s = StripControlsKeepNewlines(s)
	s = strings.Join(strings.Fields(s), " ")
	if max <= 0 {
		max = 200
	}
	return truncateRunes(s, max)
}

// SanitizeOutput strips terminal control sequences and disallowed control
// characters while preserving newlines and tabs, then caps the byte length.
func SanitizeOutput(s string, max int) string {
	s = StripControlsKeepNewlines(s)
	if max <= 0 {
		max = MaxOutputBytes
	}
	if len(s) > max {
		s = s[:max]
		// Do not cut a UTF-8 rune in half.
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "\n…[truncated]"
	}
	return s
}

// StripControlsKeepNewlines removes ANSI/terminal escape sequences and
// dangerous control characters but keeps '\n' and '\t'. It is applied to all
// adapter-supplied fields and output before they reach the model or evidence.
func StripControlsKeepNewlines(s string) string {
	if s == "" {
		return s
	}
	// Drop ESC-led sequences first (CSI/OSC/etc.), then bidi/control chars.
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			i++ // drop invalid UTF-8 byte
			continue
		}
		if r == 0x1b { // ESC: skip the whole escape sequence conservatively
			i += size
			if i < len(s) && s[i] == '[' {
				i++
				for i < len(s) && !(s[i] >= 0x40 && s[i] <= 0x7e) {
					i++
				}
				if i < len(s) {
					i++
				}
				continue
			}
			if i < len(s) && s[i] == ']' {
				i++
				for i < len(s) && s[i] != 0x07 && s[i] != 0x1b {
					i++
				}
				if i < len(s) {
					i++
				}
				continue
			}
			// Skip a single following byte for other ESC forms.
			if i < len(s) {
				i++
			}
			continue
		}
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			i += size
			continue
		}
		if r == '\r' {
			// Normalize CR / CRLF to LF.
			if i+1 < len(s) && s[i+1] == '\n' {
				i++
				continue
			}
			b.WriteByte('\n')
			i += size
			continue
		}
		if unicode.IsControl(r) || isDangerousBidi(r) {
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func isDangerousBidi(r rune) bool {
	switch r {
	case 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200E, 0x200F:
		return true
	}
	return false
}

func truncateRunes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i] + "…"
		}
		n++
	}
	return s
}

// SanitizeSession returns a copy with untrusted string fields sanitized and
// length-capped for prompt safety.
func SanitizeSession(s Session) Session {
	s.ID = SanitizeSingleLine(s.ID, 128)
	s.Target = SanitizeSingleLine(s.Target, 200)
	s.Session = SanitizeSingleLine(s.Session, 128)
	s.Status = SanitizeSingleLine(s.Status, 40)
	s.LastSeen = SanitizeSingleLine(s.LastSeen, 64)
	s.Provider = SanitizeSingleLine(s.Provider, 32)
	s.Platform = SanitizeSingleLine(s.Platform, 32)
	s.Hostname = SanitizeSingleLine(s.Hostname, 200)
	s.Username = SanitizeSingleLine(s.Username, 120)
	s.Group = SanitizeSingleLine(s.Group, 80)
	return s
}

// SanitizeListener sanitizes a listener view.
func SanitizeListener(l Listener) Listener {
	l.ID = SanitizeSingleLine(l.ID, 128)
	l.Target = SanitizeSingleLine(l.Target, 200)
	l.Address = SanitizeSingleLine(l.Address, 200)
	l.Protocol = SanitizeSingleLine(l.Protocol, 32)
	l.Status = SanitizeSingleLine(l.Status, 40)
	l.LastSeen = SanitizeSingleLine(l.LastSeen, 64)
	return l
}

// SanitizeOperation sanitizes an operation view.
func SanitizeOperation(o Operation) Operation {
	o.ID = SanitizeSingleLine(o.ID, 128)
	o.Name = SanitizeSingleLine(o.Name, 200)
	o.Status = SanitizeSingleLine(o.Status, 40)
	o.Target = SanitizeSingleLine(o.Target, 200)
	o.SessionID = SanitizeSingleLine(o.SessionID, 128)
	o.StartedAt = SanitizeSingleLine(o.StartedAt, 64)
	o.CompletedAt = SanitizeSingleLine(o.CompletedAt, 64)
	return o
}
