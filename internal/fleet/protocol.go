// Package fleet defines the transport-agnostic protocol types, node capability
// taxonomy, stdio frame codec, and FleetExecutor interface shared across the
// Coordinator (daemon / CLI), stateless Edge Workers (pwnterm drone), and
// multi-node agent tools.
package fleet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// Node role taxonomy.
const (
	RoleBrain  = "brain"  // Coordinator holding LLM credentials & World Graph
	RoleRecon  = "recon"  // External asset discovery & surface enumeration worker
	RoleVerify = "verify" // Active verification & assessment worker
	RoleRelay  = "relay"  // Internal network gateway / jumpbox / pivot relay
	RoleOOB    = "oob"    // Out-of-band callback listener worker
	RoleWorker = "worker" // General-purpose edge worker
)

// Transport modes recorded on RuntimeNode.Transport.
const (
	TransportLocal    = "local"
	TransportSSHStdio = "ssh-stdio"
	TransportWS       = "ws"
)

// Stream multiplexing kinds carried in StreamOpenPayload.Kind.
const (
	StreamTCP  = "tcp_relay"
	StreamExec = "exec_stream"
	StreamPTY  = "pty_stream"
	StreamBlob = "blob_upload"
)

// DefaultStreamWindowBytes is the per-stream unacknowledged byte window (256 KiB).
const DefaultStreamWindowBytes = 256 << 10

// MaxStdioFrameBytes bounds a single newline-delimited JSON frame over stdio (16 MiB).
const MaxStdioFrameBytes = 16 << 20

// MaxRemoteListenerPayloadBytes bounds one captured OOB callback payload so a
// single target request cannot exhaust the drone or coordinator transport.
const MaxRemoteListenerPayloadBytes = 32 << 10

// MaxRemoteBrowserScreenshotBytes bounds the raw PNG bytes returned by one
// remote browser screenshot. Base64 expansion plus the RPC envelope must stay
// comfortably below MaxStdioFrameBytes.
const MaxRemoteBrowserScreenshotBytes = 8 << 20

// MaxRemoteBrowserTransferBytes bounds the raw bytes transferred in one remote
// browser upload or download action. Remote file transfer is deliberately much
// smaller than the local browser's 64 MiB upload / 256 MiB download bounds
// because the bytes travel inside one JSON RPC frame: 8 MiB raw is ~10.7 MiB
// base64, which keeps the whole frame below MaxStdioFrameBytes (16 MiB). A
// transfer above this cap fails with an explicit error; the files are not
// silently truncated.
const MaxRemoteBrowserTransferBytes int64 = 8 << 20

// MaxRemoteBrowserTransferFiles bounds the number of files in one remote
// upload or download transfer (mirrors browser.MaxUploadFiles for uploads and
// keeps a bounded number of base64 blobs in a single response for downloads).
const MaxRemoteBrowserTransferFiles = 8

// MaxRemoteBrowserTrafficRecords bounds the number of captured egress traffic
// records the drone returns in one RemoteBrowserResult reply. The drone's
// per-session buffer is bounded too; records over this cap are reported through
// TrafficDropped rather than sent as an unbounded payload.
const MaxRemoteBrowserTrafficRecords = 64

// MaxRemoteBrowserTrafficBytes bounds the JSON-encoded Traffic batch carried in
// one RemoteBrowserResult. It stays far below MaxStdioFrameBytes so a
// maximum-size screenshot payload can share the same reply without overflowing
// the stdio frame limit (8 MiB PNG ~= 10.7 MiB base64 + 2 MiB traffic < 16 MiB).
const MaxRemoteBrowserTrafficBytes = 2 << 20

// NormalizeRole canonicalizes user/config role aliases into the 6 standard roles.
func NormalizeRole(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "brain", "coordinator", "hub", "master":
		return RoleBrain
	case "recon", "scanner", "enum":
		return RoleRecon
	case "verify", "verifier", "assessment", "pentest", "kali", "attack":
		return RoleVerify
	case "relay", "pivot", "jumpbox", "bastion", "gateway", "proxy":
		return RoleRelay
	case "oob", "callback", "interact", "listener":
		return RoleOOB
	case "", "worker", "drone", "default", "node":
		return RoleWorker
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

// CleanNodeRef strips leading '@' mention prefixes and whitespace.
func CleanNodeRef(ref string) string {
	ref = strings.TrimSpace(ref)
	ref = strings.TrimPrefix(ref, "@")
	return strings.TrimSpace(ref)
}

// ResolveNode resolves a runtime reference by exact ID, Name, `@name`, Hostname,
// or Role (preferring online/busy nodes when matching by name or role).
func ResolveNode(nodes []platform.RuntimeNode, ref string) (platform.RuntimeNode, bool) {
	q := CleanNodeRef(ref)
	if q == "" {
		return platform.RuntimeNode{}, false
	}
	isOnline := func(n platform.RuntimeNode) bool {
		return n.Status == "online" || n.Status == "busy"
	}

	// Pass 1: exact ID match (case-insensitive)
	for _, n := range nodes {
		if strings.EqualFold(strings.TrimSpace(n.ID), q) {
			return n, true
		}
	}
	// Pass 2: exact Name match (prefer online)
	var offlineMatch *platform.RuntimeNode
	for i := range nodes {
		n := nodes[i]
		if strings.EqualFold(CleanNodeRef(n.Name), q) {
			if isOnline(n) {
				return n, true
			}
			if offlineMatch == nil {
				cp := n
				offlineMatch = &cp
			}
		}
	}
	// Pass 3: exact Hostname match (prefer online)
	for i := range nodes {
		n := nodes[i]
		if n.Hostname != "" && strings.EqualFold(strings.TrimSpace(n.Hostname), q) {
			if isOnline(n) {
				return n, true
			}
			if offlineMatch == nil {
				cp := n
				offlineMatch = &cp
			}
		}
	}
	// Pass 4: Role match (only online nodes unless none online)
	normRole := NormalizeRole(q)
	for i := range nodes {
		n := nodes[i]
		if NormalizeRole(n.Role) == normRole && (strings.EqualFold(n.Role, q) || isCanonicalRoleWord(q)) {
			if isOnline(n) {
				return n, true
			}
			if offlineMatch == nil {
				cp := n
				offlineMatch = &cp
			}
		}
	}
	// Pass 5: unique prefix match on Name or ID among online nodes
	qLower := strings.ToLower(q)
	var prefixMatches []platform.RuntimeNode
	for _, n := range nodes {
		if !isOnline(n) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(n.Name), qLower) || strings.HasPrefix(strings.ToLower(n.ID), qLower) {
			prefixMatches = append(prefixMatches, n)
		}
	}
	if len(prefixMatches) == 1 {
		return prefixMatches[0], true
	}
	if offlineMatch != nil {
		return *offlineMatch, true
	}
	return platform.RuntimeNode{}, false
}

func isCanonicalRoleWord(q string) bool {
	switch strings.ToLower(strings.TrimSpace(q)) {
	case "brain", "coordinator", "recon", "verify", "verifier", "attack", "kali",
		"relay", "pivot", "jumpbox", "bastion", "oob", "callback", "worker", "drone":
		return true
	}
	return false
}

// =============================================================================
// Multiplexed Stream, RoE Sync & Entity Delta Payloads
// =============================================================================

type StreamOpenPayload struct {
	StreamID     string            `json:"streamId"`
	Kind         string            `json:"kind"` // tcp_relay | exec_stream | pty_stream | blob_upload
	TaskID       string            `json:"taskId,omitempty"`
	SrcRuntimeID string            `json:"srcRuntimeId,omitempty"`
	ViaRuntimeID string            `json:"viaRuntimeId,omitempty"`
	Target       string            `json:"target,omitempty"` // host:port for tcp_relay, URL/scope target
	RoEHash      string            `json:"roeHash,omitempty"`
	Command      string            `json:"command,omitempty"`
	Cwd          string            `json:"cwd,omitempty"`
	TimeoutMS    int64             `json:"timeoutMs,omitempty"`
	BlobSHA256   string            `json:"blobSha256,omitempty"`
	BlobSize     int64             `json:"blobSize,omitempty"`
	Meta         map[string]string `json:"meta,omitempty"`
}

type StreamDataPayload struct {
	StreamID string `json:"streamId"`
	Seq      int64  `json:"seq"`
	Channel  string `json:"channel,omitempty"` // raw | stdout | stderr
	Data     []byte `json:"data,omitempty"`
	ExitCode *int   `json:"exitCode,omitempty"`
	EOF      bool   `json:"eof,omitempty"`
}

type StreamAckPayload struct {
	StreamID      string `json:"streamId"`
	ConsumedBytes int64  `json:"consumedBytes"`
}

type StreamClosePayload struct {
	StreamID string `json:"streamId"`
	Code     string `json:"code,omitempty"` // ok | roe_denied | dial_error | timeout | cancelled
	Error    string `json:"error,omitempty"`
	BlobRef  string `json:"blobRef,omitempty"`
}

type RoESyncPayload struct {
	TaskID      string               `json:"taskId"`
	RoEHash     string               `json:"roeHash"`
	ScopePolicy platform.ScopePolicy `json:"scopePolicy"`
	// RoE optionally carries the full versioned rules (time windows, expiry,
	// kill switch, forbidden systems) so drone-side browser gateways can enforce
	// the same pre-dial policy as the coordinator. Older senders omit it.
	RoE *platform.RoEVersion `json:"roe,omitempty"`
}

type SyncDeltaPayload struct {
	TaskID        string                        `json:"taskId"`
	RuntimeID     string                        `json:"runtimeId"`
	ViaRuntimeID  string                        `json:"viaRuntimeId,omitempty"`
	Assets        []platform.Asset              `json:"assets,omitempty"`
	Traffic       []platform.Traffic            `json:"traffic,omitempty"`
	Evidence      []platform.Evidence           `json:"evidence,omitempty"`
	Artifacts     []platform.Artifact           `json:"artifacts,omitempty"`
	SessionChunks []platform.StoredSessionChunk `json:"sessionChunks,omitempty"`
}

// =============================================================================
// Structured RPC Payloads (Carried Inside RuntimeCommand.Payload / RuntimeFrame.Result)
// =============================================================================

type RemoteExecRequest struct {
	TaskID       string            `json:"taskId,omitempty"`
	Command      string            `json:"command"`
	Cwd          string            `json:"cwd,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ViaRuntimeID string            `json:"viaRuntimeId,omitempty"`
	RoEHash      string            `json:"roeHash,omitempty"`
	TimeoutMS    int64             `json:"timeoutMs,omitempty"`
	StreamID     string            `json:"streamId,omitempty"` // optional live stdout/stderr stream
}

type RemoteExecResult struct {
	RuntimeID    string `json:"runtimeId"`
	ViaRuntimeID string `json:"viaRuntimeId,omitempty"`
	Output       string `json:"output"`
	ExitCode     int    `json:"exitCode"`
	DurationMS   int64  `json:"durationMs"`
	TimedOut     bool   `json:"timedOut,omitempty"`
}

type RemoteHTTPRequest struct {
	TaskID          string            `json:"taskId,omitempty"`
	Method          string            `json:"method"`
	URL             string            `json:"url"`
	Headers         map[string]string `json:"headers,omitempty"`
	Body            string            `json:"body,omitempty"`
	FollowRedirects bool              `json:"followRedirects,omitempty"`
	MaxBytes        int               `json:"maxBytes,omitempty"`
	TimeoutSec      int               `json:"timeoutSec,omitempty"`
	ViaRuntimeID    string            `json:"viaRuntimeId,omitempty"`
	RoEHash         string            `json:"roeHash,omitempty"`
}

type RemoteHTTPResponse struct {
	RuntimeID       string            `json:"runtimeId"`
	ViaRuntimeID    string            `json:"viaRuntimeId,omitempty"`
	StatusCode      int               `json:"statusCode"`
	Status          string            `json:"status"`
	ResponseHeaders map[string]string `json:"responseHeaders,omitempty"`
	RawReqHeaders   string            `json:"rawReqHeaders,omitempty"`
	RawRespHeaders  string            `json:"rawRespHeaders,omitempty"`
	Body            string            `json:"body"`
	Truncated       bool              `json:"truncated,omitempty"`
	DurationMS      int64             `json:"durationMs"`
}

type RemoteSessionOpenRequest struct {
	TaskID       string `json:"taskId,omitempty"`
	Name         string `json:"name,omitempty"`
	Purpose      string `json:"purpose,omitempty"`
	Command      string `json:"command,omitempty"`
	Backend      string `json:"backend,omitempty"` // pipe | pty
	Rows         int    `json:"rows,omitempty"`
	Cols         int    `json:"cols,omitempty"`
	ViaRuntimeID string `json:"viaRuntimeId,omitempty"`
	RoEHash      string `json:"roeHash,omitempty"`
}

type RemoteSessionSendRequest struct {
	SessionID string `json:"sessionId"`
	Input     string `json:"input"`
	AppendNL  bool   `json:"appendNewline"`
	WaitMS    int    `json:"waitMs,omitempty"`
}

type RemoteSessionReadRequest struct {
	SessionID string `json:"sessionId"`
	AfterSeq  int64  `json:"afterSeq,omitempty"`
	WaitMS    int    `json:"waitMs,omitempty"`
}

type RemoteSessionResizeRequest struct {
	SessionID string `json:"sessionId"`
	Rows      int    `json:"rows"`
	Cols      int    `json:"cols"`
}

type RemoteSessionCloseRequest struct {
	SessionID string `json:"sessionId"`
}

type RemoteSessionResult struct {
	RuntimeID    string                 `json:"runtimeId"`
	ViaRuntimeID string                 `json:"viaRuntimeId,omitempty"`
	Session      platform.StoredSession `json:"session"`
	Output       string                 `json:"output,omitempty"`
	LastSeq      int64                  `json:"lastSeq"`
}

type RemoteListenerOpenRequest struct {
	TaskID   string `json:"taskId,omitempty"`
	Protocol string `json:"protocol"` // tcp | http
	BindAddr string `json:"bindAddr,omitempty"`
	Port     int    `json:"port,omitempty"`
}

type RemoteListenerListRequest struct {
	TaskID string `json:"taskId"`
}

type RemoteListenerCloseRequest struct {
	TaskID     string `json:"taskId"`
	ListenerID string `json:"listenerId"`
}

type RemoteListenerEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	RemoteAddr string    `json:"remoteAddr"`
	Summary    string    `json:"summary"`
	Payload    string    `json:"payload,omitempty"`
}

type RemoteListenerRecord struct {
	ID        string                `json:"id"`
	TaskID    string                `json:"taskId,omitempty"`
	RuntimeID string                `json:"runtimeId"`
	Protocol  string                `json:"protocol"`
	BindAddr  string                `json:"bindAddr"`
	Port      int                   `json:"port"`
	Status    string                `json:"status"`
	Events    []RemoteListenerEvent `json:"events,omitempty"`
	CreatedAt time.Time             `json:"createdAt"`
}

type RemoteListenerResult struct {
	RuntimeID string                 `json:"runtimeId"`
	Listener  *RemoteListenerRecord  `json:"listener,omitempty"`
	Listeners []RemoteListenerRecord `json:"listeners,omitempty"`
}

// RemoteBrowserOpenRequest starts a controlled browser session on a drone. The
// coordinator resolves the effective via runtime and RoE hash before sending it.
type RemoteBrowserOpenRequest struct {
	TaskID       string `json:"taskId,omitempty"`
	URL          string `json:"url,omitempty"`
	ViaRuntimeID string `json:"viaRuntimeId,omitempty"`
	RoEHash      string `json:"roeHash,omitempty"`
	// Profile optionally names a persistent browser profile on the drone. The
	// drone validates the name (1-64 lowercase letters/digits/dash/underscore)
	// and scopes the profile directory to the owning task, so different tasks
	// cannot share cookies through a profile name.
	Profile string `json:"profile,omitempty"`
	// Headless optionally overrides the drone's headless default for this
	// session. Nil keeps the default (headless); false launches a visible
	// Chrome window on the drone host and requires a desktop session there.
	Headless *bool `json:"headless,omitempty"`
	// DialogAutoDismiss optionally overrides the drone session's JavaScript
	// dialog policy. Nil keeps the default (true: auto-dismiss so alerts cannot
	// hang); false leaves dialogs pending for action=dialog.
	DialogAutoDismiss *bool `json:"dialogAutoDismiss,omitempty"`
}

// RemoteBrowserUploadFile is one bounded file transferred from the coordinator
// to the drone for action=upload. Data is raw bytes (base64 on the wire); it is
// written to a private temp file on the drone for Chrome to read and never
// enters a timeline event or a tool result. Name is a basename only.
type RemoteBrowserUploadFile struct {
	Name string `json:"name"`
	Data []byte `json:"data"`
}

// RemoteBrowserActionRequest performs one browser tool action against a
// session previously opened by browser_open. The action names mirror the
// local browser tool (navigate, snapshot, screenshot, click, type, ...).
type RemoteBrowserActionRequest struct {
	TaskID     string `json:"taskId,omitempty"`
	SessionID  string `json:"sessionId"`
	Action     string `json:"action"`
	URL        string `json:"url,omitempty"`
	Selector   string `json:"selector,omitempty"`
	Text       string `json:"text,omitempty"`
	Expression string `json:"expression,omitempty"`
	FullPage   bool   `json:"fullPage,omitempty"`
	TimeoutMS  int    `json:"timeoutMs,omitempty"`
	DeltaY     int    `json:"deltaY,omitempty"`
	TabID      string `json:"tabId,omitempty"`
	Name       string `json:"name,omitempty"`
	Value      string `json:"value,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Path       string `json:"path,omitempty"`
	HTTPOnly   bool   `json:"httpOnly,omitempty"`
	Secure     bool   `json:"secure,omitempty"`
	SameSite   string `json:"sameSite,omitempty"`

	// Key is the special key for action=press and the operator input key path
	// (Enter, Tab, Escape, Backspace, Delete, Arrow*).
	Key string `json:"key,omitempty"`
	// Accept and PromptText carry action=dialog semantics (nil Accept dismisses
	// like the local tool; prompt_text requires accept=true).
	Accept     *bool  `json:"accept,omitempty"`
	PromptText string `json:"promptText,omitempty"`
	// DialogAutoDismiss is used by the internal dialog_auto action to change an
	// existing remote session's dialog policy (mirrors local open on an
	// existing session with dialog_auto_dismiss set).
	DialogAutoDismiss *bool `json:"dialogAutoDismiss,omitempty"`
	// Files carries bounded upload contents for action=upload.
	Files []RemoteBrowserUploadFile `json:"files,omitempty"`
	// X and Y are absolute CSS-pixel coordinates for the internal click_at
	// action used by operator takeover input (the Web endpoint validates and
	// normalizes the caller's 0..1 coordinates before converting).
	X float64 `json:"x,omitempty"`
	Y float64 `json:"y,omitempty"`
}

type RemoteBrowserCloseRequest struct {
	TaskID    string `json:"taskId,omitempty"`
	SessionID string `json:"sessionId"`
}

// RemoteBrowserResult is the envelope for browser RPC replies. Payload is the
// action-specific JSON object (the same shape the local browser tool returns)
// so the coordinator can relay it without a second schema layer.
type RemoteBrowserResult struct {
	RuntimeID    string          `json:"runtimeId"`
	ViaRuntimeID string          `json:"viaRuntimeId,omitempty"`
	SessionID    string          `json:"sessionId,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	// Traffic carries the bounded batch of allowed egress exchanges captured
	// by the drone's per-session browser gateway since the previous browser RPC
	// reply (oldest first). The coordinator stamps TaskID/runtime identity when
	// persisting it to the platform TrafficStore.
	Traffic []platform.Traffic `json:"traffic,omitempty"`
	// TrafficDropped reports how many captured exchanges the drone discarded
	// because its per-session buffer or the per-reply batch cap was exceeded.
	TrafficDropped int `json:"trafficDropped,omitempty"`
}

// SSHNodeAddRequest describes an SSH host to enroll as a managed Drone worker.
type SSHNodeAddRequest struct {
	ID            string   `json:"id,omitempty"`
	Name          string   `json:"name,omitempty"`
	Target        string   `json:"target"`                 // user@host or host
	Port          int      `json:"port,omitempty"`         // default 22
	IdentityFile  string   `json:"identityFile,omitempty"` // optional ~/.ssh/id_ed25519
	Role          string   `json:"role,omitempty"`         // recon | verify | relay | oob | worker
	Tags          []string `json:"tags,omitempty"`
	DefaultVia    string   `json:"defaultVia,omitempty"`
	RemoteBin     string   `json:"remoteBin,omitempty"`     // optional custom path to pwnterm on remote host
	Ephemeral     bool     `json:"ephemeral,omitempty"`     // upload into /tmp and clean on disconnect
	AutoUpload    bool     `json:"autoUpload,omitempty"`    // upload local/matched binary if missing (default true)
	DisableUpload bool     `json:"disableUpload,omitempty"` // explicit operator opt-out; preserves default-on behavior when omitted
}

// =============================================================================
// FleetExecutor — Structural Port Consumed by Agent Tools & Coordinator
// =============================================================================

type FleetExecutor interface {
	// Node discovery & management
	ListNodes(ctx context.Context) ([]platform.RuntimeNode, error)
	ResolveNode(ctx context.Context, ref string) (platform.RuntimeNode, bool)
	AddSSHNode(ctx context.Context, req SSHNodeAddRequest) (platform.RuntimeNode, error)
	RemoveNode(ctx context.Context, ref string) error
	SetDefaultRelay(ctx context.Context, nodeRef, viaRef string) error
	MintNodeToken(ctx context.Context, name, role string) (tokenID, plainToken, runtimeID string, err error)

	// Remote execution & cross-node relay
	ExecOnNode(ctx context.Context, nodeRef, viaRef, taskID, command string, timeout time.Duration, onChunk func(channel, text string)) (RemoteExecResult, error)
	HTTPRequestOnNode(ctx context.Context, nodeRef, viaRef string, req RemoteHTTPRequest) (RemoteHTTPResponse, error)
	DialViaNode(ctx context.Context, viaRef, taskID, scopeTarget, hostPort string) (net.Conn, error)

	// Remote interactive sessions (PTY / pipe)
	OpenRemoteSession(ctx context.Context, nodeRef, viaRef string, req RemoteSessionOpenRequest) (RemoteSessionResult, error)
	SendRemoteSession(ctx context.Context, nodeRef string, req RemoteSessionSendRequest) (RemoteSessionResult, error)
	ReadRemoteSession(ctx context.Context, nodeRef string, req RemoteSessionReadRequest) (RemoteSessionResult, error)
	ResizeRemoteSession(ctx context.Context, nodeRef string, req RemoteSessionResizeRequest) error
	CloseRemoteSession(ctx context.Context, nodeRef, sessionID string) (RemoteSessionResult, error)

	// Remote callback / OOB listeners
	OpenRemoteListener(ctx context.Context, nodeRef string, req RemoteListenerOpenRequest) (RemoteListenerResult, error)
	ListRemoteListeners(ctx context.Context, nodeRef, taskID string) (RemoteListenerResult, error)
	CloseRemoteListener(ctx context.Context, nodeRef, taskID, listenerID string) error

	// Parallel node-pinned sub-agent fan-out
	DispatchNodeTask(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error)
}

// BrowserExecutor is an optional capability implemented by FleetExecutor
// backends that can run controlled browser sessions on Fleet nodes. It is a
// separate interface so existing FleetExecutor mocks and alternate backends do
// not have to grow browser methods; callers type-assert for it.
type BrowserExecutor interface {
	BrowserOpenOnNode(ctx context.Context, nodeRef, viaRef string, req RemoteBrowserOpenRequest) (RemoteBrowserResult, error)
	BrowserActionOnNode(ctx context.Context, nodeRef string, req RemoteBrowserActionRequest) (RemoteBrowserResult, error)
	BrowserCloseOnNode(ctx context.Context, nodeRef string, req RemoteBrowserCloseRequest) (RemoteBrowserResult, error)
}

// =============================================================================
// StdioFrameConn — Newline-Delimited JSON Framing for `pwnterm drone --stdio`
// =============================================================================

// StdioFrameConn frames JSON messages as single newline-delimited lines over an
// io.Reader + io.Writer pair (e.g. ssh stdin/stdout pipe), opening zero ports.
type StdioFrameConn struct {
	reader  *bufio.Reader
	writer  io.Writer
	closer  io.Closer
	writeMu sync.Mutex
	closeMu sync.Once
}

func NewStdioFrameConn(r io.Reader, w io.Writer, closer io.Closer) *StdioFrameConn {
	br := bufio.NewReaderSize(r, 64<<10)
	return &StdioFrameConn{
		reader: br,
		writer: w,
		closer: closer,
	}
}

func (c *StdioFrameConn) ReadFrame() ([]byte, error) {
	for {
		var buf bytes.Buffer
		for {
			chunk, isPrefix, err := c.reader.ReadLine()
			if len(chunk) > 0 {
				if buf.Len()+len(chunk) > MaxStdioFrameBytes {
					return nil, fmt.Errorf("stdio frame exceeds %d bytes", MaxStdioFrameBytes)
				}
				buf.Write(chunk)
			}
			if err != nil {
				if errors.Is(err, io.EOF) && buf.Len() > 0 {
					break
				}
				return nil, err
			}
			if !isPrefix {
				break
			}
		}
		line := bytes.TrimSpace(buf.Bytes())
		if len(line) == 0 || line[0] != '{' {
			// Ignore blank lines or stray SSH banner lines before JSON framing starts.
			continue
		}
		out := make([]byte, len(line))
		copy(out, line)
		return out, nil
	}
}

func (c *StdioFrameConn) WriteFrame(raw []byte) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.ContainsAny(trimmed, "\r\n") {
		// Re-compact JSON onto a single line so newline framing stays unambiguous.
		var compact bytes.Buffer
		if err := json.Compact(&compact, trimmed); err != nil {
			return err
		}
		trimmed = compact.Bytes()
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.writer.Write(append(trimmed, '\n')); err != nil {
		return err
	}
	return nil
}

func (c *StdioFrameConn) Ping() error { return nil }

func (c *StdioFrameConn) CloseReason(_ string) error {
	return c.Close()
}

func (c *StdioFrameConn) Close() error {
	var err error
	c.closeMu.Do(func() {
		if c.closer != nil {
			err = c.closer.Close()
		}
	})
	return err
}
