// Package drone implements the stateless, zero-credential edge worker
// (`pwnterm drone`). A drone holds no LLM API keys, no prompt context, and no
// persistent database; it exposes a small RoE-gated remote execution surface
// (exec, http_request, interactive sessions, callback listeners, and cross-node
// TCP relay) over the exact same RuntimeFrame protocol used by the Coordinator.
package drone

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

const (
	heartbeatInterval = 25 * time.Second
	wsHandshakeTimout = 12 * time.Second
)

// Config configures a stateless edge worker.
type Config struct {
	ID               string
	Name             string
	Role             string
	Tags             []string
	Stdio            bool
	ConnectURL       string // http(s)|ws(s)://coordinator, dialed at /api/v1/runtime/ws
	Token            string // pwn_rt_... (memory only; never argv/env-file)
	PinnedCertSHA256 string
	Cwd              string
	Ephemeral        bool // single-session: no auto-reconnect

	// Test hooks (optional).
	Reader io.Reader
	Writer io.Writer
	Closer io.Closer
	// PublicIPURL overrides the outbound public-IP probe target.
	PublicIPURL string
	// BrowserChromePath optionally pins the Chrome/Chromium executable used by
	// remote browser sessions. Empty discovers a local browser
	// (PWNTERM_CHROME_PATH or common platform locations).
	BrowserChromePath string
	// BrowserProfilesDir optionally overrides the root directory for named
	// persistent browser profiles on this drone. Empty uses
	// PWNTERM_BROWSER_PROFILES_DIR or <pwnterm home>/browser-profiles; profiles
	// are stored below a per-task subdirectory so different tasks cannot share
	// cookies through a profile name.
	BrowserProfilesDir string
}

// Drone is a running stateless edge worker.
type Drone struct {
	cfg       Config
	transport transport
	egress    *egress.Gateway

	writeMu sync.Mutex

	roeMu sync.RWMutex
	roe   map[string]fleet.RoESyncPayload // taskID -> synced RoE

	sessMu     sync.Mutex
	sessions   map[string]*session
	listeners  map[string]*listener
	streamMu   sync.Mutex
	outStreams map[string]*relayConn
	inStreams  map[string]*inStream

	browserMu       sync.Mutex
	browserSessions map[string]*droneBrowserSession

	profileMu     sync.RWMutex
	cachedProfile platform.RuntimeNode

	ctx    context.Context
	cancel context.CancelFunc
}

type transport interface {
	ReadFrame() ([]byte, error)
	WriteFrame([]byte) error
	Ping() error
	Close() error
}

// New constructs a Drone and starts its egress gateway (loopback-only, scope
// enforced per task from the Coordinator-pushed RoE cache).
func New(cfg Config) (*Drone, error) {
	if strings.TrimSpace(cfg.Role) == "" || strings.EqualFold(cfg.Role, "auto") {
		cfg.Role = fleet.RoleWorker
	}
	cfg.Role = fleet.NormalizeRole(cfg.Role)
	if strings.TrimSpace(cfg.Cwd) == "" {
		cfg.Cwd, _ = os.Getwd()
	}
	d := &Drone{
		cfg:             cfg,
		roe:             make(map[string]fleet.RoESyncPayload),
		sessions:        make(map[string]*session),
		listeners:       make(map[string]*listener),
		outStreams:      make(map[string]*relayConn),
		inStreams:       make(map[string]*inStream),
		browserSessions: make(map[string]*droneBrowserSession),
	}
	gw, err := egress.New(context.Background(), egress.Config{
		ListenAddr: "127.0.0.1:0",
		Resolver:   d.resolveScope,
	})
	if err != nil {
		return nil, fmt.Errorf("start drone egress gateway: %w", err)
	}
	d.egress = gw
	d.cachedProfile = ProbeProfile(cfg)
	return d, nil
}

// Egress returns the drone's loopback egress gateway.
func (d *Drone) Egress() *egress.Gateway { return d.egress }

// EgressHTTPURL returns the gateway's local HTTP proxy URL for subprocess env.
func (d *Drone) EgressHTTPURL() string { return d.egress.HTTPProxyURL() }

// taskScope carries a task identity on a dial context so the egress resolver
// knows which synced RoE scope to enforce.
type scopeKey struct{}

func withTaskScope(ctx context.Context, taskID string) context.Context {
	return context.WithValue(ctx, scopeKey{}, taskID)
}

func taskScopeFrom(ctx context.Context) string {
	if v, _ := ctx.Value(scopeKey{}).(string); v != "" {
		return v
	}
	return ""
}

// resolveScope implements egress.PolicyResolver from the RoE cache.
func (d *Drone) resolveScope(ctx context.Context) (string, platform.ScopePolicy, bool, error) {
	taskID := taskScopeFrom(ctx)
	if taskID == "" {
		return "", platform.ScopePolicy{}, true, nil
	}
	d.roeMu.RLock()
	sync, ok := d.roe[taskID]
	d.roeMu.RUnlock()
	if !ok {
		return taskID, platform.ScopePolicy{}, true, nil
	}
	return taskID, sync.ScopePolicy, true, nil
}

// Run establishes the transport (stdio or outbound WS) and serves until ctx is
// cancelled or the single-session transport closes.
func (d *Drone) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	d.ctx, d.cancel = context.WithCancel(ctx)
	defer d.cancel()
	defer d.closeAll()

	if d.cfg.Stdio {
		r, w, c := d.cfg.Reader, d.cfg.Writer, d.cfg.Closer
		if r == nil {
			r = os.Stdin
		}
		if w == nil {
			w = os.Stdout
		}
		if c == nil {
			c = os.Stdin
		}
		// Stdout is the frame stream: never let log output corrupt it.
		log.SetOutput(os.Stderr)
		conn := fleet.NewStdioFrameConn(r, w, c)
		return d.serve(ctx, conn)
	}
	return d.wsLoop(ctx)
}

func (d *Drone) wsLoop(ctx context.Context) error {
	wsURL, err := toRuntimeWSURL(d.cfg.ConnectURL)
	if err != nil {
		return err
	}
	tlsCfg, err := buildTLSConfig(d.cfg.PinnedCertSHA256)
	if err != nil {
		return err
	}
	dialer := *websocket.DefaultDialer
	dialer.HandshakeTimeout = wsHandshakeTimout
	if tlsCfg != nil {
		dialer.TLSClientConfig = tlsCfg
	}
	backoff := time.Second
	for {
		conn, resp, derr := dialer.DialContext(ctx, wsURL, http.Header{"Authorization": []string{"Bearer " + d.cfg.Token}})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if derr == nil {
			conn.SetReadLimit(fleet.MaxStdioFrameBytes)
			_ = d.serve(ctx, &wsTransport{conn: conn})
		}
		if ctx.Err() != nil || d.cfg.Ephemeral {
			return derr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func (d *Drone) serve(ctx context.Context, t transport) error {
	d.transport = t
	if err := d.sendHello(); err != nil {
		return err
	}
	hb := time.NewTicker(heartbeatInterval)
	defer hb.Stop()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = t.Close()
				return
			case <-hb.C:
				_ = d.sendHeartbeat()
			}
		}
	}()

	for {
		raw, err := t.ReadFrame()
		if err != nil {
			return err
		}
		var f frame
		if err := json.Unmarshal(raw, &f); err != nil {
			continue
		}
		if err := d.handleFrame(ctx, f); err != nil {
			d.logf("frame %s: %v", f.Type, err)
		}
	}
}

func (d *Drone) send(f frame) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if f.Timestamp.IsZero() {
		f.Timestamp = time.Now()
	}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return d.transport.WriteFrame(raw)
}

func (d *Drone) node() platform.RuntimeNode {
	d.profileMu.RLock()
	n := d.cachedProfile
	d.profileMu.RUnlock()
	if n.ID == "" {
		n = ProbeProfile(d.cfg)
		d.profileMu.Lock()
		d.cachedProfile = n
		d.profileMu.Unlock()
	}
	d.sessMu.Lock()
	n.ActiveSessions = len(d.sessions)
	n.ActiveListeners = len(d.listeners)
	d.sessMu.Unlock()
	n.LastSeenAt = time.Now()
	return n
}

func (d *Drone) sendHello() error {
	n := d.node()
	return d.send(frame{Type: "hello", Runtime: &n})
}

func (d *Drone) sendHeartbeat() error {
	n := d.node()
	return d.send(frame{Type: "heartbeat", Runtime: &n})
}

func (d *Drone) logf(format string, args ...any) {
	_ = log.Output(2, fmt.Sprintf(format, args...))
}

func (d *Drone) handleFrame(ctx context.Context, f frame) error {
	switch f.Type {
	case "command":
		// Run RPC commands asynchronously so commands that open multiplexed relay
		// streams (e.g. http_request or exec with ViaRuntimeID) never stall the
		// transport ReadFrame loop that delivers incoming stream_data frames.
		go func(fr frame) {
			if err := d.handleCommand(ctx, fr); err != nil {
				d.logf("command %v: %v", fr.ReqID, err)
			}
		}(f)
		return nil
	case "sync_roe":
		if f.RoESync != nil {
			d.roeMu.Lock()
			d.roe[f.RoESync.TaskID] = *f.RoESync
			d.roeMu.Unlock()
		}
		return nil
	case "stream_open":
		return d.handleStreamOpen(ctx, f.StreamOpen)
	case "stream_data":
		return d.handleStreamData(ctx, f.StreamData)
	case "stream_ack":
		return d.handleStreamAck(f.StreamAck)
	case "stream_close":
		return d.handleStreamClose(f.StreamClose)
	}
	return nil
}

func (d *Drone) roeFor(taskID string) (fleet.RoESyncPayload, bool) {
	d.roeMu.RLock()
	s, ok := d.roe[taskID]
	d.roeMu.RUnlock()
	return s, ok
}

// verifyRoE fails closed when the task has a synced RoE whose hash does not
// match the requested hash.
func (d *Drone) verifyRoE(taskID, roeHash string) error {
	if taskID == "" {
		return nil
	}
	synced, ok := d.roeFor(taskID)
	if !ok {
		return fmt.Errorf("no RoE synced for task %s", taskID)
	}
	if roeHash == "" || synced.RoEHash == "" {
		return errors.New("missing roe hash")
	}
	if !strings.EqualFold(synced.RoEHash, roeHash) {
		return errors.New("roe hash mismatch")
	}
	return nil
}

// =============================================================================
// Wire-compatible frames (same JSON field names as daemon.RuntimeFrame)
// =============================================================================

type frame struct {
	Type        string                    `json:"type"`
	ReqID       string                    `json:"reqId,omitempty"`
	Runtime     *platform.RuntimeNode     `json:"runtime,omitempty"`
	Command     *command                  `json:"command,omitempty"`
	StreamOpen  *fleet.StreamOpenPayload  `json:"streamOpen,omitempty"`
	StreamData  *fleet.StreamDataPayload  `json:"streamData,omitempty"`
	StreamAck   *fleet.StreamAckPayload   `json:"streamAck,omitempty"`
	StreamClose *fleet.StreamClosePayload `json:"streamClose,omitempty"`
	RoESync     *fleet.RoESyncPayload     `json:"roeSync,omitempty"`
	SyncDelta   *fleet.SyncDeltaPayload   `json:"syncDelta,omitempty"`
	Result      json.RawMessage           `json:"result,omitempty"`
	AckOK       bool                      `json:"ackOk,omitempty"`
	AckErr      string                    `json:"ackErr,omitempty"`
	Timestamp   time.Time                 `json:"timestamp"`
}

type command struct {
	Action    string          `json:"action"`
	TaskRef   string          `json:"taskRef,omitempty"`
	Prompt    string          `json:"prompt,omitempty"`
	PromptID  string          `json:"promptId,omitempty"`
	Choice    string          `json:"choice,omitempty"`
	Task      json.RawMessage `json:"task,omitempty"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	TimeoutMS int64           `json:"timeoutMs,omitempty"`
}

func toRuntimeWSURL(connectURL string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(connectURL))
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "wss"
	case "http", "ws":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("unsupported connect scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/runtime/ws"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func buildTLSConfig(pinnedHex string) (*tls.Config, error) {
	pin := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(pinnedHex), "sha256:"))
	pin = strings.ReplaceAll(pin, ":", "")
	if pin == "" {
		return &tls.Config{MinVersion: tls.VersionTLS13}, nil
	}
	pinBytes, err := hex.DecodeString(pin)
	if err != nil || len(pinBytes) != 32 {
		return nil, fmt.Errorf("invalid TLS SHA-256 fingerprint %q (expected 64 hex chars)", pinnedHex)
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // pinned below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pinBytes) != 1 {
				return fmt.Errorf("server TLS certificate SHA-256 mismatch")
			}
			return nil
		},
	}, nil
}

// wsTransport adapts a gorilla websocket to the drone transport interface.
type wsTransport struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (t *wsTransport) ReadFrame() ([]byte, error) {
	_, raw, err := t.conn.ReadMessage()
	return raw, err
}
func (t *wsTransport) WriteFrame(raw []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.conn.WriteMessage(websocket.TextMessage, raw)
}
func (t *wsTransport) Ping() error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	return t.conn.WriteMessage(websocket.PingMessage, nil)
}
func (t *wsTransport) Close() error { return t.conn.Close() }
