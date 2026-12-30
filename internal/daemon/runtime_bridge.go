package daemon

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

const (
	maxRuntimeWSFrameBytes = 16 << 20 // 16 MiB (prevents Gorilla 64 KiB payload drops on rich evidence bundles)
	runtimePingInterval    = 20 * time.Second
	runtimePongWait        = 60 * time.Second
)

// RuntimeFrame is the multiplexed JSON message envelope exchanged over /api/v1/runtime/ws
// or `pwnterm drone --stdio` between the Coordinator/Hub and connected CLI or Drone runtimes.
type RuntimeFrame struct {
	Type        string                    `json:"type"`
	ReqID       string                    `json:"reqId,omitempty"`
	Runtime     *platform.RuntimeNode     `json:"runtime,omitempty"`
	Snapshot    *CLISnapshot              `json:"snapshot,omitempty"`
	CLIEvent    *LiveCLIEvent             `json:"cliEvent,omitempty"`
	Bundle      *platform.TaskSyncBundle  `json:"bundle,omitempty"`
	Bundles     []platform.TaskSyncBundle `json:"bundles,omitempty"`
	Comment     *platform.TaskComment     `json:"comment,omitempty"`
	Command     *RuntimeCommand           `json:"command,omitempty"`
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

// RuntimeCommand is sent from the Coordinator/Hub down to a specific connected CLI or Drone runtime.
type RuntimeCommand struct {
	Action         string          `json:"action"` // prompt | conversation | interrupt | approve | run_task | exec | http_request | session_* | listener_* | probe_profile
	TaskRef        string          `json:"taskRef,omitempty"`
	Prompt         string          `json:"prompt,omitempty"`
	ConversationID string          `json:"conversationId,omitempty"`
	PromptID       string          `json:"promptId,omitempty"`
	Choice         string          `json:"choice,omitempty"` // y | a | n
	ModifiedInput  string          `json:"modifiedInput,omitempty"`
	Task           *platform.Task  `json:"task,omitempty"`
	Payload        json.RawMessage `json:"payload,omitempty"`
	TimeoutMS      int64           `json:"timeoutMs,omitempty"`
}

// RuntimeTransport abstracts frame I/O so WebSocket connections and zero-port
// SSH stdio pipes share the exact same RuntimeHub lifecycle and multiplexer.
type RuntimeTransport interface {
	ReadFrame() ([]byte, error)
	WriteFrame(raw []byte) error
	Ping() error
	CloseReason(reason string) error
	Close() error
}

type wsRuntimeTransport struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func newWSRuntimeTransport(conn *websocket.Conn) *wsRuntimeTransport {
	return &wsRuntimeTransport{conn: conn}
}

func (t *wsRuntimeTransport) ReadFrame() ([]byte, error) {
	_, raw, err := t.conn.ReadMessage()
	if err == nil {
		_ = t.conn.SetReadDeadline(time.Now().Add(runtimePongWait))
	}
	return raw, err
}

func (t *wsRuntimeTransport) WriteFrame(raw []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_ = t.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return t.conn.WriteMessage(websocket.TextMessage, raw)
}

func (t *wsRuntimeTransport) Ping() error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	_ = t.conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	return t.conn.WriteMessage(websocket.PingMessage, nil)
}

func (t *wsRuntimeTransport) CloseReason(reason string) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	closeRuntimeWS(t.conn, reason)
	return nil
}

func (t *wsRuntimeTransport) Close() error {
	return t.conn.Close()
}

type connectedRuntime struct {
	id          string
	tokenID     string
	transport   RuntimeTransport
	handshaking atomic.Bool
	mu          sync.RWMutex
	node        platform.RuntimeNode
	snapshot    CLISnapshot
	waiters     map[string]chan RuntimeFrame
}

func (cr *connectedRuntime) send(frame RuntimeFrame) error {
	if frame.Timestamp.IsZero() {
		frame.Timestamp = time.Now()
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	return cr.transport.WriteFrame(raw)
}

func (cr *connectedRuntime) callRaw(ctx context.Context, cmd RuntimeCommand, timeout time.Duration) (json.RawMessage, error) {
	if timeout <= 0 {
		if cmd.TimeoutMS > 0 {
			timeout = time.Duration(cmd.TimeoutMS)*time.Millisecond + 10*time.Second
		} else {
			timeout = 15 * time.Second
		}
	}
	reqID := platform.NewID("rpc")
	ch := make(chan RuntimeFrame, 1)
	cr.mu.Lock()
	cr.waiters[reqID] = ch
	cr.mu.Unlock()
	defer func() {
		cr.mu.Lock()
		delete(cr.waiters, reqID)
		cr.mu.Unlock()
	}()

	if err := cr.send(RuntimeFrame{Type: "command", ReqID: reqID, Command: &cmd}); err != nil {
		return nil, err
	}
	waitCtx := ctx
	if waitCtx == nil {
		waitCtx = context.Background()
	}
	tctx, cancel := context.WithTimeout(waitCtx, timeout)
	defer cancel()
	select {
	case resp := <-ch:
		if !resp.AckOK {
			if resp.AckErr != "" {
				return nil, errors.New(resp.AckErr)
			}
			return nil, errors.New("runtime rejected command")
		}
		return resp.Result, nil
	case <-tctx.Done():
		return nil, fmt.Errorf("runtime command timed out: %w", tctx.Err())
	}
}

// RuntimeHub manages all reverse-connected CLI and Drone runtimes attached to a daemon.Server.
type RuntimeHub struct {
	server       *Server
	mu           sync.RWMutex
	conns        map[string]*connectedRuntime
	onFleetFrame func(cr *connectedRuntime, frame RuntimeFrame)
	onDisconnect func(runtimeID string)
}

func newRuntimeHub(s *Server) *RuntimeHub {
	return &RuntimeHub{
		server: s,
		conns:  make(map[string]*connectedRuntime),
	}
}

func (h *RuntimeHub) Snapshots() []CLISnapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]CLISnapshot, 0, len(h.conns))
	for _, cr := range h.conns {
		if cr.handshaking.Load() {
			continue
		}
		cr.mu.RLock()
		snap := cr.snapshot
		cr.mu.RUnlock()
		if snap.RuntimeID != "" {
			out = append(out, snap)
		}
	}
	return out
}

func (h *RuntimeHub) SnapshotFor(runtimeID string) (CLISnapshot, bool) {
	h.mu.RLock()
	cr := h.conns[strings.TrimSpace(runtimeID)]
	h.mu.RUnlock()
	if cr == nil {
		return CLISnapshot{}, false
	}
	cr.mu.RLock()
	defer cr.mu.RUnlock()
	return cr.snapshot, true
}

func (h *RuntimeHub) FirstOnlineID() string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for id := range h.conns {
		return id
	}
	return ""
}

func (h *RuntimeHub) DispatchCommand(ctx context.Context, runtimeID string, cmd RuntimeCommand) error {
	_, err := h.CallRaw(ctx, runtimeID, cmd, 15*time.Second)
	return err
}

func (h *RuntimeHub) CallRaw(ctx context.Context, runtimeID string, cmd RuntimeCommand, timeout time.Duration) (json.RawMessage, error) {
	target, err := h.resolveConnected(runtimeID)
	if err != nil {
		return nil, err
	}
	return target.callRaw(ctx, cmd, timeout)
}

func (h *RuntimeHub) SendFrame(runtimeID string, frame RuntimeFrame) error {
	target, err := h.resolveConnected(runtimeID)
	if err != nil {
		return err
	}
	return target.send(frame)
}

func (h *RuntimeHub) BroadcastFrame(frame RuntimeFrame) {
	h.mu.RLock()
	conns := make([]*connectedRuntime, 0, len(h.conns))
	for _, cr := range h.conns {
		conns = append(conns, cr)
	}
	h.mu.RUnlock()
	for _, cr := range conns {
		_ = cr.send(frame)
	}
}

func (h *RuntimeHub) ConnectedNodes() []platform.RuntimeNode {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]platform.RuntimeNode, 0, len(h.conns))
	for _, cr := range h.conns {
		if cr.handshaking.Load() {
			continue
		}
		cr.mu.RLock()
		n := cr.node
		cr.mu.RUnlock()
		if n.ID != "" {
			out = append(out, n)
		}
	}
	return out
}

func (h *RuntimeHub) IsOnline(runtimeID string) bool {
	_, err := h.resolveConnected(runtimeID)
	return err == nil
}

func (h *RuntimeHub) DisconnectRuntime(runtimeID string) {
	runtimeID = strings.TrimSpace(runtimeID)
	if runtimeID == "" {
		return
	}
	h.mu.RLock()
	cr := h.conns[runtimeID]
	h.mu.RUnlock()
	if cr != nil {
		_ = cr.transport.Close()
	}
}

func (h *RuntimeHub) resolveConnected(runtimeID string) (*connectedRuntime, error) {
	runtimeID = strings.TrimSpace(runtimeID)
	h.mu.RLock()
	defer h.mu.RUnlock()
	if runtimeID != "" {
		if target := h.conns[runtimeID]; target != nil && !target.handshaking.Load() {
			return target, nil
		}
		var nodes []platform.RuntimeNode
		for _, cr := range h.conns {
			if cr.handshaking.Load() {
				continue
			}
			cr.mu.RLock()
			if cr.node.ID != "" {
				nodes = append(nodes, cr.node)
			}
			cr.mu.RUnlock()
		}
		if matched, ok := fleet.ResolveNode(nodes, runtimeID); ok {
			if target := h.conns[matched.ID]; target != nil && !target.handshaking.Load() {
				return target, nil
			}
		}
		return nil, fmt.Errorf("runtime %q is offline", runtimeID)
	}
	for _, cr := range h.conns {
		if !cr.handshaking.Load() {
			return cr, nil
		}
	}
	return nil, fmt.Errorf("runtime %q is offline", runtimeID)
}

func (h *RuntimeHub) CloseAll() {
	h.mu.Lock()
	conns := make([]*connectedRuntime, 0, len(h.conns))
	for id, cr := range h.conns {
		conns = append(conns, cr)
		delete(h.conns, id)
	}
	h.mu.Unlock()
	for _, cr := range conns {
		_ = cr.transport.Close()
	}
}

// DisconnectToken closes every active runtime connection authenticated with
// the given revocable runtime-token ID. Their connection cleanup marks the
// runtime offline, and future reconnect attempts fail at token verification.
func (h *RuntimeHub) DisconnectToken(tokenID string) {
	tokenID = strings.TrimSpace(tokenID)
	if tokenID == "" {
		return
	}
	h.mu.RLock()
	conns := make([]*connectedRuntime, 0)
	for _, cr := range h.conns {
		if cr.tokenID == tokenID {
			conns = append(conns, cr)
		}
	}
	h.mu.RUnlock()
	for _, cr := range conns {
		_ = cr.transport.Close()
	}
}

func (s *Server) authenticateRuntimeWS(r *http.Request) (tokenID, boundRuntimeID string, master, ok bool) {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		return "", "", false, false
	}
	bearer := strings.TrimSpace(authHdr[7:])
	if bearer == "" {
		return "", "", false, false
	}
	if strings.HasPrefix(bearer, "pwn_rt_") && s.cfg.Platform != nil {
		if tok, valid := s.cfg.Platform.Store().VerifyHubRuntimeToken(r.Context(), bearer); valid {
			return tok.ID, strings.TrimSpace(tok.RuntimeID), false, true
		}
		return "", "", false, false
	}
	if s.guard.token != "" && s.guard.verifyToken(bearer) {
		return "master", "", true, true
	}
	return "", "", false, false
}

// claimRuntimeIdentity binds an incoming runtime connection to exactly one
// runtime ID. Newly-created tokens are already bound at mint time; legacy
// unbound tokens are bound on first use. A token can never switch identities,
// and two different tokens cannot own/overwrite the same runtime.
func (s *Server) claimRuntimeIdentity(ctx context.Context, cr *connectedRuntime, nodeID, boundRuntimeID string, master bool) (old *connectedRuntime, effectiveBoundID string, err error) {
	nodeID = strings.TrimSpace(nodeID)
	if boundRuntimeID != "" {
		if nodeID == "" {
			nodeID = boundRuntimeID
		}
		if nodeID != boundRuntimeID {
			return nil, "", fmt.Errorf("runtime token is bound to %s", boundRuntimeID)
		}
	}
	if err := platform.ValidateRuntimeID(nodeID); err != nil {
		return nil, "", err
	}

	cr.mu.RLock()
	currentID := strings.TrimSpace(cr.id)
	cr.mu.RUnlock()
	if currentID != "" && currentID != nodeID {
		return nil, "", fmt.Errorf("runtime identity cannot change while connected")
	}

	s.runtimeHub.mu.Lock()
	defer s.runtimeHub.mu.Unlock()
	effectiveBoundID = boundRuntimeID
	if existing := s.runtimeHub.conns[nodeID]; existing != nil && existing != cr {
		if existing.tokenID != cr.tokenID {
			return nil, "", fmt.Errorf("runtime %s is already connected", nodeID)
		}
		old = existing
	}
	if !master && currentID == "" {
		if strings.TrimSpace(cr.tokenID) == "" {
			return nil, "", fmt.Errorf("runtime token id is missing")
		}
		if err := s.cfg.Platform.Store().BindHubRuntimeTokenRuntimeID(ctx, cr.tokenID, nodeID); err != nil {
			return nil, "", err
		}
		effectiveBoundID = nodeID
	}
	s.runtimeHub.conns[nodeID] = cr
	cr.mu.Lock()
	cr.id = nodeID
	cr.mu.Unlock()
	return old, effectiveBoundID, nil
}

func closeRuntimeWS(conn *websocket.Conn, reason string) {
	if conn == nil {
		return
	}
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.ClosePolicyViolation, reason), time.Now().Add(time.Second))
	_ = conn.Close()
}

func (s *Server) handleRuntimeWS(w http.ResponseWriter, r *http.Request) {
	if !s.guard.checkIPAllowed(r.RemoteAddr) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "client IP outside allowlist"})
		return
	}
	if locked, _ := s.guard.isLockedOut(r.RemoteAddr); locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "IP temporarily locked"})
		return
	}
	tokID, boundRuntimeID, master, ok := s.authenticateRuntimeWS(r)
	if !ok {
		s.guard.recordAuthResult(r.RemoteAddr, false)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid runtime token"})
		return
	}
	s.guard.recordAuthResult(r.RemoteAddr, true)

	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	conn, err := up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxRuntimeWSFrameBytes)
	_ = conn.SetReadDeadline(time.Now().Add(runtimePongWait))
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(runtimePongWait))
	})

	s.ServeRuntimeTransport(r.Context(), tokID, boundRuntimeID, master, newWSRuntimeTransport(conn))
}

// ServeRuntimeTransport runs the bidirectional Coordinator <-> Runtime loop over
// any RuntimeTransport (WebSocket or SSH stdio pipe). It blocks until the
// transport closes or context is cancelled.
func (s *Server) ServeRuntimeTransport(ctx context.Context, tokID, boundRuntimeID string, master bool, transport RuntimeTransport) {
	if transport == nil {
		return
	}
	cr := &connectedRuntime{
		tokenID:   tokID,
		transport: transport,
		waiters:   make(map[string]chan RuntimeFrame),
	}
	cr.handshaking.Store(true)

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(runtimePingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				_ = transport.Close()
				return
			case <-ticker.C:
				if err := transport.Ping(); err != nil {
					_ = transport.Close()
					return
				}
			}
		}
	}()

	defer func() {
		close(done)
		_ = transport.Close()
		cr.mu.RLock()
		rtID := cr.id
		cr.mu.RUnlock()
		if rtID != "" {
			removed := false
			s.runtimeHub.mu.Lock()
			onDisc := s.runtimeHub.onDisconnect
			if s.runtimeHub.conns[rtID] == cr {
				delete(s.runtimeHub.conns, rtID)
				removed = true
			}
			s.runtimeHub.mu.Unlock()
			if removed {
				if onDisc != nil {
					onDisc(rtID)
				}
				if s.cfg.Platform != nil {
					_ = s.cfg.Platform.Store().SetRuntimeStatus(context.Background(), rtID, "offline", "")
				}
				s.Broadcast(map[string]any{"kind": "runtime_status", "runtimeId": rtID, "status": "offline", "timestamp": time.Now()})
			}
		}
	}()

	var store *platform.Store
	if s.cfg.Platform != nil {
		store = s.cfg.Platform.Store()
	}

	for {
		raw, err := transport.ReadFrame()
		if err != nil {
			return
		}
		var frame RuntimeFrame
		if err := json.Unmarshal(raw, &frame); err != nil {
			continue
		}

		switch frame.Type {
		case "hello", "heartbeat":
			if frame.Runtime != nil {
				node := *frame.Runtime
				node.ID = strings.TrimSpace(node.ID)
				if frame.Snapshot != nil && frame.Snapshot.Busy {
					node.Status = "busy"
				} else {
					node.Status = "online"
				}
				node.LastSeenAt = time.Now()
				oldConn, newBoundID, identityErr := s.claimRuntimeIdentity(context.Background(), cr, node.ID, boundRuntimeID, master)
				if identityErr != nil {
					_ = transport.CloseReason("runtime identity rejected")
					return
				}
				boundRuntimeID = newBoundID
				if oldConn != nil {
					_ = oldConn.transport.Close()
				}
				cr.mu.Lock()
				cr.node = node
				if frame.Snapshot != nil {
					snap := *frame.Snapshot
					snap.RuntimeID = node.ID
					cr.snapshot = snap
				}
				cr.mu.Unlock()
				if frame.Type == "hello" {
					s.runtimeHub.mu.RLock()
					hook := s.runtimeHub.onFleetFrame
					s.runtimeHub.mu.RUnlock()
					if hook != nil {
						hook(cr, frame)
					}
				}
				cr.handshaking.Store(false)
				if store != nil {
					if saved, uerr := store.UpsertRuntime(context.Background(), node); uerr == nil {
						node = saved
						cr.mu.Lock()
						cr.node = node
						cr.mu.Unlock()
					}
				}

				s.Broadcast(map[string]any{
					"kind":      "runtime_status",
					"runtimeId": node.ID,
					"runtime":   node,
					"snapshot":  frame.Snapshot,
					"timestamp": time.Now(),
				})
			}
			cr.mu.RLock()
			runtimeID := cr.id
			cr.mu.RUnlock()
			if runtimeID != "" && store != nil {
				for _, b := range frame.Bundles {
					if imported, ierr := store.ImportTaskSyncBundleForRuntime(context.Background(), runtimeID, b); ierr == nil {
						s.Broadcast(map[string]any{"kind": "task_synced", "task": imported, "timestamp": time.Now()})
					}
				}
			}

		case "sync_bundle":
			if frame.Bundle != nil && store != nil {
				cr.mu.RLock()
				runtimeID := cr.id
				cr.mu.RUnlock()
				if runtimeID == "" {
					continue
				}
				if imported, ierr := store.ImportTaskSyncBundleForRuntime(context.Background(), runtimeID, *frame.Bundle); ierr == nil {
					s.Broadcast(map[string]any{"kind": "task_synced", "task": imported, "timestamp": time.Now()})
				}
			}

		case "sync_comment":
			if frame.Comment != nil && store != nil {
				cr.mu.RLock()
				runtimeID := cr.id
				cr.mu.RUnlock()
				if runtimeID == "" {
					continue
				}
				if saved, cerr := store.AddTaskCommentForRuntime(context.Background(), runtimeID, *frame.Comment); cerr == nil {
					s.Broadcast(map[string]any{"kind": "comment_added", "comment": saved, "timestamp": time.Now()})
				}
			}

		case "cli_event":
			if frame.CLIEvent != nil {
				ev := *frame.CLIEvent
				cr.mu.Lock()
				if cr.id == "" {
					cr.mu.Unlock()
					continue
				}
				ev.RuntimeID = cr.id
				if frame.Snapshot != nil {
					snap := *frame.Snapshot
					snap.RuntimeID = cr.id
					cr.snapshot = snap
					status := "online"
					if snap.Busy {
						status = "busy"
					}
					if store != nil {
						_ = store.SetRuntimeStatus(context.Background(), cr.id, status, snap.ActiveTaskID)
					}
				}
				cr.mu.Unlock()
				s.Broadcast(ev)
			}

		case "ack":
			if frame.ReqID != "" {
				cr.mu.RLock()
				ch := cr.waiters[frame.ReqID]
				cr.mu.RUnlock()
				if ch != nil {
					select {
					case ch <- frame:
					default:
					}
				}
			}

		case "stream_open", "stream_data", "stream_ack", "stream_close", "sync_delta":
			s.runtimeHub.mu.RLock()
			hook := s.runtimeHub.onFleetFrame
			s.runtimeHub.mu.RUnlock()
			if hook != nil {
				hook(cr, frame)
			}
		}
	}
}

// =============================================================================
// RuntimeClient (Runs Inside Local CLI to Connect Outbound to Cloud pwnterm hub)
// =============================================================================

// RuntimeClientConfig configures an encrypted outbound CLI -> Cloud Hub connection.
type RuntimeClientConfig struct {
	HubURL           string // e.g. "https://board.example.com:8787"
	RuntimeToken     string // Hub-minted revocable "pwn_rt_..." runtime token (legacy master token still accepted for manual connections)
	RuntimeID        string // Persistent stable machine ID (e.g. "rt_macbook")
	RuntimeName      string // Display name (e.g. "macbook-pro")
	Hostname         string
	OSArch           string
	Version          string
	PinnedCertSHA256 string // Optional 64-hex SHA-256 cert pin for self-signed VPS deployments
	Platform         *platform.Service
	Controller       LiveCLIController
	OnStatusChange   func(connected bool, errMsg string)
}

// RuntimeClient maintains a resilient, auto-reconnecting encrypted WebSocket bridge
// from a local PwnTerm CLI session to a remote `pwnterm hub`.
type RuntimeClient struct {
	cfg    RuntimeClientConfig
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu        sync.RWMutex
	connected bool
	lastErr   string
	activeWS  *websocket.Conn
	writeMu   sync.Mutex
}

// StartRuntimeClient launches the background reverse WebSocket client.
func StartRuntimeClient(parentCtx context.Context, cfg RuntimeClientConfig) (*RuntimeClient, error) {
	hubURL := strings.TrimRight(strings.TrimSpace(cfg.HubURL), "/")
	if hubURL == "" {
		return nil, fmt.Errorf("hub URL is required")
	}
	if strings.TrimSpace(cfg.RuntimeToken) == "" {
		return nil, fmt.Errorf("runtime token is required")
	}
	if strings.TrimSpace(cfg.RuntimeID) == "" {
		cfg.RuntimeID = platform.NewID("rt")
	}
	if strings.TrimSpace(cfg.RuntimeName) == "" {
		cfg.RuntimeName = cfg.Hostname
		if cfg.RuntimeName == "" {
			cfg.RuntimeName = cfg.RuntimeID
		}
	}
	cfg.HubURL = hubURL
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	rc := &RuntimeClient{
		cfg:    cfg,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	go rc.loop()
	return rc, nil
}

func (rc *RuntimeClient) HubURL() string { return rc.cfg.HubURL }

func (rc *RuntimeClient) Status() (connected bool, lastErr string) {
	rc.mu.RLock()
	defer rc.mu.RUnlock()
	return rc.connected, rc.lastErr
}

func (rc *RuntimeClient) Close() {
	rc.cancel()
	rc.mu.Lock()
	if rc.activeWS != nil {
		_ = rc.activeWS.Close()
	}
	rc.mu.Unlock()
	<-rc.done
}

func (rc *RuntimeClient) setConnected(ok bool, errMsg string) {
	rc.mu.Lock()
	changed := rc.connected != ok || rc.lastErr != errMsg
	rc.connected = ok
	rc.lastErr = errMsg
	rc.mu.Unlock()
	if changed && rc.cfg.OnStatusChange != nil {
		rc.cfg.OnStatusChange(ok, errMsg)
	}
}

func (rc *RuntimeClient) send(frame RuntimeFrame) error {
	if frame.Timestamp.IsZero() {
		frame.Timestamp = time.Now()
	}
	raw, err := json.Marshal(frame)
	if err != nil {
		return err
	}
	rc.mu.RLock()
	ws := rc.activeWS
	rc.mu.RUnlock()
	if ws == nil {
		return errors.New("hub websocket not connected")
	}
	rc.writeMu.Lock()
	defer rc.writeMu.Unlock()
	_ = ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return ws.WriteMessage(websocket.TextMessage, raw)
}

// PushTaskSync syncs a local PWN-N task and all its assets/findings/evidence/comments up to the Hub.
func (rc *RuntimeClient) PushTaskSync(taskRef string) {
	if rc == nil || rc.cfg.Platform == nil {
		return
	}
	bundle, err := rc.cfg.Platform.Store().ExportTaskSyncBundle(rc.ctx, taskRef)
	if err != nil {
		return
	}
	_ = rc.send(RuntimeFrame{Type: "sync_bundle", Bundle: &bundle})
}

func (rc *RuntimeClient) loop() {
	defer close(rc.done)

	var unsubLive func()
	if rc.cfg.Controller != nil {
		unsubLive = rc.cfg.Controller.SubscribeLive(func(ev LiveCLIEvent) {
			ev.RuntimeID = rc.cfg.RuntimeID
			snap := rc.cfg.Controller.Snapshot()
			snap.RuntimeID = rc.cfg.RuntimeID
			_ = rc.send(RuntimeFrame{
				Type:     "cli_event",
				CLIEvent: &ev,
				Snapshot: &snap,
			})
			// Nested sub-agent step entries are live UI progress only; they do
			// not change durable PWN-N data, so syncing a full task bundle for
			// each one would multiply hub traffic for no benefit.
			if snap.ActiveTaskID != "" &&
				(ev.Kind == "cli_entry_upsert" || ev.Kind == "cli_status") &&
				(ev.Entry == nil || ev.Entry.AgentRunID == "") {
				go rc.PushTaskSync(snap.ActiveTaskID)
			}
		})
	}
	defer func() {
		if unsubLive != nil {
			unsubLive()
		}
	}()

	backoff := time.Second
	for rc.ctx.Err() == nil {
		err := rc.connectAndServeOnce()
		if rc.ctx.Err() != nil {
			rc.setConnected(false, "")
			return
		}
		errMsg := ""
		if err != nil {
			errMsg = err.Error()
		}
		rc.setConnected(false, errMsg)
		select {
		case <-rc.ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 15*time.Second {
			backoff *= 2
		}
	}
}

func buildRuntimeWSTLSConfig(pinnedHex string) (*tls.Config, error) {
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
		InsecureSkipVerify: true, //nolint:gosec // Verified via constant-time SHA-256 leaf certificate pin on every handshake (including resumed sessions) below.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pinBytes) != 1 {
				return fmt.Errorf("server TLS certificate SHA-256 %x does not match pinned fingerprint %x", sum[:], pinBytes)
			}
			return nil
		},
	}, nil
}

func toWebSocketURL(hubURL string) (string, error) {
	u, err := url.Parse(hubURL)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "wss":
		u.Scheme = "wss"
	case "http", "ws":
		u.Scheme = "ws"
	default:
		return "", fmt.Errorf("unsupported hub scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/v1/runtime/ws"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func (rc *RuntimeClient) connectAndServeOnce() error {
	wsURL, err := toWebSocketURL(rc.cfg.HubURL)
	if err != nil {
		return err
	}
	tlsCfg, err := buildRuntimeWSTLSConfig(rc.cfg.PinnedCertSHA256)
	if err != nil {
		return err
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 12 * time.Second,
		TLSClientConfig:  tlsCfg,
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+rc.cfg.RuntimeToken)

	conn, resp, err := dialer.DialContext(rc.ctx, wsURL, hdr)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return err
	}
	conn.SetReadLimit(maxRuntimeWSFrameBytes)

	rc.mu.Lock()
	rc.activeWS = conn
	rc.mu.Unlock()
	defer func() {
		rc.mu.Lock()
		if rc.activeWS == conn {
			rc.activeWS = nil
		}
		rc.mu.Unlock()
		_ = conn.Close()
	}()

	rc.setConnected(true, "")

	// Send initial hello + snapshot + recent local task bundles!
	if err := rc.sendHello(true); err != nil {
		return err
	}

	hbDone := make(chan struct{})
	defer close(hbDone)
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-hbDone:
				return
			case <-rc.ctx.Done():
				return
			case <-ticker.C:
				_ = rc.sendHello(false)
			}
		}
	}()

	for {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var frame RuntimeFrame
		if err := json.Unmarshal(raw, &frame); err != nil {
			continue
		}
		if frame.Type == "command" && frame.Command != nil {
			ackErr := rc.executeCommand(*frame.Command)
			ack := RuntimeFrame{
				Type:  "ack",
				ReqID: frame.ReqID,
				AckOK: ackErr == nil,
			}
			if ackErr != nil {
				ack.AckErr = ackErr.Error()
			}
			_ = rc.send(ack)
		}
	}
}

func (rc *RuntimeClient) sendHello(includeBundles bool) error {
	var snap CLISnapshot
	if rc.cfg.Controller != nil {
		snap = rc.cfg.Controller.Snapshot()
	}
	snap.RuntimeID = rc.cfg.RuntimeID
	if snap.RuntimeName == "" {
		snap.RuntimeName = rc.cfg.RuntimeName
	}
	node := platform.RuntimeNode{
		ID:           rc.cfg.RuntimeID,
		Name:         rc.cfg.RuntimeName,
		Hostname:     rc.cfg.Hostname,
		OSArch:       rc.cfg.OSArch,
		Version:      rc.cfg.Version,
		Cwd:          snap.Cwd,
		Model:        snap.Model,
		ActiveTaskID: snap.ActiveTaskID,
		Capabilities: []string{"live_cli_v1", "kanban_sync_v1", "evidence_bundle_v1"},
	}
	var bundles []platform.TaskSyncBundle
	if includeBundles && rc.cfg.Platform != nil {
		if tasks, err := rc.cfg.Platform.Store().ListTasks(rc.ctx, platform.TaskFilter{Limit: 25}); err == nil {
			for _, tk := range tasks {
				if b, berr := rc.cfg.Platform.Store().ExportTaskSyncBundle(rc.ctx, tk.ID); berr == nil {
					bundles = append(bundles, b)
				}
			}
		}
	}
	frameType := "heartbeat"
	if includeBundles {
		frameType = "hello"
	}
	return rc.send(RuntimeFrame{
		Type:     frameType,
		Runtime:  &node,
		Snapshot: &snap,
		Bundles:  bundles,
	})
}

func (rc *RuntimeClient) executeCommand(cmd RuntimeCommand) error {
	if rc.cfg.Controller == nil {
		return errors.New("interactive CLI controller unavailable on this runtime")
	}
	switch cmd.Action {
	case "prompt":
		if cid := strings.TrimSpace(cmd.ConversationID); cid != "" {
			cc, ok := rc.cfg.Controller.(ConversationController)
			if !ok {
				return errors.New("connected runtime does not support conversation switching")
			}
			if strings.TrimSpace(cc.CurrentConversationID()) != cid {
				if err := cc.OpenConversation(rc.ctx, cid); err != nil {
					return err
				}
			}
		}
		_, err := rc.cfg.Controller.SubmitPrompt(rc.ctx, cmd.TaskRef, cmd.Prompt)
		return err
	case "conversation":
		cid := strings.TrimSpace(cmd.ConversationID)
		if cid == "" {
			return errors.New("conversationId is required")
		}
		cc, ok := rc.cfg.Controller.(ConversationController)
		if !ok {
			return errors.New("connected runtime does not support conversation switching")
		}
		return cc.OpenConversation(rc.ctx, cid)
	case "run_task":
		if cmd.Task != nil && rc.cfg.Platform != nil {
			_, _ = rc.cfg.Platform.Store().ImportTaskSyncBundle(rc.ctx, platform.TaskSyncBundle{Task: *cmd.Task})
		}
		promptText := strings.TrimSpace(cmd.Prompt)
		if promptText == "" && cmd.Task != nil {
			promptText = fmt.Sprintf("Work on issue %s (%s). Goal: %s", cmd.Task.IssueKey, cmd.Task.Name, cmd.Task.Goal)
			if len(cmd.Task.Scope) > 0 {
				promptText += "\nAuthorized scope: " + strings.Join(cmd.Task.Scope, ", ")
			}
		}
		ref := cmd.TaskRef
		if ref == "" && cmd.Task != nil {
			ref = cmd.Task.ID
		}
		_, err := rc.cfg.Controller.SubmitPrompt(rc.ctx, ref, promptText)
		return err
	case "interrupt":
		rc.cfg.Controller.Interrupt()
		return nil
	case "approve":
		if strings.TrimSpace(cmd.ModifiedInput) != "" {
			mod, ok := rc.cfg.Controller.(ApprovalInputModifier)
			if !ok {
				return errors.New("connected runtime does not support modified approval input")
			}
			return mod.ResolveApprovalPromptWithInput(cmd.PromptID, cmd.Choice, cmd.ModifiedInput)
		}
		if !rc.cfg.Controller.ResolveApprovalPrompt(cmd.PromptID, cmd.Choice) {
			return errors.New("no matching pending approval prompt")
		}
		return nil
	default:
		return fmt.Errorf("unknown runtime command %q", cmd.Action)
	}
}
