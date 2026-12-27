package daemon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// FleetManager coordinates multi-node execution, stream multiplexing, cross-node
// TCP/HTTP relay splicing, RoE hash synchronization, and SSH node enrollment.
type FleetManager struct {
	server         *Server
	taskDispatcher func(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error)

	streamMu sync.Mutex
	streams  map[string]*muxStream

	sshMu  sync.Mutex
	sshMgr *SSHNodeManager
}

var _ fleet.BrowserExecutor = (*FleetManager)(nil)

const (
	fleetBrowserOpenTimeout   = 120 * time.Second
	fleetBrowserActionTimeout = 60 * time.Second
	fleetBrowserCloseTimeout  = 20 * time.Second
)

func (s *Server) initFleet(mux *http.ServeMux) {
	fm := &FleetManager{server: s, streams: make(map[string]*muxStream)}
	s.fleetMgr = fm

	s.runtimeHub.mu.Lock()
	s.runtimeHub.onFleetFrame = fm.onFleetFrame
	s.runtimeHub.onDisconnect = fm.onDisconnect
	s.runtimeHub.mu.Unlock()

	mux.HandleFunc("/api/v1/fleet/nodes", s.withAuth(fm.handleFleetNodes))
	mux.HandleFunc("/api/v1/fleet/nodes/", s.withAuth(fm.handleFleetNodeSubroutes))
	mux.HandleFunc("/api/v1/fleet/audit", s.withAuth(fm.handleFleetAudit))
}

func (s *Server) closeFleet() {
	if s == nil || s.fleetMgr == nil {
		return
	}
	s.fleetMgr.close()
}

func (m *FleetManager) close() {
	m.sshMu.Lock()
	ssh := m.sshMgr
	m.sshMgr = nil
	m.sshMu.Unlock()
	if ssh != nil {
		ssh.Close()
	}
	m.streamMu.Lock()
	streams := m.streams
	m.streams = make(map[string]*muxStream)
	m.streamMu.Unlock()
	for _, st := range streams {
		st.close("cancelled", "server shutting down")
	}
}

func (m *FleetManager) SetTaskDispatcher(fn func(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error)) {
	m.taskDispatcher = fn
}

func (m *FleetManager) store() *platform.Store {
	if m == nil || m.server == nil || m.server.cfg.Platform == nil {
		return nil
	}
	return m.server.cfg.Platform.Store()
}

// =============================================================================
// RuntimeHub hooks: stream frames + sync_delta + hello RoE push
// =============================================================================

func (m *FleetManager) onFleetFrame(cr *connectedRuntime, frame RuntimeFrame) {
	switch frame.Type {
	case "hello":
		cr.mu.RLock()
		rtID := cr.id
		cr.mu.RUnlock()
		if rtID != "" {
			m.pushActiveRoETo(context.Background(), cr)
		}
	case "stream_open":
		m.onStreamOpen(cr, frame.StreamOpen)
	case "stream_data":
		m.onStreamData(cr, frame.StreamData)
	case "stream_ack":
		m.onStreamAck(frame.StreamAck)
	case "stream_close":
		m.onStreamClose(cr, frame.StreamClose)
	case "sync_delta":
		m.onSyncDelta(cr, frame.SyncDelta)
	}
}

func (m *FleetManager) onDisconnect(runtimeID string) {
	m.streamMu.Lock()
	for id, st := range m.streams {
		if st.runtimeID == runtimeID || st.srcRuntimeID == runtimeID || st.viaRuntimeID == runtimeID {
			delete(m.streams, id)
			st.close("dial_error", "runtime disconnected")
		}
	}
	m.streamMu.Unlock()
}

func (m *FleetManager) sendTo(runtimeID string, f RuntimeFrame) error {
	return m.server.runtimeHub.SendFrame(runtimeID, f)
}

func (m *FleetManager) pushActiveRoETo(ctx context.Context, cr *connectedRuntime) {
	store := m.store()
	if store == nil || cr == nil {
		return
	}
	tasks, err := store.ListTasks(ctx, platform.TaskFilter{Limit: 50})
	if err != nil {
		return
	}
	for _, tk := range tasks {
		if strings.TrimSpace(tk.ID) == "" {
			continue
		}
		roeVer, rerr := store.GetActiveRoE(ctx, tk.ID)
		if rerr != nil || roeVer.Hash == "" {
			continue
		}
		_ = cr.send(RuntimeFrame{
			Type: "sync_roe",
			RoESync: &fleet.RoESyncPayload{
				TaskID:      tk.ID,
				RoEHash:     roeVer.Hash,
				ScopePolicy: roeVer.RoE.DeriveScopePolicy(),
				RoE:         &roeVer,
			},
		})
	}
}

// SyncTaskRoE broadcasts the active RoE scope for taskID to all connected runtimes.
func (m *FleetManager) SyncTaskRoE(ctx context.Context, taskID string) {
	m.pushRoEForTask(ctx, taskID)
}

func (m *FleetManager) pushRoEForTask(ctx context.Context, taskID string) {
	store := m.store()
	if store == nil || strings.TrimSpace(taskID) == "" {
		return
	}
	roeVer, err := store.GetActiveRoE(ctx, taskID)
	if err != nil || roeVer.Hash == "" {
		return
	}
	m.server.runtimeHub.BroadcastFrame(RuntimeFrame{
		Type: "sync_roe",
		RoESync: &fleet.RoESyncPayload{
			TaskID:      taskID,
			RoEHash:     roeVer.Hash,
			ScopePolicy: roeVer.RoE.DeriveScopePolicy(),
			RoE:         &roeVer,
		},
	})
}

// =============================================================================
// Multiplexed stream table
// =============================================================================

type muxStream struct {
	id           string
	runtimeID    string // runtime this stream sends to / receives from
	kind         string
	taskID       string
	target       string
	roeHash      string
	srcRuntimeID string
	viaRuntimeID string
	peerID       string // splice counterpart stream id

	readCh   chan []byte // DialViaNode consumer
	closeCh  chan struct{}
	closeOnc sync.Once
	closeErr string

	mu     sync.Mutex
	cond   *sync.Cond
	sent   int64
	acked  int64
	seq    int64
	closed bool

	bytesTX int64
	bytesRX int64
	started time.Time
	auditID string
}

func (m *FleetManager) newStream(runtimeID, kind, taskID, target, roeHash, src, via string) *muxStream {
	st := &muxStream{
		id:           "s_" + platform.NewID("str")[4:],
		runtimeID:    runtimeID,
		kind:         kind,
		taskID:       taskID,
		target:       target,
		roeHash:      roeHash,
		srcRuntimeID: src,
		viaRuntimeID: via,
		readCh:       make(chan []byte, 64),
		closeCh:      make(chan struct{}),
		started:      time.Now(),
	}
	st.cond = sync.NewCond(&st.mu)
	m.streamMu.Lock()
	m.streams[st.id] = st
	m.streamMu.Unlock()
	return st
}

func (m *FleetManager) getStream(id string) *muxStream {
	m.streamMu.Lock()
	defer m.streamMu.Unlock()
	return m.streams[id]
}

func (m *FleetManager) dropStream(id string) {
	m.streamMu.Lock()
	delete(m.streams, id)
	m.streamMu.Unlock()
}

func (st *muxStream) close(code, reason string) {
	st.closeOnc.Do(func() {
		st.mu.Lock()
		st.closed = true
		st.closeErr = reason
		st.cond.Broadcast()
		st.mu.Unlock()
		close(st.closeCh)
	})
}

func (m *FleetManager) onStreamOpen(cr *connectedRuntime, open *fleet.StreamOpenPayload) {
	if open == nil || open.StreamID == "" {
		return
	}
	cr.mu.RLock()
	srcID := cr.id
	cr.mu.RUnlock()

	// Only tcp_relay opens are routed through the Coordinator splice table.
	if open.Kind != fleet.StreamTCP {
		return
	}
	viaRef := strings.TrimSpace(open.ViaRuntimeID)
	if viaRef == "" {
		// No relay target specified: fail closed.
		_ = m.sendTo(srcID, RuntimeFrame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: open.StreamID, Code: "roe_denied", Error: "missing via runtime"}})
		return
	}

	taskID := strings.TrimSpace(open.TaskID)
	roeHash := strings.TrimSpace(open.RoEHash)

	// Coordinator-side RoE validation (fail closed).
	if reason, ok := m.validateRelayTarget(context.Background(), taskID, roeHash, open.Target); !ok {
		m.recordAudit(taskID, srcID, viaRef, open.Target, roeHash, "denied", reason, 0, 0, 0)
		_ = m.sendTo(srcID, RuntimeFrame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: open.StreamID, Code: "roe_denied", Error: reason}})
		return
	}

	viaNode, err := m.resolveOnlineNode(context.Background(), viaRef)
	if err != nil {
		m.recordAudit(taskID, srcID, viaRef, open.Target, roeHash, "dial_error", err.Error(), 0, 0, 0)
		_ = m.sendTo(srcID, RuntimeFrame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: open.StreamID, Code: "dial_error", Error: err.Error()}})
		return
	}

	// Source stream (already open from A) and destination stream (to B).
	srcStream := m.newStream(srcID, open.Kind, taskID, open.Target, roeHash, srcID, viaNode.ID)
	srcStream.id = open.StreamID // reuse A's stream id
	m.streamMu.Lock()
	delete(m.streams, srcStream.id)
	m.streams[srcStream.id] = srcStream
	m.streamMu.Unlock()

	dstStream := m.newStream(viaNode.ID, open.Kind, taskID, open.Target, roeHash, srcID, viaNode.ID)
	srcStream.peerID = dstStream.id
	dstStream.peerID = srcStream.id
	auditID := m.recordAudit(taskID, srcID, viaNode.ID, open.Target, roeHash, "allowed", "", 0, 0, 0)
	srcStream.auditID = auditID
	dstStream.auditID = auditID

	if err := m.sendTo(viaNode.ID, RuntimeFrame{
		Type: "stream_open",
		StreamOpen: &fleet.StreamOpenPayload{
			StreamID:     dstStream.id,
			Kind:         fleet.StreamTCP,
			TaskID:       taskID,
			SrcRuntimeID: srcID,
			ViaRuntimeID: viaNode.ID,
			Target:       open.Target,
			RoEHash:      roeHash,
		},
	}); err != nil {
		m.recordAudit(taskID, srcID, viaNode.ID, open.Target, roeHash, "dial_error", err.Error(), 0, 0, 0)
		_ = m.sendTo(srcID, RuntimeFrame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: open.StreamID, Code: "dial_error", Error: err.Error()}})
	}
}

func (m *FleetManager) onStreamData(cr *connectedRuntime, sd *fleet.StreamDataPayload) {
	if sd == nil || sd.StreamID == "" {
		return
	}
	st := m.getStream(sd.StreamID)
	if st == nil {
		return
	}
	dataLen := int64(len(sd.Data))
	st.mu.Lock()
	st.bytesRX += dataLen
	consumedBytes := st.bytesRX
	st.mu.Unlock()
	if st.peerID != "" {
		peer := m.getStream(st.peerID)
		if peer != nil {
			_ = m.sendTo(peer.runtimeID, RuntimeFrame{
				Type:       "stream_data",
				StreamData: &fleet.StreamDataPayload{StreamID: peer.id, Seq: sd.Seq, Channel: sd.Channel, Data: sd.Data, ExitCode: sd.ExitCode, EOF: sd.EOF},
			})
			peer.mu.Lock()
			peer.bytesTX += dataLen
			peer.mu.Unlock()
		}
		if sd.EOF {
			st.close("ok", "")
		}
		return
	}
	// Consumer stream (DialViaNode or StreamExec): deliver non-empty bytes + ack consumed.
	// The ack is sent asynchronously so the RuntimeHub read loop never blocks while a
	// sender (e.g. a drone mid-exec) is not yet reading its inbound frames.
	if len(sd.Data) > 0 {
		select {
		case st.readCh <- sd.Data:
		default:
		}
	}
	go func(rtID, streamID string, consumed int64) {
		_ = m.sendTo(rtID, RuntimeFrame{Type: "stream_ack", StreamAck: &fleet.StreamAckPayload{StreamID: streamID, ConsumedBytes: consumed}})
	}(st.runtimeID, st.id, consumedBytes)
	if sd.EOF {
		st.close("ok", "")
	}
}

func (m *FleetManager) onStreamAck(sa *fleet.StreamAckPayload) {
	if sa == nil || sa.StreamID == "" {
		return
	}
	st := m.getStream(sa.StreamID)
	if st == nil {
		return
	}
	st.mu.Lock()
	if sa.ConsumedBytes > st.acked {
		st.acked = sa.ConsumedBytes
	}
	st.cond.Broadcast()
	st.mu.Unlock()
	if st.peerID != "" {
		if peer := m.getStream(st.peerID); peer != nil {
			_ = m.sendTo(peer.runtimeID, RuntimeFrame{Type: "stream_ack", StreamAck: &fleet.StreamAckPayload{StreamID: peer.id, ConsumedBytes: sa.ConsumedBytes}})
		}
	}
}

func (m *FleetManager) onStreamClose(cr *connectedRuntime, sc *fleet.StreamClosePayload) {
	if sc == nil || sc.StreamID == "" {
		return
	}
	st := m.getStream(sc.StreamID)
	if st == nil {
		return
	}
	if st.peerID != "" {
		if peer := m.getStream(st.peerID); peer != nil {
			_ = m.sendTo(peer.runtimeID, RuntimeFrame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: peer.id, Code: sc.Code, Error: sc.Error}})
		}
	}
	m.finishAudit(st, sc.Code)
	st.close(sc.Code, sc.Error)
	if st.peerID != "" {
		if peer := m.getStream(st.peerID); peer != nil {
			peer.close(sc.Code, sc.Error)
		}
	}
	m.dropStream(st.id)
	if st.peerID != "" {
		m.dropStream(st.peerID)
	}
}

func (m *FleetManager) validateRelayTarget(ctx context.Context, taskID, roeHash, target string) (string, bool) {
	store := m.store()
	if store == nil {
		return "coordinator store unavailable", false
	}
	if taskID == "" {
		return "task id required for relay", false
	}
	roeVer, err := store.GetActiveRoE(ctx, taskID)
	if err != nil {
		return "no active RoE for task", false
	}
	if roeHash == "" || roeVer.Hash == "" || !strings.EqualFold(roeVer.Hash, roeHash) {
		return "roe hash mismatch", false
	}
	if ok, reason := platform.EvaluateScope(roeVer.RoE.DeriveScopePolicy(), target); !ok {
		return reason, false
	}
	return "", true
}

func (m *FleetManager) recordAudit(taskID, src, via, target, roeHash, outcome, reason string, tx, rx, dur int64) string {
	store := m.store()
	if store == nil {
		return ""
	}
	rec, err := store.RecordRelayAudit(context.Background(), platform.RelayAuditRecord{
		TaskID: taskID, SrcRuntimeID: src, ViaRuntimeID: via, Target: target,
		RoEHash: roeHash, Outcome: outcome, Reason: reason, BytesTX: tx, BytesRX: rx, DurationMS: dur,
	})
	if err != nil {
		return ""
	}
	return rec.ID
}

func (m *FleetManager) finishAudit(st *muxStream, code string) {
	store := m.store()
	if store == nil {
		return
	}
	dur := time.Since(st.started).Milliseconds()
	outcome := "closed"
	if code != "" && code != "ok" {
		outcome = code
	}
	st.mu.Lock()
	bytesTX, bytesRX := st.bytesTX, st.bytesRX
	st.mu.Unlock()
	_, _ = store.RecordRelayAudit(context.Background(), platform.RelayAuditRecord{
		ID: st.auditID, TaskID: st.taskID, SrcRuntimeID: st.srcRuntimeID, ViaRuntimeID: st.viaRuntimeID,
		Target: st.target, RoEHash: st.roeHash, Outcome: outcome, BytesTX: bytesTX, BytesRX: bytesRX, DurationMS: dur,
	})
}

// =============================================================================
// sync_delta persistence
// =============================================================================

func (m *FleetManager) onSyncDelta(cr *connectedRuntime, delta *fleet.SyncDeltaPayload) {
	if delta == nil {
		return
	}
	store := m.store()
	if store == nil {
		return
	}
	cr.mu.RLock()
	rtID := cr.id
	cr.mu.RUnlock()
	ctx := context.Background()

	for _, a := range delta.Assets {
		a.TaskID = delta.TaskID
		a.RuntimeID = rtID
		a.ViaRuntimeID = delta.ViaRuntimeID
		_, _ = store.UpsertAsset(ctx, a)
	}
	for _, t := range delta.Traffic {
		t.TaskID = delta.TaskID
		t.RuntimeID = rtID
		t.ViaRuntimeID = delta.ViaRuntimeID
		_, _ = store.AddTraffic(ctx, t)
	}
	for _, e := range delta.Evidence {
		e.TaskID = delta.TaskID
		e.RuntimeID = rtID
		e.ViaRuntimeID = delta.ViaRuntimeID
		_, _ = store.AddEvidence(ctx, e)
	}
	for _, a := range delta.Artifacts {
		a.TaskID = delta.TaskID
		a.RuntimeID = rtID
		a.ViaRuntimeID = delta.ViaRuntimeID
		_, _ = store.SaveArtifact(ctx, a, nil)
	}
	for _, c := range delta.SessionChunks {
		_, _ = store.AppendStoredSessionChunk(ctx, c)
	}
	m.server.Broadcast(map[string]any{"kind": "fleet_delta", "runtimeId": rtID, "taskId": delta.TaskID, "timestamp": time.Now()})
}

// =============================================================================
// FleetExecutor implementation
// =============================================================================

func (m *FleetManager) ListNodes(ctx context.Context) ([]platform.RuntimeNode, error) {
	store := m.store()
	nodes, err := store.ListRuntimes(ctx)
	if err != nil {
		return nil, err
	}
	live := m.server.runtimeHub.ConnectedNodes()
	liveByID := make(map[string]platform.RuntimeNode, len(live))
	for _, n := range live {
		liveByID[n.ID] = n
	}
	for i := range nodes {
		if ln, ok := liveByID[nodes[i].ID]; ok {
			nodes[i].Status = ln.Status
			nodes[i].Capabilities = ln.Capabilities
			nodes[i].Role = ln.Role
			nodes[i].Tags = ln.Tags
			nodes[i].EgressIP = ln.EgressIP
			nodes[i].InternalCIDRs = ln.InternalCIDRs
			nodes[i].Tools = ln.Tools
			nodes[i].Transport = ln.Transport
			nodes[i].ActiveSessions = ln.ActiveSessions
			nodes[i].ActiveListeners = ln.ActiveListeners
		}
	}
	return nodes, nil
}

func (m *FleetManager) ResolveNode(ctx context.Context, ref string) (platform.RuntimeNode, bool) {
	nodes, err := m.ListNodes(ctx)
	if err != nil {
		return platform.RuntimeNode{}, false
	}
	return fleet.ResolveNode(nodes, ref)
}

func (m *FleetManager) resolveOnlineNode(ctx context.Context, ref string) (platform.RuntimeNode, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return platform.RuntimeNode{}, fmt.Errorf("empty node ref")
	}
	if m.server.runtimeHub.IsOnline(ref) {
		n, ok := m.ResolveNode(ctx, ref)
		if ok {
			return n, nil
		}
	}
	// Resolve by ID/name/role against stored nodes even if offline check missed.
	n, ok := m.ResolveNode(ctx, ref)
	if !ok {
		return platform.RuntimeNode{}, fmt.Errorf("runtime %q is offline", ref)
	}
	if !m.server.runtimeHub.IsOnline(n.ID) {
		return platform.RuntimeNode{}, fmt.Errorf("runtime %q is offline", ref)
	}
	return n, nil
}

func (m *FleetManager) AddSSHNode(ctx context.Context, req fleet.SSHNodeAddRequest) (platform.RuntimeNode, error) {
	m.sshMu.Lock()
	if m.sshMgr == nil {
		m.sshMgr = NewSSHNodeManager(m.server)
	}
	ssh := m.sshMgr
	m.sshMu.Unlock()
	return ssh.AddNode(ctx, req)
}

func (m *FleetManager) RemoveNode(ctx context.Context, ref string) error {
	node, ok := m.ResolveNode(ctx, ref)
	if !ok {
		return fmt.Errorf("runtime %q not found", ref)
	}
	m.server.runtimeHub.DisconnectRuntime(node.ID)
	m.sshMu.Lock()
	ssh := m.sshMgr
	m.sshMu.Unlock()
	if ssh != nil {
		ssh.RemoveNode(node.ID)
	}
	store := m.store()
	if store != nil {
		return store.DeleteRuntime(ctx, node.ID)
	}
	return nil
}

func (m *FleetManager) SetDefaultRelay(ctx context.Context, nodeRef, viaRef string) error {
	node, ok := m.ResolveNode(ctx, nodeRef)
	if !ok {
		return fmt.Errorf("runtime %q not found", nodeRef)
	}
	store := m.store()
	if viaRef == "" || strings.EqualFold(viaRef, "none") {
		return store.SetRuntimeDefaultVia(ctx, node.ID, "")
	}
	via, ok := m.ResolveNode(ctx, viaRef)
	if !ok {
		return fmt.Errorf("relay runtime %q not found", viaRef)
	}
	return store.SetRuntimeDefaultVia(ctx, node.ID, via.ID)
}

func (m *FleetManager) MintNodeToken(ctx context.Context, name, role string) (string, string, string, error) {
	store := m.store()
	runtimeID := platform.NewID("rt")
	meta, plain, err := store.CreateHubRuntimeToken(ctx, name, runtimeID)
	if err != nil {
		return "", "", "", err
	}
	_, _ = store.UpsertRuntime(ctx, platform.RuntimeNode{
		ID: runtimeID, Name: strings.TrimSpace(name), Role: fleet.NormalizeRole(role),
		Transport: fleet.TransportWS, Status: "offline",
	})
	return meta.ID, plain, runtimeID, nil
}

func (m *FleetManager) resolveEffectiveViaID(ctx context.Context, node platform.RuntimeNode, viaRef string) (string, error) {
	ref := fleet.CleanNodeRef(viaRef)
	if ref == "" {
		ref = fleet.CleanNodeRef(node.DefaultVia)
	}
	if ref == "" || strings.EqualFold(ref, "none") || strings.EqualFold(ref, "direct") {
		return "", nil
	}
	viaNode, err := m.resolveOnlineNode(ctx, ref)
	if err != nil {
		return "", err
	}
	return viaNode.ID, nil
}

func (m *FleetManager) ExecOnNode(ctx context.Context, nodeRef, viaRef, taskID, command string, timeout time.Duration, onChunk func(channel, text string)) (fleet.RemoteExecResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteExecResult{}, err
	}
	effectiveViaID, err := m.resolveEffectiveViaID(ctx, node, viaRef)
	if err != nil {
		return fleet.RemoteExecResult{}, err
	}
	req := fleet.RemoteExecRequest{TaskID: taskID, Command: command, ViaRuntimeID: effectiveViaID, TimeoutMS: timeout.Milliseconds()}
	if roeHash, ok := m.roeHashForTask(ctx, taskID); ok {
		req.RoEHash = roeHash
	}

	var streamID string
	var st *muxStream
	var chunkDone chan struct{}
	if onChunk != nil {
		streamID = "x_" + platform.NewID("x")[4:]
		st = m.newStream(node.ID, fleet.StreamExec, taskID, "", "", "", "")
		m.streamMu.Lock()
		delete(m.streams, st.id)
		st.id = streamID
		m.streams[st.id] = st
		m.streamMu.Unlock()
		chunkDone = make(chan struct{})
		go func() {
			defer close(chunkDone)
			for {
				select {
				case b := <-st.readCh:
					onChunk("stdout", string(b))
					continue
				default:
				}
				select {
				case b := <-st.readCh:
					onChunk("stdout", string(b))
				case <-st.closeCh:
					for {
						select {
						case b := <-st.readCh:
							onChunk("stdout", string(b))
						default:
							return
						}
					}
				}
			}
		}()
		req.StreamID = streamID
	}

	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "exec", Payload: payload}, timeout+15*time.Second)
	if st != nil {
		m.dropStream(st.id)
		st.close("ok", "")
		<-chunkDone
	}
	if err != nil {
		return fleet.RemoteExecResult{}, err
	}
	var res fleet.RemoteExecResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return fleet.RemoteExecResult{}, err
	}
	return res, nil
}

func (m *FleetManager) roeHashForTask(ctx context.Context, taskID string) (string, bool) {
	store := m.store()
	if store == nil || taskID == "" {
		return "", false
	}
	roeVer, err := store.GetActiveRoE(ctx, taskID)
	if err != nil || roeVer.Hash == "" {
		return "", false
	}
	return roeVer.Hash, true
}

func (m *FleetManager) HTTPRequestOnNode(ctx context.Context, nodeRef, viaRef string, req fleet.RemoteHTTPRequest) (fleet.RemoteHTTPResponse, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	effectiveViaID, err := m.resolveEffectiveViaID(ctx, node, firstStr(viaRef, req.ViaRuntimeID))
	if err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	req.ViaRuntimeID = effectiveViaID
	if req.RoEHash == "" {
		if h, ok := m.roeHashForTask(ctx, req.TaskID); ok {
			req.RoEHash = h
		}
	}
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "http_request", Payload: payload}, 30*time.Second)
	if err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	var res fleet.RemoteHTTPResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		return fleet.RemoteHTTPResponse{}, err
	}
	return res, nil
}

// BrowserOpenOnNode starts a controlled browser session on a Fleet node. The
// drone enforces the task's synced RoE scope through a per-session egress
// gateway; a non-empty effective via routes browser traffic over the relay.
// Remote browser sessions require an active task with a synced RoE.
func (m *FleetManager) BrowserOpenOnNode(ctx context.Context, nodeRef, viaRef string, req fleet.RemoteBrowserOpenRequest) (fleet.RemoteBrowserResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	effectiveViaID, err := m.resolveEffectiveViaID(ctx, node, firstStr(viaRef, req.ViaRuntimeID))
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	if req.TaskID == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("remote browser requires an active task with a synced RoE")
	}
	req.ViaRuntimeID = effectiveViaID
	if req.RoEHash == "" {
		if h, ok := m.roeHashForTask(ctx, req.TaskID); ok {
			req.RoEHash = h
		}
	}
	if strings.TrimSpace(req.RoEHash) == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("remote browser requires an active RoE for task %s", req.TaskID)
	}
	// Drones only receive the task scope when they connect (hello) unless a RoE
	// is explicitly synced; push the current scope now so a browser session
	// opened for a newer task is not rejected as unsynced. Frames written here
	// precede the browser_open command on the same ordered transport.
	m.pushRoEForTask(ctx, req.TaskID)
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "browser_open", Payload: payload}, fleetBrowserOpenTimeout)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return decodeBrowserRPCResult(raw, node.ID, effectiveViaID)
}

// BrowserActionOnNode runs one browser tool action against a remote session.
func (m *FleetManager) BrowserActionOnNode(ctx context.Context, nodeRef string, req fleet.RemoteBrowserActionRequest) (fleet.RemoteBrowserResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	if strings.TrimSpace(req.SessionID) == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("remote browser action requires a session id")
	}
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "browser_action", Payload: payload}, fleetBrowserActionTimeout)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return decodeBrowserRPCResult(raw, node.ID, "")
}

// BrowserCloseOnNode closes a remote browser session and its drone-side
// browser process, scope gateway, and via tunnel proxy.
func (m *FleetManager) BrowserCloseOnNode(ctx context.Context, nodeRef string, req fleet.RemoteBrowserCloseRequest) (fleet.RemoteBrowserResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	if strings.TrimSpace(req.SessionID) == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("remote browser close requires a session id")
	}
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "browser_close", Payload: payload}, fleetBrowserCloseTimeout)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return decodeBrowserRPCResult(raw, node.ID, "")
}

func decodeBrowserRPCResult(raw json.RawMessage, runtimeID, viaID string) (fleet.RemoteBrowserResult, error) {
	var res fleet.RemoteBrowserResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("decode remote browser result: %w", err)
	}
	if res.RuntimeID == "" {
		res.RuntimeID = runtimeID
	}
	if res.ViaRuntimeID == "" {
		res.ViaRuntimeID = viaID
	}
	return res, nil
}

func (m *FleetManager) DialViaNode(ctx context.Context, viaRef, taskID, scopeTarget, hostPort string) (net.Conn, error) {
	via, err := m.resolveOnlineNode(ctx, viaRef)
	if err != nil {
		return nil, err
	}
	roeHash, _ := m.roeHashForTask(ctx, taskID)
	if reason, ok := m.validateRelayTarget(ctx, taskID, roeHash, scopeTarget); !ok {
		m.recordAudit(taskID, "", via.ID, scopeTarget, roeHash, "denied", reason, 0, 0, 0)
		return nil, fmt.Errorf("relay denied: %s", reason)
	}
	auditID := m.recordAudit(taskID, "", via.ID, scopeTarget, roeHash, "allowed", "", 0, 0, 0)
	st := m.newStream(via.ID, fleet.StreamTCP, taskID, hostPort, roeHash, "", via.ID)
	st.auditID = auditID
	if err := m.sendTo(via.ID, RuntimeFrame{
		Type: "stream_open",
		StreamOpen: &fleet.StreamOpenPayload{
			StreamID: st.id, Kind: fleet.StreamTCP, TaskID: taskID, ViaRuntimeID: via.ID,
			Target: hostPort, RoEHash: roeHash,
		},
	}); err != nil {
		m.dropStream(st.id)
		return nil, err
	}
	return &relayNetConn{st: st, m: m}, nil
}

// relayNetConn adapts a Coordinator-side mux stream into a net.Conn.
type relayNetConn struct {
	st     *muxStream
	m      *FleetManager
	readMu sync.Mutex
	buf    []byte
}

func (c *relayNetConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		return n, nil
	}
	// Drain buffered chunks strictly in FIFO order before checking closeCh.
	select {
	case b := <-c.st.readCh:
		n := copy(p, b)
		if n < len(b) {
			c.buf = append(c.buf[:0], b[n:]...)
		}
		return n, nil
	default:
	}
	select {
	case b := <-c.st.readCh:
		n := copy(p, b)
		if n < len(b) {
			c.buf = append(c.buf[:0], b[n:]...)
		}
		return n, nil
	case <-c.st.closeCh:
		select {
		case b := <-c.st.readCh:
			n := copy(p, b)
			if n < len(b) {
				c.buf = append(c.buf[:0], b[n:]...)
			}
			return n, nil
		default:
		}
		return 0, io.EOF
	}
}

func (c *relayNetConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.st.mu.Lock()
	for c.st.sent-c.st.acked+int64(len(p)) > fleet.DefaultStreamWindowBytes && !c.st.closed {
		c.st.cond.Wait()
	}
	if c.st.closed {
		c.st.mu.Unlock()
		return 0, net.ErrClosed
	}
	c.st.seq++
	seq := c.st.seq
	c.st.sent += int64(len(p))
	c.st.mu.Unlock()
	err := c.m.sendTo(c.st.runtimeID, RuntimeFrame{
		Type:       "stream_data",
		StreamData: &fleet.StreamDataPayload{StreamID: c.st.id, Seq: seq, Channel: "raw", Data: p},
	})
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *relayNetConn) Close() error {
	c.m.finishAudit(c.st, "ok")
	_ = c.m.sendTo(c.st.runtimeID, RuntimeFrame{Type: "stream_close", StreamClose: &fleet.StreamClosePayload{StreamID: c.st.id, Code: "ok"}})
	c.st.close("ok", "")
	c.m.dropStream(c.st.id)
	return nil
}

func (c *relayNetConn) LocalAddr() net.Addr              { return fleetAddr("coordinator") }
func (c *relayNetConn) RemoteAddr() net.Addr             { return fleetAddr("relay:" + c.st.viaRuntimeID) }
func (c *relayNetConn) SetDeadline(time.Time) error      { return nil }
func (c *relayNetConn) SetReadDeadline(time.Time) error  { return nil }
func (c *relayNetConn) SetWriteDeadline(time.Time) error { return nil }

type fleetAddr string

func (a fleetAddr) Network() string { return "relay" }
func (a fleetAddr) String() string  { return string(a) }

func (m *FleetManager) OpenRemoteSession(ctx context.Context, nodeRef, viaRef string, req fleet.RemoteSessionOpenRequest) (fleet.RemoteSessionResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	req.ViaRuntimeID = viaRef
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "session_open", Payload: payload}, 30*time.Second)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	var res fleet.RemoteSessionResult
	_ = json.Unmarshal(raw, &res)
	return res, nil
}

func (m *FleetManager) SendRemoteSession(ctx context.Context, nodeRef string, req fleet.RemoteSessionSendRequest) (fleet.RemoteSessionResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "session_send", Payload: payload}, 30*time.Second)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	var res fleet.RemoteSessionResult
	_ = json.Unmarshal(raw, &res)
	return res, nil
}

func (m *FleetManager) ReadRemoteSession(ctx context.Context, nodeRef string, req fleet.RemoteSessionReadRequest) (fleet.RemoteSessionResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "session_read", Payload: payload}, 30*time.Second)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	var res fleet.RemoteSessionResult
	_ = json.Unmarshal(raw, &res)
	return res, nil
}

func (m *FleetManager) ResizeRemoteSession(ctx context.Context, nodeRef string, req fleet.RemoteSessionResizeRequest) error {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(req)
	_, err = m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "session_resize", Payload: payload}, 10*time.Second)
	return err
}

func (m *FleetManager) CloseRemoteSession(ctx context.Context, nodeRef, sessionID string) (fleet.RemoteSessionResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	payload, _ := json.Marshal(fleet.RemoteSessionCloseRequest{SessionID: sessionID})
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "session_close", Payload: payload}, 15*time.Second)
	if err != nil {
		return fleet.RemoteSessionResult{}, err
	}
	var res fleet.RemoteSessionResult
	_ = json.Unmarshal(raw, &res)
	return res, nil
}

func (m *FleetManager) OpenRemoteListener(ctx context.Context, nodeRef string, req fleet.RemoteListenerOpenRequest) (fleet.RemoteListenerResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	payload, _ := json.Marshal(req)
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "listener_open", Payload: payload}, 15*time.Second)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	var res fleet.RemoteListenerResult
	_ = json.Unmarshal(raw, &res)
	return res, nil
}

func (m *FleetManager) ListRemoteListeners(ctx context.Context, nodeRef, taskID string) (fleet.RemoteListenerResult, error) {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	payload, _ := json.Marshal(fleet.RemoteListenerListRequest{TaskID: taskID})
	raw, err := m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "listener_list", Payload: payload}, 10*time.Second)
	if err != nil {
		return fleet.RemoteListenerResult{}, err
	}
	var res fleet.RemoteListenerResult
	_ = json.Unmarshal(raw, &res)
	return res, nil
}

func (m *FleetManager) CloseRemoteListener(ctx context.Context, nodeRef, taskID, listenerID string) error {
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return err
	}
	payload, _ := json.Marshal(fleet.RemoteListenerCloseRequest{TaskID: taskID, ListenerID: listenerID})
	_, err = m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "listener_close", Payload: payload}, 10*time.Second)
	return err
}

func (m *FleetManager) DispatchNodeTask(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error) {
	if m.taskDispatcher != nil {
		return m.taskDispatcher(ctx, nodeRef, viaRef, taskID, instruction, background)
	}
	node, err := m.resolveOnlineNode(ctx, nodeRef)
	if err != nil {
		return "", err
	}
	payload, _ := json.Marshal(map[string]any{"instruction": instruction, "background": background, "taskId": taskID, "via": viaRef})
	_, err = m.server.runtimeHub.CallRaw(ctx, node.ID, RuntimeCommand{Action: "run_task", TaskRef: taskID, Prompt: instruction, Payload: payload}, 15*time.Second)
	if err != nil {
		return "", err
	}
	return "dispatched:" + node.ID, nil
}

// =============================================================================
// HTTP fleet routes
// =============================================================================

func (m *FleetManager) handleFleetNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		nodes, err := m.ListNodes(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
	case http.MethodPost:
		var rawBody []byte
		if r.Body != nil {
			rawBody, _ = io.ReadAll(io.LimitReader(r.Body, 1<<20))
		}
		var body struct {
			Action string                   `json:"action"`
			SSH    *fleet.SSHNodeAddRequest `json:"ssh,omitempty"`
			Name   string                   `json:"name,omitempty"`
			Role   string                   `json:"role,omitempty"`
		}
		_ = json.Unmarshal(rawBody, &body)
		switch body.Action {
		case "add_ssh":
			var sshReq fleet.SSHNodeAddRequest
			if body.SSH != nil {
				sshReq = *body.SSH
			} else {
				_ = json.Unmarshal(rawBody, &sshReq)
			}
			if strings.TrimSpace(sshReq.Target) == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target (user@host) is required"})
				return
			}
			// Auto-upload defaults to true for API/Web callers that omit the
			// field, while preserving the CLI's explicit --no-upload opt-out.
			if !sshReq.AutoUpload && !sshReq.DisableUpload {
				sshReq.AutoUpload = true
			}
			node, err := m.AddSSHNode(r.Context(), sshReq)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{"node": node})
		case "mint_token":
			tokenID, plain, runtimeID, err := m.MintNodeToken(r.Context(), body.Name, body.Role)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"tokenId":        tokenID,
				"token":          plain,
				"runtimeId":      runtimeID,
				"droneCommand":   m.droneCommand(r, plain, runtimeID, body.Role),
				"connectCommand": m.connectCommand(r, plain, runtimeID),
			})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be add_ssh or mint_token"})
		}
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (m *FleetManager) droneCommand(r *http.Request, plain, runtimeID, role string) string {
	base := m.publicBase(r)
	cmd := fmt.Sprintf("printf '%%s\\n' '%s' | pwnterm drone --connect %s --token-stdin --id %s", plain, base, runtimeID)
	if normRole := fleet.NormalizeRole(role); normRole != "" && normRole != fleet.RoleWorker {
		cmd += " --role " + normRole
	}
	if m.server.certFingerprint != "" {
		cmd += " --pin " + m.server.certFingerprint
	}
	return cmd
}

func (m *FleetManager) connectCommand(r *http.Request, plain, runtimeID string) string {
	base := m.publicBase(r)
	cmd := "/remote connect " + base + " " + plain + " --runtime-id " + runtimeID
	if m.server.certFingerprint != "" {
		cmd += " --pin " + m.server.certFingerprint
	}
	return cmd
}

func (m *FleetManager) publicBase(r *http.Request) string {
	publicURL := strings.TrimSpace(m.server.cfg.PublicURL)
	if publicURL == "" {
		scheme := "http"
		if m.server.tlsEnabled {
			scheme = "https"
		}
		if r != nil && r.Host != "" {
			return scheme + "://" + r.Host
		}
		return m.server.URL()
	}
	return publicURL
}

func (m *FleetManager) handleFleetNodeSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/fleet/nodes/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "missing node id"})
		return
	}
	nodeID := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	switch {
	case action == "relay" && r.Method == http.MethodPost:
		var body struct {
			Via        string `json:"via"`
			DefaultVia string `json:"defaultVia"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		viaVal := strings.TrimSpace(body.Via)
		if viaVal == "" {
			viaVal = strings.TrimSpace(body.DefaultVia)
		}
		if err := m.SetDefaultRelay(r.Context(), nodeID, viaVal); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case action == "role" && r.Method == http.MethodPost:
		var body struct {
			Role string `json:"role"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		node, ok := m.ResolveNode(r.Context(), nodeID)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "node not found"})
			return
		}
		if err := m.store().SetRuntimeRole(r.Context(), node.ID, fleet.NormalizeRole(body.Role)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case r.Method == http.MethodDelete && action == "":
		if err := m.RemoveNode(r.Context(), nodeID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"removed": true})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown fleet node subroute"})
	}
}

func (m *FleetManager) handleFleetAudit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	records, err := m.store().ListRelayAudit(r.Context(), firstStr(r.URL.Query().Get("taskId"), r.URL.Query().Get("task_id")), r.URL.Query().Get("via"), 100)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": records, "records": records})
}
