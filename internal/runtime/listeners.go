package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// OpenListenerOptions configures an async callback/reverse-shell listener.
type OpenListenerOptions struct {
	TaskID     string
	RunID      string
	OwnerRunID string
	Protocol   string // tcp
	BindAddr   string // host:port; defaults to 127.0.0.1:0
	Port       int
	Purpose    string
}

// ListenerEvent records a lifecycle/connection event for a listener.
type ListenerEvent struct {
	Type       string    `json:"type"`
	Time       time.Time `json:"time"`
	RemoteAddr string    `json:"remoteAddr,omitempty"`
	SessionID  string    `json:"sessionId,omitempty"`
	Message    string    `json:"message,omitempty"`
}

// ListenerInfo is a serializable summary of an async listener.
type ListenerInfo struct {
	ID        string          `json:"id"`
	TaskID    string          `json:"taskId,omitempty"`
	RunID     string          `json:"runId,omitempty"`
	Protocol  string          `json:"protocol"`
	BindAddr  string          `json:"bindAddr"`
	Port      int             `json:"port"`
	SessionID string          `json:"sessionId,omitempty"`
	Status    string          `json:"status"`
	Events    []ListenerEvent `json:"events,omitempty"`
	CreatedAt time.Time       `json:"createdAt"`
	ClosedAt  time.Time       `json:"closedAt,omitempty"`
}

type managedListener struct {
	m  *SessionManager
	ln net.Listener

	mu       sync.Mutex
	info     ListenerInfo
	events   []ListenerEvent
	sessions map[string]struct{}
	closed   bool

	done   chan struct{}
	connWG sync.WaitGroup
}

// OpenListener binds a local/controlled TCP listener. Accepted callbacks are
// automatically wrapped as managed sessions that can be driven via Send/Read.
func (m *SessionManager) OpenListener(ctx context.Context, opts OpenListenerOptions) (ListenerInfo, error) {
	taskID := strings.TrimSpace(opts.TaskID)
	if taskID == "" {
		return ListenerInfo{}, fmt.Errorf("listener requires a task context")
	}
	protocol := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	if protocol != "tcp" {
		return ListenerInfo{}, fmt.Errorf("listener protocol %q not supported", opts.Protocol)
	}
	runID := strings.TrimSpace(opts.RunID)
	if runID == "" {
		runID = strings.TrimSpace(opts.OwnerRunID)
	}
	addr := strings.TrimSpace(opts.BindAddr)
	if addr == "" {
		addr = fmt.Sprintf("127.0.0.1:%d", opts.Port)
	} else if _, _, err := net.SplitHostPort(addr); err != nil {
		host := strings.Trim(addr, "[]")
		addr = net.JoinHostPort(host, strconv.Itoa(opts.Port))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return ListenerInfo{}, fmt.Errorf("listen on %s: %w", addr, err)
	}
	actualAddr := ln.Addr().String()
	port := opts.Port
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok {
		port = tcpAddr.Port
	}

	id := newRandomID("lst_")
	m.mu.RLock()
	_, exists := m.listeners[id]
	m.mu.RUnlock()
	for exists {
		id = newRandomID("lst_")
		m.mu.RLock()
		_, exists = m.listeners[id]
		m.mu.RUnlock()
	}
	now := time.Now()
	l := &managedListener{
		m:        m,
		ln:       ln,
		sessions: make(map[string]struct{}),
		done:     make(chan struct{}),
		info: ListenerInfo{
			ID:        id,
			TaskID:    taskID,
			RunID:     runID,
			Protocol:  protocol,
			BindAddr:  actualAddr,
			Port:      port,
			Status:    "open",
			CreatedAt: now,
		},
	}
	l.addEventLocked("opened", "", "", actualAddr)

	m.mu.Lock()
	m.listeners[id] = l
	m.mu.Unlock()
	if p := m.persistenceRef(); p != nil {
		l.mu.Lock()
		rec := l.recordLocked()
		l.mu.Unlock()
		if err := p.UpsertListenerRecord(context.Background(), rec); err != nil {
			m.mu.Lock()
			delete(m.listeners, id)
			m.mu.Unlock()
			_ = ln.Close()
			return ListenerInfo{}, fmt.Errorf("persist listener %s: %w", id, err)
		}
	}
	go l.acceptLoop()
	return l.snapshot(), nil
}

// ListListeners returns active listeners (optionally filtered by taskID).
func (m *SessionManager) ListListeners(taskID string) []ListenerInfo {
	m.mu.RLock()
	list := make([]*managedListener, 0, len(m.listeners))
	for _, l := range m.listeners {
		list = append(list, l)
	}
	m.mu.RUnlock()
	taskID = strings.TrimSpace(taskID)
	out := make([]ListenerInfo, 0, len(list))
	for _, l := range list {
		snap := l.snapshot()
		if taskID != "" && snap.TaskID != taskID {
			continue
		}
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// CloseListener closes a listener owned by taskID and cleans up any sessions
// accepted through it.
func (m *SessionManager) CloseListener(taskID, listenerID string) error {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return fmt.Errorf("listener access requires a task context")
	}
	listenerID = strings.TrimSpace(listenerID)
	m.mu.Lock()
	l, ok := m.listeners[listenerID]
	if ok && l.info.TaskID != taskID {
		ok = false
	}
	if ok {
		delete(m.listeners, listenerID)
	}
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("listener %q not found", listenerID)
	}
	l.closeSocketOnly()
	l.mu.Lock()
	sessionIDs := make([]string, 0, len(l.sessions))
	for sid := range l.sessions {
		sessionIDs = append(sessionIDs, sid)
	}
	l.mu.Unlock()
	for _, sid := range sessionIDs {
		_ = m.Close(taskID, sid)
	}
	m.persistListener(l)
	return nil
}

func (l *managedListener) addEventLocked(kind, remote, sessionID, msg string) {
	ev := ListenerEvent{
		Type:       kind,
		Time:       time.Now(),
		RemoteAddr: remote,
		SessionID:  sessionID,
		Message:    msg,
	}
	l.events = append(l.events, ev)
	if len(l.events) > 200 {
		l.events = append([]ListenerEvent(nil), l.events[len(l.events)-200:]...)
	}
}

func (l *managedListener) snapshot() ListenerInfo {
	l.mu.Lock()
	defer l.mu.Unlock()
	info := l.info
	info.Events = append([]ListenerEvent(nil), l.events...)
	return info
}

func (l *managedListener) recordLocked() ListenerRecord {
	eventsJSON := "[]"
	if b, err := json.Marshal(l.events); err == nil {
		eventsJSON = string(b)
	}
	return ListenerRecord{
		ID:         l.info.ID,
		TaskID:     l.info.TaskID,
		RunID:      l.info.RunID,
		SessionID:  l.info.SessionID,
		Protocol:   l.info.Protocol,
		BindAddr:   l.info.BindAddr,
		Port:       l.info.Port,
		Status:     l.info.Status,
		EventsJSON: eventsJSON,
		CreatedAt:  l.info.CreatedAt,
		ClosedAt:   l.info.ClosedAt,
	}
}

func (m *SessionManager) persistListener(l *managedListener) {
	p := m.persistenceRef()
	if p == nil {
		return
	}
	l.mu.Lock()
	rec := l.recordLocked()
	l.mu.Unlock()
	_ = p.UpsertListenerRecord(context.Background(), rec)
}

func (l *managedListener) acceptLoop() {
	defer close(l.done)
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			l.mu.Lock()
			closed := l.closed
			if !closed {
				l.info.Status = "error"
				l.addEventLocked("error", "", "", err.Error())
			}
			l.mu.Unlock()
			if closed {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			l.m.persistListener(l)
			return
		}
		l.mu.Lock()
		if l.closed {
			l.mu.Unlock()
			_ = conn.Close()
			return
		}
		l.connWG.Add(1)
		l.mu.Unlock()
		go func(c net.Conn) {
			defer l.connWG.Done()
			l.handleConn(c)
		}(conn)
	}
}

func (l *managedListener) handleConn(conn net.Conn) {
	remote := ""
	if conn.RemoteAddr() != nil {
		remote = conn.RemoteAddr().String()
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = conn.Close()
		return
	}
	l.mu.Unlock()

	sess, err := l.m.startConnSession(conn, l, remote)
	if err != nil {
		_ = conn.Close()
		l.mu.Lock()
		if !l.closed {
			l.addEventLocked("error", remote, "", err.Error())
		}
		l.mu.Unlock()
		l.m.persistListener(l)
		return
	}

	l.mu.Lock()
	if l.closed {
		taskID := l.info.TaskID
		l.mu.Unlock()
		_ = l.m.Close(taskID, sess.info.ID)
		return
	}
	l.info.SessionID = sess.info.ID
	l.info.Status = "connected"
	l.sessions[sess.info.ID] = struct{}{}
	l.addEventLocked("connection", remote, sess.info.ID, "")
	l.mu.Unlock()
	l.m.persistListener(l)
}

// closeSocketOnly closes the listening socket, marks the listener closed and
// waits for accept/connection setup goroutines. Associated sessions are left
// to the caller (CloseListener/CloseAll).
func (l *managedListener) closeSocketOnly() {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.closed = true
	l.info.Status = "closed"
	l.info.ClosedAt = time.Now()
	l.addEventLocked("closed", "", "", "")
	l.mu.Unlock()

	_ = l.ln.Close()
	<-l.done
	l.connWG.Wait()
}

func (m *SessionManager) startConnSession(conn net.Conn, l *managedListener, remote string) (*managedSession, error) {
	l.mu.Lock()
	taskID := l.info.TaskID
	runID := l.info.RunID
	bindAddr := l.info.BindAddr
	listenerID := l.info.ID
	purpose := "async_listener:" + listenerID
	if runID != "" {
		purpose += ":" + runID
	}
	l.mu.Unlock()

	if err := m.checkQuota(taskID); err != nil {
		return nil, err
	}
	handle := newConnHandle(conn)
	id := newSessionID()
	m.mu.RLock()
	_, collision := m.sessions[id]
	m.mu.RUnlock()
	for collision {
		id = newSessionID()
		m.mu.RLock()
		_, collision = m.sessions[id]
		m.mu.RUnlock()
	}
	now := time.Now()
	name := "listener-" + remote
	if remote == "" {
		name = "listener-" + listenerID
	}
	info := SessionInfo{
		ID:          id,
		TaskID:      taskID,
		Name:        name,
		Command:     "tcp-listener:" + bindAddr,
		Running:     true,
		CreatedAt:   now,
		LastUsed:    now,
		OwnerRunID:  runID,
		Backend:     string(BackendPipe),
		TargetScope: "remote_target",
		Purpose:     purpose,
		Rows:        24,
		Cols:        80,
		Status:      SessionStatusRunning,
	}
	m.mu.RLock()
	limits := m.limits
	m.mu.RUnlock()
	if limits.MaxLifetime > 0 {
		info.ExpiresAt = now.Add(limits.MaxLifetime)
	}
	sess := &managedSession{
		m:           m,
		handle:      handle,
		backendKind: BackendPipe,
		taskID:      taskID,
		ownerRunID:  runID,
		purpose:     purpose,
		targetScope: "remote_target",
		info:        info,
		status:      SessionStatusRunning,
		notifyCh:    make(chan struct{}),
		done:        make(chan struct{}),
		expiresAt:   info.ExpiresAt,
		pumpDone:    make(chan struct{}),
	}
	sess.chunker = newSessionChunker(m, sess)

	m.mu.Lock()
	m.sessions[id] = sess
	m.ensureReaperLocked()
	m.mu.Unlock()

	if p := m.persistenceRef(); p != nil {
		sess.mu.Lock()
		rec := sess.recordLocked()
		sess.mu.Unlock()
		if err := p.UpsertSessionRecord(context.Background(), rec); err != nil {
			m.mu.Lock()
			delete(m.sessions, id)
			m.mu.Unlock()
			_ = handle.Close()
			return nil, fmt.Errorf("persist listener session %s: %w", id, err)
		}
	}
	go sess.pumpOutput()
	go sess.waitLoop()
	return sess, nil
}

// ---------------------------------------------------------------------------
// Connected stream session handle

type connHandle struct {
	conn net.Conn

	doneOnce  sync.Once
	closeOnce sync.Once
	mu        sync.Mutex
	exitErr   error
	done      chan struct{}
}

func newConnHandle(conn net.Conn) *connHandle {
	return &connHandle{conn: conn, done: make(chan struct{})}
}

func (h *connHandle) finish(err error) {
	h.mu.Lock()
	if h.exitErr == nil && err != nil && !errors.Is(err, io.EOF) {
		h.exitErr = err
	}
	h.mu.Unlock()
	h.doneOnce.Do(func() { close(h.done) })
}

func (h *connHandle) Read(p []byte) (int, error) {
	n, err := h.conn.Read(p)
	if err != nil {
		if errors.Is(err, io.EOF) {
			h.finish(nil)
		} else {
			h.finish(err)
		}
	}
	return n, err
}

func (h *connHandle) Write(p []byte) (int, error) {
	if !h.Alive() {
		return 0, ErrSessionExited
	}
	n, err := h.conn.Write(p)
	if err != nil {
		if !h.Alive() {
			return n, ErrSessionExited
		}
		h.finish(err)
		return n, err
	}
	return n, nil
}

func (h *connHandle) Output() io.Reader { return h }

func (h *connHandle) Resize(_, _ int) error { return ErrResizeUnsupported }

func (h *connHandle) Close() error {
	h.closeOnce.Do(func() {
		_ = h.conn.Close()
		h.finish(nil)
	})
	return nil
}

func (h *connHandle) Detach() error { return h.Close() }

func (h *connHandle) Alive() bool {
	select {
	case <-h.done:
		return false
	default:
		return true
	}
}

func (h *connHandle) PID() int  { return 0 }
func (h *connHandle) PGID() int { return 0 }

func (h *connHandle) Wait() error {
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitErr
}

func (h *connHandle) Done() <-chan struct{} { return h.done }

func (h *connHandle) ExitCode() int { return 0 }

func (h *connHandle) ExitError() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exitErr == nil {
		return ""
	}
	return h.exitErr.Error()
}

func (h *connHandle) TmuxSession() string { return "" }
