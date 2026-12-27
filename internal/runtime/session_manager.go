// Package runtime manages stateful, long-lived interactive subprocess sessions
// (persistent shells, SSH tunnels, debuggers such as gdb/radare2/frida, or
// background listeners) that outlive a single agent turn.
package runtime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// SessionInfo is a serializable summary of a managed interactive session.
type SessionInfo struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"taskId,omitempty"`
	Name      string    `json:"name"`
	Command   string    `json:"command"`
	Running   bool      `json:"running"`
	ExitError string    `json:"exitError,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	LastUsed  time.Time `json:"lastUsed"`

	// v2 fields.
	OwnerRunID  string    `json:"ownerRunId,omitempty"`
	Backend     string    `json:"backend,omitempty"`
	TargetScope string    `json:"targetScope,omitempty"`
	Purpose     string    `json:"purpose,omitempty"`
	TmuxSession string    `json:"tmuxSession,omitempty"`
	PID         int       `json:"pid,omitempty"`
	PGID        int       `json:"pgid,omitempty"`
	Rows        int       `json:"rows,omitempty"`
	Cols        int       `json:"cols,omitempty"`
	Status      string    `json:"status,omitempty"`
	ExitCode    int       `json:"exitCode,omitempty"`
	LastSeq     int64     `json:"lastSeq,omitempty"`
	Takeover    bool      `json:"takeover,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt,omitempty"`
	// ProxyProfile is the named egress proxy profile bound when the session
	// was opened ("" = default route). It is immutable for the session and is
	// re-validated against the task allowlist on session_send.
	ProxyProfile string `json:"proxyProfile,omitempty"`
}

// OpenOptions controls OpenSession.
type OpenOptions struct {
	TaskID      string
	OwnerRunID  string
	Name        string
	Command     string
	Cwd         string
	Backend     BackendKind // auto | pipe | pty | tmux
	Purpose     string
	TargetScope string // local | remote_target
	Rows        int
	Cols        int
	// ProxyProfile records the named egress proxy profile bound at open ("" for
	// the default route). Stored on SessionInfo for audit and allowlist
	// re-validation on later sends.
	ProxyProfile string
	// EnvFn optionally post-processes the child environment after the manager's
	// global envFn. It is used by session_open(proxy_profile=...) to point a
	// persistent session at its egress proxy profile's authenticated gateway.
	// An error aborts the open (fail closed; the session never falls back to
	// the default route).
	EnvFn func([]string) ([]string, error)
}

// ReadResult is returned by Send and Read. Cursor is the highest chunk seq
// consumed by this call and is strictly monotonic (never moves backwards).
type ReadResult struct {
	SessionID string   `json:"sessionId"`
	Text      string   `json:"text"`
	Cursor    int64    `json:"cursor"`
	NextSeq   int64    `json:"nextSeq"`
	Running   bool     `json:"running"`
	Status    string   `json:"status"`
	ExitCode  int      `json:"exitCode"`
	Events    []string `json:"events,omitempty"`
}

// SessionLimits controls per-task/global quotas and idle/lifetime expiry.
type SessionLimits struct {
	MaxSessionsPerTask int           `json:"maxSessionsPerTask"`
	MaxSessionsTotal   int           `json:"maxSessionsTotal"`
	IdleTimeout        time.Duration `json:"idleTimeout"`
	MaxLifetime        time.Duration `json:"maxLifetime"`
}

// DefaultSessionLimits are conservative defaults for daemon operation.
var DefaultSessionLimits = SessionLimits{
	MaxSessionsPerTask: 32,
	MaxSessionsTotal:   128,
	IdleTimeout:        2 * time.Hour,
	MaxLifetime:        24 * time.Hour,
}

type managedSession struct {
	m           *SessionManager
	handle      BackendSession
	backendKind BackendKind
	tmuxName    string
	taskID      string
	ownerRunID  string
	purpose     string
	targetScope string

	mu        sync.Mutex
	info      SessionInfo
	status    string
	takeover  bool
	exitCode  int
	exitError string
	lastSeq   int64
	rawOffset int64
	chunks    []ChunkRecord

	legacyCursor int64
	lastCursor   int64

	consecutiveEmptyReads int
	trailingOutput        string

	notifyCh chan struct{}
	done     chan struct{}
	doneOnce sync.Once

	closing   bool
	detached  bool
	expiresAt time.Time
	pumpDone  chan struct{}
	chunker   *sessionChunker
}

// SessionManager owns active interactive sessions and async listeners for the
// daemon/CLI process.
type SessionManager struct {
	mu          sync.RWMutex
	sessions    map[string]*managedSession
	listeners   map[string]*managedListener
	envFn       func([]string) []string
	persistence Persistence
	chunkBridge *inlineChunkPersistenceAdapter
	limits      SessionLimits

	reaperStop chan struct{}
	reaperDone chan struct{}
}

// newSessionID returns an unpredictable session identifier. Sequential IDs
// (ses_0001) let a low-privilege caller guess and address another task's
// session; 64 bits of randomness makes that impractical.
func newSessionID() string {
	return newRandomID("ses_")
}

func newRandomID(prefix string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s%d", prefix, time.Now().UnixNano())
	}
	return prefix + hex.EncodeToString(b[:])
}

// NewSessionManager constructs an empty session pool.
func NewSessionManager(envFn func([]string) []string) *SessionManager {
	return &SessionManager{
		sessions:  make(map[string]*managedSession),
		listeners: make(map[string]*managedListener),
		envFn:     envFn,
		limits:    DefaultSessionLimits,
	}
}

// SetEnvHook updates the environment mutator (for example egress proxy injection).
func (m *SessionManager) SetEnvHook(fn func([]string) []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.envFn = fn
}

// SetPersistence configures the structural persistence port. When nil, the
// manager operates purely in memory.
func (m *SessionManager) SetPersistence(p Persistence) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.persistence = p
	m.chunkBridge = nil
	if p != nil {
		if inline, ok := p.(InlineChunkPersistence); ok && inline.InlineSessionChunks() {
			m.chunkBridge = newInlineChunkPersistenceAdapter(p)
		}
	}
}

// Persistence returns the configured persistence port (may be nil).
func (m *SessionManager) Persistence() Persistence {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.persistence
}

func (m *SessionManager) persistenceRef() Persistence {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.chunkBridge != nil {
		return m.chunkBridge
	}
	return m.persistence
}

// inlineChunkPersistenceAdapter bypasses 250ms CAS .blob write amplification by
// carrying raw PTY/pipe chunk text directly into ChunkRecord.RawText for
// <ses_id>.cast + <ses_id>.chunks.jsonl persistence.
type inlineChunkPersistenceAdapter struct {
	Persistence
	mu      sync.Mutex
	pending map[string][]string
}

func newInlineChunkPersistenceAdapter(base Persistence) *inlineChunkPersistenceAdapter {
	return &inlineChunkPersistenceAdapter{
		Persistence: base,
		pending:     make(map[string][]string),
	}
}

func (a *inlineChunkPersistenceAdapter) PutBlob(_ context.Context, raw []byte) (string, string, error) {
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])
	a.mu.Lock()
	if len(a.pending) > 512 {
		a.pending = make(map[string][]string)
	}
	a.pending[shaHex] = append(a.pending[shaHex], string(raw))
	a.mu.Unlock()
	return "", shaHex, nil
}

func (a *inlineChunkPersistenceAdapter) AppendSessionChunkRecord(ctx context.Context, chunk ChunkRecord) (int64, error) {
	if chunk.RawText == "" && chunk.SHA256 != "" {
		a.mu.Lock()
		if list := a.pending[chunk.SHA256]; len(list) > 0 {
			chunk.RawText = list[0]
			if len(list) == 1 {
				delete(a.pending, chunk.SHA256)
			} else {
				a.pending[chunk.SHA256] = list[1:]
			}
		}
		a.mu.Unlock()
	}
	chunk.RawBlobRef = ""
	return a.Persistence.AppendSessionChunkRecord(ctx, chunk)
}

// SetLimits replaces session quotas and timeout controls. A zero or negative
// max disables that quota; a zero timeout disables expiry.
func (m *SessionManager) SetLimits(limits SessionLimits) {
	m.mu.Lock()
	m.limits = limits
	m.mu.Unlock()
}

// SetSessionLimits is an alias for SetLimits.
func (m *SessionManager) SetSessionLimits(limits SessionLimits) {
	m.SetLimits(limits)
}

// Limits returns the current session limits.
func (m *SessionManager) Limits() SessionLimits {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.limits
}

// Capabilities probes supported backends on this host.
func (m *SessionManager) Capabilities() Capabilities {
	return DetectCapabilities()
}

func (m *SessionManager) ensureReaperLocked() {
	if m.reaperStop != nil {
		return
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	m.reaperStop = stop
	m.reaperDone = done
	go m.reaperLoop(stop, done)
}

func (m *SessionManager) reaperLoop(stop <-chan struct{}, done chan struct{}) {
	defer close(done)
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			m.sweepLimits()
		}
	}
}

func (m *SessionManager) sweepLimits() {
	m.mu.RLock()
	limits := m.limits
	sessions := make([]*managedSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.RUnlock()
	if limits.IdleTimeout <= 0 && limits.MaxLifetime <= 0 {
		return
	}
	now := time.Now()
	for _, s := range sessions {
		s.mu.Lock()
		active := s.isActiveLocked()
		lastUsed := s.info.LastUsed
		expires := s.expiresAt
		s.mu.Unlock()
		if !active {
			continue
		}
		expired := false
		if limits.IdleTimeout > 0 && now.Sub(lastUsed) > limits.IdleTimeout {
			expired = true
		}
		if !expired && limits.MaxLifetime > 0 && !expires.IsZero() && now.After(expires) {
			expired = true
		}
		if expired {
			m.closeSessionInternal(s, SessionStatusClosed)
		}
	}
}

func (m *SessionManager) checkQuota(taskID string) error {
	m.mu.RLock()
	limits := m.limits
	list := make([]*managedSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.RUnlock()
	totalActive := 0
	taskActive := 0
	for _, s := range list {
		s.mu.Lock()
		active := s.isActiveLocked()
		owner := s.taskID
		s.mu.Unlock()
		if !active {
			continue
		}
		totalActive++
		if owner == taskID {
			taskActive++
		}
	}
	if limits.MaxSessionsPerTask > 0 && taskActive >= limits.MaxSessionsPerTask {
		return fmt.Errorf("session quota exceeded: task %s has %d active sessions (limit %d)", taskID, taskActive, limits.MaxSessionsPerTask)
	}
	if limits.MaxSessionsTotal > 0 && totalActive >= limits.MaxSessionsTotal {
		return fmt.Errorf("session quota exceeded: %d active sessions (global limit %d)", totalActive, limits.MaxSessionsTotal)
	}
	return nil
}

// Open spawns a persistent interactive subprocess using the legacy pipe
// backend. It is kept for API compatibility with existing callers.
func (m *SessionManager) Open(parentCtx context.Context, taskID, name, command, cwd string) (SessionInfo, error) {
	return m.OpenSession(parentCtx, OpenOptions{
		TaskID:  taskID,
		Name:    name,
		Command: command,
		Cwd:     cwd,
		Backend: BackendPipe,
	})
}

// OpenSession opens an interactive session using the requested backend
// (auto|pipe|pty|tmux) with quota, scope and persistence metadata.
func (m *SessionManager) OpenSession(parentCtx context.Context, opts OpenOptions) (SessionInfo, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	m.sweepLimits()
	if err := m.checkQuota(strings.TrimSpace(opts.TaskID)); err != nil {
		return SessionInfo{}, err
	}

	backend, err := m.resolveBackend(opts.Backend)
	if err != nil {
		return SessionInfo{}, err
	}
	actualKind := backend.Kind()

	command := strings.TrimSpace(opts.Command)
	if command == "" {
		command = platformDefaultCommand()
	}
	cwd := strings.TrimSpace(opts.Cwd)
	rows, cols := opts.Rows, opts.Cols
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	taskID := strings.TrimSpace(opts.TaskID)
	ownerRunID := strings.TrimSpace(opts.OwnerRunID)
	purpose := strings.TrimSpace(opts.Purpose)
	targetScope := strings.TrimSpace(opts.TargetScope)
	if targetScope == "" {
		targetScope = "local"
	}

	env := os.Environ()
	m.mu.RLock()
	envFn := m.envFn
	m.mu.RUnlock()
	if envFn != nil {
		env = envFn(env)
	}
	if opts.EnvFn != nil {
		next, eerr := opts.EnvFn(env)
		if eerr != nil {
			return SessionInfo{}, eerr
		}
		env = next
	}
	if actualKind == BackendPTY || actualKind == BackendTmux {
		if !envHasKey(env, "TERM") {
			env = append(env, "TERM=xterm-256color")
		}
	}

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
	name := strings.TrimSpace(opts.Name)
	if name == "" {
		name = id
	}

	handle, err := backend.Open(parentCtx, OpenOpts{
		SessionID:   id,
		TaskID:      taskID,
		OwnerRunID:  ownerRunID,
		Name:        name,
		Command:     command,
		Cwd:         cwd,
		Env:         env,
		Rows:        rows,
		Cols:        cols,
		TargetScope: targetScope,
		Purpose:     purpose,
	})
	if err != nil {
		return SessionInfo{}, err
	}

	now := time.Now()
	info := SessionInfo{
		ID:           id,
		TaskID:       taskID,
		Name:         name,
		Command:      command,
		Running:      true,
		CreatedAt:    now,
		LastUsed:     now,
		OwnerRunID:   ownerRunID,
		Backend:      string(actualKind),
		TargetScope:  targetScope,
		Purpose:      purpose,
		TmuxSession:  handle.TmuxSession(),
		PID:          handle.PID(),
		PGID:         handle.PGID(),
		Rows:         rows,
		Cols:         cols,
		Status:       SessionStatusRunning,
		ProxyProfile: strings.TrimSpace(opts.ProxyProfile),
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
		backendKind: actualKind,
		tmuxName:    handle.TmuxSession(),
		taskID:      taskID,
		ownerRunID:  ownerRunID,
		purpose:     purpose,
		targetScope: targetScope,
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

	// Persist the initial session row before returning. If the registry write
	// fails, tear the newly spawned backend down so callers see a clean error.
	if p := m.persistenceRef(); p != nil {
		sess.mu.Lock()
		rec := sess.recordLocked()
		sess.mu.Unlock()
		if err := p.UpsertSessionRecord(context.Background(), rec); err != nil {
			m.mu.Lock()
			delete(m.sessions, id)
			m.mu.Unlock()
			_ = handle.Close()
			return SessionInfo{}, fmt.Errorf("persist session %s: %w", id, err)
		}
	}

	go sess.pumpOutput()
	go sess.waitLoop()
	return sess.snapshot(), nil
}

func envHasKey(env []string, key string) bool {
	prefix := key + "="
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			return true
		}
	}
	return false
}

// ownedSession returns the session only when it belongs to taskID. Mismatches
// and unknown IDs return the same "not found" error so a caller cannot probe
// which session IDs exist in other tasks.
func (m *SessionManager) ownedSession(taskID, sessionID string) (*managedSession, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("session access requires a task context")
	}
	m.mu.RLock()
	sess, ok := m.sessions[strings.TrimSpace(sessionID)]
	m.mu.RUnlock()
	if !ok || sess.taskID != taskID {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	return sess, nil
}

func (s *managedSession) markChangedLocked() {
	if s.notifyCh == nil {
		s.notifyCh = make(chan struct{})
		return
	}
	close(s.notifyCh)
	s.notifyCh = make(chan struct{})
}

func (s *managedSession) isActiveLocked() bool {
	return s.status == SessionStatusRunning || s.status == SessionStatusTakeover
}

func (s *managedSession) isTerminalLocked() bool {
	switch s.status {
	case SessionStatusExited, SessionStatusDead, SessionStatusClosed:
		return true
	default:
		return false
	}
}

func (s *managedSession) pumpOutput() {
	defer close(s.pumpDone)
	r := s.handle.Output()
	if r == nil {
		return
	}
	buf := make([]byte, 8192)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			s.chunker.Add(buf[:n])
			s.mu.Lock()
			s.info.LastUsed = time.Now()
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (s *managedSession) waitLoop() {
	err := s.handle.Wait()
	select {
	case <-s.pumpDone:
	case <-time.After(2 * time.Second):
	}
	s.chunker.Close()

	s.mu.Lock()
	detached := s.detached
	closing := s.closing
	if closing && !detached {
		s.status = SessionStatusClosed
		s.info.Status = SessionStatusClosed
		s.info.Running = false
		s.takeover = false
	} else if !detached && !errors.Is(err, ErrDetached) {
		if s.status != SessionStatusDead {
			s.status = SessionStatusExited
		}
		s.exitCode = s.handle.ExitCode()
		s.exitError = s.handle.ExitError()
		s.info.ExitCode = s.exitCode
		s.info.ExitError = s.exitError
		s.info.Status = s.status
		s.info.Running = false
		s.takeover = false
	}
	s.info.Status = s.status
	s.info.Running = s.isActiveLocked()
	s.info.LastSeq = s.lastSeq
	rec := s.recordLocked()
	s.markChangedLocked()
	s.mu.Unlock()

	if !detached {
		if p := s.m.persistenceRef(); p != nil {
			_ = p.UpsertSessionRecord(context.Background(), rec)
		}
	}

	s.mu.Lock()
	s.doneOnce.Do(func() { close(s.done) })
	s.markChangedLocked()
	s.mu.Unlock()
}

func (s *managedSession) recordLocked() SessionRecord {
	status := s.status
	if status == "" {
		status = SessionStatusRunning
	}
	return SessionRecord{
		ID:          s.info.ID,
		TaskID:      s.taskID,
		OwnerRunID:  s.ownerRunID,
		Backend:     string(s.backendKind),
		TargetScope: s.targetScope,
		Name:        s.info.Name,
		Purpose:     s.purpose,
		Command:     s.info.Command,
		TmuxSession: s.tmuxName,
		PID:         s.info.PID,
		PGID:        s.info.PGID,
		Rows:        s.info.Rows,
		Cols:        s.info.Cols,
		Status:      status,
		ExitCode:    s.exitCode,
		LastSeq:     s.lastSeq,
		LastSeen:    s.info.LastUsed,
		ExpiresAt:   s.expiresAt,
		CreatedAt:   s.info.CreatedAt,
	}
}

func (m *SessionManager) persistSessionRecord(s *managedSession) {
	p := m.persistenceRef()
	if p == nil {
		return
	}
	s.mu.Lock()
	rec := s.recordLocked()
	s.mu.Unlock()
	_ = p.UpsertSessionRecord(context.Background(), rec)
}

func (s *managedSession) snapshotLocked() SessionInfo {
	info := s.info
	info.Running = s.isActiveLocked()
	info.Status = s.status
	info.Takeover = s.takeover || s.status == SessionStatusTakeover
	info.LastSeq = s.lastSeq
	info.ExitCode = s.exitCode
	info.ExitError = s.exitError
	return info
}

func (s *managedSession) snapshot() SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked()
}

// List returns active and exited sessions (optionally filtered by taskID).
func (m *SessionManager) List(taskID string) []SessionInfo {
	m.sweepLimits()
	m.mu.RLock()
	list := make([]*managedSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		list = append(list, s)
	}
	m.mu.RUnlock()
	taskID = strings.TrimSpace(taskID)
	out := make([]SessionInfo, 0, len(list))
	for _, s := range list {
		snap := s.snapshot()
		if taskID != "" && snap.TaskID != taskID {
			continue
		}
		out = append(out, snap)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out
}

func normalizePTYInput(input string) string {
	input = strings.ReplaceAll(input, "\r\n", "\r")
	input = strings.ReplaceAll(input, "\n", "\r")
	return input
}

// Send writes input to a session, waits up to waitDuration, flushes pending
// output into a chunk, and returns incremental sanitized output from the
// session's model cursor. readLimit caps the number of chunk records returned.
func (m *SessionManager) Send(ctx context.Context, taskID, sessionID, input string, appendEnter bool, waitDuration time.Duration, readLimit int) (ReadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return ReadResult{}, err
	}
	sess.mu.Lock()
	if sess.takeover || sess.status == SessionStatusTakeover {
		sess.mu.Unlock()
		return ReadResult{}, ErrOperatorTakeover
	}
	if sess.isTerminalLocked() {
		sess.mu.Unlock()
		return ReadResult{}, ErrSessionExited
	}
	cursor := sess.lastCursor
	sess.mu.Unlock()

	payload := input
	if appendEnter && !strings.HasSuffix(payload, "\n") && !strings.HasSuffix(payload, "\r") {
		payload += "\n"
	}
	if sess.backendKind == BackendPTY || sess.backendKind == BackendTmux {
		payload = normalizePTYInput(payload)
	}
	if payload != "" {
		if _, err := sess.handle.Write([]byte(payload)); err != nil {
			if errors.Is(err, ErrSessionExited) {
				return m.readResultFromSession(ctx, sess, cursor, readLimit, ErrSessionExited)
			}
			return ReadResult{}, fmt.Errorf("write to session %s: %w", sessionID, err)
		}
		sess.mu.Lock()
		sess.info.LastUsed = time.Now()
		sess.consecutiveEmptyReads = 0
		sess.mu.Unlock()
	}
	if waitDuration < 0 {
		waitDuration = 0
	}
	if waitDuration > 30*time.Second {
		waitDuration = 30 * time.Second
	}
	var ctxErr error
	if waitDuration > 0 {
		timer := time.NewTimer(waitDuration)
		select {
		case <-ctx.Done():
			ctxErr = ctx.Err()
		case <-sess.done:
		case <-timer.C:
		}
		timer.Stop()
	}
	sess.chunker.Flush()
	res, err := m.readResultFromSession(ctx, sess, cursor, readLimit, nil)
	if err != nil {
		return res, err
	}
	if ctxErr != nil {
		return res, ctxErr
	}
	return res, nil
}

// Read waits up to waitDuration for chunks with seq > afterSeq and returns
// them in strict monotonic cursor order.
func (m *SessionManager) Read(ctx context.Context, taskID, sessionID string, afterSeq int64, limit int, waitDuration time.Duration) (ReadResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return ReadResult{}, err
	}
	if afterSeq < 0 {
		afterSeq = 0
	}
	if limit <= 0 {
		limit = 64
	}
	if limit > 256 {
		limit = 256
	}
	var waitErr error
	if waitDuration > 0 {
		waitErr = m.waitForSeq(ctx, sess, afterSeq, waitDuration)
	}
	res, err := m.readResultFromSession(ctx, sess, afterSeq, limit, nil)
	if err != nil {
		return res, err
	}
	if len(res.Text) > 0 {
		sess.mu.Lock()
		sess.consecutiveEmptyReads = 0
		sess.mu.Unlock()
	} else if res.Running {
		sess.mu.Lock()
		sess.consecutiveEmptyReads++
		emptyCount := sess.consecutiveEmptyReads
		trailing := lastNonEmptyLine(sess.trailingOutput)
		sess.mu.Unlock()
		if emptyCount >= staleSessionEmptyReadThreshold {
			eventTag, hint := buildStaleSessionDiagnostic(emptyCount, trailing)
			res.Events = append(res.Events, eventTag)
			res.Text = hint
		}
	} else {
		sess.mu.Lock()
		sess.consecutiveEmptyReads = 0
		sess.mu.Unlock()
	}
	if waitErr != nil {
		return res, waitErr
	}
	return res, nil
}

func (m *SessionManager) waitForSeq(ctx context.Context, sess *managedSession, afterSeq int64, waitDuration time.Duration) error {
	if waitDuration > 30*time.Second {
		waitDuration = 30 * time.Second
	}
	timer := time.NewTimer(waitDuration)
	defer timer.Stop()
	for {
		sess.mu.Lock()
		hasNew := sess.lastSeq > afterSeq
		terminal := sess.isTerminalLocked()
		ch := sess.notifyCh
		sess.mu.Unlock()
		if hasNew || terminal {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sess.done:
			return nil
		case <-timer.C:
			return nil
		case <-ch:
		}
	}
}

func (m *SessionManager) readResultFromSession(ctx context.Context, sess *managedSession, afterSeq int64, limit int, overrideErr error) (ReadResult, error) {
	if limit <= 0 {
		limit = 64
	}
	if limit > 256 {
		limit = 256
	}
	chunks, err := m.collectChunks(ctx, sess, afterSeq, limit)
	if err != nil {
		return ReadResult{}, err
	}
	res := m.buildReadResult(sess, chunks, afterSeq)
	if len(chunks) > 0 {
		sess.mu.Lock()
		if res.Cursor > sess.lastCursor {
			sess.lastCursor = res.Cursor
		}
		sess.mu.Unlock()
	}
	if overrideErr != nil {
		return res, overrideErr
	}
	return res, nil
}

func (m *SessionManager) collectChunks(ctx context.Context, sess *managedSession, afterSeq int64, limit int) ([]ChunkRecord, error) {
	sess.mu.Lock()
	mem := make([]ChunkRecord, 0, minInt(limit, len(sess.chunks)))
	var oldestSeq int64
	if len(sess.chunks) > 0 {
		oldestSeq = sess.chunks[0].Seq
	}
	for _, ch := range sess.chunks {
		if ch.Seq > afterSeq {
			mem = append(mem, ch)
			if len(mem) >= limit {
				break
			}
		}
	}
	lastSeq := sess.lastSeq
	sessionID := sess.info.ID
	sess.mu.Unlock()

	p := m.persistenceRef()
	if p == nil {
		return mem, nil
	}
	needPersistence := (len(mem) == 0 && lastSeq > afterSeq) ||
		(len(mem) == 0 && oldestSeq == 0 && afterSeq == 0) ||
		(oldestSeq > 1 && afterSeq < oldestSeq-1)
	if !needPersistence {
		return mem, nil
	}
	pchunks, err := p.ReadSessionChunkRecords(ctx, sessionID, afterSeq, limit)
	if err != nil {
		if len(mem) == 0 {
			return nil, err
		}
		return mem, nil
	}
	filtered := make([]ChunkRecord, 0, len(pchunks))
	lastSeen := afterSeq
	for _, ch := range pchunks {
		if ch.Seq <= lastSeen {
			continue
		}
		filtered = append(filtered, ch)
		lastSeen = ch.Seq
	}
	if len(filtered) == 0 {
		return mem, nil
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].Seq < filtered[j].Seq })
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return filtered, nil
}

func (m *SessionManager) buildReadResult(sess *managedSession, chunks []ChunkRecord, afterSeq int64) ReadResult {
	sess.mu.Lock()
	status := sess.status
	exitCode := sess.exitCode
	running := sess.isActiveLocked()
	id := sess.info.ID
	sess.mu.Unlock()

	cursor := afterSeq
	var text strings.Builder
	for _, ch := range chunks {
		if ch.Seq <= cursor {
			continue
		}
		text.WriteString(ch.StrippedText)
		cursor = ch.Seq
	}
	return ReadResult{
		SessionID: id,
		Text:      text.String(),
		Cursor:    cursor,
		NextSeq:   cursor,
		Running:   running,
		Status:    status,
		ExitCode:  exitCode,
	}
}

// Exec writes input (appending a newline if missing) to a running session,
// waits up to waitDuration for output quiescence, and returns incremental output.
// The session must belong to taskID (binding check prevents cross-task access).
func (m *SessionManager) Exec(ctx context.Context, taskID, sessionID, input string, waitDuration time.Duration) (string, SessionInfo, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return "", SessionInfo{}, err
	}

	sess.mu.Lock()
	if sess.takeover || sess.status == SessionStatusTakeover {
		snap := sess.snapshotLocked()
		sess.mu.Unlock()
		return "", snap, ErrOperatorTakeover
	}
	backendKind := sess.backendKind
	cursor := sess.legacyCursor
	sess.mu.Unlock()

	if waitDuration <= 0 {
		waitDuration = 400 * time.Millisecond
	}
	if waitDuration > 30*time.Second {
		waitDuration = 30 * time.Second
	}

	var writeErr error
	if input != "" {
		payload := input
		if !strings.HasSuffix(payload, "\n") {
			payload += "\n"
		}
		if backendKind == BackendPTY || backendKind == BackendTmux {
			payload = normalizePTYInput(payload)
		}
		if _, err := sess.handle.Write([]byte(payload)); err != nil {
			writeErr = fmt.Errorf("write to session %s: %w", sessionID, err)
		} else {
			sess.mu.Lock()
			sess.consecutiveEmptyReads = 0
			sess.mu.Unlock()
		}
	}

	timer := time.NewTimer(waitDuration)
	select {
	case <-ctx.Done():
		timer.Stop()
		text, snap := m.collectLegacyOutput(ctx, sess, cursor)
		return text, snap, ctx.Err()
	case <-sess.done:
		timer.Stop()
	case <-timer.C:
	}

	sess.chunker.Flush()
	text, snap := m.collectLegacyOutput(ctx, sess, cursor)
	if writeErr != nil {
		return text, snap, writeErr
	}
	return text, snap, nil
}

func (m *SessionManager) collectLegacyOutput(ctx context.Context, sess *managedSession, cursor int64) (string, SessionInfo) {
	chunks, err := m.collectChunks(ctx, sess, cursor, 256)
	if err != nil {
		return "", sess.snapshot()
	}
	var b strings.Builder
	last := cursor
	for _, ch := range chunks {
		if ch.Seq <= last {
			continue
		}
		b.WriteString(ch.StrippedText)
		last = ch.Seq
	}
	sess.mu.Lock()
	if last > sess.legacyCursor {
		sess.legacyCursor = last
	}
	if last > sess.lastCursor {
		sess.lastCursor = last
	}
	snap := sess.snapshotLocked()
	sess.mu.Unlock()
	return b.String(), snap
}

// Resize changes the terminal geometry of a PTY/tmux-backed session.
func (m *SessionManager) Resize(taskID, sessionID string, rows, cols int) error {
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return err
	}
	if rows <= 0 || cols <= 0 {
		return fmt.Errorf("invalid resize dimensions %dx%d", rows, cols)
	}
	if err := sess.handle.Resize(rows, cols); err != nil {
		return err
	}
	sess.mu.Lock()
	sess.info.Rows = rows
	sess.info.Cols = cols
	sess.markChangedLocked()
	sess.mu.Unlock()
	m.persistSessionRecord(sess)
	return nil
}

// SetOperatorTakeover toggles operator ownership of an interactive session.
// While active, model-side Send/Exec calls are rejected with ErrOperatorTakeover.
func (m *SessionManager) SetOperatorTakeover(taskID, sessionID string, active bool) error {
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	if active {
		if sess.isTerminalLocked() {
			sess.mu.Unlock()
			return ErrSessionExited
		}
		sess.takeover = true
		sess.status = SessionStatusTakeover
		sess.info.Status = SessionStatusTakeover
		sess.info.Takeover = true
		sess.info.Running = true
		sess.markChangedLocked()
		sess.mu.Unlock()
		m.persistSessionRecord(sess)
		return nil
	}
	wasTakeover := sess.takeover || sess.status == SessionStatusTakeover
	sess.takeover = false
	sess.info.Takeover = false
	if wasTakeover && sess.status == SessionStatusTakeover {
		if sess.handle.Alive() {
			sess.status = SessionStatusRunning
			sess.info.Running = true
		} else {
			sess.status = SessionStatusExited
			sess.info.Running = false
		}
		sess.info.Status = sess.status
	}
	sess.markChangedLocked()
	sess.mu.Unlock()
	if wasTakeover {
		m.persistSessionRecord(sess)
	}
	return nil
}

// Close terminates a specific session owned by taskID.
func (m *SessionManager) Close(taskID, sessionID string) error {
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return err
	}
	m.closeSessionInternal(sess, SessionStatusClosed)
	return nil
}

func (m *SessionManager) closeSessionInternal(sess *managedSession, finalStatus string) {
	id := sess.info.ID
	m.mu.Lock()
	if cur, ok := m.sessions[id]; ok && cur == sess {
		delete(m.sessions, id)
	}
	m.mu.Unlock()

	sess.mu.Lock()
	sess.closing = true
	sess.takeover = false
	sess.status = finalStatus
	sess.info.Status = finalStatus
	sess.info.Running = false
	sess.info.Takeover = false
	sess.markChangedLocked()
	sess.mu.Unlock()

	_ = sess.handle.Close()
	select {
	case <-sess.done:
	case <-time.After(2 * time.Second):
	}
	sess.chunker.Close()
	m.persistSessionRecord(sess)
}

func (m *SessionManager) detachSession(sess *managedSession) {
	sess.mu.Lock()
	sess.detached = true
	sess.mu.Unlock()
	_ = sess.handle.Detach()
	select {
	case <-sess.done:
	case <-time.After(2 * time.Second):
	}
	sess.chunker.Close()
	m.persistSessionRecord(sess)
}

// CloseAll shuts down all managed sessions on daemon/app shutdown. tmux
// sessions are detached (left alive for a future process to Reconcile) while
// pipe/pty sessions and all listeners are terminated and cleaned up.
func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	stop := m.reaperStop
	done := m.reaperDone
	m.reaperStop = nil
	m.reaperDone = nil
	m.mu.Unlock()
	if stop != nil {
		close(stop)
		<-done
	}

	m.mu.Lock()
	listeners := make([]*managedListener, 0, len(m.listeners))
	for id, l := range m.listeners {
		listeners = append(listeners, l)
		delete(m.listeners, id)
	}
	m.mu.Unlock()
	for _, l := range listeners {
		l.closeSocketOnly()
		m.persistListener(l)
	}

	m.mu.Lock()
	sessions := make([]*managedSession, 0, len(m.sessions))
	for id, s := range m.sessions {
		sessions = append(sessions, s)
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	for _, s := range sessions {
		if s.backendKind == BackendTmux {
			m.detachSession(s)
		} else {
			m.closeSessionInternal(s, SessionStatusClosed)
		}
	}
}

// Reconcile reconciles persisted session/listener records with the live
// runtime. Live tmux sessions are reattached into this manager; missing
// tmux/non-tmux records are marked dead. Non-PwnTerm tmux sessions are never
// touched.
func (m *SessionManager) Reconcile(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	p := m.persistenceRef()
	if p == nil {
		return nil
	}
	records, err := p.ListSessionRecords(ctx, "")
	if err != nil {
		return fmt.Errorf("list session records: %w", err)
	}
	tmuxOK, _ := tmuxAvailable()
	now := time.Now()
	for _, rec := range records {
		if rec.ID == "" {
			continue
		}
		m.mu.RLock()
		_, live := m.sessions[rec.ID]
		m.mu.RUnlock()
		if live {
			continue
		}
		terminal := rec.Status == SessionStatusClosed || rec.Status == SessionStatusExited || rec.Status == SessionStatusDead
		if rec.Backend == string(BackendTmux) && !terminal && rec.TmuxSession != "" {
			if !tmuxOK {
				rec.Status = SessionStatusDead
				rec.LastSeen = now
				_ = p.UpsertSessionRecord(ctx, rec)
				continue
			}
			handle, attachErr := attachTmuxHandle(rec)
			if attachErr != nil {
				rec.Status = SessionStatusDead
				rec.LastSeen = now
				_ = p.UpsertSessionRecord(ctx, rec)
				continue
			}
			if err := m.restoreManagedSession(rec, handle, SessionStatusRunning); err != nil {
				_ = handle.Close()
				return err
			}
			rec.Status = SessionStatusRunning
			rec.LastSeen = now
			_ = p.UpsertSessionRecord(ctx, rec)
			continue
		}
		if terminal {
			continue
		}
		// Non-tmux processes cannot be reattached across a manager restart.
		// Terminate any orphaned process group left behind and mark the row dead.
		if rec.PID > 0 && processAlive(rec.PID) {
			terminateProcessGroup(rec.PID, false)
		}
		rec.Status = SessionStatusDead
		rec.LastSeen = now
		_ = p.UpsertSessionRecord(ctx, rec)
	}

	// Reconcile listeners: sockets owned by the dead process cannot be
	// recovered; mark any non-closed records closed.
	if lrecs, lerr := p.ListListenerRecords(ctx, ""); lerr == nil {
		for _, lr := range lrecs {
			if lr.Status == "closed" {
				continue
			}
			lr.Status = "closed"
			lr.ClosedAt = now
			_ = p.UpsertListenerRecord(ctx, lr)
		}
	}
	return nil
}

func (m *SessionManager) restoreManagedSession(rec SessionRecord, handle BackendSession, status string) error {
	rows, cols := rec.Rows, rec.Cols
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	targetScope := rec.TargetScope
	if targetScope == "" {
		targetScope = "local"
	}
	created := rec.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	lastSeen := rec.LastSeen
	if lastSeen.IsZero() {
		lastSeen = time.Now()
	}
	info := SessionInfo{
		ID:          rec.ID,
		TaskID:      rec.TaskID,
		Name:        rec.Name,
		Command:     rec.Command,
		Running:     true,
		CreatedAt:   created,
		LastUsed:    lastSeen,
		OwnerRunID:  rec.OwnerRunID,
		Backend:     rec.Backend,
		TargetScope: targetScope,
		Purpose:     rec.Purpose,
		TmuxSession: handle.TmuxSession(),
		PID:         handle.PID(),
		PGID:        handle.PGID(),
		Rows:        rows,
		Cols:        cols,
		Status:      status,
		LastSeq:     rec.LastSeq,
		ExpiresAt:   rec.ExpiresAt,
	}
	if info.Name == "" {
		info.Name = rec.ID
	}
	if info.TmuxSession == "" {
		info.TmuxSession = rec.TmuxSession
	}
	sess := &managedSession{
		m:            m,
		handle:       handle,
		backendKind:  BackendKind(rec.Backend),
		tmuxName:     info.TmuxSession,
		taskID:       rec.TaskID,
		ownerRunID:   rec.OwnerRunID,
		purpose:      rec.Purpose,
		targetScope:  targetScope,
		info:         info,
		status:       status,
		lastSeq:      rec.LastSeq,
		lastCursor:   rec.LastSeq,
		legacyCursor: rec.LastSeq,
		notifyCh:     make(chan struct{}),
		done:         make(chan struct{}),
		expiresAt:    rec.ExpiresAt,
		pumpDone:     make(chan struct{}),
	}
	sess.chunker = newSessionChunker(m, sess)

	m.mu.Lock()
	if _, exists := m.sessions[rec.ID]; exists {
		m.mu.Unlock()
		return fmt.Errorf("session %s already exists", rec.ID)
	}
	m.sessions[rec.ID] = sess
	m.ensureReaperLocked()
	m.mu.Unlock()
	go sess.pumpOutput()
	go sess.waitLoop()
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

const (
	staleSessionEmptyReadThreshold = 3
	maxTrailingOutputBytes         = 1024
)

func (s *managedSession) appendTrailingOutputLocked(text string) {
	if text == "" {
		return
	}
	combined := s.trailingOutput + text
	if len(combined) > maxTrailingOutputBytes {
		combined = combined[len(combined)-maxTrailingOutputBytes:]
		for len(combined) > 0 && !utf8.ValidString(combined) {
			combined = combined[1:]
		}
	}
	s.trailingOutput = combined
}

func lastNonEmptyLine(s string) string {
	if s == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(s, "\r", "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if trimmed := strings.TrimSpace(lines[i]); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type interactivePromptPattern struct {
	label  string
	tokens []string
}

var interactivePromptPatterns = []interactivePromptPattern{
	{label: "Password:", tokens: []string{"password:", "password"}},
	{label: "passphrase", tokens: []string{"passphrase"}},
	{label: "mysql>", tokens: []string{"mysql>", "mariadb>"}},
	{label: "postgres=#", tokens: []string{"postgres=#", "postgres-#", "postgres=>", "=#"}},
	{label: "(gdb)", tokens: []string{"(gdb)", "gdb>"}},
	{label: "(pdb)", tokens: []string{"(pdb)", "ipdb>"}},
	{label: "[y/N]", tokens: []string{"[y/n]", "(y/n)", "[yes/no]", "(yes/no"}},
}

func detectInteractivePrompt(trailingLine string) (string, bool) {
	trimmed := strings.TrimSpace(trailingLine)
	if trimmed == "" {
		return "", false
	}
	lower := strings.ToLower(trimmed)
	bestIdx := -1
	bestLabel := ""
	for _, pat := range interactivePromptPatterns {
		for _, tok := range pat.tokens {
			if tok == "password" && !strings.HasSuffix(lower, "password") {
				continue
			}
			if tok == "=#" && !strings.HasSuffix(lower, "=#") {
				continue
			}
			if tok == "gdb>" && !strings.HasSuffix(lower, "gdb>") {
				continue
			}
			if tok == "ipdb>" && !strings.HasSuffix(lower, "ipdb>") {
				continue
			}
			if idx := strings.LastIndex(lower, tok); idx >= 0 {
				endIdx := idx + len(tok)
				if endIdx > bestIdx {
					bestIdx = endIdx
					bestLabel = pat.label
				}
			}
		}
	}
	if bestIdx < 0 {
		return "", false
	}
	return bestLabel, true
}

func buildStaleSessionDiagnostic(emptyCount int, trailingLine string) (string, string) {
	if label, ok := detectInteractivePrompt(trailingLine); ok {
		preview := trailingLine
		if runes := []rune(preview); len(runes) > 80 {
			preview = string(runes[:80]) + "…"
		}
		eventTag := fmt.Sprintf("stale_session:interactive_prompt:%s:reads=%d", label, emptyCount)
		hint := fmt.Sprintf(
			"[STALE SESSION: no new output across %d consecutive reads — trailing line %q looks like an interactive prompt (%s) waiting for input; call session_send to supply input or session_close to abort]",
			emptyCount, preview, label,
		)
		return eventTag, hint
	}
	eventTag := fmt.Sprintf("stale_session:silent_process:reads=%d", emptyCount)
	hint := fmt.Sprintf(
		"[STALE SESSION: no new output across %d consecutive reads — silent long-running process with no interactive prompt detected on trailing line; increase wait duration, send status/interrupt input with session_send, or close if hung]",
		emptyCount,
	)
	return eventTag, hint
}
