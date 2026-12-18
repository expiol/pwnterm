// Package runtime manages stateful, long-lived interactive subprocess sessions
// (persistent shells, SSH tunnels, debuggers such as gdb/radare2/frida, or
// background listeners) that outlive a single agent turn.
package runtime

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxSessionBufferBytes = 512 * 1024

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
}

type managedSession struct {
	info   SessionInfo
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	cancel context.CancelFunc

	mu      sync.Mutex
	buf     bytes.Buffer
	readPos int
	done    chan struct{}
}

// SessionManager owns active interactive sessions for the daemon/CLI process.
type SessionManager struct {
	mu       sync.RWMutex
	sessions map[string]*managedSession
	envFn    func([]string) []string
}

// newSessionID returns an unpredictable session identifier. Sequential IDs
// (ses_0001) let a low-privilege caller guess and address another task's
// session; 64 bits of randomness makes that impractical.
func newSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("ses_%d", time.Now().UnixNano())
	}
	return "ses_" + hex.EncodeToString(b[:])
}

// NewSessionManager constructs an empty session pool.
func NewSessionManager(envFn func([]string) []string) *SessionManager {
	return &SessionManager{
		sessions: make(map[string]*managedSession),
		envFn:    envFn,
	}
}

// SetEnvHook updates the environment mutator (for example egress proxy injection).
func (m *SessionManager) SetEnvHook(fn func([]string) []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.envFn = fn
}

// Open spawns a persistent interactive subprocess with piped stdin/stdout/stderr.
func (m *SessionManager) Open(parentCtx context.Context, taskID, name, command, cwd string) (SessionInfo, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		command = "/bin/sh"
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)

	shell := "/bin/sh"
	if s := os.Getenv("SHELL"); s != "" {
		shell = s
	}
	cmd := exec.CommandContext(ctx, shell, "-c", command)
	if cwd != "" {
		cmd.Dir = cwd
	}
	env := os.Environ()
	m.mu.RLock()
	envFn := m.envFn
	m.mu.RUnlock()
	if envFn != nil {
		env = envFn(env)
	}
	cmd.Env = env

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return SessionInfo{}, fmt.Errorf("create session stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return SessionInfo{}, fmt.Errorf("create session stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return SessionInfo{}, fmt.Errorf("create session stderr: %w", err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return SessionInfo{}, fmt.Errorf("start session %q: %w", command, err)
	}

	m.mu.Lock()
	id := newSessionID()
	for {
		if _, exists := m.sessions[id]; !exists {
			break
		}
		id = newSessionID()
	}
	if strings.TrimSpace(name) == "" {
		name = id
	}
	now := time.Now()
	sess := &managedSession{
		info: SessionInfo{
			ID:        id,
			TaskID:    strings.TrimSpace(taskID),
			Name:      strings.TrimSpace(name),
			Command:   command,
			Running:   true,
			CreatedAt: now,
			LastUsed:  now,
		},
		cmd:    cmd,
		stdin:  stdin,
		cancel: cancel,
		done:   make(chan struct{}),
	}
	m.sessions[id] = sess
	m.mu.Unlock()

	var streamWG sync.WaitGroup
	streamWG.Add(2)
	go func() {
		defer streamWG.Done()
		sess.captureStream(stdout)
	}()
	go func() {
		defer streamWG.Done()
		sess.captureStream(stderr)
	}()
	go func() {
		streamWG.Wait()
		waitErr := cmd.Wait()
		sess.mu.Lock()
		sess.info.Running = false
		if waitErr != nil {
			sess.info.ExitError = waitErr.Error()
		}
		sess.mu.Unlock()
		close(sess.done)
	}()

	return sess.snapshot(), nil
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
	if !ok || sess.info.TaskID != taskID {
		return nil, fmt.Errorf("session %q not found", sessionID)
	}
	return sess, nil
}

// Exec writes input (appending a newline if missing) to a running session,
// waits up to waitDuration for output quiescence, and returns incremental output.
// The session must belong to taskID (binding check prevents cross-task access).
func (m *SessionManager) Exec(ctx context.Context, taskID, sessionID, input string, waitDuration time.Duration) (string, SessionInfo, error) {
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return "", SessionInfo{}, err
	}

	if waitDuration <= 0 {
		waitDuration = 400 * time.Millisecond
	}
	if waitDuration > 30*time.Second {
		waitDuration = 30 * time.Second
	}

	if input != "" {
		if !strings.HasSuffix(input, "\n") {
			input += "\n"
		}
		if _, err := io.WriteString(sess.stdin, input); err != nil {
			return sess.drainUnread(), sess.snapshot(), fmt.Errorf("write to session %s: %w", sessionID, err)
		}
	}

	deadline := time.NewTimer(waitDuration)
	defer deadline.Stop()
	select {
	case <-ctx.Done():
		return sess.drainUnread(), sess.snapshot(), ctx.Err()
	case <-sess.done:
	case <-deadline.C:
	}

	return sess.drainUnread(), sess.snapshot(), nil
}

// List returns active and exited sessions (optionally filtered by taskID).
func (m *SessionManager) List(taskID string) []SessionInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	taskID = strings.TrimSpace(taskID)
	out := make([]SessionInfo, 0, len(m.sessions))
	for _, s := range m.sessions {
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

// Close terminates a specific session owned by taskID.
func (m *SessionManager) Close(taskID, sessionID string) error {
	sess, err := m.ownedSession(taskID, sessionID)
	if err != nil {
		return err
	}
	m.mu.Lock()
	delete(m.sessions, strings.TrimSpace(sessionID))
	m.mu.Unlock()
	_ = sess.stdin.Close()
	sess.cancel()
	select {
	case <-sess.done:
	case <-time.After(2 * time.Second):
	}
	return nil
}

// CloseAll terminates all managed sessions on daemon/app shutdown.
func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.mu.RLock()
		sess, ok := m.sessions[id]
		taskID := ""
		if ok {
			taskID = sess.info.TaskID
		}
		m.mu.RUnlock()
		if ok {
			_ = m.Close(taskID, id)
		}
	}
}

func (s *managedSession) captureStream(r io.Reader) {
	buf := make([]byte, 4096)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			s.mu.Lock()
			if s.buf.Len()+n > maxSessionBufferBytes {
				// Trim oldest half while adjusting unread pointer
				data := s.buf.Bytes()
				drop := len(data) / 2
				remaining := append([]byte(nil), data[drop:]...)
				s.buf.Reset()
				_, _ = s.buf.Write(remaining)
				s.readPos -= drop
				if s.readPos < 0 {
					s.readPos = 0
				}
			}
			_, _ = s.buf.Write(buf[:n])
			s.info.LastUsed = time.Now()
			s.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (s *managedSession) drainUnread() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	data := s.buf.Bytes()
	if s.readPos >= len(data) {
		return ""
	}
	out := string(data[s.readPos:])
	s.readPos = len(data)
	return out
}

func (s *managedSession) snapshot() SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info
}
