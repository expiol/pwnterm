package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
)

const (
	tmuxCommandTimeout = 5 * time.Second
	tmuxPollInterval   = 75 * time.Millisecond
)

// tmuxAvailable probes for a usable tmux binary at runtime. Setting
// PWNTERM_DISABLE_TMUX=1 forces the no-tmux fallback path (useful for tests).
func tmuxAvailable() (bool, string) {
	if os.Getenv("PWNTERM_DISABLE_TMUX") == "1" {
		return false, ""
	}
	path, err := exec.LookPath("tmux")
	if err != nil {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-V").Output()
	if err != nil {
		return false, ""
	}
	version := strings.TrimSpace(string(out))
	return true, version
}

func tmuxSocketDir() (string, error) {
	dir := strings.TrimSpace(os.Getenv("PWNTERM_TMUX_SOCKET_DIR"))
	if dir == "" {
		if home := storage.UserHomeDir(); home != "" {
			dir = filepath.Join(home, ".pwnterm", "tmux")
		} else {
			dir = filepath.Join(os.TempDir(), "pwnterm-tmux")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create tmux socket dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", fmt.Errorf("chmod tmux socket dir: %w", err)
	}
	return dir, nil
}

func tmuxSocketPathForDir(dir string) string {
	candidate := filepath.Join(dir, "pwnterm.sock")
	// macOS/BSD sockaddr_un limits socket paths to ~104 bytes; if a caller's
	// configured dir is too long, place the socket in a short private dir that
	// is still unique per configured directory.
	if len(candidate) <= 95 {
		return candidate
	}
	sum := sha256.Sum256([]byte(dir))
	base := os.TempDir()
	if runtime.GOOS != "windows" {
		if st, err := os.Stat("/tmp"); err == nil && st.IsDir() {
			base = "/tmp"
		}
	}
	shortDir := filepath.Join(base, "pwnterm-"+hex.EncodeToString(sum[:4]))
	_ = os.MkdirAll(shortDir, 0o700)
	_ = os.Chmod(shortDir, 0o700)
	return filepath.Join(shortDir, "s.sock")
}

func tmuxSocketPath() string {
	dir, err := tmuxSocketDir()
	if err != nil {
		dir = os.TempDir()
	}
	return tmuxSocketPathForDir(dir)
}

func tmuxToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		case r == '.' || r == '/' || r == ':' || r == ' ':
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		return "x"
	}
	if len(out) > 28 {
		out = out[:28]
	}
	return out
}

func tmuxSessionName(taskID, runID, sessionID string) string {
	task := "task"
	if strings.TrimSpace(taskID) != "" {
		task = tmuxToken(taskID)
	}
	id := tmuxToken(sessionID)
	if strings.TrimSpace(runID) != "" {
		return "pwnterm-" + task + "-" + tmuxToken(runID) + "-" + id
	}
	return "pwnterm-" + task + "-" + id
}

func tmuxOutputPathForName(dir, name string) string {
	sum := sha256.Sum256([]byte(name))
	return filepath.Join(dir, "out-"+hex.EncodeToString(sum[:8])+".log")
}

func runTmuxWithTimeout(timeout time.Duration, args ...string) (string, error) {
	path, err := exec.LookPath("tmux")
	if err != nil {
		return "", err
	}
	sock := tmuxSocketPath()
	full := make([]string, 0, len(args)+2)
	full = append(full, "-S", sock)
	full = append(full, args...)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		action := ""
		if len(args) > 0 {
			action = args[0]
		}
		if msg != "" {
			return stdout.String(), fmt.Errorf("tmux %s: %w: %s", action, err, msg)
		}
		return stdout.String(), fmt.Errorf("tmux %s: %w", action, err)
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

func runTmux(args ...string) (string, error) {
	return runTmuxWithTimeout(tmuxCommandTimeout, args...)
}

func tmuxHasSession(sock, name string) bool {
	path, err := exec.LookPath("tmux")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-S", sock, "has-session", "-t", name)
	if err := cmd.Run(); err != nil {
		return false
	}
	return true
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// tmuxShellCommandArgs wraps the pane command with env(1) KEY=VALUE pairs
// instead of exporting them into the tmux server's global environment. Proxy
// profile sessions therefore keep their task-bound gateway token scoped to that
// pane/child process (as with Bash); unrelated tmux sessions do not inherit it.
func tmuxShellCommandArgs(command string, env []string) []string {
	shell := platformShell()
	var shellArgs []string
	if runtime.GOOS == "windows" {
		shellArgs = []string{shell, "/C", command}
	} else {
		shellArgs = []string{shell, "-c", command}
	}
	if len(env) > 0 {
		if envPath, err := exec.LookPath("env"); err == nil {
			args := make([]string, 0, len(env)+4)
			args = append(args, envPath)
			for _, kv := range env {
				if strings.Contains(kv, "=") {
					args = append(args, kv)
				}
			}
			args = append(args, shellArgs...)
			return args
		}
	}
	return shellArgs
}

func queryTmuxPanePipeStandard(sock, name string) bool {
	path, err := exec.LookPath("tmux")
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-S", sock, "display-message", "-p", "-t", name, "#{pane_pipe}").Output()
	return err == nil && strings.TrimSpace(string(out)) == "1"
}

func queryTmuxPanePID(sock, name string) int {
	path, err := exec.LookPath("tmux")
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-S", sock, "display-message", "-p", "-t", name, "#{pane_pid}").Output()
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return pid
}

func ensureTmuxPipe(sock, name, outPath string) error {
	if queryTmuxPanePipeStandard(sock, name) {
		return nil
	}
	// Pre-create the capture file with restrictive permissions.
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_ = f.Close()
	pipeCmd := "cat >> " + shellQuote(outPath)
	if _, err := runTmux("pipe-pane", "-t", name, pipeCmd); err != nil {
		return err
	}
	return nil
}

func tmuxResize(sock, name string, rows, cols int) error {
	if _, err := runTmux("resize-window", "-t", name, "-x", strconv.Itoa(cols), "-y", strconv.Itoa(rows)); err != nil {
		if !tmuxHasSession(sock, name) {
			return fmt.Errorf("%w: %s", ErrSessionExited, err.Error())
		}
		// Older tmux may only offer resize-pane.
		if _, err2 := runTmux("resize-pane", "-t", name, "-x", strconv.Itoa(cols), "-y", strconv.Itoa(rows)); err2 != nil {
			if !tmuxHasSession(sock, name) {
				return fmt.Errorf("%w: %s", ErrSessionExited, err2.Error())
			}
			return err2
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// tmux backend adapter

type tmuxBackend struct{}

func newTmuxBackend() SessionBackend { return &tmuxBackend{} }

func (*tmuxBackend) Kind() BackendKind { return BackendTmux }

func (*tmuxBackend) Capabilities() Capabilities {
	ok, ver := tmuxAvailable()
	return Capabilities{Tmux: ok, TmuxVersion: ver, Platform: runtime.GOOS}
}

func (*tmuxBackend) Open(_ context.Context, opts OpenOpts) (BackendSession, error) {
	ok, _ := tmuxAvailable()
	if !ok {
		return nil, fmt.Errorf("tmux unavailable: %w", ErrNotSupported)
	}
	dir, err := tmuxSocketDir()
	if err != nil {
		return nil, err
	}
	sock := tmuxSocketPathForDir(dir)
	name := tmuxSessionName(opts.TaskID, opts.OwnerRunID, opts.SessionID)
	outPath := tmuxOutputPathForName(dir, name)
	rows, cols := opts.Rows, opts.Cols
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create tmux capture file: %w", err)
	}
	_ = f.Close()

	args := []string{
		"new-session", "-d", "-s", name,
		"-x", strconv.Itoa(cols), "-y", strconv.Itoa(rows),
	}
	if opts.Cwd != "" {
		args = append(args, "-c", opts.Cwd)
	}
	args = append(args, tmuxShellCommandArgs(opts.Command, opts.Env)...)
	if _, err := runTmux(args...); err != nil {
		return nil, fmt.Errorf("create tmux session %s: %w", name, err)
	}
	if err := ensureTmuxPipe(sock, name, outPath); err != nil {
		_, _ = runTmux("kill-session", "-t", name)
		return nil, fmt.Errorf("attach tmux output pipe: %w", err)
	}
	pid := queryTmuxPanePID(sock, name)
	return newTmuxHandle(name, sock, outPath, 0, pid, rows, cols), nil
}

// Reconcile support is implemented via attachTmuxHandle used by
// SessionManager.Reconcile.
func attachTmuxHandle(rec SessionRecord) (BackendSession, error) {
	dir, err := tmuxSocketDir()
	if err != nil {
		return nil, err
	}
	sock := tmuxSocketPathForDir(dir)
	name := rec.TmuxSession
	if name == "" {
		name = tmuxSessionName(rec.TaskID, rec.OwnerRunID, rec.ID)
	}
	if !tmuxHasSession(sock, name) {
		return nil, ErrSessionExited
	}
	outPath := tmuxOutputPathForName(dir, name)
	if err := ensureTmuxPipe(sock, name, outPath); err != nil {
		return nil, err
	}
	startOffset := int64(0)
	if fi, err := os.Stat(outPath); err == nil {
		// Start at current end so reattached sessions do not replay old output;
		// historical chunks remain available from Persistence.
		startOffset = fi.Size()
	}
	pid := queryTmuxPanePID(sock, name)
	rows, cols := rec.Rows, rec.Cols
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	return newTmuxHandle(name, sock, outPath, startOffset, pid, rows, cols), nil
}

type tmuxHandle struct {
	name    string
	sock    string
	outPath string
	rows    int
	cols    int
	pid     int

	mu       sync.Mutex
	closed   bool
	exited   bool
	exitErr  error
	exitCode int

	writeMu      sync.Mutex
	closeOnce    sync.Once
	detachOnce   sync.Once
	stopReadOnce sync.Once
	detachCh     chan struct{}
	stopReadCh   chan struct{}
	wakeCh       chan struct{}
	done         chan struct{}

	tail *tmuxTailReader
}

func newTmuxHandle(name, sock, outPath string, startOffset int64, pid, rows, cols int) *tmuxHandle {
	h := &tmuxHandle{
		name:       name,
		sock:       sock,
		outPath:    outPath,
		rows:       rows,
		cols:       cols,
		pid:        pid,
		detachCh:   make(chan struct{}),
		stopReadCh: make(chan struct{}),
		wakeCh:     make(chan struct{}, 1),
		done:       make(chan struct{}),
	}
	h.tail = &tmuxTailReader{
		path:   outPath,
		offset: startOffset,
		stopCh: h.stopReadCh,
		done:   h.done,
	}
	go h.monitor()
	return h
}

func (h *tmuxHandle) stopReader() {
	h.stopReadOnce.Do(func() { close(h.stopReadCh) })
}

func (h *tmuxHandle) wakeMonitor() {
	select {
	case h.wakeCh <- struct{}{}:
	default:
	}
}

func (h *tmuxHandle) monitor() {
	ticker := time.NewTicker(tmuxPollInterval)
	defer ticker.Stop()

	finish := func(err error, code int) {
		h.mu.Lock()
		if !h.exited {
			h.exited = true
			h.exitErr = err
			h.exitCode = code
		}
		h.mu.Unlock()
		close(h.done)
	}

	for {
		select {
		case <-h.detachCh:
			finish(ErrDetached, 0)
			return
		case <-h.done:
			return
		case <-ticker.C:
		case <-h.wakeCh:
		}
		if tmuxHasSession(h.sock, h.name) {
			continue
		}
		h.mu.Lock()
		closing := h.closed
		h.mu.Unlock()
		var err error
		if closing {
			err = ErrSessionExited
		}
		finish(err, 0)
		return
	}
}

func (h *tmuxHandle) Write(p []byte) (int, error) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if !h.Alive() {
		return 0, ErrSessionExited
	}
	if len(p) == 0 {
		return 0, nil
	}
	const maxBytesPerCall = 2048
	written := 0
	for written < len(p) {
		end := written + maxBytesPerCall
		if end > len(p) {
			end = len(p)
		}
		args := make([]string, 0, 6+(end-written))
		args = append(args, "send-keys", "-t", h.name, "-H")
		for _, b := range p[written:end] {
			args = append(args, fmt.Sprintf("%02x", b))
		}
		if _, err := runTmux(args...); err != nil {
			if !tmuxHasSession(h.sock, h.name) {
				return written, ErrSessionExited
			}
			return written, err
		}
		written = end
	}
	return written, nil
}

func (h *tmuxHandle) Output() io.Reader { return h.tail }

func (h *tmuxHandle) Resize(rows, cols int) error {
	if rows <= 0 || cols <= 0 {
		return fmt.Errorf("invalid tmux size %dx%d", rows, cols)
	}
	if !h.Alive() {
		return ErrSessionExited
	}
	if err := tmuxResize(h.sock, h.name, rows, cols); err != nil {
		return err
	}
	h.mu.Lock()
	h.rows = rows
	h.cols = cols
	h.mu.Unlock()
	return nil
}

func (h *tmuxHandle) Close() error {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		h.mu.Unlock()
		_, _ = runTmux("kill-session", "-t", h.name)
		h.wakeMonitor()
		select {
		case <-h.done:
		case <-time.After(2 * time.Second):
		}
		h.stopReader()
		_ = os.Remove(h.outPath)
	})
	return nil
}

// Detach stops local reading/monitoring without killing the tmux session so a
// later CLI/daemon process can Reconcile and reattach.
func (h *tmuxHandle) Detach() error {
	h.detachOnce.Do(func() {
		h.stopReader()
		close(h.detachCh)
	})
	return nil
}

func (h *tmuxHandle) Alive() bool {
	select {
	case <-h.done:
		return false
	default:
		return true
	}
}

func (h *tmuxHandle) PID() int  { return h.pid }
func (h *tmuxHandle) PGID() int { return h.pid }

func (h *tmuxHandle) Wait() error {
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitErr
}

func (h *tmuxHandle) Done() <-chan struct{} { return h.done }

func (h *tmuxHandle) ExitCode() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitCode
}

func (h *tmuxHandle) ExitError() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exitErr == nil || errors.Is(h.exitErr, ErrSessionExited) || errors.Is(h.exitErr, ErrDetached) {
		return ""
	}
	return h.exitErr.Error()
}

func (h *tmuxHandle) TmuxSession() string { return h.name }

// tmuxTailReader tails the pipe-pane capture file, emitting newly appended
// bytes without blocking the caller forever.
type tmuxTailReader struct {
	path   string
	offset int64
	stopCh <-chan struct{}
	done   <-chan struct{}

	mu   sync.Mutex
	file *os.File
	eof  bool
}

func (r *tmuxTailReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.eof {
		return 0, io.EOF
	}
	for {
		select {
		case <-r.stopCh:
			r.closeFileLocked()
			r.eof = true
			return 0, io.EOF
		default:
		}

		if r.file == nil {
			f, err := os.Open(r.path)
			if err != nil {
				if os.IsNotExist(err) {
					f, err = os.OpenFile(r.path, os.O_CREATE|os.O_RDWR, 0o600)
					if err == nil {
						_ = f.Close()
						f, err = os.Open(r.path)
					}
				}
				if err != nil {
					f = nil
				}
			}
			r.file = f
		}

		doneClosed := false
		select {
		case <-r.done:
			doneClosed = true
		default:
		}

		if r.file != nil {
			if fi, err := r.file.Stat(); err == nil {
				size := fi.Size()
				if r.offset > size {
					r.offset = 0
				}
				if r.offset < size {
					if _, err := r.file.Seek(r.offset, io.SeekStart); err == nil {
						n, err := r.file.Read(p)
						if n > 0 {
							r.offset += int64(n)
							return n, nil
						}
						if err != nil && !errors.Is(err, io.EOF) {
							r.closeFileLocked()
						}
					}
				}
			}
		}

		if doneClosed {
			// One final drain attempt above found nothing; the session has
			// ended so signal EOF to the manager pump.
			r.closeFileLocked()
			r.eof = true
			return 0, io.EOF
		}

		time.Sleep(25 * time.Millisecond)
	}
}

func (r *tmuxTailReader) closeFileLocked() {
	if r.file != nil {
		_ = r.file.Close()
		r.file = nil
	}
}
