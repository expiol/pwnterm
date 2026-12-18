//go:build unix

package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"github.com/creack/pty"
)

func ptyCapability() bool { return true }

func newPlatformPTYBackend() SessionBackend { return &ptyBackend{} }

type ptyBackend struct{}

func (*ptyBackend) Kind() BackendKind { return BackendPTY }

func (*ptyBackend) Capabilities() Capabilities {
	return Capabilities{PTY: true, Platform: runtime.GOOS}
}

func (*ptyBackend) Open(ctx context.Context, opts OpenOpts) (BackendSession, error) {
	cmd := newPlatformCommand(opts.Command)
	if opts.Cwd != "" {
		cmd.Dir = opts.Cwd
	}
	cmd.Env = opts.Env
	rows, cols := opts.Rows, opts.Cols
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	sz := &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)}
	master, err := pty.StartWithSize(cmd, sz)
	if err != nil {
		return nil, fmt.Errorf("start pty session %q: %w", opts.Command, err)
	}

	h := &ptyHandle{
		cmd:    cmd,
		master: master,
		done:   make(chan struct{}),
		pid:    cmd.Process.Pid,
		pgid:   cmd.Process.Pid,
	}
	if ctx != nil {
		h.stopCtx = context.AfterFunc(ctx, func() {
			terminateProcessGroup(h.pid, true)
		})
	}

	go func() {
		waitErr := cmd.Wait()
		if h.stopCtx != nil {
			h.stopCtx()
		}
		h.mu.Lock()
		h.exited = true
		h.exitErr = waitErr
		h.exitCode = exitCodeFromError(waitErr)
		h.mu.Unlock()
		close(h.done)
	}()

	return h, nil
}

type ptyHandle struct {
	cmd     *exec.Cmd
	master  *os.File
	stopCtx func() bool

	writeMu   sync.Mutex
	closeOnce sync.Once

	mu       sync.Mutex
	exited   bool
	exitErr  error
	exitCode int
	pid      int
	pgid     int

	done chan struct{}
}

type ptyExitReader struct {
	h *ptyHandle
}

func (r *ptyExitReader) Read(p []byte) (int, error) {
	n, err := r.h.master.Read(p)
	if err == nil {
		return n, nil
	}
	if r.h.isClosedReadError(err) {
		if n > 0 {
			// Deliver buffered bytes; the next read will observe EOF.
			return n, nil
		}
		return 0, io.EOF
	}
	if n > 0 {
		return n, err
	}
	return 0, err
}

func (h *ptyHandle) isClosedReadError(err error) bool {
	if errors.Is(err, syscall.EIO) || errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENOTTY) || errors.Is(err, os.ErrClosed) {
		return true
	}
	select {
	case <-h.done:
		return true
	default:
		return false
	}
}

func (h *ptyHandle) Write(p []byte) (int, error) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if !h.Alive() {
		return 0, ErrSessionExited
	}
	n, err := h.master.Write(p)
	if err != nil {
		if h.isClosedReadError(err) || !h.Alive() {
			return n, ErrSessionExited
		}
		return n, err
	}
	return n, nil
}

func (h *ptyHandle) Output() io.Reader { return &ptyExitReader{h: h} }

// Resize sends TIOCSWINSZ to the PTY master (SIGWINCH is delivered by the
// kernel to the foreground process group). No MakeRaw is performed on master.
func (h *ptyHandle) Resize(rows, cols int) error {
	if rows <= 0 || cols <= 0 {
		return fmt.Errorf("invalid pty size %dx%d", rows, cols)
	}
	if !h.Alive() {
		return ErrSessionExited
	}
	err := pty.Setsize(h.master, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})
	if err != nil {
		if errors.Is(err, syscall.ENOTTY) || errors.Is(err, syscall.EIO) ||
			errors.Is(err, syscall.EBADF) || errors.Is(err, syscall.ESRCH) ||
			errors.Is(err, os.ErrClosed) || !h.Alive() {
			return fmt.Errorf("%w: %s", ErrSessionExited, err.Error())
		}
		return fmt.Errorf("resize pty: %w", err)
	}
	return nil
}

func (h *ptyHandle) Close() error {
	h.closeOnce.Do(func() {
		if h.stopCtx != nil {
			h.stopCtx()
		}
		terminateProcessGroup(h.pid, false)
		select {
		case <-h.done:
		case <-time.After(300 * time.Millisecond):
			terminateProcessGroup(h.pid, true)
			_ = h.master.Close()
			select {
			case <-h.done:
			case <-time.After(2 * time.Second):
			}
		}
		_ = h.master.Close()
	})
	return nil
}

func (h *ptyHandle) Detach() error { return h.Close() }

func (h *ptyHandle) Alive() bool {
	select {
	case <-h.done:
		return false
	default:
		return true
	}
}

func (h *ptyHandle) PID() int  { return h.pid }
func (h *ptyHandle) PGID() int { return h.pgid }

func (h *ptyHandle) Wait() error {
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitErr
}

func (h *ptyHandle) Done() <-chan struct{} { return h.done }

func (h *ptyHandle) ExitCode() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitCode
}

func (h *ptyHandle) ExitError() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exitErr == nil {
		return ""
	}
	return h.exitErr.Error()
}

func (h *ptyHandle) TmuxSession() string { return "" }
