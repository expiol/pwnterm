package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"runtime"
	"sync"
	"time"
)

type pipeBackend struct{}

func newPipeBackend() SessionBackend { return &pipeBackend{} }

func (*pipeBackend) Kind() BackendKind { return BackendPipe }

func (*pipeBackend) Capabilities() Capabilities {
	return Capabilities{Pipe: true, Platform: runtime.GOOS}
}

func (*pipeBackend) Open(_ context.Context, opts OpenOpts) (BackendSession, error) {
	cmd := newPlatformCommand(opts.Command)
	if opts.Cwd != "" {
		cmd.Dir = opts.Cwd
	}
	cmd.Env = opts.Env
	configureProcGroup(cmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("create session stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("create session stdout: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("create session stderr: %w", err)
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("start session %q: %w", opts.Command, err)
	}

	outR, outW := io.Pipe()
	lw := &lockedPipeWriter{w: outW}
	h := &pipeHandle{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		outR:   outR,
		outW:   outW,
		done:   make(chan struct{}),
		pid:    cmd.Process.Pid,
		pgid:   cmd.Process.Pid,
	}

	go func() {
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_, copyErr := io.Copy(lw, stdout)
			if copyErr != nil {
				lw.recordErr(copyErr)
			}
		}()
		go func() {
			defer wg.Done()
			_, copyErr := io.Copy(lw, stderr)
			if copyErr != nil {
				lw.recordErr(copyErr)
			}
		}()
		wg.Wait()
		waitErr := cmd.Wait()
		_ = outW.Close()
		h.mu.Lock()
		h.exitErr = waitErr
		h.exitCode = exitCodeFromError(waitErr)
		h.exited = true
		h.mu.Unlock()
		close(h.done)
	}()

	return h, nil
}

type lockedPipeWriter struct {
	mu  sync.Mutex
	w   *io.PipeWriter
	err error
}

func (l *lockedPipeWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return 0, l.err
	}
	n, err := l.w.Write(p)
	if err != nil {
		l.err = err
	}
	return n, err
}

func (l *lockedPipeWriter) recordErr(err error) {
	l.mu.Lock()
	if l.err == nil {
		l.err = err
	}
	l.mu.Unlock()
}

type pipeHandle struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser
	outR   *io.PipeReader
	outW   *io.PipeWriter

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

func (h *pipeHandle) Write(p []byte) (int, error) {
	h.writeMu.Lock()
	defer h.writeMu.Unlock()
	if !h.Alive() {
		return 0, ErrSessionExited
	}
	n, err := h.stdin.Write(p)
	if err != nil {
		if !h.Alive() {
			return n, ErrSessionExited
		}
		return n, err
	}
	return n, nil
}

func (h *pipeHandle) Output() io.Reader { return h.outR }

func (h *pipeHandle) Resize(_, _ int) error { return ErrResizeUnsupported }

func (h *pipeHandle) Close() error {
	h.closeOnce.Do(func() {
		_ = h.stdin.Close()
		terminateProcessGroup(h.pid, false)
		select {
		case <-h.done:
		case <-time.After(400 * time.Millisecond):
			terminateProcessGroup(h.pid, true)
			_ = h.outR.CloseWithError(io.EOF)
			select {
			case <-h.done:
			case <-time.After(2 * time.Second):
				_ = h.outR.CloseWithError(io.EOF)
			}
		}
	})
	return nil
}

func (h *pipeHandle) Detach() error { return h.Close() }

func (h *pipeHandle) Alive() bool {
	select {
	case <-h.done:
		return false
	default:
		return true
	}
}

func (h *pipeHandle) PID() int  { return h.pid }
func (h *pipeHandle) PGID() int { return h.pgid }

func (h *pipeHandle) Wait() error {
	<-h.done
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitErr
}

func (h *pipeHandle) Done() <-chan struct{} { return h.done }

func (h *pipeHandle) ExitCode() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitCode
}

func (h *pipeHandle) ExitError() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.exitErr == nil {
		return ""
	}
	return h.exitErr.Error()
}

func (h *pipeHandle) TmuxSession() string { return "" }

func exitCodeFromError(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if code := ee.ExitCode(); code != -1 {
			return code
		}
		return 1
	}
	return 1
}
