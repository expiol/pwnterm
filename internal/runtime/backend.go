package runtime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
)

var (
	// ErrSessionNotFound is returned when a session ID is unknown or belongs
	// to a different task.
	ErrSessionNotFound = errors.New("session not found")
	// ErrSessionExited indicates the backed process/stream has ended.
	ErrSessionExited = errors.New("session exited")
	// ErrOperatorTakeover blocks model-side writes while an operator owns the
	// interactive session.
	ErrOperatorTakeover = errors.New("session is under operator takeover")
	// ErrResizeUnsupported is returned by backends without terminal geometry.
	ErrResizeUnsupported = errors.New("resize not supported by backend")
	// ErrNotSupported indicates a runtime capability is unavailable.
	ErrNotSupported = errors.New("not supported")
	// ErrDetached is returned by Wait when a tmux session is detached on
	// shutdown without terminating the remote tmux session.
	ErrDetached = errors.New("session detached")
)

// Capabilities reports runtime backend support on the current host.
type Capabilities struct {
	Pipe           bool        `json:"pipe"`
	PTY            bool        `json:"pty"`
	Tmux           bool        `json:"tmux"`
	TmuxVersion    string      `json:"tmuxVersion,omitempty"`
	Platform       string      `json:"platform,omitempty"`
	DefaultBackend BackendKind `json:"defaultBackend,omitempty"`
}

// OpenOpts carries backend-level spawn parameters.
type OpenOpts struct {
	SessionID   string
	TaskID      string
	OwnerRunID  string
	Name        string
	Command     string
	Cwd         string
	Env         []string
	Rows        int
	Cols        int
	TargetScope string
	Purpose     string
}

// BackendSession is a handle to one backend-managed interactive process or
// stream. Output is exposed as an io.Reader so the session manager can run a
// single read pump with the shared streaming sanitizer/chunker.
type BackendSession interface {
	Write(p []byte) (int, error)
	Output() io.Reader
	Resize(rows, cols int) error
	Close() error
	Detach() error
	Alive() bool
	PID() int
	PGID() int
	Wait() error
	Done() <-chan struct{}
	ExitCode() int
	ExitError() string
	TmuxSession() string
}

// SessionBackend is the internal adapter interface that isolates OS and
// third-party PTY/tmux details from the rest of the application.
type SessionBackend interface {
	Kind() BackendKind
	Capabilities() Capabilities
	Open(ctx context.Context, opts OpenOpts) (BackendSession, error)
}

// DetectCapabilities probes platform PTY support and tmux availability at
// runtime.
func DetectCapabilities() Capabilities {
	tmuxOK, tmuxVersion := tmuxAvailable()
	caps := Capabilities{
		Pipe:        true,
		PTY:         ptyCapability(),
		Tmux:        tmuxOK,
		TmuxVersion: tmuxVersion,
		Platform:    runtime.GOOS,
	}
	if caps.Tmux {
		caps.DefaultBackend = BackendTmux
	} else if caps.PTY {
		caps.DefaultBackend = BackendPTY
	} else {
		caps.DefaultBackend = BackendPipe
	}
	return caps
}

func normalizeBackendKind(kind BackendKind) BackendKind {
	switch BackendKind(strings.ToLower(strings.TrimSpace(string(kind)))) {
	case "", BackendAuto:
		return BackendAuto
	case BackendPipe:
		return BackendPipe
	case BackendPTY:
		return BackendPTY
	case BackendTmux:
		return BackendTmux
	default:
		return BackendKind(strings.ToLower(strings.TrimSpace(string(kind))))
	}
}

// resolveBackend implements the requested-backend fallback policy:
//   - auto: pty on Unix-like hosts, pipe on Windows/no-PTY hosts;
//   - pty: falls back to pipe when PTY is unavailable;
//   - tmux: falls back to pty (then pipe) when tmux is unavailable.
func (m *SessionManager) resolveBackend(requested BackendKind) (SessionBackend, error) {
	kind := normalizeBackendKind(requested)
	caps := DetectCapabilities()
	switch kind {
	case BackendAuto:
		if caps.PTY {
			return newPlatformPTYBackend(), nil
		}
		return newPipeBackend(), nil
	case BackendPipe:
		return newPipeBackend(), nil
	case BackendPTY:
		if caps.PTY {
			return newPlatformPTYBackend(), nil
		}
		return newPipeBackend(), nil
	case BackendTmux:
		if caps.Tmux {
			return newTmuxBackend(), nil
		}
		if caps.PTY {
			return newPlatformPTYBackend(), nil
		}
		return newPipeBackend(), nil
	default:
		return nil, fmt.Errorf("unknown session backend %q", requested)
	}
}
