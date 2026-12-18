//go:build !unix

package runtime

import (
	"context"
	"fmt"
	"runtime"
)

func ptyCapability() bool { return false }

func newPlatformPTYBackend() SessionBackend { return &ptyBackend{} }

type ptyBackend struct{}

func (*ptyBackend) Kind() BackendKind { return BackendPTY }

func (*ptyBackend) Capabilities() Capabilities {
	return Capabilities{PTY: false, Platform: runtime.GOOS}
}

func (*ptyBackend) Open(_ context.Context, opts OpenOpts) (BackendSession, error) {
	return nil, fmt.Errorf("pty backend unsupported on %s: %w", runtime.GOOS, ErrNotSupported)
}
