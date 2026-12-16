//go:build windows

package cli

import (
	"io"
	"time"
)

func waitReadable(_ io.Reader, _ time.Duration) (bool, error) {
	return true, nil
}
