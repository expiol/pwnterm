package cli

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// spinner renders a transient status line to stderr while waiting for the
// model or a tool batch. It never runs when stderr is not a terminal (or when
// AUTOPENTEST_NO_SPINNER=1), so piped logs, JSON mode and tests stay clean.
var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type spinner struct {
	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
}

func spinnerEnabled() bool {
	if strings.TrimSpace(os.Getenv("AUTOPENTEST_NO_SPINNER")) != "" {
		return false
	}
	term := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if term == "" || term == "dumb" {
		return false
	}
	info, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func startSpinner(out io.Writer, color bool, message string) *spinner {
	if !spinnerEnabled() || out == nil {
		return &spinner{}
	}
	s := &spinner{
		stop: make(chan struct{}),
		done: make(chan struct{}),
	}
	frames := spinnerFrames
	prefix := "\r\x1b[2K"
	styled := func(frame, msg string) string {
		if color {
			return prefix + ansiCyan + frame + ansiReset + " " + ansiDim + msg + ansiReset
		}
		return prefix + frame + " " + msg
	}
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(90 * time.Millisecond)
		defer ticker.Stop()
		idx := 0
		fmt.Fprint(out, styled(frames[0], message))
		for {
			select {
			case <-s.stop:
				fmt.Fprint(out, "\r\x1b[2K")
				return
			case <-ticker.C:
				idx = (idx + 1) % len(frames)
				fmt.Fprint(out, styled(frames[idx], message))
			}
		}
	}()
	return s
}

func (s *spinner) Stop() {
	if s == nil || s.stop == nil {
		return
	}
	s.stopOnce.Do(func() {
		close(s.stop)
		<-s.done
	})
}
