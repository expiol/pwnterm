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
// model, thinking tokens, or a tool batch. It never runs when stderr is not a
// terminal (or when PWNTERM_NO_SPINNER=1), so piped logs, JSON mode and tests
// stay clean.
var spinnerFrames = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
var pulseWaves = []string{"•∙∙∙", "∙•∙∙", "∙∙•∙", "∙∙∙•", "∙∙•∙", "∙•∙∙"}

type spinner struct {
	mu       sync.Mutex
	message  string
	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
}

var (
	spinnerSuspendMu sync.Mutex
	spinnerSuspended int
)

// suspendActiveSpinner pauses ALL active stderr spinners until the returned
// resume function runs. Operator prompts (tool approval, plan approval, API
// key entry) use it so a 80ms spinner tick cannot overwrite "Proceed? [y/N]".
func suspendActiveSpinner() func() {
	spinnerSuspendMu.Lock()
	spinnerSuspended++
	spinnerSuspendMu.Unlock()
	return func() {
		spinnerSuspendMu.Lock()
		if spinnerSuspended > 0 {
			spinnerSuspended--
		}
		spinnerSuspendMu.Unlock()
	}
}

func spinnerIsSuspended() bool {
	spinnerSuspendMu.Lock()
	defer spinnerSuspendMu.Unlock()
	return spinnerSuspended > 0
}

func spinnerEnabled() bool {
	if strings.TrimSpace(os.Getenv("PWNTERM_NO_SPINNER")) != "" {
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
		message: message,
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
	}
	started := time.Now()
	prefix := "\r\x1b[2K"
	styled := func(idx int, msg string, elapsed time.Duration) string {
		frame := spinnerFrames[idx%len(spinnerFrames)]
		wave := pulseWaves[idx%len(pulseWaves)]
		sec := fmt.Sprintf("%.1fs", elapsed.Seconds())
		if color {
			spinColor := ansiCyan
			if (idx/3)%2 == 1 {
				spinColor = ansiMagenta
			}
			return fmt.Sprintf("%s%s%s%s %s%s%s %s%s · %s%s",
				prefix,
				spinColor+ansiBold, frame, ansiReset,
				ansiBold, msg, ansiReset,
				ansiGray, wave, sec, ansiReset,
			)
		}
		return fmt.Sprintf("%s%s %s (%s)", prefix, frame, msg, sec)
	}
	go func() {
		defer close(s.done)
		ticker := time.NewTicker(80 * time.Millisecond)
		defer ticker.Stop()
		idx := 0
		if !spinnerIsSuspended() {
			fmt.Fprint(out, styled(0, message, 0))
		}
		for {
			select {
			case <-s.stop:
				fmt.Fprint(out, "\r\x1b[2K")
				return
			case <-ticker.C:
				idx++
				s.mu.Lock()
				msg := s.message
				s.mu.Unlock()
				if spinnerIsSuspended() {
					continue
				}
				fmt.Fprint(out, styled(idx, msg, time.Since(started)))
			}
		}
	}()
	return s
}

func (s *spinner) SetMessage(msg string) {
	if s == nil || s.stop == nil {
		return
	}
	s.mu.Lock()
	s.message = msg
	s.mu.Unlock()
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
