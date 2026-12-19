package cli

import (
	"errors"
	"fmt"
)

// ErrInterrupted is wrapped by print-mode runs that ended because the operator
// interrupted them (Ctrl+C/SIGINT/SIGTERM). main maps it to exit code 130.
var ErrInterrupted = errors.New("run interrupted")

// Stable process exit codes. 0/1/130 keep their historical meaning; the proof
// capsule commands add the coded outcomes below.
const (
	ExitSuccess      = 0
	ExitInternal     = 1
	ExitFixed        = 10
	ExitInconclusive = 20
	ExitScopeDenied  = 30
	ExitInvalid      = 40
	ExitInterrupted  = 130
)

// CodedError attaches a stable shell exit code to an error. Use WithExitCode
// (or wrap a *CodedError with %w) and main's ExitCode will pick it up through
// errors.As.
type CodedError struct {
	Code int
	Err  error
}

// Error implements error. The wrapped message is returned unchanged so callers
// can print a concise, secret-free reason.
func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit code %d", e.Code)
}

// Unwrap exposes the wrapped error for errors.Is / errors.As.
func (e *CodedError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// ExitCode lets ExitCode(err) discover the coded outcome.
func (e *CodedError) ExitCode() int {
	if e == nil {
		return ExitInternal
	}
	return e.Code
}

// WithExitCode wraps err with a stable exit code. A nil error stays nil.
func WithExitCode(code int, err error) error {
	if err == nil {
		return nil
	}
	return &CodedError{Code: code, Err: err}
}

// ExitCode maps a CLI error to a shell exit code:
//
//	0   success
//	10  proof replay FIXED (vulnerable assertion no longer holds, NC passes)
//	20  proof replay INCONCLUSIVE (network / NC failed / runs disagree)
//	30  scope or RoE denial
//	40  invalid/tampered capsule or missing/unresolved credentials
//	130 interrupted
//	1   internal/other error
func ExitCode(err error) int {
	if err == nil {
		return ExitSuccess
	}
	if errors.Is(err, ErrInterrupted) {
		return ExitInterrupted
	}
	var coded interface{ ExitCode() int }
	if errors.As(err, &coded) {
		if code := coded.ExitCode(); code >= 0 {
			return code
		}
	}
	return ExitInternal
}
