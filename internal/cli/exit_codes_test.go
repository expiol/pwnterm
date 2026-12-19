package cli

import (
	"errors"
	"fmt"
	"testing"
)

func TestExitCodeCodedOutcomes(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"nil is success", nil, ExitSuccess},
		{"plain error is internal", errors.New("boom"), ExitInternal},
		{"interrupted", fmt.Errorf("wrapped: %w", ErrInterrupted), ExitInterrupted},
		{"fixed", WithExitCode(ExitFixed, errors.New("FIXED: risk removed")), ExitFixed},
		{"inconclusive", WithExitCode(ExitInconclusive, errors.New("INCONCLUSIVE: runs disagree")), ExitInconclusive},
		{"scope", WithExitCode(ExitScopeDenied, errors.New("SCOPE: out of scope")), ExitScopeDenied},
		{"invalid", WithExitCode(ExitInvalid, errors.New("INVALID: tampered")), ExitInvalid},
		{"internal", WithExitCode(ExitInternal, errors.New("internal")), ExitInternal},
		{"double wrapped coded", fmt.Errorf("outer: %w", WithExitCode(ExitFixed, errors.New("inner"))), ExitFixed},
		{"triple wrapped coded", fmt.Errorf("a: %w", fmt.Errorf("b: %w", WithExitCode(ExitInvalid, errors.New("x")))), ExitInvalid},
	}
	for _, tc := range cases {
		if got := ExitCode(tc.err); got != tc.want {
			t.Errorf("%s: ExitCode(%v) = %d, want %d", tc.name, tc.err, got, tc.want)
		}
	}
	// The stable numeric contract required by `proof replay`.
	if ExitSuccess != 0 || ExitInternal != 1 || ExitFixed != 10 || ExitInconclusive != 20 || ExitScopeDenied != 30 || ExitInvalid != 40 || ExitInterrupted != 130 {
		t.Fatalf("exit code constants changed: %d %d %d %d %d %d %d",
			ExitSuccess, ExitInternal, ExitFixed, ExitInconclusive, ExitScopeDenied, ExitInvalid, ExitInterrupted)
	}
}

func TestCodedErrorContract(t *testing.T) {
	cause := errors.New("INVALID: bad capsule")
	err := WithExitCode(ExitInvalid, cause)
	if err == nil {
		t.Fatalf("WithExitCode(nil) must stay nil, and non-nil error must not be dropped")
	}
	if err.Error() != "INVALID: bad capsule" {
		t.Fatalf("Error() = %q", err.Error())
	}
	if !errors.Is(err, cause) {
		t.Fatalf("coded error must unwrap to its cause")
	}
	var coded interface{ ExitCode() int }
	if !errors.As(err, &coded) || coded.ExitCode() != ExitInvalid {
		t.Fatalf("coded error must expose ExitCode() = 40")
	}
	if WithExitCode(ExitFixed, nil) != nil {
		t.Fatalf("WithExitCode(code, nil) must return nil")
	}
	// A raw CodedError still maps through ExitCode.
	if got := ExitCode(&CodedError{Code: ExitScopeDenied, Err: errors.New("SCOPE: denied")}); got != ExitScopeDenied {
		t.Fatalf("raw CodedError ExitCode = %d", got)
	}
	// Interrupted keeps precedence even if it arrives wrapped in a coded error.
	wrapped := WithExitCode(ExitInternal, fmt.Errorf("run: %w", ErrInterrupted))
	if got := ExitCode(wrapped); got != ExitInterrupted {
		t.Fatalf("interrupted coded error exit = %d, want 130", got)
	}
}
