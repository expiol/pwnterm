package cli

import "errors"

// ErrInterrupted is wrapped by print-mode runs that ended because the operator
// interrupted them (Ctrl+C/SIGINT/SIGTERM). main maps it to exit code 130.
var ErrInterrupted = errors.New("run interrupted")

// ExitCode maps a CLI error to a shell exit code. Successful runs return 0;
// interrupted runs return 130; all other errors return 1.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if errors.Is(err, ErrInterrupted) {
		return 130
	}
	return 1
}
