//go:build windows

package update

import (
	"os"
	"os/exec"
)

// ExecRestart spawns a fresh copy of execPath and exits the current process.
// A running Windows image cannot be overwritten, so the new binary has already
// been installed at execPath (with the old image renamed to `<exe>.old`).
func ExecRestart(execPath string, args []string, extraEnv []string) error {
	if supervisorRestart() {
		os.Exit(0)
	}
	if len(args) == 0 {
		args = os.Args
	}
	cmdArgs := args
	if len(cmdArgs) > 1 {
		cmdArgs = cmdArgs[1:]
	}
	cmd := exec.Command(execPath, cmdArgs...)
	cmd.Env = setEnv(mergeEnv(os.Environ(), extraEnv), "PWNTERM_RESTARTED", "1")
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	os.Exit(0)
	return nil // unreachable
}
