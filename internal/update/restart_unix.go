//go:build !windows

package update

import (
	"os"
	"syscall"
)

// ExecRestart replaces the current process image with execPath. It is used by
// standalone hub/daemon modes after a successful self-update. Under a
// supervisor the process instead exits so the supervisor restarts it.
func ExecRestart(execPath string, args []string, extraEnv []string) error {
	if supervisorRestart() {
		os.Exit(0)
	}
	if len(args) == 0 {
		args = os.Args
	}
	env := setEnv(mergeEnv(os.Environ(), extraEnv), "PWNTERM_RESTARTED", "1")
	return syscall.Exec(execPath, args, env)
}
