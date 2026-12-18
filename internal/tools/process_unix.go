//go:build !windows

package tools

import (
	"os/exec"
	"syscall"
)

// configureCommandProcessGroup starts the child in its own process group so an
// interrupt/timeout or background-task kill terminates the whole command tree
// instead of only the shell wrapper.
func configureCommandProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killCommandProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	// Negative PID targets the entire process group created above. Fall back to
	// the direct child if the group is already gone.
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
