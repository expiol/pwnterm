//go:build !windows

package mcplauncher

import (
	"os/exec"
	"syscall"
)

// configureProcessGroup puts the builtin adapter in its own process group so a
// timeout, circuit trip or operator disable kills the entire adapter tree, not
// just the direct child.
func configureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killProcessTree sends SIGKILL to the adapter process group, falling back to
// the direct child if the group is already gone.
func killProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
