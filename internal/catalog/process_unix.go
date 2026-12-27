//go:build !windows

package catalog

import (
	"os/exec"
	"syscall"
	"time"
)

func configureInstallSubprocess(cmd *exec.Cmd, detachTTY bool) {
	if cmd == nil {
		return
	}
	if detachTTY {
		// Setsid creates a new session + process group and detaches the
		// controlling /dev/tty so sudo/apt-get can never contend with the raw TUI.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
}
