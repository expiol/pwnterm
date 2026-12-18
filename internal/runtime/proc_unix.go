//go:build unix

package runtime

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

func platformDefaultCommand() string {
	return "/bin/sh"
}

func platformShell() string {
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

func newPlatformCommand(command string) *exec.Cmd {
	return exec.Command(platformShell(), "-c", command)
}

func configureProcGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func terminateProcessGroup(pid int, force bool) {
	if pid <= 0 {
		return
	}
	sig := syscall.SIGTERM
	if force {
		sig = syscall.SIGKILL
	}
	_ = syscall.Kill(-pid, sig)
	if force {
		_ = syscall.Kill(pid, sig)
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
