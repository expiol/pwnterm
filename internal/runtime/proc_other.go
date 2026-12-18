//go:build !unix

package runtime

import (
	"os"
	"os/exec"
	"runtime"
)

func platformDefaultCommand() string {
	if runtime.GOOS == "windows" {
		return "cmd.exe"
	}
	return "sh"
}

func platformShell() string {
	if runtime.GOOS == "windows" {
		if c := os.Getenv("COMSPEC"); c != "" {
			return c
		}
		return "cmd.exe"
	}
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "sh"
}

func newPlatformCommand(command string) *exec.Cmd {
	shell := platformShell()
	if runtime.GOOS == "windows" {
		return exec.Command(shell, "/C", command)
	}
	return exec.Command(shell, "-c", command)
}

func configureProcGroup(_ *exec.Cmd) {}

func terminateProcessGroup(pid int, _ bool) {
	if pid <= 0 {
		return
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func processAlive(_ int) bool {
	return false
}
