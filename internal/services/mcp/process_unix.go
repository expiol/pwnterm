//go:build !windows

package mcp

import (
	"os/exec"
	"syscall"
)

// configureMCPProcessGroup starts MCP stdio servers in their own process group
// so Disconnect kills the whole server tree rather than only the wrapper.
func configureMCPProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func killMCPProcessTree(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
