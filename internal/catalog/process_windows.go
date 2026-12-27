//go:build windows

package catalog

import (
	"os/exec"
	"time"
)

func configureInstallSubprocess(cmd *exec.Cmd, _ bool) {
	if cmd == nil {
		return
	}
	cmd.WaitDelay = 3 * time.Second
}
