package cli

import (
	"context"

	"github.com/expiol/pwnterm/internal/catalog"
)

func catalogInstallOptions(run bool, a *App, oneShotApprove bool) catalog.InstallOptions {
	opts := catalog.InstallOptions{Run: run}
	if run {
		opts.Confirm = func(command string) bool {
			if oneShotApprove {
				return true
			}
			return a.confirmToolExecution(context.Background(), "install_tool_pack", command, "Host package installation")
		}
	}
	return opts
}
