package cli

import "autopentest-go/internal/catalog"

func catalogInstallOptions(run bool, a *App) catalog.InstallOptions {
	opts := catalog.InstallOptions{Run: run}
	if run {
		opts.Confirm = func(command string) bool {
			return a.confirmToolExecution("install_tool_pack", command, "Host package installation")
		}
	}
	return opts
}
