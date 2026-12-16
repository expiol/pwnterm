package cli

import (
	"fmt"
	"os"
	"strings"

	"autopentest-go/internal/catalog"
	"autopentest-go/internal/types"
)

func catalogInstallOptions(run bool, a *App) catalog.InstallOptions {
	opts := catalog.InstallOptions{Run: run}
	if run {
		opts.Confirm = func(command string) bool {
			if a.config.AutoApprove || a.permissionManager.GetMode() == types.PermissionModeBypassPermissions {
				return true
			}
			message := fmt.Sprintf("[permission] install_tool_pack requires approval: Host package installation\n  %s", strings.TrimSpace(command))
			if a.promptHook != nil {
				line, _ := a.promptHook(message+"\nProceed? [y/N] ", false)
				answer := strings.ToLower(strings.TrimSpace(line))
				return answer == "y" || answer == "yes"
			}
			fmt.Fprintf(os.Stderr, "\n%s\nProceed? [y/N] ", message)
			line, _ := a.readLine()
			answer := strings.ToLower(strings.TrimSpace(line))
			return answer == "y" || answer == "yes"
		}
	}
	return opts
}
