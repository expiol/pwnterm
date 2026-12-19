package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

// updateCommand implements the in-session `/update` slash command. It reuses
// the same verified self-updater as `pwnterm update`:
//   - `/update`         check and install the latest release (SHA-256 verified)
//   - `/update check`   only report whether a newer release exists
//   - `/update force`   reinstall the latest release even when current
//
// Replacing the executable does not change the running process; the operator is
// told to restart PwnTerm after a successful install.
func (a *App) updateCommand(args []string) string {
	checkOnly := false
	force := false
	for _, raw := range args {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "check", "--check", "-c":
			checkOnly = true
		case "force", "--force", "-f":
			force = true
		case "":
		default:
			return "usage: /update [check|force]  —  install latest release, check only, or reinstall current"
		}
	}

	current := strings.TrimSpace(a.version)
	if current == "" {
		current = constants.Version
	}
	layout := storage.Current()
	apiURL := strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL"))

	if checkOnly {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := update.Check(ctx, update.Options{
			CurrentVersion: current,
			CacheFile:      layout.UpdateCheckFile,
			APIURL:         apiURL,
			Timeout:        15 * time.Second,
			ForceRefresh:   true,
		})
		if err != nil {
			return fmt.Sprintf("Update check failed: %v", err)
		}
		latest := strings.TrimSpace(res.LatestVersion)
		if latest == "" {
			latest = current
		}
		if res.Available {
			return fmt.Sprintf("Update available: v%s → v%s. Run /update to install, then restart PwnTerm.", current, latest)
		}
		return fmt.Sprintf("PwnTerm v%s is the latest version.", latest)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	res, err := update.Apply(ctx, update.ApplyOptions{
		CurrentVersion: current,
		CacheFile:      layout.UpdateCheckFile,
		APIURL:         apiURL,
		ReleaseBaseURL: constants.ProductURL,
		Force:          force,
	})
	if errors.Is(err, update.ErrAlreadyLatest) {
		return fmt.Sprintf("PwnTerm v%s is already the latest version. Use /update force to reinstall it.", current)
	}
	if err != nil {
		return fmt.Sprintf("Update failed: %v", err)
	}
	return fmt.Sprintf("✓ Updated PwnTerm to v%s (%s). Restart PwnTerm to use the new version.", res.Version, res.ExecPath)
}
