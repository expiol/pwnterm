package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

var updateForceFlag bool

var updateCmd = &cobra.Command{
	Use:     "update",
	Aliases: []string{"upgrade"},
	Short:   "Check for and install the latest PwnTerm release with SHA-256 verification",
	RunE:    runSelfUpdate,
}

func init() {
	updateCmd.Flags().BoolVar(&updateForceFlag, "force", false, "reinstall the latest release even when already up to date")
	// Silently remove any "<exe>.old" left behind by a previous Windows update.
	update.CleanupOldExecutable()
}

func runSelfUpdate(cmd *cobra.Command, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	layout := storage.Current()
	res, err := update.Apply(ctx, update.ApplyOptions{
		CurrentVersion: version,
		CacheFile:      layout.UpdateCheckFile,
		APIURL:         os.Getenv("PWNTERM_UPDATE_CHECK_URL"),
		ReleaseBaseURL: constants.ProductURL,
		Force:          updateForceFlag,
		Progress: func(p update.Progress) {
			if p.Stage == "downloading" && p.Percent == 0 {
				ext := ""
				if runtime.GOOS == "windows" {
					ext = ".exe"
				}
				fmt.Printf("Downloading %s (v%s)…\n", fmt.Sprintf("pwnterm-%s-%s%s", runtime.GOOS, runtime.GOARCH, ext), p.Version)
			}
		},
	})
	if errors.Is(err, update.ErrAlreadyLatest) {
		fmt.Printf("PwnTerm v%s is already the latest version.\n", version)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Printf("✓ Updated PwnTerm to v%s (%s)\n", res.Version, res.ExecPath)
	return nil
}
