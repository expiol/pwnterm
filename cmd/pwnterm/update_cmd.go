package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

var updateCmd = &cobra.Command{
	Use:     "update",
	Aliases: []string{"upgrade"},
	Short:   "Check for and install the latest PwnTerm release with SHA-256 verification",
	RunE:    runSelfUpdate,
}

// selfUpdateBlockedByProxy keeps the standalone `pwnterm update` command
// fail-closed when outbound egress is pinned: without the in-session gateway
// there is no proxy tunnel for the download, so refuse instead of dialing
// GitHub directly past the operator's isolation boundary.
func selfUpdateBlockedByProxy() string {
	if strings.TrimSpace(proxyFlag) != "" {
		return "--proxy is pinned; run /update inside the session instead of `pwnterm update` so the download can use the proxy"
	}
	if strings.TrimSpace(os.Getenv("PWNTERM_EGRESS_PROXY")) != "" {
		return "outbound egress is pinned via PWNTERM_EGRESS_PROXY; refusing to bypass it with a direct update download"
	}
	if cfg, err := settings.Load(); err == nil && cfg != nil && strings.TrimSpace(cfg.Proxy.URL) != "" {
		return "a pinned outbound proxy is configured; run /update inside the session instead of `pwnterm update` so the download can use the proxy"
	}
	return ""
}

func runSelfUpdate(cmd *cobra.Command, args []string) error {
	if reason := selfUpdateBlockedByProxy(); reason != "" {
		return errors.New(reason)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	releaseBase := strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_RELEASE_BASE_URL"))
	if releaseBase == "" {
		releaseBase = constants.ProductURL
	}
	layout := storage.Current()
	res, err := update.Apply(ctx, update.ApplyOptions{
		CurrentVersion: version,
		CacheFile:      layout.UpdateCheckFile,
		APIURL:         os.Getenv("PWNTERM_UPDATE_CHECK_URL"),
		ReleaseBaseURL: releaseBase,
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
	fmt.Printf("✓ Updated PwnTerm to v%s (%s). Please restart PwnTerm.\n", res.Version, res.ExecPath)
	return nil
}
