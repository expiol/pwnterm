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
	"github.com/expiol/pwnterm/internal/platform"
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

// selfUpdateBlockedByTaskProfile refuses the standalone `pwnterm update` when
// the selected task (`--task`) binds a v3.2 egress proxy profile. The standalone
// command has no in-session egress gateway / ProfileRouter to tunnel the
// release download through that profile, so it fails closed instead of dialing
// direct past the task's egress boundary. `/update` inside the session tunnels
// through the task default profile.
func selfUpdateBlockedByTaskProfile() string {
	taskID := strings.TrimSpace(taskFlag)
	if taskID == "" {
		return ""
	}
	store, err := platform.Open(storage.Current().PlatformFile)
	if err != nil {
		return fmt.Sprintf("cannot open the workspace to verify the egress proxy profile for task %s: %v", taskID, err)
	}
	defer func() { _ = store.Close() }()
	task, err := store.GetTask(context.Background(), taskID)
	if err != nil {
		return fmt.Sprintf("cannot load task %s to verify its egress proxy profile: %v", taskID, err)
	}
	if profile := strings.TrimSpace(task.DefaultProxyProfile); profile != "" {
		return fmt.Sprintf("task %s is bound to proxy profile %q; standalone `pwnterm update` cannot tunnel through a task proxy profile — run /update inside the session so the download uses the profile, or clear the task default proxy profile first", taskID, profile)
	}
	return ""
}

func runSelfUpdate(cmd *cobra.Command, args []string) error {
	if reason := selfUpdateBlockedByProxy(); reason != "" {
		return errors.New(reason)
	}
	if reason := selfUpdateBlockedByTaskProfile(); reason != "" {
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
