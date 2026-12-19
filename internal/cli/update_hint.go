package cli

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

// updateHint is the single subtle startup row that replaces the old three-line
// stderr banner. It is rendered inside the session banner from local cache
// data only — rendering never performs network I/O.
type updateHint struct {
	Plain string
	Tone  string // "green" (update available) or "yellow" (restart to finish)
}

// updateVersion returns the running release version for update comparisons.
func (a *App) updateVersion() string {
	if a != nil {
		if v := strings.TrimSpace(a.version); v != "" {
			return v
		}
	}
	return constants.Version
}

// updateEnvDisabled reports whether automatic update checks were disabled with
// the documented kill switches. Explicit /update / `pwnterm update` ignore it.
func updateEnvDisabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_NO_UPDATE_CHECK"))) {
	case "1", "true", "yes", "on":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK"))) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// updateChecksDisabled gates the automatic startup hint and silent background
// cache refresh (env kill switches + settings.autoUpdateCheck).
func (a *App) updateChecksDisabled() bool {
	if updateEnvDisabled() {
		return true
	}
	if a != nil && a.settings != nil && a.settings.AutoUpdateCheck != nil && !*a.settings.AutoUpdateCheck {
		return true
	}
	return false
}

// updateHintSupported is true only for an interactive terminal. Pipes, -p,
// --json and subcommands must never print an update nudge.
func updateHintSupported() bool {
	return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
}

// startupUpdateHint computes the banner row without any network access. It
// returns ok=false when there is nothing useful or appropriate to show.
func (a *App) startupUpdateHint() (updateHint, bool) {
	if a == nil {
		return updateHint{}, false
	}
	if installed := strings.TrimSpace(a.installedVersion); installed != "" {
		return updateHint{
			Plain: fmt.Sprintf("updated to v%s — restart pwnterm to use it", installed),
			Tone:  "yellow",
		}, true
	}
	if a.updateChecksDisabled() {
		return updateHint{}, false
	}
	current := a.updateVersion()
	if !update.IsValidSemver(current) {
		// Development builds have no comparable version; stay quiet.
		return updateHint{}, false
	}
	res, ok := update.PeekCached(current, storage.Current().UpdateCheckFile)
	if !ok || !res.Available || res.Dismissed() {
		return updateHint{}, false
	}
	return updateHint{
		Plain: fmt.Sprintf("v%s → v%s available · /update to upgrade", update.NormalizeVersion(current), res.LatestVersion),
		Tone:  "green",
	}, true
}

// updateBlockedReason explains why an update check must not dial out. It is
// empty when the request may proceed (through the proxy-aware client when a
// pinned upstream is active). Locked egress is fail-closed: never dial direct.
func (a *App) updateBlockedReason() string {
	current := a.updateVersion()
	if !update.IsValidSemver(current) {
		return fmt.Sprintf("in-session updates need a release build (current version %q is not a semantic version)", current)
	}
	enabled := false
	if a != nil && a.egressGateway != nil {
		st := a.egressGateway.UpstreamStatus()
		if st.Locked {
			reason := strings.TrimSpace(st.LockReason)
			if reason == "" {
				reason = "pinned proxy unreachable"
			}
			return fmt.Sprintf("outbound egress is LOCKED by the proxy kill-switch (%s); run /proxy reconnect or /proxy clear before updating", reason)
		}
		enabled = st.Enabled
	}
	if !enabled && strings.TrimSpace(os.Getenv("PWNTERM_EGRESS_PROXY")) != "" {
		return "outbound egress is pinned via PWNTERM_EGRESS_PROXY; refusing to bypass it with a direct update request"
	}
	return ""
}

// updateHTTPClient returns a client that tunnels release traffic through the
// operator's pinned upstream proxy (the same DialUpstreamOnly path used for
// LLM traffic). Nil means default direct dialing is allowed.
func (a *App) updateHTTPClient() *http.Client {
	if a == nil || a.egressGateway == nil {
		return nil
	}
	st := a.egressGateway.UpstreamStatus()
	if !st.Enabled || st.Locked {
		return nil
	}
	return &http.Client{Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           a.egressGateway.DialUpstreamOnly,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}}
}

// updateReleaseBaseURL is the release download base. It defaults to the
// canonical GitHub repository and can be pointed at a mirror for e2e tests.
func updateReleaseBaseURL() string {
	if base := strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_RELEASE_BASE_URL")); base != "" {
		return base
	}
	return constants.ProductURL
}

// refreshUpdateCache silently refreshes a stale cache (Check returns from a
// fresh cache without any network I/O). Errors are deliberately swallowed:
// the startup hint is best-effort and must never print or block.
func (a *App) refreshUpdateCache(ctx context.Context) {
	if a == nil || a.updateBlockedReason() != "" {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _ = update.Check(checkCtx, update.Options{
		CurrentVersion: a.updateVersion(),
		CacheFile:      storage.Current().UpdateCheckFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		Timeout:        10 * time.Second,
		CacheTTL:       update.DefaultCacheTTL,
		Client:         a.updateHTTPClient(),
	})
}

// startUpdateBackgroundRefresh kicks off the silent TTL refresh after an
// interactive session starts. It is a no-op for disabled auto checks, dev
// builds, locked/pinned egress and print/pipe sessions.
func (a *App) startUpdateBackgroundRefresh() {
	if a == nil || a.updateChecksDisabled() || a.installedVersion != "" || a.updating.Load() {
		return
	}
	if a.updateBlockedReason() != "" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(a.ctx, 20*time.Second)
		defer cancel()
		a.refreshUpdateCache(ctx)
	}()
}
