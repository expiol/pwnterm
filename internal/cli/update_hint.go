package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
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

// updateTaskProxyRoute resolves the bound task's default egress proxy profile
// (v3.2 proxy profiles) into an authorized route. A zero route means the task
// has no default profile. Any error is fail-closed: callers must not fall back
// to the global route or direct egress for a task that selected a profile.
func (a *App) updateTaskProxyRoute(ctx context.Context) (tools.ProxyRoute, error) {
	if a == nil {
		return tools.ProxyRoute{}, nil
	}
	taskID := a.activeTaskID()
	if taskID == "" {
		return tools.ProxyRoute{}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	task, err := a.loadProxyTask(ctx, taskID)
	if err != nil {
		return tools.ProxyRoute{}, fmt.Errorf("load active task for its proxy profile: %w", err)
	}
	def := strings.TrimSpace(task.DefaultProxyProfile)
	if def == "" {
		return tools.ProxyRoute{}, nil
	}
	// Resolve with a clean context: only the task's default profile applies to
	// update traffic (no per-execution / inherited profile override exists).
	route, err := a.ResolveProxyRoute(context.Background(), tools.ProxyRouteRequest{ToolName: "pwnterm_update", TaskID: task.ID})
	if err != nil {
		return tools.ProxyRoute{}, fmt.Errorf("task %s proxy profile %q is not usable: %w", taskRef(task), def, err)
	}
	if strings.TrimSpace(route.ProfileID) == "" {
		return tools.ProxyRoute{}, fmt.Errorf("task %s selects proxy profile %q but no profile route was resolved", taskRef(task), def)
	}
	return route, nil
}

// updateGlobalClient tunnels release traffic through the pinned global /proxy
// upstream — the same DialUpstreamOnly path used for LLM traffic.
func (a *App) updateGlobalClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 nil,
		DialContext:           a.egressGateway.DialUpstreamOnly,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}}
}

// updateProfileClient tunnels release traffic through a task's named proxy
// profile upstream exit (never direct). Profile authorization/locking is
// enforced by ResolveProxyRoute and again by DialProfileUpstreamOnly.
func (a *App) updateProfileClient(profileID string) *http.Client {
	profileID = strings.TrimSpace(profileID)
	router := a.proxyRouter
	return &http.Client{Transport: &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return router.DialProfileUpstreamOnly(ctx, profileID, network, addr)
		},
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}}
}

// resolveUpdateEgress selects the HTTP client for release traffic and returns a
// human-readable blocked reason when fail-closed egress policy forbids a check.
// Precedence mirrors tool routing: the bound task's default proxy profile wins,
// then the global pinned /proxy upstream, then direct — and direct is only
// returned when nothing is pinned. A task profile that cannot be resolved is
// always an error (never a direct fallback).
func (a *App) resolveUpdateEgress(ctx context.Context) (*http.Client, string) {
	if a == nil {
		return nil, ""
	}
	current := a.updateVersion()
	if !update.IsValidSemver(current) {
		return nil, fmt.Sprintf("in-session updates need a release build (current version %q is not a semantic version)", current)
	}
	globalEnabled := false
	if a.egressGateway != nil {
		st := a.egressGateway.UpstreamStatus()
		if st.Locked {
			reason := strings.TrimSpace(st.LockReason)
			if reason == "" {
				reason = "pinned proxy unreachable"
			}
			return nil, fmt.Sprintf("outbound egress is LOCKED by the proxy kill-switch (%s); run /proxy reconnect or /proxy clear before updating", reason)
		}
		globalEnabled = st.Enabled
	}
	// PWNTERM_EGRESS_PROXY marks a process pinned to an egress gateway without
	// an in-process gateway (for example a CLI launched inside an isolated
	// environment). No direct dial is permitted in that state.
	if !globalEnabled && strings.TrimSpace(os.Getenv("PWNTERM_EGRESS_PROXY")) != "" {
		return nil, "outbound egress is pinned via PWNTERM_EGRESS_PROXY; refusing to bypass it with a direct update request"
	}
	route, err := a.updateTaskProxyRoute(ctx)
	if err != nil {
		return nil, err.Error()
	}
	if route.ProfileID != "" {
		if a.proxyRouter == nil {
			return nil, fmt.Sprintf("task proxy profile %q is configured but proxy profiles are unavailable", route.ProfileID)
		}
		return a.updateProfileClient(route.ProfileID), ""
	}
	if globalEnabled {
		return a.updateGlobalClient(), ""
	}
	return nil, ""
}

// updateBlockedReason explains why an update check must not dial out. It is
// empty when the request may proceed (through the task profile or pinned
// upstream proxy, or directly when no egress route is pinned).
func (a *App) updateBlockedReason() string {
	_, blocked := a.resolveUpdateEgress(context.Background())
	return blocked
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
	if a == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	client, blocked := a.resolveUpdateEgress(ctx)
	if blocked != "" {
		return
	}
	checkCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	_, _ = update.Check(checkCtx, update.Options{
		CurrentVersion: a.updateVersion(),
		CacheFile:      storage.Current().UpdateCheckFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		Timeout:        10 * time.Second,
		CacheTTL:       update.DefaultCacheTTL,
		Client:         client,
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
