package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

const updateCheckMemoryTTL = 5 * time.Minute

var (
	updatePollInitialDelay = 3 * time.Second
	updatePollInterval     = 20 * time.Minute
	updateForceCooldown    = 3 * time.Second

	// daemonUpdateApplyFn / daemonEnsureWebBundleFn / daemonRestartFn are
	// injectable for tests so a handler test never performs a real download or
	// replaces the running test binary via syscall.Exec.
	daemonUpdateApplyFn     = update.Apply
	daemonEnsureWebBundleFn = EnsureWebBundle
	daemonRestartFn         = update.ExecRestart
)

type updateCheckResponse struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
	UpdateEnabled   bool   `json:"updateEnabled"`
	UpdateMode      string `json:"updateMode,omitempty"`
	URL             string `json:"url,omitempty"`
	CheckedAt       string `json:"checkedAt,omitempty"`
	FromCache       bool   `json:"fromCache,omitempty"`
	Disabled        bool   `json:"disabled,omitempty"`
	Error           string `json:"error,omitempty"`
}

// handleUpdate reports whether a newer PwnTerm release exists. It is
// informational only and respects the same disable env vars as the CLI.
func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	current := update.NormalizeVersion(s.CurrentVersion())
	if current == "" {
		current = update.NormalizeVersion(os.Getenv("PWNTERM_VERSION"))
	}
	if updateChecksDisabled() {
		resp := s.withUpdateMeta(updateCheckResponse{CurrentVersion: current})
		resp.Disabled = true
		writeJSON(w, http.StatusOK, resp)
		return
	}
	// Same fail-closed egress guard as the poller and /api/v1/update/apply: a
	// pinned upstream proxy or engaged kill-switch forbids this endpoint from
	// dialing the release API directly (and from reporting a stale cache as a
	// fresh answer). Never bypass an operator-enforced isolation boundary.
	if s.updateBlockedByEgress() {
		resp := s.withUpdateMeta(updateCheckResponse{CurrentVersion: current})
		resp.Error = "update check is blocked while an outbound proxy is pinned or the kill-switch is engaged"
		writeJSON(w, http.StatusOK, resp)
		return
	}

	force := r.URL.Query().Get("force") == "1" || r.URL.Query().Get("refresh") == "1"
	ttl := updateCheckMemoryTTL
	timeout := 1500 * time.Millisecond
	if force {
		ttl = updateForceCooldown
		timeout = 4 * time.Second
	}

	// Fast path before acquiring updateCheckMu when cache is fresh.
	s.updateMu.Lock()
	if !s.updateChecked.IsZero() && time.Since(s.updateChecked) < ttl {
		result := s.updateResult
		errText := s.updateErr
		s.updateMu.Unlock()
		writeJSON(w, http.StatusOK, s.withUpdateMeta(makeUpdateResponse(current, result, errText, true)))
		return
	}
	s.updateMu.Unlock()

	// Serialize live release API probes so concurrent ?force=1 bursts collapse
	// into a single outbound request and share the cooldown window.
	s.updateCheckMu.Lock()
	defer s.updateCheckMu.Unlock()

	s.updateMu.Lock()
	if !s.updateChecked.IsZero() && time.Since(s.updateChecked) < ttl {
		result := s.updateResult
		errText := s.updateErr
		s.updateMu.Unlock()
		writeJSON(w, http.StatusOK, s.withUpdateMeta(makeUpdateResponse(current, result, errText, true)))
		return
	}
	s.updateMu.Unlock()

	cacheFile := storage.Current().UpdateCheckFile
	result, err := update.Check(r.Context(), update.Options{
		CurrentVersion: current,
		CacheFile:      cacheFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		Timeout:        timeout,
		ForceRefresh:   force,
	})
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	if result.CurrentVersion == "" {
		result.CurrentVersion = current
	}

	s.updateMu.Lock()
	s.updateResult = result
	s.updateChecked = time.Now()
	s.updateErr = errText
	s.updateMu.Unlock()

	resp := s.withUpdateMeta(makeUpdateResponse(current, result, errText, false))
	if force {
		s.Broadcast(map[string]any{"kind": "update_status", "update": resp})
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) withUpdateMeta(resp updateCheckResponse) updateCheckResponse {
	resp.UpdateEnabled = s.cfg.WebUpdateEnabled
	resp.UpdateMode = s.cfg.UpdateMode
	return resp
}

func makeUpdateResponse(current string, result update.Result, errText string, fromMemoryCache bool) updateCheckResponse {
	resp := updateCheckResponse{
		CurrentVersion:  current,
		LatestVersion:   result.LatestVersion,
		UpdateAvailable: result.Available,
		URL:             result.URL,
		FromCache:       result.FromCache || fromMemoryCache,
		Error:           errText,
	}
	if resp.CurrentVersion == "" {
		resp.CurrentVersion = result.CurrentVersion
	}
	if !result.CheckedAt.IsZero() {
		resp.CheckedAt = result.CheckedAt.UTC().Format(time.RFC3339)
	}
	return resp
}

func updateChecksDisabled() bool {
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

// updateBlockedByEgress reports whether a pinned upstream proxy or engaged
// kill-switch forbids the daemon from dialing the release API directly. This
// mirrors the CLI's notifyUpdate guard so update traffic can never bypass an
// operator-enforced egress isolation boundary.
func (s *Server) updateBlockedByEgress() bool {
	if strings.TrimSpace(os.Getenv("PWNTERM_EGRESS_PROXY")) != "" {
		return true
	}
	if s.cfg.Egress != nil && s.cfg.Egress.HasPinnedUpstreamOrLock() {
		return true
	}
	return false
}

// startUpdatePoller performs a first check shortly after boot and then polls on
// a fixed cadence, broadcasting update_status whenever a newer release is
// discovered. It silently skips when disabled or when egress isolation forbids
// a direct dial.
func (s *Server) startUpdatePoller(ctx context.Context) {
	if updateChecksDisabled() || s.updateBlockedByEgress() {
		return
	}
	timer := time.NewTimer(updatePollInitialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.pollUpdateOnce(ctx)
			timer.Reset(updatePollInterval)
		}
	}
}

func (s *Server) pollUpdateOnce(ctx context.Context) {
	s.updateCheckMu.Lock()
	defer s.updateCheckMu.Unlock()

	s.updateMu.Lock()
	if !s.updateChecked.IsZero() && time.Since(s.updateChecked) < updateCheckMemoryTTL {
		s.updateMu.Unlock()
		return
	}
	s.updateMu.Unlock()

	current := update.NormalizeVersion(s.CurrentVersion())
	result, err := update.Check(ctx, update.Options{
		CurrentVersion: current,
		CacheFile:      storage.Current().UpdateCheckFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		Timeout:        5 * time.Second,
	})
	errText := ""
	if err != nil {
		errText = err.Error()
	}
	if result.CurrentVersion == "" {
		result.CurrentVersion = current
	}

	s.updateMu.Lock()
	s.updateResult = result
	s.updateChecked = time.Now()
	s.updateErr = errText
	s.updateMu.Unlock()

	if result.Available {
		s.Broadcast(map[string]any{
			"kind":   "update_status",
			"update": s.withUpdateMeta(makeUpdateResponse(current, result, errText, false)),
		})
	}
}

func (s *Server) broadcastUpdateProgress(p update.Progress) {
	s.Broadcast(map[string]any{
		"kind":    "update_progress",
		"stage":   p.Stage,
		"percent": p.Percent,
		"version": p.Version,
		"message": p.Message,
	})
}

// handleUpdateApply downloads, verifies, and installs the newest binary plus
// matching web bundle, then either hot-swaps in place (stage-only) or restarts
// the process (restart). It is CSRF/JSON/auth protected via withAuth and is
// single-flight.
func (s *Server) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if !s.cfg.WebUpdateEnabled || strings.TrimSpace(s.cfg.UpdateMode) == "" || strings.TrimSpace(s.cfg.UpdateMode) == "none" {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "web update is disabled"})
		return
	}
	if s.updateBlockedByEgress() {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "web update is blocked while an outbound proxy is pinned or the kill-switch is engaged"})
		return
	}

	s.updateApplyMu.Lock()
	if s.updateApplying {
		s.updateApplyMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "an update is already in progress"})
		return
	}
	s.updateApplying = true
	s.updateApplyMu.Unlock()
	defer func() {
		s.updateApplyMu.Lock()
		s.updateApplying = false
		s.updateApplyMu.Unlock()
	}()

	var body struct {
		Force bool `json:"force"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()

	current := update.NormalizeVersion(s.CurrentVersion())
	s.broadcastUpdateProgress(update.Progress{Stage: "checking", Message: "Checking latest release", Version: current})

	applyResult, err := daemonUpdateApplyFn(ctx, update.ApplyOptions{
		CurrentVersion: current,
		CacheFile:      storage.Current().UpdateCheckFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		ReleaseBaseURL: strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_DOWNLOAD_BASE_URL")),
		Force:          body.Force,
		Progress:       s.broadcastUpdateProgress,
	})
	if err != nil {
		s.broadcastUpdateProgress(update.Progress{Stage: "failed", Message: err.Error(), Version: current})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	newVer := applyResult.Version

	s.broadcastUpdateProgress(update.Progress{Stage: "downloading_web", Message: "Downloading web bundle", Version: newVer})
	bundleDir, berr := daemonEnsureWebBundleFn(ctx, newVer, func(msg string) {
		s.broadcastUpdateProgress(update.Progress{Stage: "downloading_web", Message: msg, Version: newVer})
	})
	if berr != nil {
		s.broadcastUpdateProgress(update.Progress{Stage: "failed", Message: "web bundle download failed: " + berr.Error(), Version: newVer})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "web bundle download failed: " + berr.Error()})
		return
	}
	if !s.SetWebBundleDir(bundleDir) {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "installed binary but web bundle validation failed"})
		return
	}

	switch strings.TrimSpace(s.cfg.UpdateMode) {
	case "stage-only":
		s.SetVersion(newVer)
		s.updateMu.Lock()
		s.updateResult = update.Result{CurrentVersion: newVer, LatestVersion: newVer, Available: false, CheckedAt: time.Now()}
		s.updateChecked = time.Now()
		s.updateErr = ""
		s.updateMu.Unlock()

		s.broadcastUpdateProgress(update.Progress{Stage: "completed", Message: "Update staged; restart required", Version: newVer, Percent: 100})
		s.Broadcast(map[string]any{"kind": "update_status", "update": s.updateStatusSnapshot()})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "installed": true, "version": newVer,
			"mode": "stage-only", "restartRequired": true,
		})

	case "restart":
		execPath := strings.TrimSpace(applyResult.ExecPath)
		if execPath == "" {
			execPath, _ = os.Executable()
		}
		restartEnv := []string{"PWNTERM_COOKIE_SECRET_HEX=" + hex.EncodeToString(s.guard.cookieSecret)}
		if s.guard.token != "" {
			restartEnv = append(restartEnv, "PWNTERM_DAEMON_TOKEN="+s.guard.token)
		}
		s.armRestart(execPath, restartEnv)
		s.broadcastUpdateProgress(update.Progress{Stage: "restarting", Message: "Restarting", Version: newVer, Percent: 100})
		previousID := s.InstanceID()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "installed": true, "version": newVer,
			"mode": "restart", "restarting": true, "previousInstanceId": previousID,
		})
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		go func() {
			time.Sleep(200 * time.Millisecond)
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutCancel()
			_ = s.Shutdown(shutCtx)
			if !s.serving.Load() {
				_ = daemonRestartFn(execPath, os.Args, restartEnv)
			}
		}()

	default:
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "unsupported update mode"})
	}
}

// updateStatusSnapshot builds a status payload from the memory cache.
func (s *Server) updateStatusSnapshot() updateCheckResponse {
	s.updateMu.Lock()
	result := s.updateResult
	errText := s.updateErr
	s.updateMu.Unlock()
	return s.withUpdateMeta(makeUpdateResponse(update.NormalizeVersion(s.CurrentVersion()), result, errText, true))
}
