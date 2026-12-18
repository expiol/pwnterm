package daemon

import (
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/update"
)

const updateCheckMemoryTTL = 5 * time.Minute

type updateCheckResponse struct {
	CurrentVersion  string `json:"currentVersion"`
	LatestVersion   string `json:"latestVersion,omitempty"`
	UpdateAvailable bool   `json:"updateAvailable"`
	URL             string `json:"url,omitempty"`
	CheckedAt       string `json:"checkedAt,omitempty"`
	FromCache       bool   `json:"fromCache,omitempty"`
	Disabled        bool   `json:"disabled,omitempty"`
	Error           string `json:"error,omitempty"`
}

// handleUpdate reports whether a newer PwnTerm release exists. It is strictly
// informational: the Web Workspace never downloads or applies an update, and
// the response can be disabled with the same env vars as CLI update checks.
func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	current := update.NormalizeVersion(s.cfg.Version)
	if current == "" {
		current = update.NormalizeVersion(os.Getenv("PWNTERM_VERSION"))
	}
	resp := updateCheckResponse{CurrentVersion: current}
	if updateChecksDisabled() {
		resp.Disabled = true
		writeJSON(w, http.StatusOK, resp)
		return
	}

	now := time.Now()
	s.updateMu.Lock()
	if !s.updateChecked.IsZero() && now.Sub(s.updateChecked) < updateCheckMemoryTTL {
		result := s.updateResult
		errText := s.updateErr
		s.updateMu.Unlock()
		writeJSON(w, http.StatusOK, makeUpdateResponse(current, result, errText, true))
		return
	}
	s.updateMu.Unlock()

	cacheFile := storage.Current().UpdateCheckFile
	result, err := update.Check(r.Context(), update.Options{
		CurrentVersion: current,
		CacheFile:      cacheFile,
		APIURL:         strings.TrimSpace(os.Getenv("PWNTERM_UPDATE_CHECK_URL")),
		Timeout:        1500 * time.Millisecond,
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
	s.updateChecked = now
	s.updateErr = errText
	s.updateMu.Unlock()

	writeJSON(w, http.StatusOK, makeUpdateResponse(current, result, errText, false))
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
