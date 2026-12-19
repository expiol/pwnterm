package daemon

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/browser"
)

// Read-only browser live view API.
//
// These endpoints expose just what the Web UI needs to show an operator what
// the controlled browser is currently displaying: the live session list and a
// viewport PNG. They never accept a URL, target, selector, or file path from
// the request; the only identifier is a session id already tracked by the
// process-wide browser manager, and frames come from Session.Screenshot.
// Input takeover (keyboard/mouse) is deliberately not part of this slice.

const browserSessionsPrefix = "/api/v1/browser/sessions/"

// browserSessionView is the metadata-only view of a live browser session.
type browserSessionView struct {
	ID    string `json:"id"`
	URL   string `json:"url"`
	Title string `json:"title"`
}

// browserSessionViews builds the metadata-only list payload. It is a pure
// helper so the list shape can be exercised without launching Chrome.
func browserSessionViews(sessions []*browser.Session) []browserSessionView {
	views := make([]browserSessionView, 0, len(sessions))
	for _, sess := range sessions {
		if sess == nil {
			continue
		}
		url, title := sess.Meta()
		views = append(views, browserSessionView{ID: sess.ID, URL: url, Title: title})
	}
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
	return views
}

func (s *Server) requireBrowserManager(w http.ResponseWriter) *browser.Manager {
	if s.browser == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "browser engine is not available in this server process",
		})
		return nil
	}
	return s.browser
}

// handleBrowserSessions serves GET /api/v1/browser/sessions. It only reports
// cached metadata and never calls Snapshot/Screenshot, so listing stays cheap
// even while an agent is driving a slow page.
func (s *Server) handleBrowserSessions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": browserSessionViews(mgr.List())})
}

// validBrowserSessionID restricts path segments to the characters used by
// generated session ids. Anything else (dots, slashes, spaces, URLs) is a 404
// without consulting the manager.
func validBrowserSessionID(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

// handleBrowserSessionSubroutes serves GET /api/v1/browser/sessions/{id}/frame.
// The response is a no-store PNG viewport capture; anything other than the
// exact frame route for a live session is a 404.
func (s *Server) handleBrowserSessionSubroutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, browserSessionsPrefix)
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "frame" || !validBrowserSessionID(parts[0]) {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error": "expected /api/v1/browser/sessions/{id}/frame",
		})
		return
	}
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	sess, ok := mgr.Get(parts[0])
	if !ok || sess == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
		return
	}
	png, err := sess.Screenshot(false)
	if err != nil {
		// A session closed between Get and Screenshot is simply gone.
		if errors.Is(err, browser.ErrSessionClosed) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session closed"})
			return
		}
		// Never echo engine errors: they may include local profile paths.
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to capture browser frame"})
		return
	}
	header := w.Header()
	header.Set("Content-Type", "image/png")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Length", strconv.Itoa(len(png)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png)
}
