package daemon

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
)

// Controlled-browser live view and operator takeover API.
//
// GET list/frame endpoints expose cached metadata and a viewport PNG. POST
// control/input lets a human operator take an expiring lease and send
// normalized clicks / text / special keys. Session identifiers are generated
// ids only; no endpoint accepts a URL, selector, file path or CDP address.

const browserSessionsPrefix = "/api/v1/browser/sessions/"

// browserSessionView is the metadata-only view of a live browser session.
type browserSessionView struct {
	ID           string `json:"id"`
	URL          string `json:"url"`
	Title        string `json:"title"`
	Control      string `json:"control,omitempty"`
	ControlUntil string `json:"control_until,omitempty"`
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
	views := browserSessionViews(mgr.List())
	for i := range views {
		if info := mgr.Control(views[i].ID); info.Owner != "" && !info.ExpiresAt.IsZero() {
			views[i].Control = info.Owner
			views[i].ControlUntil = info.ExpiresAt.UTC().Format(time.RFC3339)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": views})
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

// handleBrowserSessionSubroutes dispatches:
//
//	GET  /api/v1/browser/sessions/{id}/frame
//	POST /api/v1/browser/sessions/{id}/control
//	POST /api/v1/browser/sessions/{id}/input
//
// Everything else is a JSON 404/405; no redirects or image bytes on invalid paths.
func (s *Server) handleBrowserSessionSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, browserSessionsPrefix)
	parts := strings.Split(rest, "/")
	valid := len(parts) == 2 && validBrowserSessionID(parts[0])

	if valid && r.Method == http.MethodGet && parts[1] == "frame" {
		s.handleBrowserFrame(w, r, parts[0])
		return
	}
	if valid && r.Method == http.MethodPost && parts[1] == "control" {
		s.handleBrowserControl(w, r, parts[0])
		return
	}
	if valid && r.Method == http.MethodPost && parts[1] == "input" {
		s.handleBrowserInput(w, r, parts[0])
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required for frame; POST only for control/input"})
		return
	}
	writeJSON(w, http.StatusNotFound, map[string]string{
		"error": "expected /api/v1/browser/sessions/{id}/frame",
	})
}

func (s *Server) handleBrowserFrame(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	sess, ok := mgr.Get(id)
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

type browserControlRequest struct {
	Action     string `json:"action"`
	TTLSeconds int    `json:"ttl_seconds,omitempty"`
}

const browserMaxControlTTL = 30 * time.Minute

func (s *Server) handleBrowserControl(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	if _, ok := mgr.Get(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
		return
	}
	var req browserControlRequest
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(req.Action)) {
	case "take":
		ttl := browser.DefaultControlTTL
		if req.TTLSeconds > 0 {
			ttl = time.Duration(req.TTLSeconds) * time.Second
			if ttl > browserMaxControlTTL {
				ttl = browserMaxControlTTL
			}
		}
		info, err := mgr.TakeControl(id, "operator", ttl)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"session_id": id,
			"control":    info.Owner,
			"expires_at": info.ExpiresAt.UTC().Format(time.RFC3339),
		})
	case "release":
		mgr.ReleaseControl(id)
		writeJSON(w, http.StatusOK, map[string]any{"session_id": id, "control": "agent"})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "action must be take or release"})
	}
}

type browserInputRequest struct {
	Type   string  `json:"type"`
	X      float64 `json:"x,omitempty"`
	Y      float64 `json:"y,omitempty"`
	Text   string  `json:"text,omitempty"`
	Key    string  `json:"key,omitempty"`
	DeltaY int     `json:"delta_y,omitempty"`
}

func (s *Server) handleBrowserInput(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	sess, ok := mgr.Get(id)
	if !ok || sess == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
		return
	}
	// Agent tools are blocked while an operator lease is active; the inverse is
	// also true: operator input requires the explicit take-control lease.
	if !mgr.OperatorControlled(id) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "take operator control before sending input"})
		return
	}
	var in browserInputRequest
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	switch strings.ToLower(strings.TrimSpace(in.Type)) {
	case "click":
		if math.IsNaN(in.X) || math.IsNaN(in.Y) || math.IsInf(in.X, 0) || math.IsInf(in.Y, 0) ||
			in.X < 0 || in.X > 1 || in.Y < 0 || in.Y > 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "x and y must be normalized 0..1 coordinates"})
			return
		}
		var vp struct {
			W float64 `json:"w"`
			H float64 `json:"h"`
		}
		if err := sess.Evaluate(`({w: window.innerWidth, h: window.innerHeight})`, &vp); err != nil {
			s.browserInputFailure(w, err)
			return
		}
		if vp.W <= 0 || vp.H <= 0 {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "browser viewport is unavailable"})
			return
		}
		if err := sess.ClickAt(in.X*vp.W, in.Y*vp.H); err != nil {
			s.browserInputFailure(w, err)
			return
		}
	case "text":
		if len(in.Text) == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "text is required"})
			return
		}
		if len(in.Text) > 8000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "text is too long (max 8000 bytes)"})
			return
		}
		if err := sess.TypeText(in.Text); err != nil {
			s.browserInputFailure(w, err)
			return
		}
	case "key":
		key := strings.TrimSpace(in.Key)
		if key == "" || len(key) > 32 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "key is required"})
			return
		}
		if err := sess.PressKey(key); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported key"})
			return
		}
	case "scroll":
		delta := in.DeltaY
		if delta == 0 {
			delta = 600
		}
		if delta < -10000 {
			delta = -10000
		}
		if delta > 10000 {
			delta = 10000
		}
		if err := sess.Evaluate(fmt.Sprintf("window.scrollBy(0, %d); window.scrollY", delta), nil); err != nil {
			s.browserInputFailure(w, err)
			return
		}
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "type must be click, text, key or scroll"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": id})
}

func (s *Server) browserInputFailure(w http.ResponseWriter, err error) {
	if errors.Is(err, browser.ErrSessionClosed) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session closed"})
		return
	}
	// Do not echo engine errors: they may contain local paths or page data.
	writeJSON(w, http.StatusBadGateway, map[string]string{"error": "browser input failed"})
}
