package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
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
	// Additive remote-session fields. They are omitted for local sessions so
	// the local list shape is unchanged. Node/via/task_id are opaque ids the
	// caller already chose; no CDP endpoint, file path or URL is added here.
	Remote    bool   `json:"remote,omitempty"`
	Node      string `json:"node,omitempty"`
	Via       string `json:"via,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	RuntimeID string `json:"runtime_id,omitempty"`
	Profile   string `json:"profile,omitempty"`
	Headed    *bool  `json:"headed,omitempty"`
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
	views = append(views, browserRemoteSessionViews(mgr)...)
	sort.Slice(views, func(i, j int) bool { return views[i].ID < views[j].ID })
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
//	GET    /api/v1/browser/sessions/{id}/frame
//	POST   /api/v1/browser/sessions/{id}/control
//	POST   /api/v1/browser/sessions/{id}/input
//	GET    /api/v1/browser/sessions/{id}/annotations
//	POST   /api/v1/browser/sessions/{id}/annotations
//	DELETE /api/v1/browser/sessions/{id}/annotations/{annotationId}
//	GET    /api/v1/browser/sessions/{id}/events
//	GET    /api/v1/browser/sessions/{id}/events/{eventId}/screenshot
//	GET    /api/v1/browser/sessions/{id}/recording
//	GET    /api/v1/browser/sessions/{id}/recording/{index}
//
// Everything else is a JSON 404/405; no redirects, file paths or image bytes on
// invalid paths. Routes are registered behind Server.withAuth, so every method
// (including POST/DELETE) passes the shared token/cookie authentication and the
// state-changing Origin/CSRF/JSON guards before reaching these handlers.
func (s *Server) handleBrowserSessionSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, browserSessionsPrefix)
	parts := strings.Split(rest, "/")

	if len(parts) >= 2 && validBrowserSessionID(parts[0]) {
		id := parts[0]
		if len(parts) == 2 {
			switch parts[1] {
			case "frame":
				if r.Method == http.MethodGet {
					s.handleBrowserFrame(w, r, id)
					return
				}
				browserMethodNotAllowed(w, http.MethodGet)
				return
			case "control":
				if r.Method == http.MethodPost {
					s.handleBrowserControl(w, r, id)
					return
				}
				browserMethodNotAllowed(w, http.MethodPost)
				return
			case "input":
				if r.Method == http.MethodPost {
					s.handleBrowserInput(w, r, id)
					return
				}
				browserMethodNotAllowed(w, http.MethodPost)
				return
			case "annotations":
				switch r.Method {
				case http.MethodGet:
					s.handleBrowserAnnotations(w, r, id)
					return
				case http.MethodPost:
					s.handleBrowserAnnotationCreate(w, r, id)
					return
				}
				browserMethodNotAllowed(w, "GET, POST")
				return
			case "events":
				if r.Method == http.MethodGet {
					s.handleBrowserEvents(w, r, id)
					return
				}
				browserMethodNotAllowed(w, http.MethodGet)
				return
			case "recording":
				if r.Method == http.MethodGet {
					s.handleBrowserRecordingManifest(w, r, id)
					return
				}
				browserRecordingMethodNotAllowed(w, http.MethodGet)
				return
			}
		}
		if len(parts) == 3 && parts[1] == "annotations" {
			if !validBrowserAnnotationID(parts[2]) {
				writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser annotation not found"})
				return
			}
			if r.Method != http.MethodDelete {
				browserMethodNotAllowed(w, http.MethodDelete)
				return
			}
			s.handleBrowserAnnotationDelete(w, r, id, parts[2])
			return
		}
		if len(parts) == 4 && parts[1] == "events" && validBrowserEventID(parts[2]) && parts[3] == "screenshot" {
			if r.Method == http.MethodGet {
				s.handleBrowserEventScreenshot(w, r, id, parts[2])
				return
			}
			browserMethodNotAllowed(w, http.MethodGet)
			return
		}
		if len(parts) == 3 && parts[1] == "recording" {
			index, ok := parseBrowserRecordingIndex(parts[2])
			if !ok {
				writeBrowserNoStore(w, http.StatusNotFound, map[string]string{"error": "browser recording frame not found"})
				return
			}
			if r.Method != http.MethodGet {
				browserRecordingMethodNotAllowed(w, http.MethodGet)
				return
			}
			s.handleBrowserRecordingFrame(w, r, id, index)
			return
		}
	}

	// Unknown route shapes are plain JSON 404s regardless of method; only known
	// routes return a 405 with an Allow header above.
	writeJSON(w, http.StatusNotFound, map[string]string{
		"error": "expected /api/v1/browser/sessions/{id}/frame|control|input|annotations|events|recording",
	})
}

func browserMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
}

// validBrowserAnnotationID restricts annotation path segments to the opaque
// id characters we generate (ann_<millis>_<seq>). Anything else is a 404
// without consulting the session store.
func validBrowserAnnotationID(id string) bool {
	return validBrowserSessionID(id)
}

// validBrowserEventID restricts event path segments to the opaque event ids we
// generate (evt_<millis>_<seq>).
func validBrowserEventID(id string) bool {
	return validBrowserSessionID(id)
}

func (s *Server) handleBrowserFrame(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	sess, ok := mgr.Get(id)
	if !ok || sess == nil {
		if remote, rok := mgr.Remote(id); rok && remote != nil {
			s.handleRemoteBrowserFrame(w, r, remote)
			return
		}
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
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(png) //nolint:gosec // PNG bytes with image/png + nosniff
}

// writeBrowserNoStore writes a JSON response that must never be cached by a
// browser or intermediary: operator notes and the action timeline are live,
// in-memory state scoped to one session.
func writeBrowserNoStore(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, payload)
}

// browserAnnotationFailure maps annotation-store sentinel errors to bounded
// client errors. Messages are safe: they name the field or limit and never
// echo annotation text or session/page data.
func (s *Server) browserAnnotationFailure(w http.ResponseWriter, err error) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case errors.Is(err, browser.ErrSessionNotFound),
		errors.Is(err, browser.ErrSessionClosed),
		errors.Is(err, browser.ErrAnnotationNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	case errors.Is(err, browser.ErrAnnotationLimit):
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
	case errors.Is(err, browser.ErrInvalidAnnotation):
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
	default:
		// Do not echo unexpected engine/store errors.
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "browser annotation request failed"})
	}
}

// handleBrowserAnnotations serves GET
// /api/v1/browser/sessions/{id}/annotations: the bounded, in-memory operator
// notes for one live session, oldest first.
func (s *Server) handleBrowserAnnotations(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	anns, err := mgr.Annotations(id)
	if err != nil {
		s.browserAnnotationFailure(w, err)
		return
	}
	writeBrowserNoStore(w, http.StatusOK, map[string]any{
		"session_id":  id,
		"annotations": anns,
		"count":       len(anns),
		"limit":       browser.MaxAnnotationsPerSession,
	})
}

// browserAnnotationRequest is the JSON body for creating an operator note.
// X and Y are optional normalized (0..1) viewport coordinates and must be
// provided together; text is bounded by browser.MaxAnnotationTextLen.
type browserAnnotationRequest struct {
	Text string   `json:"text"`
	X    *float64 `json:"x,omitempty"`
	Y    *float64 `json:"y,omitempty"`
}

// handleBrowserAnnotationCreate serves POST
// /api/v1/browser/sessions/{id}/annotations. Annotations are operator metadata:
// they do not send input to the page, so no takeover lease is required. The
// route is auth-guarded and, being state-changing, passes the shared
// Origin/CSRF/JSON edge guards.
func (s *Server) handleBrowserAnnotationCreate(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	if !mgr.HasSession(id) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
		return
	}
	var req browserAnnotationRequest
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	ann, err := mgr.AddAnnotation(id, browser.AnnotationInput{
		Text:   req.Text,
		X:      req.X,
		Y:      req.Y,
		Author: browser.DefaultAnnotationAuthor,
	})
	if err != nil {
		s.browserAnnotationFailure(w, err)
		return
	}
	writeBrowserNoStore(w, http.StatusCreated, map[string]any{
		"session_id": id,
		"annotation": ann,
	})
}

// handleBrowserAnnotationDelete serves DELETE
// /api/v1/browser/sessions/{id}/annotations/{annotationId}. Annotation ids are
// resolved only within the addressed session.
func (s *Server) handleBrowserAnnotationDelete(w http.ResponseWriter, r *http.Request, id, annotationID string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	if err := mgr.DeleteAnnotation(id, annotationID); err != nil {
		s.browserAnnotationFailure(w, err)
		return
	}
	writeBrowserNoStore(w, http.StatusOK, map[string]any{
		"session_id":    id,
		"annotation_id": annotationID,
		"status":        "deleted",
	})
}

// handleBrowserEvents serves GET /api/v1/browser/sessions/{id}/events: the
// bounded action timeline (open/navigate/snapshot/click/type/evaluate/
// screenshot/annotation/control/...) for one live session, oldest first. It is
// a summary log, not a video: events never contain typed text, cookie values,
// evaluate expressions/results or page content.
func (s *Server) handleBrowserEvents(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	events, err := mgr.Events(id)
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		if errors.Is(err, browser.ErrSessionNotFound) || errors.Is(err, browser.ErrSessionClosed) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read browser events"})
		return
	}
	writeBrowserNoStore(w, http.StatusOK, map[string]any{
		"session_id": id,
		"events":     events,
		"count":      len(events),
		"limit":      browser.MaxEventsPerSession,
	})
}

// maxBrowserScreenshotBytes caps how much of a persisted screenshot artifact
// the thumbnail endpoint will read and serve.
const maxBrowserScreenshotBytes = 32 << 20

// handleBrowserEventScreenshot serves the already-captured PNG for a
// screenshot event of a live session, read from the coordinator artifact
// store. It never captures a new image and accepts no path or URL input: only
// the artifact referenced by that event is read. Screenshots taken without a
// bound task live in a temp file without an artifact id, so they are 404 here.
func (s *Server) handleBrowserEventScreenshot(w http.ResponseWriter, r *http.Request, id, eventID string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	notFound := func() {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no captured screenshot artifact for this event"})
	}
	events, err := mgr.Events(id)
	if err != nil {
		notFound()
		return
	}
	var ev *browser.Event
	for i := range events {
		if events[i].ID == eventID {
			ev = &events[i]
			break
		}
	}
	if ev == nil || ev.Type != browser.EventScreenshot || ev.ArtifactID == "" || s.cfg.Platform == nil {
		notFound()
		return
	}
	art, err := s.cfg.Platform.Store().GetArtifact(r.Context(), ev.ArtifactID)
	if err != nil || art.BlobPath == "" || art.Kind != "browser_screenshot" ||
		(ev.SHA256 != "" && art.SHA256 != "" && ev.SHA256 != art.SHA256) {
		notFound()
		return
	}
	f, err := os.Open(art.BlobPath)
	if err != nil {
		notFound()
		return
	}
	defer f.Close()
	png, err := io.ReadAll(io.LimitReader(f, maxBrowserScreenshotBytes+1))
	if err != nil || len(png) == 0 || len(png) > maxBrowserScreenshotBytes ||
		!bytes.HasPrefix(png, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		notFound()
		return
	}
	header := w.Header()
	header.Set("Content-Type", "image/png")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Length", strconv.Itoa(len(png)))
	header.Set("X-Content-Type-Options", "nosniff")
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
	sess, isLocal := mgr.Get(id)
	remote, isRemote := mgr.Remote(id)
	if (!isLocal || sess == nil) && (!isRemote || remote == nil) {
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
		// Control/lease events are shared by local and remote sessions through
		// the manager (the operator lease map is keyed by session id for both).
		mgr.RecordEvent(id, browser.EventInput{
			Type:    browser.EventControl,
			Actor:   browser.EventActorOperator,
			Summary: fmt.Sprintf("took operator control (lease %s)", ttl.Round(time.Second)),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"session_id": id,
			"control":    info.Owner,
			"expires_at": info.ExpiresAt.UTC().Format(time.RFC3339),
		})
	case "release":
		if mgr.ReleaseControl(id) {
			mgr.RecordEvent(id, browser.EventInput{
				Type:    browser.EventControl,
				Actor:   browser.EventActorOperator,
				Summary: "released operator control",
			})
		}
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
	sess, isLocal := mgr.Get(id)
	remote, isRemote := mgr.Remote(id)
	if (!isLocal || sess == nil) && (!isRemote || remote == nil) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
		return
	}
	// Agent tools are blocked while an operator lease is active; the inverse is
	// also true: operator input requires the explicit take-control lease. The
	// same shared lease gates local and remote sessions.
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
	var evType, evSummary string
	var evX, evY *float64
	var status int
	var errMsg string
	if isLocal && sess != nil {
		evType, evSummary, evX, evY, status, errMsg = s.browserLocalInput(sess, &in)
	} else {
		evType, evSummary, evX, evY, status, errMsg = s.browserRemoteInput(r.Context(), remote, &in)
	}
	if status != 0 {
		writeJSON(w, status, map[string]string{"error": errMsg})
		return
	}
	// Timeline summaries are built from coordinates, counts and validated key
	// names only: operator-typed text is deliberately never recorded.
	mgr.RecordEvent(id, browser.EventInput{
		Type:    evType,
		Actor:   browser.EventActorOperator,
		Summary: evSummary,
		X:       evX,
		Y:       evY,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "session_id": id})
}
