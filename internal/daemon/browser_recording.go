package daemon

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/expiol/pwnterm/internal/browser"
)

// Local browser session screencast recording API.
//
//	GET /api/v1/browser/sessions/{id}/recording          manifest (JSON)
//	GET /api/v1/browser/sessions/{id}/recording/{index}  one JPEG frame
//
// Recording is local-only: the frames live in the daemon's in-memory session
// ring for the life of the session (cleared on Close/restart) and remote Fleet
// sessions report available=false / 404 instead of proxying anything. Session
// ids and frame indexes are generated integers only; no endpoint accepts a
// URL, file path, selector or CDP address, and the manifest/frame handlers
// never capture a new image. Both routes are registered behind Server.withAuth
// and only accept GET, so they inherit the same token/cookie auth and
// state-changing Origin/CSRF/JSON guards as the rest of the browser API. Every
// response is no-store.

// maxBrowserRecordingIndexDigits bounds the frame-index path segment. Indexes
// are generated monotonically from 0 and the ring caps at 5000 frames, so any
// value beyond this is not a real frame and is rejected without lookup.
const maxBrowserRecordingIndexDigits = 9

// parseBrowserRecordingIndex strictly parses the {index} path segment: decimal
// digits only (no sign, no dots, no whitespace) and bounded length. It never
// interprets the segment as a path or offset.
func parseBrowserRecordingIndex(raw string) (int, bool) {
	if raw == "" || len(raw) > maxBrowserRecordingIndexDigits {
		return 0, false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// browserRecordingMethodNotAllowed is the no-store 405 for recording routes.
func browserRecordingMethodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Cache-Control", "no-store")
	browserMethodNotAllowed(w, allow)
}

// handleBrowserRecordingManifest serves GET
// /api/v1/browser/sessions/{id}/recording: the bounded manifest of retained
// JPEG frames for a live local session (oldest first), with relative
// (time_ms) and absolute (at) timestamps, dropped counts and limits.
//
// A known remote session returns 200 with available=false, remote=true and a
// clear reason: remote recording is not proxied. Unknown/closed sessions are a
// JSON 404.
func (s *Server) handleBrowserRecordingManifest(w http.ResponseWriter, r *http.Request, id string) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	if sess, ok := mgr.Get(id); ok && sess != nil {
		writeBrowserNoStore(w, http.StatusOK, sess.RecordingManifest())
		return
	}
	if remote, ok := mgr.Remote(id); ok && remote != nil {
		writeBrowserNoStore(w, http.StatusOK, browser.RecordingUnavailableManifest(
			id, true, "screen recording is not available for remote browser sessions",
		))
		return
	}
	writeBrowserNoStore(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
}

// handleBrowserRecordingFrame serves GET
// /api/v1/browser/sessions/{id}/recording/{index}: the retained JPEG bytes for
// one monotonically numbered frame. The index is resolved only in the session's
// in-memory ring; evicted/never-recorded indexes are a JSON 404, remote
// sessions are a JSON 404, and the response is always no-store + nosniff.
func (s *Server) handleBrowserRecordingFrame(w http.ResponseWriter, r *http.Request, id string, index int) {
	mgr := s.requireBrowserManager(w)
	if mgr == nil {
		return
	}
	sess, ok := mgr.Get(id)
	if !ok || sess == nil {
		if remote, rok := mgr.Remote(id); rok && remote != nil {
			writeBrowserNoStore(w, http.StatusNotFound, map[string]string{
				"error": "screen recording is not available for remote browser sessions",
			})
			return
		}
		writeBrowserNoStore(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
		return
	}
	jpg, err := sess.RecordingFrame(index)
	if err != nil {
		switch {
		case errors.Is(err, browser.ErrRecordingFrameNotFound):
			writeBrowserNoStore(w, http.StatusNotFound, map[string]string{"error": "browser recording frame not found"})
		case errors.Is(err, browser.ErrRecordingUnavailable), errors.Is(err, browser.ErrSessionClosed):
			writeBrowserNoStore(w, http.StatusNotFound, map[string]string{"error": "screen recording is not available for this session"})
		default:
			// Never echo engine errors: they may include local paths.
			writeBrowserNoStore(w, http.StatusInternalServerError, map[string]string{"error": "failed to read browser recording frame"})
		}
		return
	}
	// Defense in depth: the ring stores only validated JPEG payloads, but the
	// handler refuses to serve anything else as image/jpeg.
	if len(jpg) < 4 || jpg[0] != 0xff || jpg[1] != 0xd8 || jpg[2] != 0xff {
		writeBrowserNoStore(w, http.StatusInternalServerError, map[string]string{"error": "browser recording frame is not a JPEG image"})
		return
	}
	header := w.Header()
	header.Set("Content-Type", "image/jpeg")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Length", strconv.Itoa(len(jpg)))
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(jpg) //nolint:gosec // validated JPEG bytes from the in-memory ring with image/jpeg + nosniff
}
