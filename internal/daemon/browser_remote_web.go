package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
)

// Remote-browser support for the operator Web workspace.
//
// Remote Fleet browser sessions are first-class in the coordinator's shared
// remote hub (internal/browser/remote_hub.go). These helpers translate the same
// Web endpoint contract used for local sessions onto bounded Fleet RPCs:
//
//	frame  -> browser_action screenshot (no artifact/evidence is created)
//	input  -> browser_action evaluate/click_at/type_text/press/scroll
//	control/annotations/events -> shared manager lease + remote hub stores
//
// Session ids are opaque ids; the Web layer never accepts a URL, selector,
// file path, CDP address or node name from the caller. Node/task routing comes
// only from hub metadata recorded when the agent opened the session.

// remoteBrowserExecutor returns the Fleet browser transport for this server
// process, or nil when no Fleet-manager is wired.
func (s *Server) remoteBrowserExecutor() fleet.BrowserExecutor {
	if s == nil {
		return nil
	}
	f := s.Fleet()
	if f == nil {
		return nil
	}
	ex, _ := f.(fleet.BrowserExecutor)
	return ex
}

// browserRemoteSessionView converts hub metadata into the metadata-only Web
// list view. The additive remote fields (remote/node/via/task_id/...) are
// omitted for local sessions so their JSON shape is unchanged.
func browserRemoteSessionView(meta browser.RemoteSessionMeta) browserSessionView {
	v := browserSessionView{
		ID:        meta.SessionID,
		URL:       meta.URL,
		Title:     meta.Title,
		Remote:    true,
		Node:      meta.Node,
		Via:       meta.Via,
		TaskID:    meta.TaskID,
		RuntimeID: meta.RuntimeID,
		Profile:   meta.Profile,
	}
	if meta.Headed != nil {
		h := *meta.Headed
		v.Headed = &h
	}
	return v
}

func browserRemoteSessionViews(mgr *browser.Manager) []browserSessionView {
	if mgr == nil {
		return nil
	}
	metas := mgr.RemoteList()
	views := make([]browserSessionView, 0, len(metas))
	for _, meta := range metas {
		views = append(views, browserRemoteSessionView(meta))
	}
	return views
}

// remoteBrowserGone reports whether a Fleet/drone error means the remote
// session no longer exists (as opposed to a transient transport failure).
func remoteBrowserGone(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "is closed")
}

// remoteBrowserNode resolves the Fleet target for a remote session from hub
// metadata only: the drone runtime id when known, else the node ref the agent
// used when opening it.
func remoteBrowserNode(meta browser.RemoteSessionMeta) string {
	if n := strings.TrimSpace(meta.RuntimeID); n != "" {
		return n
	}
	return strings.TrimSpace(meta.Node)
}

// handleRemoteBrowserFrame serves GET .../frame for a remote session. It asks
// the drone for a bounded viewport screenshot over Fleet and streams the PNG
// with the same no-store/nosniff headers as the local path. It never creates a
// coordinator artifact or evidence record.
func (s *Server) handleRemoteBrowserFrame(w http.ResponseWriter, r *http.Request, remote *browser.RemoteSession) {
	meta := remote.Info()
	ex := s.remoteBrowserExecutor()
	if ex == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error": "remote browser transport is not available in this server process",
		})
		return
	}
	node := remoteBrowserNode(meta)
	if node == "" || meta.TaskID == "" || meta.SessionID == "" {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to capture browser frame"})
		return
	}
	res, err := ex.BrowserActionOnNode(r.Context(), node, fleet.RemoteBrowserActionRequest{
		TaskID: meta.TaskID, SessionID: meta.SessionID, Action: "screenshot", FullPage: false,
	})
	if err != nil {
		if remoteBrowserGone(err) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "browser session not found"})
			return
		}
		// Never echo engine/drone errors: they may include node or local paths.
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to capture browser frame"})
		return
	}
	var shot struct {
		Screenshot []byte `json:"screenshot"`
		URL        string `json:"url"`
		Title      string `json:"title"`
		TabID      string `json:"tab_id"`
	}
	if err := json.Unmarshal(res.Payload, &shot); err != nil || len(shot.Screenshot) == 0 ||
		len(shot.Screenshot) > fleet.MaxRemoteBrowserScreenshotBytes ||
		!bytes.HasPrefix(shot.Screenshot, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to capture browser frame"})
		return
	}
	remote.SetMeta(shot.URL, shot.Title, shot.TabID)
	header := w.Header()
	header.Set("Content-Type", "image/png")
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Length", strconv.Itoa(len(shot.Screenshot)))
	header.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(shot.Screenshot) //nolint:gosec // PNG bytes with image/png + nosniff
}

// browserRemoteViewportFloat decodes a numeric field from a decoded evaluate
// payload (json.Number when present, or float64 from other decoders).
func browserRemoteViewportFloat(v any) float64 {
	switch n := v.(type) {
	case json.Number:
		f, _ := n.Float64()
		return f
	case float64:
		return n
	case int:
		return float64(n)
	}
	return 0
}

// browserRemoteInput applies one validated operator input to a remote session
// through bounded Fleet actions and returns the timeline event fields or an
// HTTP error status. Errors are generic on purpose (no engine/drone details).
func (s *Server) browserRemoteInput(ctx context.Context, remote *browser.RemoteSession, in *browserInputRequest) (evType, evSummary string, evX, evY *float64, status int, errMsg string) {
	ex := s.remoteBrowserExecutor()
	if ex == nil {
		return "", "", nil, nil, http.StatusServiceUnavailable, "remote browser transport is not available in this server process"
	}
	meta := remote.Info()
	node := remoteBrowserNode(meta)
	if node == "" || meta.TaskID == "" || meta.SessionID == "" {
		return "", "", nil, nil, http.StatusBadGateway, "browser input failed"
	}
	call := func(action string, mutate func(*fleet.RemoteBrowserActionRequest)) (map[string]any, int, string) {
		req := fleet.RemoteBrowserActionRequest{TaskID: meta.TaskID, SessionID: meta.SessionID, Action: action}
		if mutate != nil {
			mutate(&req)
		}
		res, err := ex.BrowserActionOnNode(ctx, node, req)
		if err != nil {
			if remoteBrowserGone(err) {
				return nil, http.StatusNotFound, "browser session closed"
			}
			return nil, http.StatusBadGateway, "browser input failed"
		}
		payload := map[string]any{}
		if len(bytes.TrimSpace(res.Payload)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(res.Payload))
			dec.UseNumber()
			if derr := dec.Decode(&payload); derr != nil {
				return nil, http.StatusBadGateway, "browser input failed"
			}
		}
		return payload, 0, ""
	}

	switch strings.ToLower(strings.TrimSpace(in.Type)) {
	case "click":
		if math.IsNaN(in.X) || math.IsNaN(in.Y) || math.IsInf(in.X, 0) || math.IsInf(in.Y, 0) ||
			in.X < 0 || in.X > 1 || in.Y < 0 || in.Y > 1 {
			return "", "", nil, nil, http.StatusBadRequest, "x and y must be normalized 0..1 coordinates"
		}
		vpPayload, st, msg := call("evaluate", func(req *fleet.RemoteBrowserActionRequest) {
			req.Expression = `({w: window.innerWidth, h: window.innerHeight})`
		})
		if st != 0 {
			return "", "", nil, nil, st, msg
		}
		vp, _ := vpPayload["result"].(map[string]any)
		w, h := browserRemoteViewportFloat(vp["w"]), browserRemoteViewportFloat(vp["h"])
		if w <= 0 || h <= 0 {
			return "", "", nil, nil, http.StatusBadGateway, "browser viewport is unavailable"
		}
		x, y := in.X*w, in.Y*h
		if _, st, msg := call("click_at", func(req *fleet.RemoteBrowserActionRequest) {
			req.X, req.Y = x, y
		}); st != 0 {
			return "", "", nil, nil, st, msg
		}
		return browser.EventClick, fmt.Sprintf("clicked at %.3f, %.3f", in.X, in.Y), &in.X, &in.Y, 0, ""
	case "text":
		if len(in.Text) == 0 {
			return "", "", nil, nil, http.StatusBadRequest, "text is required"
		}
		if len(in.Text) > 8000 {
			return "", "", nil, nil, http.StatusBadRequest, "text is too long (max 8000 bytes)"
		}
		if _, st, msg := call("type_text", func(req *fleet.RemoteBrowserActionRequest) {
			req.Text = in.Text
		}); st != 0 {
			return "", "", nil, nil, st, msg
		}
		return browser.EventTypeText, fmt.Sprintf("typed %d chars", len([]rune(in.Text))), nil, nil, 0, ""
	case "key":
		key := strings.TrimSpace(in.Key)
		if key == "" || len(key) > 32 {
			return "", "", nil, nil, http.StatusBadRequest, "key is required"
		}
		canonical, ok := browser.CanonicalSpecialKey(key)
		if !ok {
			return "", "", nil, nil, http.StatusBadRequest, "unsupported key"
		}
		if _, st, msg := call("press", func(req *fleet.RemoteBrowserActionRequest) {
			req.Key = canonical
		}); st != 0 {
			return "", "", nil, nil, st, msg
		}
		return browser.EventKeyPress, fmt.Sprintf("pressed %s", key), nil, nil, 0, ""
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
		if _, st, msg := call("scroll", func(req *fleet.RemoteBrowserActionRequest) {
			req.DeltaY = delta
		}); st != 0 {
			return "", "", nil, nil, st, msg
		}
		return browser.EventScroll, fmt.Sprintf("scrolled by %d px", delta), nil, nil, 0, ""
	default:
		return "", "", nil, nil, http.StatusBadRequest, "type must be click, text, key or scroll"
	}
}

// browserLocalInput applies one validated operator input to a local session.
// It mirrors the pre-remote inline handler exactly (same statuses/messages).
func (s *Server) browserLocalInput(sess *browser.Session, in *browserInputRequest) (evType, evSummary string, evX, evY *float64, status int, errMsg string) {
	failure := func(err error) (string, string, *float64, *float64, int, string) {
		if errors.Is(err, browser.ErrSessionClosed) {
			return "", "", nil, nil, http.StatusNotFound, "browser session closed"
		}
		return "", "", nil, nil, http.StatusBadGateway, "browser input failed"
	}
	switch strings.ToLower(strings.TrimSpace(in.Type)) {
	case "click":
		if math.IsNaN(in.X) || math.IsNaN(in.Y) || math.IsInf(in.X, 0) || math.IsInf(in.Y, 0) ||
			in.X < 0 || in.X > 1 || in.Y < 0 || in.Y > 1 {
			return "", "", nil, nil, http.StatusBadRequest, "x and y must be normalized 0..1 coordinates"
		}
		var vp struct {
			W float64 `json:"w"`
			H float64 `json:"h"`
		}
		if err := sess.Evaluate(`({w: window.innerWidth, h: window.innerHeight})`, &vp); err != nil {
			return failure(err)
		}
		if vp.W <= 0 || vp.H <= 0 {
			return "", "", nil, nil, http.StatusBadGateway, "browser viewport is unavailable"
		}
		if err := sess.ClickAt(in.X*vp.W, in.Y*vp.H); err != nil {
			return failure(err)
		}
		return browser.EventClick, fmt.Sprintf("clicked at %.3f, %.3f", in.X, in.Y), &in.X, &in.Y, 0, ""
	case "text":
		if len(in.Text) == 0 {
			return "", "", nil, nil, http.StatusBadRequest, "text is required"
		}
		if len(in.Text) > 8000 {
			return "", "", nil, nil, http.StatusBadRequest, "text is too long (max 8000 bytes)"
		}
		if err := sess.TypeText(in.Text); err != nil {
			return failure(err)
		}
		return browser.EventTypeText, fmt.Sprintf("typed %d chars", len([]rune(in.Text))), nil, nil, 0, ""
	case "key":
		key := strings.TrimSpace(in.Key)
		if key == "" || len(key) > 32 {
			return "", "", nil, nil, http.StatusBadRequest, "key is required"
		}
		if err := sess.PressKey(key); err != nil {
			return "", "", nil, nil, http.StatusBadRequest, "unsupported key"
		}
		return browser.EventKeyPress, fmt.Sprintf("pressed %s", key), nil, nil, 0, ""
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
			return failure(err)
		}
		return browser.EventScroll, fmt.Sprintf("scrolled by %d px", delta), nil, nil, 0, ""
	default:
		return "", "", nil, nil, http.StatusBadRequest, "type must be click, text, key or scroll"
	}
}
