package drone

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// Remote browser sessions run on the drone behind a per-session scope gateway.
// Every browser session gets its own browser.Manager (so the manager-level
// ProxyURL can be pinned to that session) plus either:
//   - a dedicated loopback egress.Gateway whose resolver returns the task's
//     synced ScopePolicy (node-only path), or
//   - a tunnelProxy that carries every connection over the Coordinator relay to
//     the via runtime, whose egress gateway enforces scope (via path).
//
// Browser sessions are owned by the task that opened them and a drone never
// accepts target traffic that bypasses one of those two paths.
const (
	maxDroneBrowserSessions   = 8
	maxRemoteBrowserWait      = 60 * time.Second
	maxRemoteBrowserTextBytes = 256 << 10
	maxRemoteBrowserExprBytes = 256 << 10
	maxRemoteBrowserDOMBytes  = 64 << 10
	// maxDroneBrowserUploadTotalBytes bounds the bytes staged on the drone for
	// remote uploads across one session (four maximum-size 8 MiB transfers).
	// Staged files must stay readable for Chrome after UploadFiles returns, so
	// they are kept in a private per-session dir and removed on teardown.
	maxDroneBrowserUploadTotalBytes int64 = 32 << 20
	// droneBrowserTrafficBufferCap bounds the allowed proxy traffic captures a
	// remote browser session buffers between two RPC replies (drop-oldest, with
	// the dropped count reported through RemoteBrowserResult.TrafficDropped).
	droneBrowserTrafficBufferCap = 128
)

// droneBrowserSession is the drone-side state for one remote browser session.
type droneBrowserSession struct {
	id      string
	taskID  string
	viaID   string
	profile string
	manager *browser.Manager
	egress  *egress.Gateway
	tunnel  *tunnelProxy
	// traffic receives allowed proxy exchanges recorded by the session's scope
	// gateway (nil on the via tunnel path, which carries raw relay streams
	// rather than HTTP proxy exchanges). Every browser RPC reply drains it so
	// the coordinator can persist the batch into the platform TrafficStore.
	traffic *egress.TrafficBuffer

	// uploadDir is the private session-scoped staging dir for upload bytes
	// transferred from the coordinator. Files persist until the session is torn
	// down because Chrome may read them lazily after the upload action returns.
	uploadMu    sync.Mutex
	uploadDir   string
	uploadBytes int64
	uploadSeq   uint64
}

// browserOpen starts a headless browser session on the drone. The coordinator
// has already resolved the effective via runtime and RoE hash.
func (d *Drone) browserOpen(ctx context.Context, payload json.RawMessage) (fleet.RemoteBrowserResult, error) {
	var req fleet.RemoteBrowserOpenRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	req.URL = strings.TrimSpace(req.URL)
	req.ViaRuntimeID = strings.TrimSpace(req.ViaRuntimeID)
	req.Profile = strings.TrimSpace(req.Profile)
	if req.TaskID == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser_open requires taskId")
	}
	if err := d.verifyRoE(req.TaskID, req.RoEHash); err != nil {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser_open: %w", err)
	}
	if req.URL != "" {
		if err := validateRemoteBrowserURL(req.URL); err != nil {
			return fleet.RemoteBrowserResult{}, err
		}
	}
	if req.Profile != "" {
		if err := browser.ValidateProfileName(req.Profile); err != nil {
			return fleet.RemoteBrowserResult{}, fmt.Errorf("browser_open: %w", err)
		}
	}
	// Named drone profiles are task-scoped, so only a live session for the same
	// task can conflict with this profile directory.
	d.browserMu.Lock()
	for _, other := range d.browserSessions {
		if other != nil && other.taskID == req.TaskID && other.profile != "" && other.profile == req.Profile {
			d.browserMu.Unlock()
			return fleet.RemoteBrowserResult{}, fmt.Errorf("browser profile %q is already in use by browser session %s for task %s on this drone; close it first", req.Profile, other.id, req.TaskID)
		}
	}
	d.browserMu.Unlock()
	chrome := strings.TrimSpace(d.cfg.BrowserChromePath)
	if chrome == "" {
		chrome = browser.FindChromeExecutable()
	}
	if chrome == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("no Chrome/Chromium executable found on drone; set PWNTERM_CHROME_PATH")
	}

	d.browserMu.Lock()
	if len(d.browserSessions) >= maxDroneBrowserSessions {
		d.browserMu.Unlock()
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser session limit reached (%d); close a session first", maxDroneBrowserSessions)
	}
	d.browserMu.Unlock()

	s := &droneBrowserSession{taskID: req.TaskID, viaID: req.ViaRuntimeID, profile: req.Profile}
	cleanup := func() {
		_ = teardownDroneBrowserSession(s)
	}

	proxyURL := ""
	if req.ViaRuntimeID != "" {
		p, err := d.startTunnelProxy(req.ViaRuntimeID, req.TaskID, req.RoEHash)
		if err != nil {
			return fleet.RemoteBrowserResult{}, fmt.Errorf("start browser via tunnel proxy: %w", err)
		}
		s.tunnel = p
		proxyURL = "http://" + p.Addr()
	} else {
		s.traffic = egress.NewTrafficBuffer(droneBrowserTrafficBufferCap)
		gw, err := d.newBrowserScopeGateway(req.TaskID, d.browserTrafficSink(s))
		if err != nil {
			return fleet.RemoteBrowserResult{}, err
		}
		s.egress = gw
		proxyURL = gw.HTTPProxyURL()
	}

	headless := effectiveDroneBrowserHeadless(&req)
	s.manager = browser.NewManager(browser.Config{
		ChromePath:  chrome,
		Headless:    headless,
		ProxyURL:    proxyURL,
		ProfilesDir: d.browserProfilesDirForTask(req.TaskID),
		Timeout:     browser.DefaultTimeout,
	})
	sess, err := s.manager.LaunchWithOptions(ctx, browser.BrowserOpenOptions{Profile: req.Profile})
	if err != nil {
		cleanup()
		return fleet.RemoteBrowserResult{}, fmt.Errorf("launch remote browser: %w", err)
	}
	s.id = sess.ID
	if req.DialogAutoDismiss != nil {
		// Explicit dialog policy override: false leaves JavaScript dialogs
		// pending for action=dialog (the default stays auto-dismiss).
		sess.SetDialogAutoDismiss(*req.DialogAutoDismiss)
	}
	if req.URL != "" {
		if err := sess.Navigate(req.URL); err != nil {
			cleanup()
			return fleet.RemoteBrowserResult{}, fmt.Errorf("remote browser %s opened but navigation failed: %w", sess.ID, err)
		}
	}

	d.browserMu.Lock()
	if d.browserSessions == nil {
		d.browserSessions = make(map[string]*droneBrowserSession)
	}
	if len(d.browserSessions) >= maxDroneBrowserSessions {
		d.browserMu.Unlock()
		cleanup()
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser session limit reached (%d); close a session first", maxDroneBrowserSessions)
	}
	d.browserSessions[s.id] = s
	d.browserMu.Unlock()

	openPayload := map[string]any{
		"session_id":          s.id,
		"status":              "opened",
		"url":                 req.URL,
		"tab_id":              sess.ActiveTabID(),
		"headed":              !headless,
		"dialog_auto_dismiss": sess.DialogAutoDismiss(),
	}
	if req.Profile != "" {
		openPayload["profile"] = req.Profile
	}
	out, err := json.Marshal(openPayload)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	traffic, dropped := d.drainBrowserTraffic(s)
	return fleet.RemoteBrowserResult{
		RuntimeID:      d.cfg.ID,
		ViaRuntimeID:   s.viaID,
		SessionID:      s.id,
		Payload:        out,
		Traffic:        traffic,
		TrafficDropped: dropped,
	}, nil
}

// newBrowserScopeGateway starts a dedicated loopback egress gateway whose
// policy resolver is pinned to taskID. The resolver reads the latest synced
// ScopePolicy on every request so a RoE sync update applies to new traffic; a
// missing RoE fails closed (enforce=true with an error).
// When trafficSink is non-nil it receives every allowed proxy exchange the
// gateway records (the drone has no platform TrafficStore).
func (d *Drone) newBrowserScopeGateway(taskID string, trafficSink func(platform.Traffic)) (*egress.Gateway, error) {
	cfg := egress.Config{
		ListenAddr:  "127.0.0.1:0",
		TrafficSink: trafficSink,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			roeSync, ok := d.roeFor(taskID)
			if !ok || strings.TrimSpace(roeSync.RoEHash) == "" {
				return taskID, platform.ScopePolicy{}, true, fmt.Errorf("no synced RoE for browser task %s", taskID)
			}
			return taskID, roeSync.ScopePolicy, true, nil
		},
	}
	// If the coordinator included the full versioned RoE, let the gateway apply
	// the same pre-dial rules as the coordinator (time windows, expiry, kill
	// switch, forbidden systems) rather than only the derived ScopePolicy.
	if roeSync, ok := d.roeFor(taskID); ok && roeSync.RoE != nil {
		roeVer := roeSync.RoE
		cfg.RoEResolver = func(context.Context) (string, *platform.RoEVersion, bool, error) {
			return taskID, roeVer, true, nil
		}
	}
	gw, err := egress.New(context.Background(), cfg)
	if err != nil {
		return nil, fmt.Errorf("start browser egress gateway: %w", err)
	}
	return gw, nil
}

// browserTrafficSink returns the egress.Config.TrafficSink for one remote
// browser session. Only allowed proxy exchanges reach it (the gateway calls it
// from recordTraffic after a successful upstream exchange); it never
// participates in a policy decision. The sink stamps the capture time and the
// session task/runtime identity and only appends to the bounded per-session
// buffer, so it never blocks on the coordinator or the platform DB.
func (d *Drone) browserTrafficSink(s *droneBrowserSession) func(platform.Traffic) {
	return func(tr platform.Traffic) {
		if s == nil || s.traffic == nil {
			return
		}
		if tr.CreatedAt.IsZero() {
			tr.CreatedAt = time.Now()
		}
		tr.ID = ""
		tr.TaskID = s.taskID
		tr.RuntimeID = d.cfg.ID
		if s.viaID != "" {
			tr.ViaRuntimeID = s.viaID
		}
		s.traffic.Add(tr)
	}
}

// drainBrowserTraffic atomically drains the session's captured traffic and
// bounds the batch that travels in one RemoteBrowserResult. Records it cannot
// fit are reported as dropped (oldest-first prefix is kept). The final close
// reply drains after teardown so a last request or buffered delayed fetch is
// not lost.
func (d *Drone) drainBrowserTraffic(s *droneBrowserSession) ([]platform.Traffic, int) {
	if s == nil || s.traffic == nil {
		return nil, 0
	}
	records, dropped := s.traffic.Drain()
	for i := range records {
		records[i].ID = ""
		records[i].TaskID = s.taskID
		records[i].RuntimeID = d.cfg.ID
		if s.viaID != "" {
			records[i].ViaRuntimeID = s.viaID
		}
	}
	bounded, batchDropped := boundBrowserTrafficBatch(records)
	return bounded, dropped + batchDropped
}

// boundBrowserTrafficBatch keeps the oldest prefix of records that fits the
// per-reply record and JSON byte caps. The rest are counted as dropped instead
// of sending a giant payload (or overflowing the stdio frame limit).
func boundBrowserTrafficBatch(records []platform.Traffic) ([]platform.Traffic, int) {
	if len(records) == 0 {
		return nil, 0
	}
	kept := make([]platform.Traffic, 0, len(records))
	// JSON array brackets; a comma separates encoded records.
	wireBytes := 2
	for _, tr := range records {
		if len(kept) >= fleet.MaxRemoteBrowserTrafficRecords {
			break
		}
		raw, err := json.Marshal(tr)
		if err != nil {
			continue
		}
		if wireBytes+len(raw)+1 > fleet.MaxRemoteBrowserTrafficBytes {
			break
		}
		wireBytes += len(raw) + 1
		kept = append(kept, tr)
	}
	if len(kept) == 0 {
		return nil, len(records)
	}
	return kept, len(records) - len(kept)
}

// browserAction runs one action against an existing remote browser session.
func (d *Drone) browserAction(ctx context.Context, payload json.RawMessage) (fleet.RemoteBrowserResult, error) {
	var req fleet.RemoteBrowserActionRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	req.TaskID = strings.TrimSpace(req.TaskID)
	req.SessionID = strings.TrimSpace(req.SessionID)
	req.Action = strings.ToLower(strings.TrimSpace(req.Action))
	if req.SessionID == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser action requires sessionId")
	}
	if req.Action == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser action is required")
	}
	if !validRemoteBrowserAction(req.Action) {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("unknown remote browser action %q", req.Action)
	}
	if req.Action == "close" {
		return d.browserClose(ctx, payload)
	}
	s, sess, err := d.lookupBrowserSession(req.SessionID, req.TaskID)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	out, err := d.execBrowserAction(ctx, s, sess, &req)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	traffic, dropped := d.drainBrowserTraffic(s)
	return fleet.RemoteBrowserResult{
		RuntimeID:      d.cfg.ID,
		ViaRuntimeID:   s.viaID,
		SessionID:      s.id,
		Payload:        raw,
		Traffic:        traffic,
		TrafficDropped: dropped,
	}, nil
}

func (d *Drone) lookupBrowserSession(sessionID, taskID string) (*droneBrowserSession, *browser.Session, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, nil, fmt.Errorf("browser action requires taskId")
	}
	d.browserMu.Lock()
	s := d.browserSessions[sessionID]
	d.browserMu.Unlock()
	if s == nil {
		return nil, nil, fmt.Errorf("browser session %q not found on drone", sessionID)
	}
	if s.taskID != strings.TrimSpace(taskID) {
		return nil, nil, fmt.Errorf("browser session %q belongs to a different task", sessionID)
	}
	sess, ok := s.manager.Get(sessionID)
	if !ok {
		return nil, nil, fmt.Errorf("browser session %q is closed", sessionID)
	}
	return s, sess, nil
}

// browserClose tears down a remote browser session (browser process, its
// per-session scope gateway, and any via tunnel proxy).
func (d *Drone) browserClose(ctx context.Context, payload json.RawMessage) (fleet.RemoteBrowserResult, error) {
	var req fleet.RemoteBrowserCloseRequest
	if err := decodePayload(payload, &req); err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	id := strings.TrimSpace(req.SessionID)
	taskID := strings.TrimSpace(req.TaskID)
	if id == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser_close requires sessionId")
	}
	if taskID == "" {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser_close requires taskId")
	}
	d.browserMu.Lock()
	s, ok := d.browserSessions[id]
	if ok && s.taskID != taskID {
		d.browserMu.Unlock()
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser session %q belongs to a different task", id)
	}
	if ok {
		delete(d.browserSessions, id)
	}
	d.browserMu.Unlock()
	if !ok {
		return fleet.RemoteBrowserResult{}, fmt.Errorf("browser session %q not found on drone", id)
	}
	_ = teardownDroneBrowserSession(s)
	// Drain only after teardown: closing Chrome and the scope gateway waits for
	// in-flight proxy handlers, so any final allowed exchange (including a
	// delayed fetch recorded just before close) is already in the buffer.
	traffic, dropped := d.drainBrowserTraffic(s)
	out, err := json.Marshal(map[string]any{"session_id": id, "status": "closed"})
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return fleet.RemoteBrowserResult{
		RuntimeID:      d.cfg.ID,
		ViaRuntimeID:   s.viaID,
		SessionID:      id,
		Payload:        out,
		Traffic:        traffic,
		TrafficDropped: dropped,
	}, nil
}

func teardownDroneBrowserSession(s *droneBrowserSession) error {
	if s == nil {
		return nil
	}
	if s.uploadDir != "" {
		_ = os.RemoveAll(s.uploadDir)
	}
	var first error
	if s.manager != nil {
		if err := s.manager.CloseAll(); err != nil && first == nil {
			first = err
		}
	}
	if s.egress != nil {
		if err := s.egress.Close(); err != nil && first == nil {
			first = err
		}
	}
	if s.tunnel != nil {
		s.tunnel.Close()
	}
	return first
}

// closeBrowserSessions closes every remote browser session tracked by the
// drone. Called on transport shutdown before the shared egress gateway closes.
func (d *Drone) closeBrowserSessions() {
	d.browserMu.Lock()
	sessions := d.browserSessions
	d.browserSessions = make(map[string]*droneBrowserSession)
	d.browserMu.Unlock()
	for _, s := range sessions {
		_ = teardownDroneBrowserSession(s)
	}
}

// effectiveDroneBrowserHeadless resolves the per-open headless override for a
// remote session. The drone default stays headless; Headless=false (headed)
// launches a visible Chrome window and requires a desktop session on the drone
// host, just like a local headed session.
func effectiveDroneBrowserHeadless(req *fleet.RemoteBrowserOpenRequest) bool {
	if req != nil && req.Headless != nil {
		return *req.Headless
	}
	return true
}

// droneBrowserProfilesDirForTask returns the task-scoped profile root on a
// drone: <profiles root>/tasks/<sha256(taskID)[:32]>. Scoping by task keeps a
// profile name from leaking cookies/localStorage between different tasks on the
// same drone, while persistence across sessions of the same task is unchanged.
func droneBrowserProfilesDirForTask(root, taskID string) string {
	sum := sha256.Sum256([]byte(taskID))
	return filepath.Join(root, "tasks", hex.EncodeToString(sum[:16]))
}

// browserProfilesDirForTask resolves the drone profiles root (config override,
// PWNTERM_BROWSER_PROFILES_DIR or <pwnterm home>/browser-profiles) and returns
// the task-scoped directory for taskID.
func (d *Drone) browserProfilesDirForTask(taskID string) string {
	return droneBrowserProfilesDirForTask(browser.ProfilesRoot(d.cfg.BrowserProfilesDir), taskID)
}

func validateRemoteBrowserURL(raw string) error {
	u := strings.TrimSpace(raw)
	if u == "" {
		return fmt.Errorf("empty URL")
	}
	lower := strings.ToLower(u)
	if lower == "about:blank" {
		return nil
	}
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		return fmt.Errorf("unsupported URL scheme (only http, https, about:blank): %q", raw)
	}
	return nil
}

func validRemoteBrowserAction(action string) bool {
	switch action {
	case "navigate", "snapshot", "wait", "scroll", "storage", "dom", "click", "type",
		"press", "evaluate", "screenshot", "tabs", "new_tab", "switch_tab", "close_tab",
		"cookies", "cookie_set", "cookie_delete", "close",
		"dialog", "console", "console_clear", "har", "har_clear",
		"upload", "download", "downloads", "download_wait",
		// Internal operator-input actions used by the daemon Web takeover layer;
		// not exposed in the agent browser tool's action list.
		"click_at", "type_text", "dialog_auto":
		return true
	}
	return false
}

// execBrowserAction mirrors the local browser tool's action semantics. The
// returned map is the action-specific JSON body relayed to the coordinator.
func (d *Drone) execBrowserAction(ctx context.Context, s *droneBrowserSession, sess *browser.Session, req *fleet.RemoteBrowserActionRequest) (map[string]any, error) {
	switch req.Action {
	case "navigate":
		if strings.TrimSpace(req.URL) == "" {
			return nil, fmt.Errorf("action=navigate requires url")
		}
		if err := sess.Navigate(req.URL); err != nil {
			return nil, fmt.Errorf("navigate %q: %w", req.URL, err)
		}
		return map[string]any{"session_id": s.id, "status": "navigated", "url": strings.TrimSpace(req.URL), "tab_id": sess.ActiveTabID()}, nil

	case "snapshot":
		snap, err := sess.Snapshot()
		if err != nil {
			return nil, fmt.Errorf("snapshot: %w", err)
		}
		payload := map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "url": snap.URL, "title": snap.Title,
			"text": snap.Text, "ax_text": snap.AXText, "ax_nodes": snap.AXNodes,
		}
		if len(snap.Elements) > 0 {
			payload["elements"] = snap.Elements
		}
		if dialogs := sess.Dialogs(); len(dialogs) > 0 {
			payload["dialogs"] = dialogs
		}
		if pd := sess.PendingDialog(); pd != nil {
			payload["pending_dialog"] = pd
		}
		return payload, nil

	case "wait":
		if strings.TrimSpace(req.Selector) == "" {
			return nil, fmt.Errorf("action=wait requires selector")
		}
		timeout := time.Duration(req.TimeoutMS) * time.Millisecond
		if timeout <= 0 {
			timeout = 5 * time.Second
		}
		if timeout > maxRemoteBrowserWait {
			timeout = maxRemoteBrowserWait
		}
		selectorJSON, _ := json.Marshal(req.Selector)
		expr := "!!document.querySelector(" + string(selectorJSON) + ")"
		deadline := time.Now().Add(timeout)
		for {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("wait cancelled: %w", err)
			}
			var found bool
			if err := sess.Evaluate(expr, &found); err != nil {
				return nil, fmt.Errorf("wait evaluate: %w", err)
			}
			if found {
				return map[string]any{"session_id": s.id, "status": "visible", "selector": req.Selector}, nil
			}
			if time.Now().After(deadline) {
				return nil, fmt.Errorf("wait %q timed out after %s", req.Selector, timeout)
			}
			time.Sleep(100 * time.Millisecond)
		}

	case "scroll":
		delta := req.DeltaY
		if delta == 0 {
			delta = 600
		}
		expr := fmt.Sprintf("window.scrollBy(0, %d); window.scrollY", delta)
		var out any
		if err := sess.Evaluate(expr, &out); err != nil {
			return nil, fmt.Errorf("scroll: %w", err)
		}
		return map[string]any{"session_id": s.id, "status": "scrolled", "delta_y": delta, "scroll_y": out}, nil

	case "storage":
		const expr = `(() => {
			const ls = {}; for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); ls[k] = localStorage.getItem(k); }
			const ss = {}; for (let i = 0; i < sessionStorage.length; i++) { const k = sessionStorage.key(i); ss[k] = sessionStorage.getItem(k); }
			return {url: location.href, cookie: document.cookie || '', localStorage: ls, sessionStorage: ss};
		})()`
		var out any
		if err := sess.Evaluate(expr, &out); err != nil {
			return nil, fmt.Errorf("storage: %w", err)
		}
		return map[string]any{"session_id": s.id, "storage": out, "note": "document.cookie omits HttpOnly cookies; use action=cookies for the CDP-level cookie export"}, nil

	case "dom":
		var html string
		if err := sess.Evaluate(`document.documentElement ? document.documentElement.outerHTML : ''`, &html); err != nil {
			return nil, fmt.Errorf("dom: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "html": truncateRemoteBrowserText(html, maxRemoteBrowserDOMBytes),
			"bytes": len(html), "truncated": len(html) > maxRemoteBrowserDOMBytes,
		}, nil

	case "click":
		if strings.TrimSpace(req.Selector) == "" {
			return nil, fmt.Errorf("action=click requires selector")
		}
		if err := sess.ClickSelector(req.Selector); err != nil {
			return nil, fmt.Errorf("click %q: %w", req.Selector, err)
		}
		return map[string]any{"session_id": s.id, "status": "clicked", "selector": req.Selector}, nil

	case "type":
		if len(req.Text) > maxRemoteBrowserTextBytes {
			return nil, fmt.Errorf("type text is %d bytes, exceeds remote limit %d", len(req.Text), maxRemoteBrowserTextBytes)
		}
		// Mirror the local tool: an explicit selector targets a visible match; a
		// hidden-only/omitted selector falls back to the first visible editable
		// field and reports fallback=true.
		fallback, err := sess.TypeSelectorWithFallback(req.Selector, req.Text)
		if err != nil {
			return nil, fmt.Errorf("type %q: %w", req.Selector, err)
		}
		used := strings.TrimSpace(req.Selector)
		if fallback || used == "" {
			used = "(first visible editable)"
		}
		payload := map[string]any{
			"session_id": s.id, "status": "typed", "selector": strings.TrimSpace(req.Selector),
			"used_selector": used, "chars": len([]rune(req.Text)),
		}
		if fallback {
			payload["fallback"] = true
			payload["note"] = "the supplied selector matched no visible editable element (or was omitted); typed into the first visible editable field. Use snapshot elements[].selector for precision."
		}
		return payload, nil

	case "press":
		key := strings.TrimSpace(req.Key)
		if key == "" {
			return nil, fmt.Errorf("action=press requires key (Enter, Tab, Escape, Backspace, Delete, Arrow*)")
		}
		if err := sess.PressKey(key); err != nil {
			return nil, fmt.Errorf("press %q: %w", key, err)
		}
		return map[string]any{"session_id": s.id, "status": "pressed", "key": key}, nil

	case "evaluate":
		if strings.TrimSpace(req.Expression) == "" {
			return nil, fmt.Errorf("action=evaluate requires expression")
		}
		if len(req.Expression) > maxRemoteBrowserExprBytes {
			return nil, fmt.Errorf("evaluate expression is %d bytes, exceeds remote limit %d", len(req.Expression), maxRemoteBrowserExprBytes)
		}
		var out any
		if err := sess.Evaluate(req.Expression, &out); err != nil {
			return nil, fmt.Errorf("evaluate: %w", err)
		}
		if raw, merr := json.Marshal(out); merr == nil && len(raw) > 64*1024 {
			var str string
			if json.Unmarshal(raw, &str) == nil {
				out = truncateRemoteBrowserText(str, 64*1024)
			} else {
				out = truncateRemoteBrowserText(string(raw), 64*1024)
			}
		}
		return map[string]any{"session_id": s.id, "result": out}, nil

	case "screenshot":
		png, err := sess.Screenshot(req.FullPage)
		if err != nil {
			return nil, fmt.Errorf("screenshot: %w", err)
		}
		if len(png) > fleet.MaxRemoteBrowserScreenshotBytes {
			return nil, fmt.Errorf("screenshot is %d bytes, exceeds remote limit %d", len(png), fleet.MaxRemoteBrowserScreenshotBytes)
		}
		snap, snapErr := sess.Snapshot()
		title, pageURL := "", ""
		if snapErr == nil {
			title, pageURL = snap.Title, snap.URL
		}
		sum := sha256.Sum256(png)
		return map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "url": pageURL, "title": title,
			"bytes": len(png), "full_page": req.FullPage,
			"screenshot": png, "sha256": hex.EncodeToString(sum[:]),
		}, nil

	case "tabs":
		return map[string]any{"session_id": s.id, "tabs": sess.Tabs(), "active_tab_id": sess.ActiveTabID()}, nil

	case "dialog":
		accept := false
		if req.Accept != nil {
			accept = *req.Accept
		}
		if len(req.PromptText) > browser.MaxDialogPromptLen {
			return nil, fmt.Errorf("dialog: prompt_text must be at most %d bytes", browser.MaxDialogPromptLen)
		}
		if req.PromptText != "" && !accept {
			return nil, fmt.Errorf("dialog: prompt_text requires accept=true")
		}
		outcome, err := sess.Dialog(accept, req.PromptText)
		if err != nil {
			if errors.Is(err, browser.ErrNoOpenDialog) {
				return nil, fmt.Errorf("dialog: %w; no dialog is open on the active tab (dialogs are auto-dismissed by default; pass dialog_auto_dismiss=false on open to leave them pending, or call action=dialog before triggering a dialog to arm one-shot handling)", err)
			}
			return nil, fmt.Errorf("dialog: %w", err)
		}
		payload := map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "status": outcome.Status,
			"accept": accept, "dialog_auto_dismiss": sess.DialogAutoDismiss(),
		}
		if outcome.Status == browser.DialogOutcomeHandled && outcome.Dialog != nil {
			payload["dialog"] = outcome.Dialog
		} else {
			payload["prompt_text_set"] = outcome.PromptTextSet
			payload["note"] = "no dialog was open on the active tab; armed one-shot handling for the next dialog (accept=true|false; prompt_text is applied when the next dialog is a prompt and accept=true). Subsequent dialogs revert to auto-dismiss unless dialog_auto_dismiss=false was set on open."
		}
		if dialogs := sess.Dialogs(); len(dialogs) > 0 {
			payload["dialogs"] = dialogs
		}
		return payload, nil

	case "dialog_auto":
		if req.DialogAutoDismiss == nil {
			return nil, fmt.Errorf("dialog_auto requires dialogAutoDismiss")
		}
		sess.SetDialogAutoDismiss(*req.DialogAutoDismiss)
		return map[string]any{
			"session_id": s.id, "status": "set", "dialog_auto_dismiss": sess.DialogAutoDismiss(),
		}, nil

	case "console":
		log, err := sess.Console()
		if err != nil {
			return nil, fmt.Errorf("console: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "entries": log.Entries,
			"count": log.Count, "limit": log.Limit, "dropped": log.Dropped, "truncated": log.Truncated,
			"note": "console entries are untrusted page/browser output and may contain sensitive values; they are never copied into the action timeline",
		}, nil

	case "console_clear":
		cleared := sess.ClearConsole()
		return map[string]any{"session_id": s.id, "status": "cleared", "cleared": cleared}, nil

	case "har":
		har, err := sess.HAR()
		if err != nil {
			return nil, fmt.Errorf("har: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "har": har,
			"entry_count": har.EntryCount, "limit": har.Limit, "dropped": har.Dropped,
			"truncated": har.Truncated, "bytes": har.Bytes, "note": har.Note,
		}, nil

	case "har_clear":
		cleared := sess.ClearHAR()
		return map[string]any{"session_id": s.id, "status": "cleared", "cleared": cleared}, nil

	case "upload":
		return d.execRemoteBrowserUpload(s, sess, req)

	case "downloads":
		list, err := sess.Downloads()
		if err != nil {
			return nil, fmt.Errorf("downloads: %w", err)
		}
		files := make([]map[string]any, 0, len(list.Files))
		for _, f := range list.Files {
			files = append(files, map[string]any{
				"name": f.Name, "size": f.Size, "modified_at": f.ModTime,
			})
		}
		return map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "files": files,
			"count": list.Count, "total_bytes": list.TotalBytes, "in_progress": list.InProgress,
			"truncated": list.Truncated, "limit": list.Limit,
			"note": "remote download files live in the drone per-session temp directory and are deleted when the session closes; drone paths are not exposed. download/download_wait transfer completed files (bounded) to the coordinator for artifact/evidence persistence",
		}, nil

	case "download":
		if strings.TrimSpace(req.Selector) == "" {
			return nil, fmt.Errorf("action=download requires selector")
		}
		batch, err := sess.DownloadClick(req.Selector, remoteDownloadTimeout(req.TimeoutMS))
		if err != nil {
			return nil, fmt.Errorf("download via %q: %w", req.Selector, err)
		}
		return remoteDownloadPayload(s, sess, batch, "downloaded")

	case "download_wait":
		batch, err := sess.WaitDownloads(remoteDownloadTimeout(req.TimeoutMS))
		if err != nil {
			return nil, fmt.Errorf("download_wait: %w", err)
		}
		return remoteDownloadPayload(s, sess, batch, "waited")

	case "click_at":
		if math.IsNaN(req.X) || math.IsNaN(req.Y) || math.IsInf(req.X, 0) || math.IsInf(req.Y, 0) || req.X < 0 || req.Y < 0 {
			return nil, fmt.Errorf("invalid click coordinates")
		}
		if err := sess.ClickAt(req.X, req.Y); err != nil {
			return nil, fmt.Errorf("click_at: %w", err)
		}
		return map[string]any{"session_id": s.id, "status": "clicked"}, nil

	case "type_text":
		if len(req.Text) == 0 {
			return nil, fmt.Errorf("type_text requires text")
		}
		if len(req.Text) > maxRemoteBrowserTextBytes {
			return nil, fmt.Errorf("type text is %d bytes, exceeds remote limit %d", len(req.Text), maxRemoteBrowserTextBytes)
		}
		if err := sess.TypeText(req.Text); err != nil {
			return nil, fmt.Errorf("type_text: %w", err)
		}
		return map[string]any{"session_id": s.id, "status": "typed", "chars": len([]rune(req.Text))}, nil

	case "new_tab":
		tab, err := sess.NewTab(req.URL)
		if err != nil {
			return nil, fmt.Errorf("new tab: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "status": "opened", "tab_id": tab.ID,
			"active_tab_id": sess.ActiveTabID(), "tabs": sess.Tabs(),
		}, nil

	case "switch_tab":
		tabID := strings.TrimSpace(req.TabID)
		if tabID == "" {
			return nil, fmt.Errorf("action=switch_tab requires tab_id")
		}
		if err := sess.SwitchTab(tabID); err != nil {
			return nil, fmt.Errorf("switch tab: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "status": "switched",
			"active_tab_id": sess.ActiveTabID(), "tabs": sess.Tabs(),
		}, nil

	case "close_tab":
		tabID := strings.TrimSpace(req.TabID)
		if tabID == "" {
			return nil, fmt.Errorf("action=close_tab requires tab_id")
		}
		if err := sess.CloseTab(tabID); err != nil {
			if errors.Is(err, browser.ErrLastTab) {
				return nil, fmt.Errorf("cannot close the last browser tab (%s); use action=close to close the browser session", tabID)
			}
			return nil, fmt.Errorf("close tab: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "status": "closed", "tab_id": tabID,
			"active_tab_id": sess.ActiveTabID(), "tabs": sess.Tabs(),
		}, nil

	case "cookies":
		summary, err := sess.Cookies()
		if err != nil {
			return nil, fmt.Errorf("cookies: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "cookies": summary.Cookies, "count": len(summary.Cookies),
			"total": summary.Total, "truncated": summary.Truncated,
			"note": "CDP cookie export includes HttpOnly cookies; values are sensitive credentials and are returned unredacted",
		}, nil

	case "cookie_set":
		params := browser.CookieParams{
			Name: req.Name, Value: req.Value, Domain: req.Domain, Path: req.Path, URL: req.URL,
			HTTPOnly: req.HTTPOnly, Secure: req.Secure, SameSite: req.SameSite,
		}
		if err := params.Validate(); err != nil {
			return nil, fmt.Errorf("cookie_set: %w", err)
		}
		if err := sess.SetCookie(params); err != nil {
			return nil, fmt.Errorf("cookie_set: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "status": "set", "name": params.Name,
			"url": strings.TrimSpace(params.URL), "domain": strings.TrimSpace(params.Domain), "path": strings.TrimSpace(params.Path),
			"http_only": params.HTTPOnly, "secure": params.Secure,
		}, nil

	case "cookie_delete":
		params := browser.CookieDeleteParams{Name: req.Name, URL: req.URL, Domain: req.Domain, Path: req.Path}
		if err := params.Validate(); err != nil {
			return nil, fmt.Errorf("cookie_delete: %w", err)
		}
		if err := sess.DeleteCookie(params); err != nil {
			return nil, fmt.Errorf("cookie_delete: %w", err)
		}
		return map[string]any{
			"session_id": s.id, "status": "deleted", "name": params.Name,
			"url": strings.TrimSpace(params.URL), "domain": strings.TrimSpace(params.Domain), "path": strings.TrimSpace(params.Path),
		}, nil

	default:
		return nil, fmt.Errorf("unknown remote browser action %q", req.Action)
	}
}

// execRemoteBrowserUpload stages coordinator-supplied file bytes in a private
// temp dir on the drone, attaches them to the file input, and removes the
// staged files. Contents never appear in the response or timeline.
func (d *Drone) execRemoteBrowserUpload(s *droneBrowserSession, sess *browser.Session, req *fleet.RemoteBrowserActionRequest) (map[string]any, error) {
	selector := strings.TrimSpace(req.Selector)
	if selector == "" {
		return nil, fmt.Errorf("action=upload requires selector")
	}
	if len(req.Files) == 0 {
		return nil, fmt.Errorf("upload requires at least one file")
	}
	if len(req.Files) > fleet.MaxRemoteBrowserTransferFiles {
		return nil, fmt.Errorf("upload accepts at most %d files", fleet.MaxRemoteBrowserTransferFiles)
	}
	var total int64
	for _, f := range req.Files {
		name := strings.TrimSpace(f.Name)
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
			return nil, fmt.Errorf("upload file name is invalid")
		}
		total += int64(len(f.Data))
		if total > fleet.MaxRemoteBrowserTransferBytes {
			return nil, fmt.Errorf("upload total size exceeds the %d-byte remote transfer limit", fleet.MaxRemoteBrowserTransferBytes)
		}
	}
	// Keep staged files readable for Chrome after this action returns: stage them
	// in a private per-session directory that is removed when the browser
	// session is torn down (local uploads likewise reference durable files).
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	if s.uploadDir == "" {
		dir, err := os.MkdirTemp("", "pwnterm-remote-uploads-")
		if err != nil {
			return nil, fmt.Errorf("prepare remote upload staging dir: %w", err)
		}
		s.uploadDir = dir
	}
	if s.uploadBytes+total > maxDroneBrowserUploadTotalBytes {
		return nil, fmt.Errorf("remote upload staging exceeds the %d-byte per-session limit; close the session to clear staged files", maxDroneBrowserUploadTotalBytes)
	}
	s.uploadSeq++
	dir := filepath.Join(s.uploadDir, fmt.Sprintf("u%d", s.uploadSeq))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("prepare remote upload staging dir: %w", err)
	}
	paths := make([]string, 0, len(req.Files))
	type uploadedFile struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
	}
	files := make([]uploadedFile, 0, len(req.Files))
	for i, f := range req.Files {
		sub := filepath.Join(dir, fmt.Sprintf("f%d", i))
		if err := os.Mkdir(sub, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("prepare remote upload staging dir: %w", err)
		}
		path := filepath.Join(sub, strings.TrimSpace(f.Name))
		if err := os.WriteFile(path, f.Data, 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return nil, fmt.Errorf("stage remote upload file: %w", err)
		}
		paths = append(paths, path)
		files = append(files, uploadedFile{Name: strings.TrimSpace(f.Name), Size: int64(len(f.Data))})
	}
	s.uploadBytes += total
	res, err := sess.UploadFiles(selector, paths)
	if err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	return map[string]any{
		"session_id": s.id, "tab_id": sess.ActiveTabID(), "status": "uploaded",
		"selector": res.Selector, "files": files, "file_count": res.FileCount, "total_bytes": res.TotalBytes,
	}, nil
}

func remoteDownloadTimeout(ms int) time.Duration {
	if ms <= 0 {
		return browser.DefaultDownloadTimeout
	}
	d := time.Duration(ms) * time.Millisecond
	if d > browser.MaxDownloadTimeout {
		d = browser.MaxDownloadTimeout
	}
	return d
}

// remoteDownloadPayload reads the completed download files (bounded by
// fleet.MaxRemoteBrowserTransferBytes total) and returns their bytes to the
// coordinator. Drone file paths are not included; the coordinator persists
// artifacts/evidence and the drone temp copies are removed when the session
// closes. An over-cap transfer fails explicitly instead of being truncated.
func remoteDownloadPayload(s *droneBrowserSession, sess *browser.Session, batch browser.DownloadBatch, status string) (map[string]any, error) {
	if len(batch.Files) > fleet.MaxRemoteBrowserTransferFiles {
		return nil, fmt.Errorf("remote download has %d files, exceeds the %d-file remote transfer limit", len(batch.Files), fleet.MaxRemoteBrowserTransferFiles)
	}
	files := make([]map[string]any, 0, len(batch.Files))
	var total int64
	for _, f := range batch.Files {
		if f.Size > fleet.MaxRemoteBrowserTransferBytes || total+f.Size > fleet.MaxRemoteBrowserTransferBytes {
			return nil, fmt.Errorf("remote download transfer exceeds the %d-byte limit (file %q is %d bytes); files remain in the drone session temp dir until the session closes", fleet.MaxRemoteBrowserTransferBytes, f.Name, f.Size)
		}
		data, err := os.ReadFile(f.Path)
		if err != nil {
			return nil, fmt.Errorf("read remote downloaded file %q: %w", f.Name, err)
		}
		if total+int64(len(data)) > fleet.MaxRemoteBrowserTransferBytes {
			return nil, fmt.Errorf("remote download transfer exceeds the %d-byte limit; files remain in the drone session temp dir until the session closes", fleet.MaxRemoteBrowserTransferBytes)
		}
		total += int64(len(data))
		sum := sha256.Sum256(data)
		files = append(files, map[string]any{
			"name": f.Name, "size": len(data), "modified_at": f.ModTime,
			"sha256": hex.EncodeToString(sum[:]), "data": data,
		})
	}
	payload := map[string]any{
		"session_id": s.id, "tab_id": sess.ActiveTabID(), "status": status,
		"files": files, "count": len(files), "total_bytes": total, "in_progress": batch.InProgress,
		"note": "downloaded files were transferred to the coordinator (bounded) for artifact/evidence persistence; drone temp copies are removed when the session closes; contents never enter the timeline",
	}
	if len(batch.Evicted) > 0 {
		payload["evicted"] = batch.Evicted
	}
	return payload, nil
}

func truncateRemoteBrowserText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "… (truncated)"
}
