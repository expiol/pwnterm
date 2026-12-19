package drone

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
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
		gw, err := d.newBrowserScopeGateway(req.TaskID)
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
		"session_id": s.id,
		"status":     "opened",
		"url":        req.URL,
		"tab_id":     sess.ActiveTabID(),
		"headed":     !headless,
	}
	if req.Profile != "" {
		openPayload["profile"] = req.Profile
	}
	out, err := json.Marshal(openPayload)
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return fleet.RemoteBrowserResult{
		RuntimeID:    d.cfg.ID,
		ViaRuntimeID: s.viaID,
		SessionID:    s.id,
		Payload:      out,
	}, nil
}

// newBrowserScopeGateway starts a dedicated loopback egress gateway whose
// policy resolver is pinned to taskID. The resolver reads the latest synced
// ScopePolicy on every request so a RoE sync update applies to new traffic; a
// missing RoE fails closed (enforce=true with an error).
func (d *Drone) newBrowserScopeGateway(taskID string) (*egress.Gateway, error) {
	cfg := egress.Config{
		ListenAddr: "127.0.0.1:0",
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
	return fleet.RemoteBrowserResult{
		RuntimeID:    d.cfg.ID,
		ViaRuntimeID: s.viaID,
		SessionID:    s.id,
		Payload:      raw,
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
	out, err := json.Marshal(map[string]any{"session_id": id, "status": "closed"})
	if err != nil {
		return fleet.RemoteBrowserResult{}, err
	}
	return fleet.RemoteBrowserResult{
		RuntimeID:    d.cfg.ID,
		ViaRuntimeID: s.viaID,
		SessionID:    id,
		Payload:      out,
	}, nil
}

func teardownDroneBrowserSession(s *droneBrowserSession) error {
	if s == nil {
		return nil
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
		"evaluate", "screenshot", "tabs", "new_tab", "switch_tab", "close_tab",
		"cookies", "cookie_set", "cookie_delete", "close":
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
		return map[string]any{
			"session_id": s.id, "tab_id": sess.ActiveTabID(), "url": snap.URL, "title": snap.Title,
			"text": snap.Text, "ax_text": snap.AXText, "ax_nodes": snap.AXNodes,
		}, nil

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
		if strings.TrimSpace(req.Selector) == "" {
			return nil, fmt.Errorf("action=type requires selector")
		}
		if len(req.Text) > maxRemoteBrowserTextBytes {
			return nil, fmt.Errorf("type text is %d bytes, exceeds remote limit %d", len(req.Text), maxRemoteBrowserTextBytes)
		}
		if err := sess.TypeSelector(req.Selector, req.Text); err != nil {
			return nil, fmt.Errorf("type %q: %w", req.Selector, err)
		}
		return map[string]any{"session_id": s.id, "status": "typed", "selector": req.Selector, "chars": len([]rune(req.Text))}, nil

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

func truncateRemoteBrowserText(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	return s[:max] + "… (truncated)"
}
