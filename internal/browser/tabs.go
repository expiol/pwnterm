package browser

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/target"
	"github.com/chromedp/chromedp"
)

// defaultTabID is the stable id of the initial tab created by Launch. Every
// session always starts with tab-1, so legacy single-tab callers keep working
// without naming a tab.
const defaultTabID = "tab-1"

var (
	// ErrLastTab is returned by CloseTab when the tab is the only one left in
	// the session. Closing it would leave the browser process without a page
	// target, so the caller should close the browser session instead.
	ErrLastTab = errors.New("cannot close the only remaining browser tab")
	// ErrTabNotFound is returned when a tab id is not known to the session.
	ErrTabNotFound = errors.New("browser tab not found")
)

// Tab is one page target inside a Session's browser process. Tabs share the
// browser profile (cookies, storage) and network/proxy configuration, and are
// addressed by a stable id that is never reused within a session.
type Tab struct {
	// ID is a stable identifier: "tab-1" is the initial tab, later tabs get
	// monotonically increasing ids.
	ID string

	ctx      context.Context
	cancel   context.CancelFunc // nil for the initial tab, whose context owns the browser
	targetID target.ID

	// url and title are guarded by Session.metaMu.
	url   string
	title string
}

// TabInfo is the read-only summary of one tab returned by Tabs and the tab
// tool actions.
type TabInfo struct {
	ID     string `json:"tab_id"`
	URL    string `json:"url"`
	Title  string `json:"title"`
	Active bool   `json:"active"`
}

func targetIDFromContext(ctx context.Context) target.ID {
	if c := chromedp.FromContext(ctx); c != nil && c.Target != nil {
		return c.Target.TargetID
	}
	return ""
}

// initDefaultTab registers the browser's initial page target as tab-1. It is
// called by Launch before the session is published to the manager.
func (s *Session) initDefaultTab(ctx context.Context) {
	tab := &Tab{ID: defaultTabID, ctx: ctx, targetID: targetIDFromContext(ctx)}
	s.tabs = map[string]*Tab{tab.ID: tab}
	s.tabOrder = []string{tab.ID}
	s.activeTab = tab
	s.tabSeq = 1
	s.metaMu.Lock()
	s.metaTab = tab
	s.metaMu.Unlock()
}

// Tabs returns a snapshot of the session's open tabs in creation order. The
// initial tab is "tab-1"; every session has at least one tab. The active tab's
// URL and title are the ones reported by Meta.
func (s *Session) Tabs() []TabInfo {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || len(s.tabOrder) == 0 {
		return nil
	}
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	out := make([]TabInfo, 0, len(s.tabOrder))
	for _, id := range s.tabOrder {
		tab := s.tabs[id]
		if tab == nil {
			continue
		}
		out = append(out, TabInfo{ID: tab.ID, URL: tab.url, Title: tab.title, Active: tab == s.activeTab})
	}
	return out
}

// ActiveTabID returns the id of the active tab, or "" for a nil or closed
// session.
func (s *Session) ActiveTabID() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || s.activeTab == nil {
		return ""
	}
	return s.activeTab.ID
}

// tabInfoLocked summarizes tab while the caller holds s.mu.
func (s *Session) tabInfoLocked(tab *Tab) TabInfo {
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	return TabInfo{ID: tab.ID, URL: tab.url, Title: tab.title, Active: tab == s.activeTab}
}

// setActiveLocked makes tab the active tab and mirrors its cached metadata into
// the lock-free Meta snapshot. Callers hold s.mu.
func (s *Session) setActiveLocked(tab *Tab) {
	s.activeTab = tab
	s.metaMu.Lock()
	s.metaTab = tab
	if tab != nil {
		s.url, s.title = tab.url, tab.title
	} else {
		s.url, s.title = "", ""
	}
	s.metaMu.Unlock()
}

// activateTargetLocked asks Chrome to make tab the visible active tab. This only
// matters for headed windows; the session's active tab is authoritative for
// engine actions and has already been updated by the caller. Best-effort.
func (s *Session) activateTargetLocked(tab *Tab) {
	if tab == nil || tab.targetID == "" {
		return
	}
	c := chromedp.FromContext(s.ctx)
	if c == nil || c.Browser == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = target.ActivateTarget(tab.targetID).Do(cdp.WithExecutor(ctx, c.Browser))
}

// SwitchTab makes the tab with id the active tab. Subsequent Navigate,
// Snapshot, Screenshot, Evaluate, ClickSelector, TypeSelector, input and cookie
// actions target the active tab, and Meta reports its URL/title.
func (s *Session) SwitchTab(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("tab id is required")
	}
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return ErrSessionClosed
	}
	tab := s.tabs[id]
	if tab == nil {
		return fmt.Errorf("%w: %q", ErrTabNotFound, id)
	}
	if s.activeTab == tab {
		return nil
	}
	s.setActiveLocked(tab)
	s.activateTargetLocked(tab)
	// Only the active tab is screencast-recorded: stop the old target's stream
	// and start one for the newly active tab (same session frame ring).
	s.switchRecordingTo(tab)
	return nil
}

// NewTab opens an additional tab in the same browser process and makes it the
// active tab. rawURL is optional: empty (or about:blank) leaves the new tab at
// about:blank; anything else must be http/https and is navigated before NewTab
// returns. If that navigation fails, the new tab is closed again and the
// previous active tab is restored.
func (s *Session) NewTab(rawURL string) (TabInfo, error) {
	return s.NewTabWithTimeout(rawURL, 0)
}

// NewTabWithTimeout is NewTab with an optional bounded initial-navigation timeout.
func (s *Session) NewTabWithTimeout(rawURL string, timeout time.Duration) (TabInfo, error) {
	if s == nil {
		return TabInfo{}, ErrSessionClosed
	}
	u := strings.TrimSpace(rawURL)
	if u != "" {
		if err := validNavigateURL(u); err != nil {
			return TabInfo{}, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return TabInfo{}, ErrSessionClosed
	}
	prev := s.activeTab
	s.tabSeq++
	id := fmt.Sprintf("tab-%d", s.tabSeq)
	tabCtx, tabCancel := chromedp.NewContext(s.ctx)
	tab := &Tab{ID: id, ctx: tabCtx, cancel: tabCancel}
	// Register the observer before the first Run so no event is missed; the
	// first Run attaches the target, then the observation domains are enabled
	// (best-effort, like Launch).
	s.registerTabObservers(tab)
	if err := chromedp.Run(tabCtx); err != nil {
		tabCancel()
		return TabInfo{}, fmt.Errorf("open tab: %w", err)
	}
	tab.targetID = targetIDFromContext(tabCtx)
	if err := chromedp.Run(tabCtx, observerEnableActions()...); err != nil {
		s.setObsSetupError(err)
	}
	if s.tabs == nil {
		s.tabs = make(map[string]*Tab)
	}
	s.tabs[id] = tab
	s.tabOrder = append(s.tabOrder, id)
	s.setActiveLocked(tab)
	s.activateTargetLocked(tab)
	// Record the new tab from its first paint (including the initial
	// about:blank frame and the navigation below).
	s.switchRecordingTo(tab)
	if u != "" && !strings.EqualFold(u, "about:blank") {
		if err := s.runTabLocked(tab, boundedNavigationTimeout(timeout), chromedp.Navigate(u)); err != nil {
			s.removeTabLocked(tab)
			if prev != nil {
				s.setActiveLocked(prev)
				s.activateTargetLocked(prev)
			}
			// Stop the failed tab's screencast before closing its target and
			// resume recording the restored tab.
			s.switchRecordingTo(prev)
			s.closeTabTargetLocked(tab)
			return TabInfo{}, fmt.Errorf("navigate new tab: %w", err)
		}
		s.setTabMeta(tab, u, "")
	} else {
		// The new tab starts at about:blank; record that until the first
		// navigation or snapshot reports the real document.
		s.setTabMeta(tab, "about:blank", "")
	}
	return s.tabInfoLocked(tab), nil
}

// CloseTab closes one tab and removes it from the session. Closing the active
// tab makes the next tab to its right active (or the previous one when it was
// last). The only remaining tab cannot be closed: CloseTab returns ErrLastTab
// and the caller should close the browser session instead. Target teardown is
// best-effort; the tab is removed from the session index even if Chrome had
// already closed the target.
func (s *Session) CloseTab(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("tab id is required")
	}
	if s == nil {
		return ErrSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return ErrSessionClosed
	}
	tab := s.tabs[id]
	if tab == nil {
		return fmt.Errorf("%w: %q", ErrTabNotFound, id)
	}
	if len(s.tabs) <= 1 {
		return fmt.Errorf("%w: %s is the only tab; close the browser session instead", ErrLastTab, tab.ID)
	}
	wasActive := s.activeTab == tab
	next := s.neighborTabLocked(id)
	s.removeTabLocked(tab)
	if wasActive && next != nil {
		s.setActiveLocked(next)
		s.activateTargetLocked(next)
		// Move the screencast off the tab that is about to close (and stop its
		// stream while the target is still alive), then record the new active tab.
		s.switchRecordingTo(next)
	}
	s.closeTabTargetLocked(tab)
	return nil
}

// neighborTabLocked picks the tab that becomes active when id closes: the next
// one in creation order, else the previous one. Callers hold s.mu.
func (s *Session) neighborTabLocked(id string) *Tab {
	idx := -1
	for i, orderID := range s.tabOrder {
		if orderID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	if idx+1 < len(s.tabOrder) {
		if tab := s.tabs[s.tabOrder[idx+1]]; tab != nil {
			return tab
		}
	}
	for i := idx - 1; i >= 0; i-- {
		if tab := s.tabs[s.tabOrder[i]]; tab != nil {
			return tab
		}
	}
	for _, orderID := range s.tabOrder {
		if orderID == id {
			continue
		}
		if tab := s.tabs[orderID]; tab != nil {
			return tab
		}
	}
	return nil
}

// removeTabLocked drops tab from the session index. Callers hold s.mu.
func (s *Session) removeTabLocked(tab *Tab) {
	if tab == nil {
		return
	}
	s.dropPendingDialogsForTab(tab.ID)
	delete(s.tabs, tab.ID)
	for i, id := range s.tabOrder {
		if id == tab.ID {
			order := make([]string, 0, len(s.tabOrder)-1)
			order = append(order, s.tabOrder[:i]...)
			order = append(order, s.tabOrder[i+1:]...)
			s.tabOrder = order
			break
		}
	}
	if s.activeTab == tab {
		s.setActiveLocked(nil)
	}
}

// closeTabTargetLocked closes the Chrome target behind tab and releases its
// chromedp context. The initial tab cannot cancel its context (that context
// owns the whole browser), so it is closed with a browser-level
// Target.closeTarget instead. Errors are ignored: the tab is already gone from
// the session index and Chrome may have closed the target on its own.
func (s *Session) closeTabTargetLocked(tab *Tab) {
	if tab == nil {
		return
	}
	if tab.cancel != nil {
		tab.cancel()
		return
	}
	if tab.targetID == "" {
		return
	}
	c := chromedp.FromContext(s.ctx)
	if c == nil || c.Browser == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = target.CloseTarget(tab.targetID).Do(cdp.WithExecutor(ctx, c.Browser))
}
