package browser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const tabTestHTML = `<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1><div style="height:400px;background:#eee">tab content</div></body></html>`

func tabTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	pages := map[string][2]string{
		"/one":   {"Tab One", "PAGE-ONE"},
		"/two":   {"Tab Two", "PAGE-TWO"},
		"/three": {"Tab Three", "PAGE-THREE"},
		"/four":  {"Tab Four", "PAGE-FOUR"},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, tabTestHTML, p[0], p[1])
	}))
}

func findTab(tabs []TabInfo, id string) (TabInfo, bool) {
	for _, tab := range tabs {
		if tab.ID == id {
			return tab, true
		}
	}
	return TabInfo{}, false
}

// waitForTabTitle polls Snapshot (which targets the active tab) until the
// expected document is loaded. Navigation itself does not wait for load.
func waitForTabTitle(t *testing.T, sess *Session, want string) Snapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last Snapshot
	var lastErr error
	for {
		snap, err := sess.Snapshot()
		last, lastErr = snap, err
		if err == nil && snap.Title == want {
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for active tab title %q; last snapshot=%+v err=%v", want, last, lastErr)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestSessionTabsCreateSwitchSnapshotAndClose(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := tabTestServer(t)
	defer srv.Close()
	mgr := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}

	// A fresh session exposes exactly one legacy/default tab, "tab-1".
	tabs := sess.Tabs()
	if len(tabs) != 1 || tabs[0].ID != "tab-1" || !tabs[0].Active {
		t.Fatalf("initial Tabs = %+v, want only active tab-1", tabs)
	}
	if got := sess.ActiveTabID(); got != "tab-1" {
		t.Fatalf("initial ActiveTabID = %q, want tab-1", got)
	}

	if err := sess.Navigate(srv.URL + "/one"); err != nil {
		t.Fatalf("Navigate tab-1: %v", err)
	}
	if snap := waitForTabTitle(t, sess, "Tab One"); !strings.Contains(snap.Text, "PAGE-ONE") {
		t.Fatalf("tab-1 snapshot = %+v", snap)
	}
	if gotURL, gotTitle := sess.Meta(); gotURL != srv.URL+"/one" || gotTitle != "Tab One" {
		t.Fatalf("Meta after tab-1 snapshot = (%q, %q)", gotURL, gotTitle)
	}

	// Opening a second tab makes it active; page actions follow the active tab.
	tab2, err := sess.NewTab(srv.URL + "/two")
	if err != nil {
		t.Fatalf("NewTab: %v", err)
	}
	if tab2.ID == "" || tab2.ID == "tab-1" || !tab2.Active || tab2.URL != srv.URL+"/two" {
		t.Fatalf("NewTab result = %+v", tab2)
	}
	if got := sess.ActiveTabID(); got != tab2.ID {
		t.Fatalf("ActiveTabID after NewTab = %q, want %q", got, tab2.ID)
	}
	tabs = sess.Tabs()
	if len(tabs) != 2 {
		t.Fatalf("Tabs after NewTab = %+v", tabs)
	}
	if tab1, ok := findTab(tabs, "tab-1"); !ok || tab1.Active || tab1.URL != srv.URL+"/one" || tab1.Title != "Tab One" {
		t.Fatalf("inactive tab-1 = %+v ok=%v", tab1, ok)
	}
	// A fresh tab has no title metadata until a Snapshot observes it.
	if got, ok := findTab(tabs, tab2.ID); !ok || !got.Active || got.URL != srv.URL+"/two" {
		t.Fatalf("active tab-2 before snapshot = %+v ok=%v", got, ok)
	}
	if snap := waitForTabTitle(t, sess, "Tab Two"); !strings.Contains(snap.Text, "PAGE-TWO") || snap.URL != srv.URL+"/two" {
		t.Fatalf("tab-2 snapshot = %+v", snap)
	}
	if gotURL, gotTitle := sess.Meta(); gotURL != srv.URL+"/two" || gotTitle != "Tab Two" {
		t.Fatalf("Meta after tab-2 snapshot = (%q, %q), want active tab-2 metadata", gotURL, gotTitle)
	}
	shot2, err := sess.Screenshot(false)
	if err != nil || !bytes.HasPrefix(shot2, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("tab-2 screenshot: len=%d err=%v", len(shot2), err)
	}

	// Switching back makes snapshot, metadata and screenshot follow tab-1.
	if err := sess.SwitchTab("tab-1"); err != nil {
		t.Fatalf("SwitchTab(tab-1): %v", err)
	}
	if got := sess.ActiveTabID(); got != "tab-1" {
		t.Fatalf("ActiveTabID after switch = %q, want tab-1", got)
	}
	if snap := waitForTabTitle(t, sess, "Tab One"); !strings.Contains(snap.Text, "PAGE-ONE") {
		t.Fatalf("tab-1 snapshot after switch = %+v", snap)
	}
	if gotURL, gotTitle := sess.Meta(); gotURL != srv.URL+"/one" || gotTitle != "Tab One" {
		t.Fatalf("Meta after switch to tab-1 = (%q, %q)", gotURL, gotTitle)
	}
	shot1, err := sess.Screenshot(false)
	if err != nil || !bytes.HasPrefix(shot1, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("tab-1 screenshot: len=%d err=%v", len(shot1), err)
	}
	if bytes.Equal(shot1, shot2) {
		t.Fatal("screenshots of two different tabs are identical; screenshot does not follow the active tab")
	}

	// Navigation on the active tab leaves the other tab's document alone.
	if err := sess.Navigate(srv.URL + "/three"); err != nil {
		t.Fatalf("Navigate tab-1 to /three: %v", err)
	}
	if snap := waitForTabTitle(t, sess, "Tab Three"); !strings.Contains(snap.Text, "PAGE-THREE") {
		t.Fatalf("tab-1 /three snapshot = %+v", snap)
	}
	tabs = sess.Tabs()
	if tab1, _ := findTab(tabs, "tab-1"); tab1.URL != srv.URL+"/three" || tab1.Title != "Tab Three" {
		t.Fatalf("tab-1 metadata after navigating to /three = %+v", tab1)
	}
	if tab2Info, _ := findTab(tabs, tab2.ID); tab2Info.URL != srv.URL+"/two" || tab2Info.Title != "Tab Two" {
		t.Fatalf("tab-2 metadata changed by tab-1 navigation: %+v", tab2Info)
	}
	if err := sess.SwitchTab(tab2.ID); err != nil {
		t.Fatalf("SwitchTab(tab-2): %v", err)
	}
	if snap := waitForTabTitle(t, sess, "Tab Two"); !strings.Contains(snap.Text, "PAGE-TWO") {
		t.Fatalf("tab-2 snapshot after tab-1 navigation = %+v", snap)
	}

	// Closing the active tab makes the remaining tab active.
	if err := sess.CloseTab(tab2.ID); err != nil {
		t.Fatalf("CloseTab(tab-2): %v", err)
	}
	if got := sess.ActiveTabID(); got != "tab-1" {
		t.Fatalf("ActiveTabID after closing tab-2 = %q, want tab-1", got)
	}
	tabs = sess.Tabs()
	if len(tabs) != 1 || tabs[0].ID != "tab-1" || !tabs[0].Active {
		t.Fatalf("Tabs after closing tab-2 = %+v", tabs)
	}
	if snap := waitForTabTitle(t, sess, "Tab Three"); !strings.Contains(snap.Text, "PAGE-THREE") {
		t.Fatalf("tab-1 after closing tab-2 = %+v", snap)
	}

	// The last tab is explicitly protected; the session stays usable.
	if err := sess.CloseTab("tab-1"); !errors.Is(err, ErrLastTab) {
		t.Fatalf("CloseTab(last) = %v, want ErrLastTab", err)
	}
	if tabs = sess.Tabs(); len(tabs) != 1 {
		t.Fatalf("Tabs after refused last-tab close = %+v", tabs)
	}
	if err := sess.SwitchTab("tab-999"); !errors.Is(err, ErrTabNotFound) {
		t.Fatalf("SwitchTab(unknown) = %v, want ErrTabNotFound", err)
	}
	if err := sess.CloseTab("tab-999"); !errors.Is(err, ErrTabNotFound) {
		t.Fatalf("CloseTab(unknown) = %v, want ErrTabNotFound", err)
	}
	if err := sess.SwitchTab(""); err == nil {
		t.Fatal("SwitchTab(empty) unexpectedly succeeded")
	}
	if err := sess.CloseTab(""); err == nil {
		t.Fatal("CloseTab(empty) unexpectedly succeeded")
	}

	// A new tab after a close gets a fresh monotonic id; about:blank is allowed.
	tab3, err := sess.NewTab("")
	if err != nil {
		t.Fatalf("NewTab(blank): %v", err)
	}
	if tab3.ID != "tab-3" || !tab3.Active {
		t.Fatalf("NewTab(blank) result = %+v, want active tab-3", tab3)
	}
	blank, err := sess.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot blank tab: %v", err)
	}
	if blank.URL != "about:blank" {
		t.Fatalf("blank tab URL = %q, want about:blank", blank.URL)
	}
	if err := sess.Navigate(srv.URL + "/four"); err != nil {
		t.Fatalf("Navigate tab-3: %v", err)
	}
	if snap := waitForTabTitle(t, sess, "Tab Four"); !strings.Contains(snap.Text, "PAGE-FOUR") {
		t.Fatalf("tab-3 snapshot = %+v", snap)
	}
	// tab-1 kept its own document while tab-3 navigated.
	if err := sess.SwitchTab("tab-1"); err != nil {
		t.Fatalf("SwitchTab(tab-1) after tab-3: %v", err)
	}
	if snap := waitForTabTitle(t, sess, "Tab Three"); !strings.Contains(snap.Text, "PAGE-THREE") {
		t.Fatalf("tab-1 snapshot after tab-3 navigation = %+v", snap)
	}

	// Failed navigation in a new tab is rolled back and leaves the old state.
	before := sess.Tabs()
	if _, err := sess.NewTab("ftp://example.test/not-allowed"); err == nil {
		t.Fatal("NewTab(ftp URL) unexpectedly succeeded")
	}
	after := sess.Tabs()
	if len(after) != len(before) || sess.ActiveTabID() != "tab-1" {
		t.Fatalf("failed NewTab mutated tabs: before=%+v after=%+v active=%q", before, after, sess.ActiveTabID())
	}
}

func TestSessionCloseInitialTabThenCloseAll(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := tabTestServer(t)
	defer srv.Close()
	mgr := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/one"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	waitForTabTitle(t, sess, "Tab One")
	tab2, err := sess.NewTab(srv.URL + "/two")
	if err != nil {
		t.Fatalf("NewTab: %v", err)
	}
	waitForTabTitle(t, sess, "Tab Two")

	// Closing tab-1 must not cancel the session context that owns the browser,
	// otherwise the remaining tab would die with it.
	if err := sess.SwitchTab("tab-1"); err != nil {
		t.Fatalf("SwitchTab(tab-1): %v", err)
	}
	if err := sess.CloseTab("tab-1"); err != nil {
		t.Fatalf("CloseTab(tab-1): %v", err)
	}
	if got := sess.ActiveTabID(); got != tab2.ID {
		t.Fatalf("ActiveTabID after closing initial tab = %q, want %q", got, tab2.ID)
	}
	tabs := sess.Tabs()
	if len(tabs) != 1 || tabs[0].ID != tab2.ID || !tabs[0].Active {
		t.Fatalf("Tabs after closing initial tab = %+v", tabs)
	}
	if snap := waitForTabTitle(t, sess, "Tab Two"); !strings.Contains(snap.Text, "PAGE-TWO") {
		t.Fatalf("remaining tab after closing initial tab = %+v", snap)
	}
	// The browser process is still alive: it can open yet another tab.
	tab3, err := sess.NewTab(srv.URL + "/three")
	if err != nil {
		t.Fatalf("NewTab after closing initial tab: %v", err)
	}
	if tab3.ID != "tab-3" {
		t.Fatalf("NewTab id after closing initial tab = %q, want tab-3", tab3.ID)
	}
	waitForTabTitle(t, sess, "Tab Three")

	// Manager.CloseAll closes the session (and therefore all of its tabs).
	if err := mgr.CloseAll(); err != nil {
		t.Fatalf("CloseAll: %v", err)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("List after CloseAll = %+v, want empty", got)
	}
	if tabs := sess.Tabs(); len(tabs) != 0 {
		t.Fatalf("Tabs after CloseAll = %+v, want empty", tabs)
	}
	if got := sess.ActiveTabID(); got != "" {
		t.Fatalf("ActiveTabID after CloseAll = %q, want empty", got)
	}
	if _, err := sess.Snapshot(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Snapshot after CloseAll = %v, want ErrSessionClosed", err)
	}
	if _, err := sess.NewTab(""); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("NewTab after CloseAll = %v, want ErrSessionClosed", err)
	}
	if err := sess.SwitchTab(tab2.ID); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("SwitchTab after CloseAll = %v, want ErrSessionClosed", err)
	}
	if err := sess.CloseTab(tab2.ID); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("CloseTab after CloseAll = %v, want ErrSessionClosed", err)
	}
}

func TestTabValidationWithoutChrome(t *testing.T) {
	// URL validation happens before any browser context is touched.
	s := &Session{ID: "br_test"}
	for _, raw := range []string{"ftp://example.test/", "javascript:alert(1)", "file:///etc/passwd", "not a url"} {
		if _, err := s.NewTab(raw); err == nil {
			t.Fatalf("NewTab(%q) unexpectedly succeeded without validation error", raw)
		}
	}
	if tabs := s.Tabs(); len(tabs) != 0 {
		t.Fatalf("Tabs on bare session = %+v, want empty", tabs)
	}
	if got := s.ActiveTabID(); got != "" {
		t.Fatalf("ActiveTabID on bare session = %q, want empty", got)
	}
	if err := s.SwitchTab(""); err == nil {
		t.Fatal("SwitchTab(empty) unexpectedly succeeded")
	}
	if err := s.SwitchTab("tab-1"); !errors.Is(err, ErrTabNotFound) {
		t.Fatalf("SwitchTab on bare session = %v, want ErrTabNotFound", err)
	}
	if err := s.CloseTab("tab-1"); !errors.Is(err, ErrTabNotFound) {
		t.Fatalf("CloseTab on bare session = %v, want ErrTabNotFound", err)
	}
	if err := s.CloseTab(""); err == nil {
		t.Fatal("CloseTab(empty) unexpectedly succeeded")
	}

	var nilSession *Session
	if tabs := nilSession.Tabs(); tabs != nil {
		t.Fatalf("nil Tabs = %+v", tabs)
	}
	if got := nilSession.ActiveTabID(); got != "" {
		t.Fatalf("nil ActiveTabID = %q", got)
	}
	if _, err := nilSession.NewTab(""); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("nil NewTab = %v, want ErrSessionClosed", err)
	}
	if err := nilSession.SwitchTab("tab-1"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("nil SwitchTab = %v, want ErrSessionClosed", err)
	}
	if err := nilSession.CloseTab("tab-1"); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("nil CloseTab = %v, want ErrSessionClosed", err)
	}
}
