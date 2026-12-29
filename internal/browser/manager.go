// Package browser owns PwnTerm's controlled browser sessions.
//
// The engine is native Go CDP via chromedp. A session starts a dedicated
// Chrome/Chromium process with an isolated ephemeral profile (or an explicitly
// supplied profile directory). All network traffic must be routed through the
// PwnTerm Egress Scope Gateway by passing its HTTP proxy URL in Config.ProxyURL;
// the manager forwards the browser's proxy settings so the gateway, not the
// page's own allowed_domains list, remains the enforcement point.
package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	cdpruntime "github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"
)

const (
	// DefaultTimeout bounds a single browser-engine startup. It does not cap the
	// lifetime of a running session.
	DefaultTimeout = 45 * time.Second
	// Action timeouts bound every CDP operation so a hidden selector, a stuck
	// renderer or a hung page load cannot stall a tool call indefinitely.
	defaultActionTimeout    = 20 * time.Second
	navigationActionTimeout = 45 * time.Second
	maxNavigationTimeout    = 3 * time.Minute
	snapshotActionTimeout   = 20 * time.Second
	maxSnapshotText         = 64 * 1024
	maxAXText               = 48 * 1024
	maxAXNodes              = 500
)

// ErrSessionClosed is returned when an action targets a closed session.
var ErrSessionClosed = errors.New("browser session closed")

// Config configures browser sessions launched by a Manager.
type Config struct {
	// ChromePath is an explicit Chrome/Chromium executable. Empty discovers a
	// local browser (PWNTERM_CHROME_PATH or common platform locations).
	ChromePath string
	// Headless runs Chrome without a visible window. False is the future
	// headed/operator-takeover mode; it requires a desktop session.
	Headless bool
	// ProxyURL is the PwnTerm Egress Scope Gateway HTTP proxy, e.g.
	// http://127.0.0.1:43210. Empty means a deliberately direct session; tool
	// callers should always pass the active gateway.
	ProxyURL string
	// UserDataDir optionally pins a profile directory. Empty uses a fresh
	// temporary profile which chromedp removes on shutdown.
	UserDataDir string
	// ProfilesDir optionally overrides the root directory for named persistent
	// profiles. Empty uses PWNTERM_BROWSER_PROFILES_DIR or
	// <pwnterm home>/browser-profiles. Named profiles are opt-in per launch
	// (BrowserOpenOptions.Profile); the ephemeral default is unchanged.
	ProfilesDir string
	// Timeout bounds startup; zero uses DefaultTimeout.
	Timeout time.Duration
	// WindowWidth and WindowHeight set the initial window viewport. Zero uses
	// 1280x900.
	WindowWidth  int
	WindowHeight int
	// Recording configures automatic in-memory screencast recording for local
	// browser sessions (see recording.go). Nil uses DefaultRecordingConfig();
	// PWNTERM_BROWSER_RECORDING=0/false/off/no disables recording regardless.
	// Remote Fleet sessions are never recorded: the coordinator only holds the
	// live view/action proxy for them.
	Recording *RecordingConfig
	// ExchangeSink optionally receives full HTTP/HTTPS exchanges observed via
	// CDP inside Chrome (plaintext headers/bodies before TLS encryption and
	// after TLS decryption) without altering Session.HAR redaction.
	ExchangeSink ExchangeSink
}

// BrowserOpenOptions overrides manager-level launch defaults for one session.
// A zero value launches an ephemeral headless session using Config defaults.
type BrowserOpenOptions struct {
	// Headless overrides Config.Headless for this launch when non-nil. Nil
	// keeps the manager default (which PWNTERM_BROWSER_HEADED may have set).
	// False launches a visible Chrome window and requires a desktop session.
	Headless *bool
	// Profile names a persistent profile under the profiles root. The directory
	// survives Close and is reused by later sessions with the same name.
	// Empty keeps the ephemeral default. Mutually exclusive with UserDataDir.
	Profile string
	// UserDataDir overrides Config.UserDataDir for this launch. Mutually
	// exclusive with Profile.
	UserDataDir string
	// ProxyURL overrides Config.ProxyURL for this launch only (for example the
	// loopback HTTP proxy URL of a named egress proxy profile's per-session
	// gateway). Empty keeps the manager default (the base PwnTerm gateway).
	ProxyURL string
	// ProxyProfile records the immutable egress proxy profile id bound to the
	// session for attribution/listing. Empty means the default/global route.
	ProxyProfile string
	// OnClose, when non-nil, is invoked exactly once when the session closes
	// (used to close a per-session proxy-profile gateway). It is NOT invoked
	// if LaunchWithOptions fails before the session is created; callers own
	// cleanup in that case.
	OnClose func()
}

// Manager launches and tracks browser sessions for one PwnTerm process.
type Manager struct {
	cfg Config

	mu              sync.Mutex
	sessions        map[string]*Session
	openingProfiles map[string]bool

	controlMu sync.Mutex
	controls  map[string]ControlInfo

	// remote holds coordinator-side metadata, annotations and timeline events
	// for browser sessions running on Fleet drones (see remote_hub.go). It is
	// shared by every BrowserTool instance and the daemon Web workspace because
	// they all share this Manager. Guarded/lazily created by hub().
	remote *RemoteHub
}

// NewManager returns a Manager. No browser is launched until Launch.
func NewManager(cfg Config) *Manager {
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.WindowWidth <= 0 {
		cfg.WindowWidth = 1280
	}
	if cfg.WindowHeight <= 0 {
		cfg.WindowHeight = 900
	}
	recCfg := normalizeRecordingConfig(cfg.Recording)
	cfg.Recording = &recCfg
	return &Manager{
		cfg:             cfg,
		sessions:        make(map[string]*Session),
		openingProfiles: make(map[string]bool),
		remote:          newRemoteHub(),
	}
}

// Config returns a copy of the manager configuration.
func (m *Manager) Config() Config {
	if m == nil {
		return Config{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

var sessionCounter atomic.Uint64

func newSessionID() string {
	return fmt.Sprintf("br_%d_%d", time.Now().UnixMilli(), sessionCounter.Add(1))
}

// Session is one controlled browser (one Chrome process and its tabs). Actions
// are serialized; one session is intended for one agent/task at a time. The
// session always starts with the tab "tab-1"; NewTab, SwitchTab, CloseTab and
// Tabs manage additional tabs, and every page action targets the active tab.
type Session struct {
	ID string

	cfg      Config
	profile  string
	headless bool
	// proxyProfile is the named egress proxy profile bound at launch and the
	// proxyOnClose hook releases a per-session profile gateway on Close.
	proxyProfile string
	proxyOnClose func()

	ctx         context.Context
	cancel      context.CancelFunc
	allocCancel context.CancelFunc
	owner       *Manager

	mu       sync.Mutex
	closed   atomic.Bool
	once     sync.Once
	closeErr error

	// tabs, tabOrder, activeTab and tabSeq are guarded by mu. tabOrder keeps
	// creation order; ids are monotonic and never reused within the session.
	tabs      map[string]*Tab
	tabOrder  []string
	activeTab *Tab
	tabSeq    uint64

	// metaMu guards the best-effort navigation metadata exposed to read-only
	// listings. It is separate from mu so a slow action never blocks a list.
	// url/title mirror the active tab; each Tab keeps its own last-known
	// metadata under the same lock.
	metaMu  sync.RWMutex
	metaTab *Tab
	url     string
	title   string

	// annoMu guards the bounded in-memory operator annotations for this
	// session; eventMu guards its bounded action timeline. Both are separate
	// from mu so note/list/timeline reads never wait on a slow page action.
	// Both are cleared when the session closes.
	annoMu      sync.Mutex
	annotations []Annotation
	eventMu     sync.Mutex
	events      []Event

	// Download state (see downloads.go). downloadDir is fixed at Launch and
	// removed by Close; downloadsConfigured records whether Chrome was pointed
	// at it; downloadMu serializes downloads/download_wait operations while
	// they poll the filesystem without holding s.mu.
	downloadDir         string
	downloadsConfigured atomic.Bool
	downloadMu          sync.Mutex
	downloadAck         map[string]int64 // files already reported by download/download_wait; guarded by downloadMu

	// dlEventsMu guards download lifecycle state fed by browser-level
	// Browser.downloadWillBegin/downloadProgress events (see downloads.go).
	// The event handler only takes this lock so it never blocks on a page
	// action.
	dlEventsMu sync.Mutex
	dlStates   map[string]*downloadEventState
	dlOrder    []string

	// obsMu guards the dialog/console/HAR capture state written by CDP event
	// listeners (see observe.go, dialogs.go, console.go, har.go). It is separate
	// from mu so event handlers and read-only console/HAR snapshots never wait
	// on a slow page action.
	obsMu              sync.Mutex
	obsSetupErr        error
	autoDismissDialogs bool
	console            []ConsoleEntry
	consoleSeq         int64
	consoleDropped     int
	harEntries         []*harEntry
	harByReq           map[network.RequestID]*harEntry
	harDropped         int
	dialogs            []*DialogInfo
	pendingDialogs     map[string]*DialogInfo
	dialogPolicy       *dialogPolicy
	exchangeSink       ExchangeSink
	pendingCaptures    map[network.RequestID]*pendingExchange
	pendingOrder       []network.RequestID
	captureSem         chan struct{}

	// rec is the bounded in-memory screencast recorder for this local session
	// (see recording.go). It is created at Launch even when recording is
	// disabled so RecordingManifest can explain why; cleared by Close. Its
	// locks are independent of mu so frame capture never blocks actions.
	rec *recorder
}

// Launch starts an ephemeral browser process using the manager defaults and
// returns a ready session. The caller owns Close (or Manager.CloseAll).
func (m *Manager) Launch(ctx context.Context) (*Session, error) {
	return m.LaunchWithOptions(ctx, BrowserOpenOptions{})
}

// LaunchWithOptions starts a browser process using per-launch overrides on top
// of the manager defaults. It never mutates the manager configuration, so a
// later Launch/LaunchWithOptions call still sees the original defaults. Empty
// options are exactly equivalent to Launch (ephemeral headless session).
func (m *Manager) LaunchWithOptions(ctx context.Context, openOpts BrowserOpenOptions) (*Session, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cfg, profile, err := m.applyOpenOptions(openOpts)
	if err != nil {
		return nil, err
	}
	if profile != "" {
		if err := m.reserveProfile(profile); err != nil {
			return nil, err
		}
		defer m.releaseProfile(profile)
	}
	chrome := strings.TrimSpace(cfg.ChromePath)
	if chrome == "" {
		chrome = FindChromeExecutable()
	}
	if chrome == "" {
		return nil, fmt.Errorf("no Chrome/Chromium executable found; set PWNTERM_CHROME_PATH or Config.ChromePath")
	}
	if _, err := os.Stat(chrome); err != nil {
		return nil, fmt.Errorf("chrome executable %q: %w", chrome, err)
	}

	// A named profile directory is resolved only after a usable Chrome
	// executable exists, so an invalid name or a missing browser never creates
	// directories as a side effect. A freshly created directory is removed
	// again if this launch fails; an existing profile is left untouched.
	var profileCleanup func()
	defer func() {
		if profileCleanup != nil {
			profileCleanup()
		}
	}()
	userDataDir := strings.TrimSpace(cfg.UserDataDir)
	if profile != "" {
		dir, created, err := ensureProfileDir(m.profilesRoot(), profile)
		if err != nil {
			return nil, err
		}
		userDataDir = dir
		if created {
			profileCleanup = func() { _ = os.RemoveAll(dir) }
		}
	}
	cfg.UserDataDir = userDataDir

	opts := []chromedp.ExecAllocatorOption{
		chromedp.ExecPath(chrome),
		chromedp.WSURLReadTimeout(cfg.Timeout),
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.DisableGPU,
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("disable-component-update", true),
		chromedp.Flag("disable-default-apps", true),
		chromedp.Flag("disable-sync", true),
		chromedp.Flag("metrics-recording-only", true),
		chromedp.Flag("no-service-autorun", true),
		chromedp.Flag("password-store", "basic"),
		chromedp.Flag("use-mock-keychain", true),
		chromedp.Flag("window-size", fmt.Sprintf("%d,%d", cfg.WindowWidth, cfg.WindowHeight)),
	}
	if cfg.Headless {
		opts = append(opts, chromedp.Headless)
	}
	if strings.TrimSpace(cfg.ProxyURL) != "" {
		// <-loopback> removes Chrome's implicit loopback proxy bypass so a
		// local target is still evaluated by the PwnTerm gateway.
		opts = append(opts,
			chromedp.Flag("proxy-server", strings.TrimSpace(cfg.ProxyURL)),
			chromedp.Flag("proxy-bypass-list", "<-loopback>"),
		)
	}
	if strings.TrimSpace(userDataDir) != "" {
		dir, err := filepath.Abs(userDataDir)
		if err != nil {
			return nil, fmt.Errorf("resolve user data dir: %w", err)
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create user data dir: %w", err)
		}
		opts = append(opts, chromedp.UserDataDir(dir))
	}

	// The allocator and session contexts intentionally do not inherit a caller
	// request context: a browser session outlives a single tool call.
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	sessionCtx, sessionCancel := chromedp.NewContext(allocCtx)
	id := newSessionID()
	s := &Session{
		ID:                 id,
		cfg:                cfg,
		profile:            profile,
		headless:           cfg.Headless,
		proxyProfile:       strings.TrimSpace(openOpts.ProxyProfile),
		proxyOnClose:       openOpts.OnClose,
		ctx:                sessionCtx,
		cancel:             sessionCancel,
		allocCancel:        allocCancel,
		owner:              m,
		downloadDir:        downloadDirFor(id),
		autoDismissDialogs: true,
		exchangeSink:       cfg.ExchangeSink,
		captureSem:         make(chan struct{}, maxConcurrentExchangeFetches),
		rec:                newRecorder(normalizeRecordingConfig(cfg.Recording)),
	}

	// chromedp documents that a deadline on the first Run stops the entire
	// browser. Use a startup watchdog instead, and stop it once Run returns.
	// The browser-level listener receives download events; it is registered
	// before the first Run so chromedp installs it on the browser session.
	chromedp.ListenBrowser(sessionCtx, func(ev any) { s.handleBrowserEvent(ev) })
	timer := time.AfterFunc(cfg.Timeout, func() { sessionCancel() })
	err = chromedp.Run(sessionCtx)
	if !timer.Stop() && err == nil && sessionCtx.Err() != nil {
		err = fmt.Errorf("chrome startup timed out after %s", cfg.Timeout)
	}
	if err != nil {
		sessionCancel()
		allocCancel()
		return nil, fmt.Errorf("start chrome: %w", err)
	}
	s.initDefaultTab(sessionCtx)
	// Dialogs auto-dismiss by default, so install the event listener before the
	// browser is handed to the caller. Enabling the observation domains is
	// best-effort: a browser missing a domain still launches, and console/har
	// report the setup error rather than pretending capture works.
	if tab := s.tabs[defaultTabID]; tab != nil {
		s.registerTabObservers(tab)
	}
	if err := chromedp.Run(sessionCtx, observerEnableActions()...); err != nil {
		s.setObsSetupError(err)
	}
	// Start automatic local screencast recording on the initial tab. It is
	// best-effort and asynchronous: a browser/domain without Page.startScreencast
	// still launches, and the manifest reports available=false if it fails.
	// Remote Fleet sessions use separate drone-side managers; the coordinator
	// never records them (see recording.go).
	if tab := s.tabs[defaultTabID]; tab != nil {
		s.switchRecordingTo(tab)
	}
	// Point Chrome at the per-session download directory up front so a plain
	// click followed by download_wait works even when no download action ran
	// first. Best-effort: download/download_wait retry and report a
	// configuration error if this failed.
	_ = s.configureDownloads()

	m.mu.Lock()
	if m.sessions == nil {
		m.sessions = make(map[string]*Session)
	}
	s.SetExchangeSink(m.cfg.ExchangeSink)
	m.sessions[s.ID] = s
	m.mu.Unlock()
	// The session now owns the profile; keep the directory on Close.
	profileCleanup = nil
	return s, nil
}

// applyOpenOptions validates per-launch overrides and folds them into a copy of
// the manager Config without touching the filesystem. Profile directories are
// resolved by LaunchWithOptions once a usable Chrome executable is known.
func (m *Manager) applyOpenOptions(opts BrowserOpenOptions) (Config, string, error) {
	cfg := m.Config()
	profile := strings.TrimSpace(opts.Profile)
	userDataDir := strings.TrimSpace(opts.UserDataDir)
	if profile != "" {
		if err := ValidateProfileName(profile); err != nil {
			return Config{}, "", err
		}
		if userDataDir != "" {
			return Config{}, "", fmt.Errorf("browser open: profile and user_data_dir are mutually exclusive")
		}
	}
	if opts.Headless != nil {
		cfg.Headless = *opts.Headless
	}
	if proxyURL := strings.TrimSpace(opts.ProxyURL); proxyURL != "" {
		cfg.ProxyURL = proxyURL
	}
	if profile != "" {
		// The named profile directory overrides any manager-level UserDataDir.
		cfg.UserDataDir = ""
	} else if userDataDir != "" {
		cfg.UserDataDir = userDataDir
	}
	return cfg, profile, nil
}

// ProfilesRoot returns the root directory currently used for named persistent
// profiles (without creating or inspecting it).
func (m *Manager) ProfilesRoot() string { return m.profilesRoot() }

func (m *Manager) profilesRoot() string { return ProfilesRoot(m.Config().ProfilesDir) }

// Profile returns the named persistent profile used by the session, or "" when
// it runs ephemerally (or on an explicit Config.UserDataDir).
func (s *Session) Profile() string {
	if s == nil {
		return ""
	}
	return s.profile
}

// ProxyProfile returns the named egress proxy profile id bound to the session
// at launch, or "" when the session uses the default/global egress route.
// The binding is immutable for the lifetime of the session.
func (s *Session) ProxyProfile() string {
	if s == nil {
		return ""
	}
	return s.proxyProfile
}

// Headless reports whether the session was launched without a visible window.
func (s *Session) Headless() bool {
	if s == nil {
		return true
	}
	return s.headless
}

// List returns a snapshot of live sessions.
func (m *Manager) List() []*Session {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		out = append(out, s)
	}
	return out
}

// Get returns the live session with the given ID.
func (m *Manager) Get(id string) (*Session, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[strings.TrimSpace(id)]
	return s, ok
}

// CloseAll closes every session tracked by the manager.
func (m *Manager) CloseAll() error {
	m.mu.Lock()
	sessions := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.mu.Unlock()
	var first error
	for _, s := range sessions {
		if err := s.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Close shuts down the browser process. It is idempotent.
func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.once.Do(func() {
		s.closed.Store(true)
		// Stop the screencast stream and drop its frames as soon as the session
		// closes. This runs before the CDP target/browser is torn down so the
		// stream goroutine can exit cleanly.
		s.closeRecording()
		// In-memory notes and timeline are scoped to the live session; drop them
		// as soon as it closes (the manager also forgets the session below).
		s.clearEphemeralState()
		s.clearObservationState()
		s.clearDownloadEvents()
		// chromedp.Cancel performs a graceful browser close when possible. Use a
		// bounded child of the session context and always fall back to cancel.
		closeCtx, cancelClose := context.WithTimeout(s.ctx, 5*time.Second)
		_ = chromedp.Cancel(closeCtx)
		cancelClose()
		s.cancel()
		s.allocCancel()
		// Downloads are temporary unless they were copied into the task artifact
		// store; remove the per-session download directory with the session.
		if s.downloadDir != "" {
			_ = os.RemoveAll(s.downloadDir)
		}
		if s.owner != nil {
			s.owner.mu.Lock()
			delete(s.owner.sessions, s.ID)
			s.owner.mu.Unlock()
			s.owner.forgetControl(s.ID)
		}
		if s.proxyOnClose != nil {
			s.proxyOnClose()
			s.proxyOnClose = nil
		}
	})
	return s.closeErr
}

// Meta returns the last known URL and title for the active tab. It is
// best-effort metadata for read-only listings: Navigate records the requested
// URL, Snapshot records the observed URL and title, SwitchTab swaps in the new
// tab's cached metadata, and in-page changes (clicks, scripted navigation) are
// only reflected after the next Navigate or Snapshot. It never blocks on a slow
// action.
func (s *Session) Meta() (url, title string) {
	if s == nil {
		return "", ""
	}
	s.metaMu.RLock()
	defer s.metaMu.RUnlock()
	return s.url, s.title
}

func (s *Session) setMeta(url, title string) {
	if s == nil {
		return
	}
	s.metaMu.Lock()
	s.url = url
	s.title = title
	if s.metaTab != nil {
		s.metaTab.url = url
		s.metaTab.title = title
	}
	s.metaMu.Unlock()
}

// setTabMeta records metadata for tab and, when it is the active tab, mirrors
// it into the Meta snapshot. Callers hold s.mu.
func (s *Session) setTabMeta(tab *Tab, url, title string) {
	if s == nil || tab == nil {
		return
	}
	s.metaMu.Lock()
	tab.url = url
	tab.title = title
	if s.metaTab == tab {
		s.url = url
		s.title = title
	}
	s.metaMu.Unlock()
}

// withActiveTab serializes an action on the session's active tab. Tab state
// and chromedp actions share s.mu, so switching or closing a tab cannot
// interleave with an in-flight action. When a JavaScript dialog is pending on
// the active tab (possible only when auto-dismiss is disabled) the action
// fails fast with ErrDialogPending instead of blocking until the dialog is
// handled with action=dialog.
func (s *Session) withActiveTab(fn func(tab *Tab) error) error {
	return s.withActiveTabMode(fn, true)
}

func (s *Session) withActiveTabMode(fn func(tab *Tab) error, blockOnDialog bool) error {
	if s.closed.Load() {
		return ErrSessionClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return ErrSessionClosed
	}
	if s.activeTab == nil {
		return fmt.Errorf("browser session has no active tab")
	}
	if blockOnDialog {
		// Wait briefly for a dialog that is already being auto-dismissed or
		// policy-handled; fail fast for a dialog left pending because
		// dialog_auto_dismiss=false.
		if err := s.waitPendingDialogSettled(s.activeTab.ID, 3*time.Second); err != nil {
			return err
		}
	}
	return fn(s.activeTab)
}

// runTabLocked runs chromedp actions against tab while the caller holds s.mu.
// The child context bounds every action: chromedp query actions retry
// NodeVisible forever otherwise, which turns a hidden legacy input (for
// example #kw on a redesigned page) into an unbounded tool hang.
func (s *Session) runTabLocked(tab *Tab, timeout time.Duration, actions ...chromedp.Action) error {
	if timeout <= 0 {
		timeout = defaultActionTimeout
	}
	ctx, cancel := context.WithTimeout(tab.ctx, timeout)
	defer cancel()
	// A page-level JS dialog blocks CDP commands: chromedp calls such as
	// Accessibility.getFullAXTree or Input.dispatchMouseEvent do not complete
	// until the dialog is handled. When auto-dismiss is disabled and no
	// one-shot policy is armed, watch for an open pending dialog and cancel
	// the action so it returns a fast ErrDialogPending instead of waiting for
	// the generic timeout. The short grace avoids cancelling a dialog that is
	// being handled by an armed policy/auto-dismiss goroutine.
	stopWatcher := make(chan struct{})
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopWatcher:
				return
			case <-ctx.Done():
				return
			case <-ticker.C:
				if d := s.blockingDialogForAction(tab.ID); d != nil {
					cancel()
					return
				}
			}
		}
	}()
	err := chromedp.Run(ctx, actions...)
	close(stopWatcher)
	<-watcherDone
	if err != nil {
		if s.closed.Load() || errors.Is(s.ctx.Err(), context.Canceled) {
			return ErrSessionClosed
		}
		if d := s.blockingDialogForAction(tab.ID); d != nil {
			return fmt.Errorf("%w: a JavaScript %s dialog is open (%q); call action=dialog with accept=true or accept=false to handle it",
				ErrDialogPending, d.Type, clipString(d.Message, 160))
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return fmt.Errorf("browser action timed out after %s: %w", timeout, err)
		}
		return err
	}
	return nil
}

func (s *Session) do(actions ...chromedp.Action) error {
	return s.withActiveTab(func(tab *Tab) error {
		return s.runTabLocked(tab, defaultActionTimeout, actions...)
	})
}

func validNavigateURL(raw string) error {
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

// Navigate opens an http/https URL (or about:blank) in the active tab and
// waits for the load event. Scope and network policy are enforced by the
// PwnTerm egress gateway configured as ProxyURL.
func (s *Session) Navigate(rawURL string) error {
	return s.NavigateWithTimeout(rawURL, 0)
}

// NavigateWithTimeout is Navigate with an optional bounded navigation timeout.
// A non-positive timeout keeps the default navigationActionTimeout.
func (s *Session) NavigateWithTimeout(rawURL string, timeout time.Duration) error {
	if err := validNavigateURL(rawURL); err != nil {
		return err
	}
	target := strings.TrimSpace(rawURL)
	return s.withActiveTab(func(tab *Tab) error {
		if err := s.runTabLocked(tab, boundedNavigationTimeout(timeout), chromedp.Navigate(target)); err != nil {
			return err
		}
		// The new document has a different title; the previous title is stale
		// until the next Snapshot observes the new one.
		s.setTabMeta(tab, target, "")
		return nil
	})
}

func boundedNavigationTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return navigationActionTimeout
	}
	if timeout > maxNavigationTimeout {
		return maxNavigationTimeout
	}
	return timeout
}

// Snapshot is a bounded observation of the current page.
type Snapshot struct {
	URL      string        `json:"url"`
	Title    string        `json:"title"`
	Text     string        `json:"text"`
	AXText   string        `json:"ax_text,omitempty"`
	AXNodes  int           `json:"ax_nodes,omitempty"`
	Elements []ElementHint `json:"elements,omitempty"`
}

// Snapshot returns the current URL/title, visible body text and a bounded
// accessibility tree representation. Large pages are truncated; callers
// should use targeted reads/evals for deep interaction. It observes the active
// tab and updates that tab's metadata.
func (s *Session) Snapshot() (Snapshot, error) {
	var snap Snapshot
	err := s.withActiveTab(func(tab *Tab) error {
		var loc, title, text string
		var nodes []rawAXNode
		var elements []ElementHint
		err := s.runTabLocked(tab, snapshotActionTimeout,
			chromedp.Location(&loc),
			chromedp.Title(&title),
			chromedp.Evaluate(`(document.body && document.body.innerText) || ''`, &text),
			chromedp.ActionFunc(func(ctx context.Context) error {
				// Decode the AX payload ourselves instead of via the generated
				// accessibility.Node type. Chrome adds new ignoredReasons enum values
				// (e.g. "uninteresting") faster than cdproto's strict enum tables, which
				// should not make a whole snapshot fail.
				var raw json.RawMessage
				if err := cdp.Execute(ctx, "Accessibility.getFullAXTree", nil, &raw); err != nil {
					return err
				}
				var tree struct {
					Nodes []rawAXNode `json:"nodes"`
				}
				if err := json.Unmarshal(raw, &tree); err != nil {
					return err
				}
				nodes = tree.Nodes
				return nil
			}),
			chromedp.Evaluate(visibleElementsJS, &elements),
		)
		if err != nil {
			return err
		}
		ax, axCount := formatAXTree(nodes)
		snap = Snapshot{
			URL:      strings.TrimSpace(loc),
			Title:    strings.TrimSpace(title),
			Text:     truncate(strings.TrimSpace(text), maxSnapshotText),
			AXText:   ax,
			AXNodes:  axCount,
			Elements: elements,
		}
		s.setTabMeta(tab, snap.URL, snap.Title)
		return nil
	})
	if err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// Screenshot captures the current viewport as PNG bytes. fullPage captures the
// whole scrollable document.
func (s *Session) Screenshot(fullPage bool) ([]byte, error) {
	var buf []byte
	var err error
	if fullPage {
		err = s.do(chromedp.FullScreenshot(&buf, 90))
	} else {
		err = s.do(chromedp.CaptureScreenshot(&buf))
	}
	if err != nil {
		return nil, err
	}
	if len(buf) == 0 {
		return nil, fmt.Errorf("chrome returned an empty screenshot")
	}
	return buf, nil
}

// ClickSelector scrolls to and clicks the first element matching selector.
func (s *Session) ClickSelector(selector string) error {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return fmt.Errorf("empty selector")
	}
	// Resolve a visible match first with a short bound. This avoids chromedp's
	// unbounded NodeVisible retry on hidden elements and also lets us scroll the
	// target into view before dispatching a trusted coordinate click.
	target, err := s.waitVisibleSelector(selector, 1500*time.Millisecond, false, false)
	if err != nil {
		return err
	}
	return s.ClickAt(target.X, target.Y)
}

// TypeSelector focuses the first visible element matching selector and types
// text into it. It returns an error when only hidden matches exist (for example
// a legacy #kw input on a redesigned Baidu page).
func (s *Session) TypeSelector(selector, text string) error {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return fmt.Errorf("empty selector")
	}
	if _, err := s.waitVisibleSelector(selector, 1500*time.Millisecond, true, true); err != nil {
		return err
	}
	return s.TypeText(text)
}

// TypeSelectorWithFallback focuses a visible selector match and inserts text.
// If the explicit selector has only hidden/non-visible matches, it falls back to
// the first visible editable control on the page (reported via fallback=true)
// so simple search flows survive stale selectors. Pages with no visible editable
// field still fail. An empty selector explicitly targets the first visible
// editable field.
func (s *Session) TypeSelectorWithFallback(selector, text string) (fallback bool, err error) {
	selector = strings.TrimSpace(selector)
	if selector != "" {
		if _, perr := s.waitVisibleSelector(selector, 1000*time.Millisecond, true, true); perr == nil {
			return false, s.TypeText(text)
		} else if strings.Contains(perr.Error(), "invalid selector") {
			return false, perr
		}
	}
	if _, ferr := s.focusVisibleEditable(); ferr != nil {
		if selector != "" {
			// Preserve the selector-specific error when no editable fallback exists.
			_, origErr := s.waitVisibleSelector(selector, 300*time.Millisecond, true, true)
			if origErr != nil {
				return false, origErr
			}
		}
		return false, fmt.Errorf("%w: %w", errNoVisibleEditable, ferr)
	}
	return true, s.TypeText(text)
}

// Evaluate evaluates a JavaScript expression in the page and decodes its JSON
// result into out. Promises are awaited so an async fetch in the expression
// returns its resolved value instead of an empty object. The caller must treat
// page values as untrusted.
func (s *Session) Evaluate(expression string, out any) error {
	return s.do(chromedp.Evaluate(expression, out, func(p *cdpruntime.EvaluateParams) *cdpruntime.EvaluateParams {
		return p.WithAwaitPromise(true)
	}))
}

// FindChromeExecutable discovers a local Chrome/Chromium/Edge executable.
func FindChromeExecutable() string {
	if explicit := strings.TrimSpace(os.Getenv("PWNTERM_CHROME_PATH")); explicit != "" {
		return explicit
	}
	var candidates []string
	switch runtime.GOOS {
	case "darwin":
		candidates = []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		}
	case "windows":
		candidates = []string{
			"chrome.exe",
			`C:\Program Files\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
			`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
			`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		}
	default:
		candidates = []string{
			"google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
			"/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/snap/bin/chromium", "chrome",
		}
	}
	for _, candidate := range candidates {
		if filepath.IsAbs(candidate) || strings.ContainsRune(candidate, filepath.Separator) {
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				return candidate
			}
			continue
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	// Avoid splitting a UTF-8 rune at the cutoff.
	cut := max
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut] + "\n… (truncated)"
}

// rawAXNode is a tolerant subset of CDP Accessibility.AXNode. Value payloads
// stay as raw JSON so unknown/new enum/property representations cannot break
// snapshot decoding.
type rawAXNode struct {
	NodeID   string           `json:"nodeId"`
	Ignored  bool             `json:"ignored"`
	Role     *rawAXTypedValue `json:"role,omitempty"`
	Name     *rawAXTypedValue `json:"name,omitempty"`
	Value    *rawAXTypedValue `json:"value,omitempty"`
	ParentID string           `json:"parentId,omitempty"`
	ChildIDs []string         `json:"childIds,omitempty"`
}

type rawAXTypedValue struct {
	Type  string          `json:"type"`
	Value json.RawMessage `json:"value,omitempty"`
}

func axValue(v *rawAXTypedValue) string {
	if v == nil || len(v.Value) == 0 {
		return ""
	}
	var out string
	if err := json.Unmarshal(v.Value, &out); err == nil {
		return strings.TrimSpace(out)
	}
	return strings.TrimSpace(strings.Trim(string(v.Value), `"`))
}

func formatAXTree(nodes []rawAXNode) (string, int) {
	if len(nodes) == 0 {
		return "", 0
	}
	byID := make(map[string]*rawAXNode, len(nodes))
	for i := range nodes {
		byID[nodes[i].NodeID] = &nodes[i]
	}
	var roots []string
	for i := range nodes {
		n := &nodes[i]
		if n.ParentID == "" || byID[n.ParentID] == nil {
			roots = append(roots, n.NodeID)
		}
	}
	if len(roots) == 0 {
		roots = append(roots, nodes[0].NodeID)
	}
	var b strings.Builder
	seen := make(map[string]bool, len(nodes))
	count := 0
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		if count >= maxAXNodes || b.Len() >= maxAXText {
			return
		}
		n := byID[id]
		if n == nil || seen[id] {
			return
		}
		seen[id] = true
		role := axValue(n.Role)
		name := axValue(n.Name)
		value := axValue(n.Value)
		if !n.Ignored && (role != "" || name != "") {
			line := strings.Repeat("  ", depth) + "- " + role
			if name != "" {
				line += " " + strconvQuote(name)
			}
			if value != "" && value != name {
				line += " value=" + strconvQuote(value)
			}
			if b.Len()+len(line)+1 <= maxAXText {
				b.WriteString(line)
				b.WriteByte('\n')
			}
			count++
		}
		for _, child := range n.ChildIDs {
			walk(child, depth+1)
		}
	}
	for _, root := range roots {
		walk(root, 0)
	}
	return strings.TrimRight(b.String(), "\n"), count
}

func strconvQuote(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `"` + s + `"`
	}
	return string(b)
}
