// Package daemon exposes the optional HTTP/HTTPS + WebSocket remote control plane,
// Multica-aligned PWN-N Kanban & Security Evidence Workspace API, and Reverse
// Encrypted Runtime Hub (`pwnterm hub` & `/remote`).
package daemon

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/notify"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/runtime"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/update"
)

//go:embed ui/index.html
var embeddedUI embed.FS

// Config configures the optional Web & remote control server (`pwnterm hub` or `/remote`).
type Config struct {
	ListenAddr        string   // Defaults to "127.0.0.1:8787"
	AuthToken         string   // Bearer / one-click login secret (optional when hub_users exist)
	HubMode           bool     // True when running as standalone `pwnterm hub` SaaS control plane
	WebBundleDir      string   // Optional extracted React SPA directory (~/.pwnterm/web/<ver>)
	Version           string   // Release version tag for lazy bundle lookup
	PublicURL         string   // External base URL shown in runtime pairing instructions
	AllowedCIDRs      []string // Optional source IP/CIDR allowlist
	AllowedOrigins    []string // Optional CORS/WS origin allowlist for split public Web frontend
	TLSCertFile       string
	TLSKeyFile        string
	TLSAuto           bool   // Auto-generate persistent ECDSA P-256 TLS 1.3 certificate
	TLSAutoDir        string // Directory for auto-generated TLS cert/key
	TLSClientCAFile   string // Optional mTLS client CA PEM
	InsecureAllowHTTP bool   // Explicit override for reverse-proxy / WireGuard / Tailscale tunnels
	CookieSecretFile  string // Optional persistent session-signing secret (~/.pwnterm/cookie-secret.hex)

	// UpdateMode controls how POST /api/v1/update/apply finalizes an update:
	// "restart" (standalone hub/daemon re-execs or exits for supervisor),
	// "stage-only" (embedded TUI /remote hot-swaps Web UI & stages binary on disk),
	// or ""/"none" (disables apply).
	UpdateMode       string
	WebUpdateEnabled bool

	Platform        *platform.Service
	Scheduler       *orchestrator.Scheduler
	Egress          *egress.Gateway
	Sessions        *runtime.SessionManager
	NotifyBridge    *notify.Bridge
	Browser         *browser.Manager
	LiveController  LiveCLIController
	InputPrechecker ToolInputPrechecker
	OnBeforeRestart func()
}

// Server owns the HTTP(S)/WebSocket control API, RuntimeHub, and static Web Workspace handler.
type Server struct {
	cfg             Config
	guard           *accessGuard
	tlsEnabled      bool
	certFingerprint string
	httpSrv         *http.Server
	listener        net.Listener
	upgrader        websocket.Upgrader
	runtimeHub      *RuntimeHub
	fleetMgr        *FleetManager
	browser         *browser.Manager

	wsMu      sync.Mutex
	clients   map[*websocket.Conn]struct{}
	unsub     func()
	unsubLive func()

	bundleMu      sync.RWMutex
	bundleDir     string
	activeVersion string
	instanceID    string

	bootstrapMu sync.Mutex
	bootstraps  map[string]time.Time

	updateCheckMu  sync.Mutex
	updateMu       sync.Mutex
	updateResult   update.Result
	updateChecked  time.Time
	updateErr      string
	updateApplyMu  sync.Mutex
	updateApplying bool

	serving         atomic.Bool
	shutdownOnce    sync.Once
	shutdownDone    chan struct{}
	restartMu       sync.Mutex
	restartArmed    bool
	restartExecPath string
	restartEnv      []string
}

// New constructs, validates security invariants, and binds a Server ready to Serve().
func New(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = "127.0.0.1:8787"
	}
	if cfg.Platform == nil || cfg.Scheduler == nil {
		return nil, fmt.Errorf("daemon requires Platform and Scheduler")
	}

	tlsCfg, fingerprint, err := buildTLSConfig(cfg)
	if err != nil {
		return nil, err
	}
	tlsEnabled := tlsCfg != nil

	hasUsers := cfg.Platform.Store().CountHubUsers(context.Background()) > 0
	host, _, splitErr := net.SplitHostPort(cfg.ListenAddr)
	// Loopback daemons also require authentication by default: generate a
	// random token when the caller supplied none. This prevents local web pages,
	// DNS-rebinding and unauthenticated local processes from driving the CLI.
	if splitErr == nil && isLoopbackHost(host) && strings.TrimSpace(cfg.AuthToken) == "" && !hasUsers && !cfg.HubMode {
		tok, tokErr := GenerateRandomToken()
		if tokErr != nil {
			return nil, fmt.Errorf("generate loopback access token: %w", tokErr)
		}
		cfg.AuthToken = tok
	}
	if splitErr == nil && !isLoopbackHost(host) {
		if strings.TrimSpace(cfg.AuthToken) == "" && !hasUsers {
			return nil, fmt.Errorf("binding to non-loopback %q requires an access token (--token) or admin user account (--admin-user/--admin-pass)", cfg.ListenAddr)
		}
		if !tlsEnabled && !cfg.InsecureAllowHTTP {
			return nil, fmt.Errorf("binding to non-loopback %q requires TLS 1.3 (--tls-auto or --tls-cert/--tls-key); pass --insecure-allow-http only behind an encrypted tunnel", cfg.ListenAddr)
		}
	}

	guard, err := newAccessGuardWithSecretFile(cfg.AuthToken, tlsEnabled, cfg.AllowedCIDRs, cfg.AllowedOrigins, cfg.CookieSecretFile)
	if err != nil {
		return nil, err
	}
	if hasUsers || cfg.HubMode {
		guard.requireAuth = true
	}

	rawLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen daemon %s: %w", cfg.ListenAddr, err)
	}
	ln := rawLn
	if tlsEnabled {
		ln = tls.NewListener(rawLn, tlsCfg)
	}

	var instBuf [12]byte
	_, _ = rand.Read(instBuf[:])
	initBundle := strings.TrimSpace(cfg.WebBundleDir)
	if initBundle != "" {
		if info, serr := os.Stat(filepath.Join(initBundle, "index.html")); serr != nil || info.IsDir() {
			initBundle = ""
		}
	}
	if initBundle == "" {
		if cached, ok := HasCachedWebBundle(cfg.Version); ok {
			initBundle = cached
		}
	}

	s := &Server{
		cfg:             cfg,
		guard:           guard,
		tlsEnabled:      tlsEnabled,
		certFingerprint: fingerprint,
		listener:        ln,
		clients:         make(map[*websocket.Conn]struct{}),
		browser:         cfg.Browser,
		bundleDir:       initBundle,
		activeVersion:   strings.TrimSpace(cfg.Version),
		instanceID:      "inst_" + hex.EncodeToString(instBuf[:]),
		bootstraps:      make(map[string]time.Time),
		shutdownDone:    make(chan struct{}),
	}
	s.runtimeHub = newRuntimeHub(s)
	s.upgrader = websocket.Upgrader{
		CheckOrigin: s.guard.originAllowed,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.withEdgeGuards(s.handleUI))
	mux.HandleFunc("/api/v1/health", s.withEdgeGuards(s.handleHealth))
	mux.HandleFunc("/api/v1/update", s.withAuth(s.handleUpdate))
	mux.HandleFunc("/api/v1/update/apply", s.withAuth(s.handleUpdateApply))
	mux.HandleFunc("/api/v1/auth/status", s.withEdgeGuards(s.handleAuthStatus))
	mux.HandleFunc("/api/v1/auth/bootstrap", s.withEdgeGuards(s.handleAuthBootstrap))
	mux.HandleFunc("/api/v1/auth/login", s.withEdgeGuards(s.handleAuthLogin))
	mux.HandleFunc("/api/v1/auth/logout", s.withEdgeGuards(s.handleAuthLogout))

	mux.HandleFunc("/api/v1/ws", s.withAuth(s.handleWS))
	mux.HandleFunc("/api/v1/runtime/ws", s.handleRuntimeWS)

	mux.HandleFunc("/api/v1/overview", s.withAuth(s.handleOverview))
	mux.HandleFunc("/api/v1/board", s.withAuth(s.handleBoard))
	mux.HandleFunc("/api/v1/topology", s.withAuth(s.handleTopology))
	mux.HandleFunc("/api/v1/exploration", s.withAuth(s.handleExploration))
	mux.HandleFunc("/api/v1/tasks", s.withAuth(s.handleTasks))
	mux.HandleFunc("/api/v1/tasks/", s.withAuth(s.handleTaskSubroutes))
	mux.HandleFunc("/api/v1/assets", s.withAuth(s.handleAssets))
	mux.HandleFunc("/api/v1/findings", s.withAuth(s.handleFindings))
	mux.HandleFunc("/api/v1/evidence", s.withAuth(s.handleEvidence))
	mux.HandleFunc("/api/v1/evidence/", s.withAuth(s.handleEvidenceSubroutes))
	mux.HandleFunc("/api/v1/sessions/", s.withAuth(s.handleSessionSubroutes))
	mux.HandleFunc("/api/v1/conversations", s.withAuth(s.handleConversations))
	mux.HandleFunc("/api/v1/conversations/", s.withAuth(s.handleConversationSubroutes))
	mux.HandleFunc("/api/v1/runs", s.withAuth(s.handleRuns))
	mux.HandleFunc("/api/v1/runs/", s.withAuth(s.handleRunSubroutes))
	mux.HandleFunc("/api/v1/artifacts/", s.withAuth(s.handleArtifactSubroutes))
	mux.HandleFunc("/api/v1/approvals", s.withAuth(s.handleApprovals))
	mux.HandleFunc("/api/v1/approvals/", s.withAuth(s.handleApprovalDecide))
	mux.HandleFunc("/api/v1/traffic", s.withAuth(s.handleTraffic))
	mux.HandleFunc("/api/v1/runtimes", s.withAuth(s.handleRuntimes))
	mux.HandleFunc("/api/v1/runtimes/tokens", s.withAuth(s.handleRuntimeTokens))
	mux.HandleFunc("/api/v1/runtimes/tokens/", s.withAuth(s.handleRuntimeTokenDelete))
	mux.HandleFunc("/api/v1/cli/state", s.withAuth(s.handleCLIState))
	mux.HandleFunc("/api/v1/cli/prompt", s.withAuth(s.handleCLIPrompt))
	mux.HandleFunc("/api/v1/cli/conversation", s.withAuth(s.handleCLIConversation))
	mux.HandleFunc("/api/v1/cli/interrupt", s.withAuth(s.handleCLIInterrupt))
	mux.HandleFunc("/api/v1/cli/approve", s.withAuth(s.handleCLIApprove))
	mux.HandleFunc("/api/v1/webhook/command", s.withAuth(s.handleInboundWebhookCommand))
	mux.HandleFunc("/api/v1/browser/sessions", s.withAuth(s.handleBrowserSessions))
	mux.HandleFunc("/api/v1/browser/sessions/", s.withAuth(s.handleBrowserSessionSubroutes))
	s.initFleet(mux)

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.unsub = cfg.Scheduler.Subscribe(func(ev orchestrator.Event) {
		s.Broadcast(ev)
	})
	if cfg.LiveController != nil {
		s.unsubLive = cfg.LiveController.SubscribeLive(func(ev LiveCLIEvent) {
			s.Broadcast(ev)
		})
	}
	cfg.Platform.SetCommentSink(func(c platform.TaskComment) {
		s.Broadcast(map[string]any{"kind": "comment_added", "comment": c, "timestamp": time.Now()})
	})
	return s, nil
}

// Addr returns the bound TCP address (e.g. "127.0.0.1:8787").
func (s *Server) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// URL returns the full "http://" or "https://" base URL.
func (s *Server) URL() string {
	if s == nil {
		return ""
	}
	scheme := "http"
	if s.tlsEnabled {
		scheme = "https"
	}
	return scheme + "://" + s.Addr()
}

// CertFingerprintSHA256 returns the active TLS leaf certificate's SHA-256 hex digest.
func (s *Server) CertFingerprintSHA256() string {
	if s == nil {
		return ""
	}
	return s.certFingerprint
}

// AuthToken returns the effective access token. Loopback servers generate one
// when the caller did not provide a token; CLI/tests can print or use it.
func (s *Server) AuthToken() string {
	if s == nil || s.guard == nil {
		return ""
	}
	return s.guard.token
}

// InstanceID returns the unique per-process boot identifier used by the Web UI
// to detect when an updated daemon has finished restarting.
func (s *Server) InstanceID() string {
	if s == nil {
		return ""
	}
	return s.instanceID
}

// CurrentVersion returns the active server version (updated in-place in stage-only mode).
func (s *Server) Fleet() fleet.FleetExecutor {
	if s == nil || s.fleetMgr == nil {
		return nil
	}
	return s.fleetMgr
}

func (s *Server) SetNodeTaskDispatcher(fn func(ctx context.Context, nodeRef, viaRef, taskID, instruction string, background bool) (string, error)) {
	if s != nil && s.fleetMgr != nil {
		s.fleetMgr.SetTaskDispatcher(fn)
	}
}
func (s *Server) CurrentVersion() string {
	if s == nil {
		return ""
	}
	s.bundleMu.RLock()
	v := s.activeVersion
	s.bundleMu.RUnlock()
	if v != "" {
		return v
	}
	return s.cfg.Version
}

// SetVersion updates the reported active version after an in-place stage-only update.
func (s *Server) SetVersion(version string) {
	if s == nil {
		return
	}
	s.bundleMu.Lock()
	s.activeVersion = strings.TrimSpace(version)
	s.bundleMu.Unlock()
}

// SetWebBundleDir atomically switches the static SPA directory once verified
// on disk and notifies connected browsers that a new UI bundle is ready.
func (s *Server) SetWebBundleDir(dir string) bool {
	if s == nil {
		return false
	}
	clean := strings.TrimSpace(dir)
	if clean == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(clean, "index.html"))
	if err != nil || info.IsDir() || info.Size() == 0 {
		return false
	}
	s.bundleMu.Lock()
	s.bundleDir = clean
	s.bundleMu.Unlock()
	meta, _ := ReadWebBundleMetadata(clean)
	s.Broadcast(map[string]any{
		"kind":    "ui_bundle_ready",
		"version": meta.Version,
		"sha256":  meta.SHA256,
	})
	return true
}

// armRestart records a pending self-restart target so Serve()'s caller can tear
// down workspace resources (SQLite, Egress proxy, sessions) cleanly before
// invoking update.ExecRestart.
func (s *Server) armRestart(execPath string, extraEnv []string) {
	if s == nil {
		return
	}
	s.restartMu.Lock()
	s.restartArmed = true
	s.restartExecPath = execPath
	s.restartEnv = append([]string(nil), extraEnv...)
	s.restartMu.Unlock()
}

// PendingRestart reports whether a Web UI self-update requested an in-place
// process restart after Serve() exits.
func (s *Server) PendingRestart() (execPath string, extraEnv []string, ok bool) {
	if s == nil {
		return "", nil, false
	}
	s.restartMu.Lock()
	defer s.restartMu.Unlock()
	if !s.restartArmed {
		return "", nil, false
	}
	return s.restartExecPath, append([]string(nil), s.restartEnv...), true
}

// Serve runs the HTTP(S)/WS server and optional Telegram long-polling loop until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	s.serving.Store(true)
	if s.cfg.NotifyBridge != nil {
		go s.cfg.NotifyBridge.StartTelegramPolling(ctx)
	}
	go s.startUpdatePoller(ctx)
	errCh := make(chan error, 1)
	go func() {
		if err := s.httpSrv.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return s.Shutdown(shutCtx)
	case err := <-errCh:
		if execPath, extraEnv, restarting := s.PendingRestart(); restarting {
			<-s.shutdownDone
			if s.cfg.OnBeforeRestart != nil {
				s.cfg.OnBeforeRestart()
			}
			return daemonRestartFn(execPath, os.Args, extraEnv)
		}
		return err
	}
}

// Shutdown closes WebSocket clients, runtime connections, and stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	defer s.shutdownOnce.Do(func() {
		if s.shutdownDone != nil {
			close(s.shutdownDone)
		}
	})
	if s.unsub != nil {
		s.unsub()
	}
	if s.unsubLive != nil {
		s.unsubLive()
	}
	s.closeFleet()
	if s.runtimeHub != nil {
		s.runtimeHub.CloseAll()
	}
	s.wsMu.Lock()
	for c := range s.clients {
		_ = c.Close()
		delete(s.clients, c)
	}
	s.wsMu.Unlock()
	if s.httpSrv != nil {
		return s.httpSrv.Shutdown(ctx)
	}
	return nil
}

// Broadcast pushes a JSON event to all connected WebSocket viewers.
func (s *Server) Broadcast(payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	for conn := range s.clients {
		_ = conn.SetWriteDeadline(time.Now().Add(4 * time.Second))
		if err := conn.WriteMessage(websocket.TextMessage, raw); err != nil {
			_ = conn.Close()
			delete(s.clients, conn)
		}
	}
}

func (s *Server) withEdgeGuards(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.guard.checkIPAllowed(r.RemoteAddr) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "client IP outside allowlist"})
			return
		}
		if handledPreflight := s.guard.applySecurityHeaders(w, r); handledPreflight {
			return
		}
		if isStateChangingMethod(r.Method) {
			if !s.guard.stateOriginAllowed(r) {
				writeJSON(w, http.StatusForbidden, map[string]string{"error": "cross-origin state-changing request rejected"})
				return
			}
			if stateRequestNeedsJSON(r) && !isJSONContentType(r) {
				writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return s.withEdgeGuards(func(w http.ResponseWriter, r *http.Request) {
		ok, locked := s.guard.isAuthenticated(r)
		if locked {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed authentication attempts; IP temporarily locked"})
			return
		}
		if !ok {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		// Sliding session renewal: only when a valid cookie is inside the
		// renewal window. The cookie value (and therefore the CSRF token)
		// changes; the Web UI refreshes its CSRF token on the next 403 retry.
		if s.guard.shouldRenewSessionCookie(r) {
			s.setSessionCookie(w, s.sessionSameSite())
		}
		next(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	mode := "local"
	if s.cfg.HubMode {
		mode = "hub"
	}
	_, bundleCached, bundleMeta := s.bundleInfo()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"mode":             mode,
		"version":          update.NormalizeVersion(s.CurrentVersion()),
		"instanceId":       s.instanceID,
		"updateEnabled":    s.cfg.WebUpdateEnabled,
		"updateMode":       s.cfg.UpdateMode,
		"tls":              s.tlsEnabled,
		"fingerprint":      s.certFingerprint,
		"webBundle":        bundleCached,
		"webBundleVersion": bundleMeta.Version,
		"webBundleSha256":  bundleMeta.SHA256,
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	ok, locked := s.guard.isAuthenticated(r)
	hasUsers := s.cfg.Platform.Store().CountHubUsers(r.Context()) > 0
	mode := "local"
	if s.cfg.HubMode {
		mode = "hub"
	}
	_, bundleReady, bundleMeta := s.bundleInfo()
	csrfTok := ""
	if ok {
		csrfTok = s.guard.mintCSRFToken(r)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":    ok,
		"locked":           locked,
		"tokenRequired":    s.guard.requireAuth || s.guard.token != "",
		"passwordLogin":    hasUsers,
		"csrfToken":        csrfTok,
		"mode":             mode,
		"tls":              s.tlsEnabled,
		"fingerprint":      s.certFingerprint,
		"webBundle":        bundleReady,
		"webBundleVersion": bundleMeta.Version,
		"webBundleSha256":  bundleMeta.SHA256,
	})
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if locked, rem := s.guard.isLockedOut(r.RemoteAddr); locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": fmt.Sprintf("IP locked after repeated failures; retry in %s", rem),
		})
		return
	}
	var body struct {
		Token    string `json:"token"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}

	authed := false
	username := ""
	if strings.TrimSpace(body.Username) != "" && body.Password != "" {
		if u, ok := s.cfg.Platform.Store().VerifyHubUserPassword(r.Context(), body.Username, body.Password); ok {
			authed = true
			username = u.Username
		}
	} else if strings.TrimSpace(body.Token) != "" && s.guard.token != "" && s.guard.verifyToken(body.Token) {
		authed = true
		username = "operator"
	}

	if !authed {
		s.guard.recordAuthResult(r.RemoteAddr, false)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	s.guard.recordAuthResult(r.RemoteAddr, true)

	sameSite := s.sessionSameSite()
	cookieVal := s.setSessionCookie(w, sameSite)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      username,
		"csrfToken":     s.guard.mintCSRFTokenForValue(cookieVal),
	})
}

// sessionSameSite matches the cookie attributes used by login and renewal.
func (s *Server) sessionSameSite() http.SameSite {
	if len(s.guard.allowedHosts) > 0 && s.tlsEnabled {
		return http.SameSiteNoneMode
	}
	return http.SameSiteStrictMode
}

func (s *Server) setSessionCookie(w http.ResponseWriter, sameSite http.SameSite) string {
	val := s.guard.mintSessionCookieValue()
	//nolint:gosec // G124: Secure is true for all TLS/remote listeners; plain HTTP is restricted to 127.0.0.1 loopback only.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.tlsEnabled,
		SameSite: sameSite,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	return val
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	//nolint:gosec // G124: matches login cookie Secure attribute for loopback vs TLS.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.tlsEnabled,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

func (s *Server) resolveBundleDir() (string, bool) {
	s.bundleMu.RLock()
	cachedDir := s.bundleDir
	ver := s.activeVersion
	s.bundleMu.RUnlock()
	if cachedDir != "" {
		return cachedDir, true
	}
	if ver == "" {
		ver = s.cfg.Version
	}
	if dir, ok := HasCachedWebBundle(ver); ok {
		s.bundleMu.Lock()
		if s.bundleDir == "" {
			s.bundleDir = dir
		}
		d := s.bundleDir
		s.bundleMu.Unlock()
		return d, true
	}
	return "", false
}

// bundleInfo reports the resolved web bundle directory and the verified
// version/SHA-256 metadata shown in health/status responses and operator logs.
func (s *Server) bundleInfo() (string, bool, WebBundleMetadata) {
	dir, ok := s.resolveBundleDir()
	if !ok {
		return "", false, WebBundleMetadata{}
	}
	if meta, mok := ReadWebBundleMetadata(dir); mok {
		return dir, true, meta
	}
	return dir, true, WebBundleMetadata{Version: strings.TrimPrefix(strings.TrimSpace(s.CurrentVersion()), "v"), Asset: webBundleAssetName}
}

func randomCSPNonce() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(buf[:]), nil
}

// bundleCSP builds a CSP for the built React SPA: scripts must be external
// same-origin modules, and connect-src is limited to self, loopback, and the
// explicitly configured split-frontend/public origins.
func (s *Server) bundleCSP() string {
	connect := []string{
		"'self'",
		"http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*",
		"https://127.0.0.1:*", "https://localhost:*", "https://[::1]:*",
		"ws://127.0.0.1:*", "ws://localhost:*", "ws://[::1]:*",
		"wss://127.0.0.1:*", "wss://localhost:*", "wss://[::1]:*",
	}
	seen := make(map[string]bool, len(connect))
	for _, c := range connect {
		seen[c] = true
	}
	addOrigin := func(raw string) {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Scheme == "" || u.Host == "" {
			return
		}
		origin := strings.ToLower(u.Scheme + "://" + u.Host)
		wsScheme := "ws"
		if strings.EqualFold(u.Scheme, "https") {
			wsScheme = "wss"
		}
		for _, entry := range []string{origin, wsScheme + "://" + strings.ToLower(u.Host)} {
			if !seen[entry] {
				seen[entry] = true
				connect = append(connect, entry)
			}
		}
	}
	for origin := range s.guard.allowedHosts {
		addOrigin(origin)
	}
	addOrigin(s.cfg.PublicURL)
	return "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src " +
		strings.Join(connect, " ") + "; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

// fallbackCSP is the minimal privilege CSP for the embedded fallback UI. Its
// single inline script receives a per-response nonce; inline event handlers are
// not allowed at all.
func (s *Server) fallbackCSP(nonce string) string {
	return "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self' ws: wss:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}

	if bundleDir, ok := s.resolveBundleDir(); ok {
		w.Header().Set("Content-Security-Policy", s.bundleCSP())
		fsys := os.DirFS(bundleDir)
		fileServer := http.FileServer(http.FS(fsys))
		cleanRel := path.Clean(strings.TrimLeft(r.URL.Path, "/"))
		if cleanRel == "." || cleanRel == "" {
			cleanRel = "index.html"
		}
		if fs.ValidPath(cleanRel) {
			if info, err := fs.Stat(fsys, cleanRel); err == nil && !info.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// SPA fallback to index.html for client-side routes (e.g. /issues/PWN-1)
		if path.Ext(cleanRel) == "" {
			if info, err := fs.Stat(fsys, "index.html"); err == nil && !info.IsDir() {
				r2 := r.Clone(r.Context())
				r2.URL.Path = "/"
				fileServer.ServeHTTP(w, r2)
				return
			}
		}
	}

	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	data, err := embeddedUI.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "embedded UI missing", http.StatusInternalServerError)
		return
	}
	nonce, nerr := randomCSPNonce()
	if nerr != nil {
		http.Error(w, "cannot initialize CSP nonce", http.StatusInternalServerError)
		return
	}
	html := strings.Replace(string(data), "<script>", `<script nonce="`+nonce+`">`, 1)
	w.Header().Set("Content-Security-Policy", s.fallbackCSP(nonce))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(html))
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxRuntimeWSFrameBytes)
	s.wsMu.Lock()
	s.clients[conn] = struct{}{}
	s.wsMu.Unlock()

	go func() {
		defer func() {
			s.wsMu.Lock()
			delete(s.clients, conn)
			s.wsMu.Unlock()
			_ = conn.Close()
		}()
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}()
}

func (s *Server) allCLISnapshots() []CLISnapshot {
	var out []CLISnapshot
	if s.cfg.LiveController != nil {
		snap := s.cfg.LiveController.Snapshot()
		if snap.RuntimeID == "" {
			snap.RuntimeID = "local"
		}
		if snap.RuntimeName == "" {
			snap.RuntimeName = "local-cli"
		}
		s.applyConversationToSnapshot(&snap)
		out = append(out, snap)
	}
	if s.runtimeHub != nil {
		out = append(out, s.runtimeHub.Snapshots()...)
	}
	return out
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	dash, err := s.cfg.Platform.Store().Dashboard(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	var egStats egress.Stats
	if s.cfg.Egress != nil {
		egStats = s.cfg.Egress.Stats()
	}
	var sessions []runtime.SessionInfo
	if s.cfg.Sessions != nil {
		sessions = s.cfg.Sessions.List("")
	}
	runtimes, _ := s.cfg.Platform.Store().ListRuntimes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"dashboard":    dash,
		"egress":       egStats,
		"runningTasks": s.cfg.Scheduler.ActiveTaskIDs(),
		"sessions":     sessions,
		"runtimes":     runtimes,
		"cliSnapshots": s.allCLISnapshots(),
	})
}

// handleBoard returns the full Multica-aligned Kanban workspace + global security asset & finding rollups.
func (s *Server) handleBoard(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	tasks, err := store.ListTasks(r.Context(), platform.TaskFilter{
		Query: r.URL.Query().Get("query"),
		Limit: 200,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	dash, _ := store.Dashboard(r.Context())
	var egStats egress.Stats
	if s.cfg.Egress != nil {
		egStats = s.cfg.Egress.Stats()
	}
	runtimes, _ := store.ListRuntimes(r.Context())
	if s.cfg.LiveController != nil {
		snap := s.cfg.LiveController.Snapshot()
		status := "online"
		if snap.Busy {
			status = "busy"
		}
		localNode := platform.RuntimeNode{
			ID:           firstStr(snap.RuntimeID, "local"),
			Name:         firstStr(snap.RuntimeName, "local-cli"),
			Hostname:     snap.Hostname,
			OSArch:       snap.OSArch,
			Version:      snap.Version,
			Cwd:          snap.Cwd,
			Model:        snap.Model,
			Status:       status,
			ActiveTaskID: snap.ActiveTaskID,
			Role:         fleet.RoleBrain,
			Transport:    fleet.TransportLocal,
			LastSeenAt:   time.Now(),
		}
		found := false
		for i := range runtimes {
			if runtimes[i].ID == localNode.ID {
				runtimes[i] = localNode
				found = true
				break
			}
		}
		if !found {
			runtimes = append([]platform.RuntimeNode{localNode}, runtimes...)
		}
	}
	apvs, _ := store.ListApprovals(r.Context(), "", platform.ApprovalPending, 50)
	writeJSON(w, http.StatusOK, map[string]any{
		"columns":          platform.CanonicalBoardStatuses(),
		"tasks":            tasks,
		"dashboard":        dash,
		"egress":           egStats,
		"runtimes":         runtimes,
		"cliSnapshots":     s.allCLISnapshots(),
		"pendingApprovals": apvs,
		"runningTasks":     s.cfg.Scheduler.ActiveTaskIDs(),
	})
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	switch r.Method {
	case http.MethodGet:
		items, err := store.ListTasks(r.Context(), platform.TaskFilter{
			Status:          r.URL.Query().Get("status"),
			BoardStatus:     r.URL.Query().Get("board_status"),
			ParentID:        r.URL.Query().Get("parent_id"),
			AssigneeRuntime: r.URL.Query().Get("assignee_runtime"),
			Query:           r.URL.Query().Get("query"),
			Limit:           200,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
	case http.MethodPost:
		var in platform.CreateTaskInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		task, err := store.CreateTask(r.Context(), in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		_, _ = s.cfg.Platform.PostTaskComment(r.Context(), platform.TaskComment{
			TaskID:     task.ID,
			AuthorType: "operator",
			AuthorName: "web",
			Kind:       "milestone",
			Milestone:  "created",
			Body:       fmt.Sprintf("Created **%s** — %s", task.IssueKey, task.Goal),
		})
		s.Broadcast(map[string]any{"kind": "task_created", "task": task, "timestamp": time.Now()})
		if task.AutoRun && task.AssigneeRuntime != "" {
			_ = s.dispatchTaskToRuntime(r.Context(), task, "")
		}
		writeJSON(w, http.StatusCreated, task)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

// isLocalLiveRuntime reports whether runtimeID refers to this server's embedded
// LiveController (empty, "local", "local-cli", or matching the local snapshot's
// RuntimeID / RuntimeName, e.g. "rt_yangdemacbook-pro-local").
func (s *Server) isLocalLiveRuntime(runtimeID string) bool {
	if s == nil || s.cfg.LiveController == nil {
		return false
	}
	rtID := strings.TrimSpace(runtimeID)
	if rtID == "" || rtID == "local" || rtID == "local-cli" {
		return true
	}
	snap := s.cfg.LiveController.Snapshot()
	if snap.RuntimeID != "" && strings.EqualFold(rtID, strings.TrimSpace(snap.RuntimeID)) {
		return true
	}
	if snap.RuntimeName != "" && strings.EqualFold(rtID, strings.TrimSpace(snap.RuntimeName)) {
		return true
	}
	return false
}

func (s *Server) dispatchTaskToRuntime(ctx context.Context, task platform.Task, customPrompt string) error {
	rtID := strings.TrimSpace(task.AssigneeRuntime)
	if s.isLocalLiveRuntime(rtID) {
		p := customPrompt
		if strings.TrimSpace(p) == "" {
			p = fmt.Sprintf("Start working on %s (%s): %s", task.IssueKey, task.Name, task.Goal)
			if len(task.Scope) > 0 {
				p += "\nScope: " + strings.Join(task.Scope, ", ")
			}
		}
		_, err := s.cfg.LiveController.SubmitPrompt(ctx, task.ID, p)
		return err
	}
	if s.runtimeHub != nil {
		tCopy := task
		return s.runtimeHub.DispatchCommand(ctx, rtID, RuntimeCommand{
			Action:  "run_task",
			TaskRef: task.ID,
			Prompt:  customPrompt,
			Task:    &tCopy,
		})
	}
	return fmt.Errorf("no connected CLI runtime available")
}

func (s *Server) handleTaskSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "missing task id or issue key"})
		return
	}
	taskRef := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	store := s.cfg.Platform.Store()

	task, err := store.GetTask(r.Context(), taskRef)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	taskID := task.ID

	switch action {
	case "", "board":
		switch r.Method {
		case http.MethodGet:
			board, _ := store.BuildSituationBoard(r.Context(), taskID)
			cmts, _ := store.ListTaskComments(r.Context(), taskID, 300)
			subs, _ := store.ListSubTasks(r.Context(), taskID)
			hyps, _ := store.ListHypothesisViews(r.Context(), taskID, "all", 250)
			goalGate, _ := store.EvaluateGoalGate(r.Context(), taskID)
			apvs, _ := store.ListApprovals(r.Context(), taskID, "all", 100)
			fnds, _ := store.ListFindings(r.Context(), platform.FindingFilter{TaskID: taskID, Limit: 200})
			// Attach read-time verification truth so consumers can distinguish a
			// formal verified finding from an appendix-only candidate without
			// trusting the workflow status column.
			verifiedFnds, verr := store.VerifyFindings(r.Context(), fnds)
			if verr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": verr.Error()})
				return
			}
			evds, _ := store.ListEvidence(r.Context(), taskID, "", 300)
			arts, _ := store.ListArtifacts(r.Context(), taskID, 150)
			reps, _ := store.ListReports(r.Context(), taskID, 50)
			asts, _ := store.ListAssets(r.Context(), taskID, "", 400)
			cov, _ := store.TaskCoverage(r.Context(), taskID)
			trf, _ := store.ListTraffic(r.Context(), platform.TrafficFilter{TaskID: taskID, Limit: 150})
			acts, _ := store.ListActivity(r.Context(), taskID, 0, 150)
			rawIdents, _ := store.ListIdentities(r.Context(), taskID)
			safeIdents := make([]platform.Identity, 0, len(rawIdents))
			for _, id := range rawIdents {
				id.Headers = platform.RedactHeadersMap(id.Headers)
				if id.CookiesRaw != "" {
					id.CookiesRaw = platform.RedactHeaderValue("Cookie", id.CookiesRaw)
				}
				safeIdents = append(safeIdents, id)
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"task":                       task,
				"running":                    s.cfg.Scheduler.IsRunning(taskID),
				"situation":                  board,
				"comments":                   cmts,
				"subTasks":                   subs,
				"hypotheses":                 hyps,
				"goalGate":                   goalGate,
				"approvals":                  apvs,
				"findings":                   verifiedFnds,
				"findingVerificationSummary": platform.SummarizeFindingVerifications(verifiedFnds),
				"evidence":                   evds,
				"artifacts":                  arts,
				"reports":                    reps,
				"assets":                     asts,
				"coverage":                   cov,
				"traffic":                    trf,
				"activities":                 acts,
				"identities":                 safeIdents,
			})
		case http.MethodPatch, http.MethodPut:
			var upd platform.UpdateTaskInput
			if err := json.NewDecoder(r.Body).Decode(&upd); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			updated, uerr := store.UpdateTask(r.Context(), taskID, upd)
			if uerr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": uerr.Error()})
				return
			}
			s.Broadcast(map[string]any{"kind": "task_updated", "task": updated, "timestamp": time.Now()})
			writeJSON(w, http.StatusOK, updated)
		case http.MethodDelete:
			if s.cfg.Scheduler != nil {
				s.cfg.Scheduler.StopTask(taskID)
			}
			if s.cfg.Sessions != nil {
				for _, ses := range s.cfg.Sessions.List(taskID) {
					_ = s.cfg.Sessions.Close(taskID, ses.ID)
				}
			}
			if derr := store.DeleteTask(r.Context(), taskID); derr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
				return
			}
			s.Broadcast(map[string]any{"kind": "task_deleted", "taskId": taskID, "issueKey": task.IssueKey, "timestamp": time.Now()})
			writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "taskId": taskID})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}

	case "comments":
		switch r.Method {
		case http.MethodGet:
			items, cerr := store.ListTaskComments(r.Context(), taskID, 300)
			if cerr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": cerr.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"items": items})
		case http.MethodPost:
			var body struct {
				AuthorName string `json:"authorName"`
				Kind       string `json:"kind"`
				Milestone  string `json:"milestone"`
				Body       string `json:"body"`
				Steer      bool   `json:"steer"`
				RuntimeID  string `json:"runtimeId"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			kind := strings.TrimSpace(body.Kind)
			if kind == "" {
				if body.Steer {
					kind = "steer"
				} else {
					kind = "comment"
				}
			}
			cmt, cerr := s.cfg.Platform.PostTaskComment(r.Context(), platform.TaskComment{
				TaskID:     taskID,
				AuthorType: "operator",
				AuthorName: firstStr(body.AuthorName, "operator"),
				Kind:       kind,
				Milestone:  strings.TrimSpace(body.Milestone),
				Body:       body.Body,
			})
			if cerr != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": cerr.Error()})
				return
			}
			if body.Steer && strings.TrimSpace(body.Body) != "" {
				_, _ = s.cfg.Scheduler.Steer(r.Context(), taskID, "web", cmt.AuthorName, body.Body)
				_ = s.sendPromptToCLI(r.Context(), firstStr(body.RuntimeID, task.AssigneeRuntime), taskID, body.Body)
			}
			writeJSON(w, http.StatusCreated, cmt)
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		}

	case "run-cli":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			RuntimeID string `json:"runtimeId"`
			Prompt    string `json:"prompt"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		inProg := platform.BoardInProgress
		var updIn platform.UpdateTaskInput
		updIn.BoardStatus = &inProg
		if strings.TrimSpace(body.RuntimeID) != "" {
			rt := strings.TrimSpace(body.RuntimeID)
			updIn.AssigneeRuntime = &rt
		}
		updated, uerr := store.UpdateTask(r.Context(), taskID, updIn)
		if uerr == nil {
			task = updated
		}
		if derr := s.dispatchTaskToRuntime(r.Context(), task, body.Prompt); derr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": derr.Error()})
			return
		}
		s.Broadcast(map[string]any{"kind": "task_updated", "task": task, "timestamp": time.Now()})
		writeJSON(w, http.StatusOK, map[string]any{"task": task, "dispatched": true})

	case "report":
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		template := strings.TrimSpace(r.URL.Query().Get("template"))
		if r.Method == http.MethodPost {
			var body struct {
				Format   string `json:"format"`
				Template string `json:"template"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.Format != "" {
				format = strings.ToLower(strings.TrimSpace(body.Format))
			}
			if body.Template != "" {
				template = strings.TrimSpace(body.Template)
			}
		}
		template, terr := platform.NormalizeReportTemplate(template)
		if terr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": terr.Error()})
			return
		}
		if format == "bundle" || format == "zip" {
			name, data, berr := s.cfg.Platform.ExportBundle(r.Context(), taskID)
			if berr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": berr.Error()})
				return
			}
			if name == "" {
				name = task.IssueKey + "-evidence-bundle.zip"
			}
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
			_, _ = w.Write(data)
			return
		}
		if format == "sarif" {
			data, serr := s.cfg.Platform.ExportSARIF(r.Context(), taskID)
			if serr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": serr.Error()})
				return
			}
			name := firstStr(task.IssueKey, task.ID) + ".sarif.json"
			w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
			return
		}
		if format == "" {
			format = "markdown"
		}
		rep, rerr := s.cfg.Platform.GenerateReportWithOptions(r.Context(), taskID, format, platform.ReportOptions{Template: template})
		if rerr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": rerr.Error()})
			return
		}
		// Report.FindingCount is verified-only. Additive candidate/total counts
		// keep the JSON response coherent without changing the stored Report
		// schema or existing top-level fields.
		if counts, cerr := store.FindingCounts(r.Context(), taskID); cerr == nil {
			writeJSON(w, http.StatusOK, struct {
				platform.Report
				VerifiedFindingCount  int `json:"verifiedFindingCount"`
				CandidateFindingCount int `json:"candidateFindingCount"`
				TotalFindingCount     int `json:"totalFindingCount"`
			}{rep, counts.Verified, counts.Candidates, counts.Total})
			return
		}
		writeJSON(w, http.StatusOK, rep)

	case "start":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if err := s.cfg.Scheduler.StartTask(context.Background(), taskID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"taskId": taskID, "issueKey": task.IssueKey, "status": "running"})

	case "stop":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		stopped := s.cfg.Scheduler.StopTask(taskID)
		writeJSON(w, http.StatusOK, map[string]any{"taskId": taskID, "issueKey": task.IssueKey, "stopped": stopped})

	case "steer":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			Source      string `json:"source"`
			Author      string `json:"author"`
			Instruction string `json:"instruction"`
			RuntimeID   string `json:"runtimeId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		msg, err := s.cfg.Scheduler.Steer(r.Context(), taskID, firstStr(body.Source, "web"), firstStr(body.Author, "operator"), body.Instruction)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		_, _ = s.cfg.Platform.PostTaskComment(r.Context(), platform.TaskComment{
			TaskID:     taskID,
			AuthorType: "operator",
			AuthorName: firstStr(body.Author, "operator"),
			Kind:       "steer",
			Body:       body.Instruction,
		})
		_ = s.sendPromptToCLI(r.Context(), firstStr(body.RuntimeID, task.AssigneeRuntime), taskID, body.Instruction)
		writeJSON(w, http.StatusOK, msg)

	case "identities":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var in platform.Identity
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		in.TaskID = taskID
		in.Valid = true
		if in.Source == "" {
			in.Source = "web"
		}
		ident, err := store.UpsertIdentity(r.Context(), in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		ident.Headers = platform.RedactHeadersMap(ident.Headers)
		ident.CookiesRaw = ""
		writeJSON(w, http.StatusCreated, ident)

	case "topology":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
			return
		}
		snap, terr := store.BuildTopologySnapshot(r.Context(), taskID)
		if terr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": terr.Error()})
			return
		}
		writeJSON(w, http.StatusOK, snap)

	case "exploration":
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
			return
		}
		s.writeExplorationProjection(w, r, taskID)

	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown task endpoint"})
	}
}

func (s *Server) handleAssets(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	taskRef := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskRef != "" {
		if tk, err := store.GetTask(r.Context(), taskRef); err == nil {
			taskRef = tk.ID
		}
	}
	items, err := store.ListAssets(r.Context(), taskRef, r.URL.Query().Get("query"), 500)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	assetType := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("type")))
	if assetType != "" && assetType != "all" {
		filtered := items[:0]
		for _, a := range items {
			if strings.EqualFold(a.Type, assetType) {
				filtered = append(filtered, a)
			}
		}
		items = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	taskRef := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskRef != "" {
		if tk, err := store.GetTask(r.Context(), taskRef); err == nil {
			taskRef = tk.ID
		}
	}
	items, err := store.ListFindings(r.Context(), platform.FindingFilter{
		TaskID:    taskRef,
		RuntimeID: r.URL.Query().Get("runtime_id"),
		Severity:  r.URL.Query().Get("severity"),
		Status:    r.URL.Query().Get("status"),
		Query:     r.URL.Query().Get("query"),
		Limit:     300,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	views, verr := store.VerifyFindings(r.Context(), items)
	if verr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": verr.Error()})
		return
	}
	evds, _ := store.ListEvidence(r.Context(), taskRef, "", 500)
	arts, _ := store.ListArtifacts(r.Context(), taskRef, 200)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":                      views,
		"evidence":                   evds,
		"artifacts":                  arts,
		"findingVerificationSummary": platform.SummarizeFindingVerifications(views),
	})
}

func (s *Server) handleEvidence(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	taskRef := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskRef != "" {
		if tk, err := store.GetTask(r.Context(), taskRef); err == nil {
			taskRef = tk.ID
		}
	}
	items, err := store.ListEvidence(r.Context(), taskRef, r.URL.Query().Get("finding_id"), 500)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	arts, _ := store.ListArtifacts(r.Context(), taskRef, 200)
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "artifacts": arts})
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	taskRef := firstStr(r.URL.Query().Get("task_id"), r.URL.Query().Get("task"))
	snap, err := s.cfg.Platform.Store().BuildTopologySnapshot(r.Context(), taskRef)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

// handleExploration serves the read-only exploration projection for the task
// named by ?task_id=<tsk_*|PWN-N> (or the latest active task when omitted),
// mirroring GET /api/v1/tasks/<ref>/exploration.
func (s *Server) handleExploration(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	s.writeExplorationProjection(w, r, r.URL.Query().Get("task_id"))
}

// writeExplorationProjection builds and writes the projection, mapping an
// unknown task reference to 404 and other failures to 500 like handleTopology.
func (s *Server) writeExplorationProjection(w http.ResponseWriter, r *http.Request, taskRef string) {
	proj, err := s.cfg.Platform.Store().BuildExplorationProjection(r.Context(), taskRef)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, proj)
}

func (s *Server) handleEvidenceSubroutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/evidence/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) == 2 && parts[1] == "media" {
		s.handleEvidenceMedia(w, r, parts[0])
		return
	}
	if len(parts) != 1 || rest == "" || strings.ContainsAny(rest, `/\`) || rest == "." || rest == ".." || filepath.Base(rest) != rest {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid evidence id"})
		return
	}
	doc, err := s.cfg.Platform.Store().ReadEvidenceDocument(r.Context(), rest)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleEvidenceMedia(w http.ResponseWriter, r *http.Request, rawID string) {
	evID := strings.TrimSpace(rawID)
	if err := platform.ValidateEvidenceID(evID); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid evidence id"})
		return
	}
	store := s.cfg.Platform.Store()
	ev, err := store.GetEvidence(r.Context(), evID)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	blobRef := strings.TrimSpace(ev.BlobRef)
	if blobRef == "" {
		blobRef = strings.TrimSpace(ev.SHA256)
	}
	if blobRef == "" && strings.TrimSpace(ev.ArtifactID) != "" {
		if art, aerr := store.GetArtifact(r.Context(), ev.ArtifactID); aerr == nil {
			blobRef = strings.TrimSpace(art.SHA256)
		}
	}
	if blobRef == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "evidence has no binary blob"})
		return
	}
	data, err := store.GetBlob(r.Context(), blobRef)
	if err != nil {
		if errors.Is(err, platform.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "evidence blob not found"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	const maxEvidenceMediaBytes = 20 << 20
	if len(data) > maxEvidenceMediaBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "evidence media exceeds 20 MiB limit"})
		return
	}
	ct := http.DetectContentType(data)
	switch ct {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
	default:
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "evidence payload is not a supported raster image"})
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; sandbox")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	http.ServeContent(w, r, evID, ev.CreatedAt, bytes.NewReader(data))
}

func (s *Server) handleSessionSubroutes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/"), "/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "cast" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "expected /api/v1/sessions/{id}/cast"})
		return
	}
	sesID := strings.TrimSpace(parts[0])
	if sesID == "" || sesID == "." || sesID == ".." || strings.Contains(sesID, "..") || strings.ContainsAny(sesID, `/\`) || filepath.Base(sesID) != sesID {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid session id"})
		return
	}

	store := s.cfg.Platform.Store()
	castPath, cerr := store.SessionCastFilePath(r.Context(), sesID)
	var candidates []string
	if cerr == nil && castPath != "" {
		candidates = append(candidates, castPath)
	}
	if globalDir := store.GlobalSessionsDir(); globalDir != "" {
		candidates = append(candidates, filepath.Join(globalDir, sesID+".cast"))
	}
	if engDirs, derr := store.ListEngagementDirs(); derr == nil {
		for _, d := range engDirs {
			candidates = append(candidates, filepath.Join(d, "sessions", sesID+".cast"))
		}
	}

	wsRoot := store.WorkspaceRoot()
	for _, cand := range candidates {
		clean := filepath.Clean(cand)
		if !strings.HasSuffix(filepath.Base(clean), ".cast") {
			continue
		}
		if wsRoot != "" {
			if rel, rerr := filepath.Rel(wsRoot, clean); rerr != nil || rel == "." || strings.HasPrefix(rel, "..") {
				continue
			}
		}
		data, err := os.ReadFile(clean)
		if err != nil {
			continue
		}
		info, serr := os.Stat(clean)
		modTime := time.Now()
		if serr == nil && !info.IsDir() {
			modTime = info.ModTime()
		}
		w.Header().Set("Content-Type", "application/x-asciicast; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.ServeContent(w, r, filepath.Base(clean), modTime, bytes.NewReader(data))
		return
	}

	writeJSON(w, http.StatusNotFound, map[string]string{"error": "asciicast recording not found"})
}

func (s *Server) handleArtifactSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/artifacts/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "missing artifact id"})
		return
	}
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	maxBytes, _ := strconv.Atoi(r.URL.Query().Get("max_bytes"))
	if maxBytes <= 0 {
		maxBytes = 16384
	}
	slice, art, err := s.cfg.Platform.Store().ReadArtifactSlice(r.Context(), parts[0], offset, maxBytes)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"artifact": art, "content": slice, "offset": offset})
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	items, err := s.cfg.Platform.Store().ListApprovals(r.Context(),
		r.URL.Query().Get("task_id"),
		r.URL.Query().Get("status"),
		100,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/approvals/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 || parts[1] != "decide" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "expected /api/v1/approvals/{id}/decide"})
		return
	}
	var body struct {
		Decision      string `json:"decision"`
		Feedback      string `json:"feedback"`
		By            string `json:"by"`
		ModifiedInput string `json:"modifiedInput"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.By == "" {
		body.By = "web-operator"
	}
	var normalizedModified string
	if strings.TrimSpace(body.ModifiedInput) != "" {
		if body.Decision != platform.ApprovalApproved {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "modifiedInput is only valid when decision is approved"})
			return
		}
		_, norm, jerr := ParseStrictJSONObject(body.ModifiedInput)
		if jerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": jerr.Error()})
			return
		}
		normalizedModified = norm
		pendingApv, gerr := s.cfg.Platform.Store().GetApproval(r.Context(), parts[0])
		if gerr != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": gerr.Error()})
			return
		}
		pre := s.cfg.InputPrechecker
		if pre == nil {
			pre, _ = s.cfg.LiveController.(ToolInputPrechecker)
		}
		if pre == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "modifiedInput security prechecker is unavailable on this server"})
			return
		}
		preCtx := tools.WithProxyRunScope(r.Context(), tools.ProxyRunScope{
			TaskID:    pendingApv.TaskID,
			Delegated: true,
		})
		if verr := pre.ValidateModifiedToolInput(preCtx, pendingApv.ToolName, json.RawMessage(normalizedModified)); verr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": verr.Error()})
			return
		}
		if uerr := s.cfg.Platform.Store().UpdatePendingApprovalInput(r.Context(), parts[0], normalizedModified); uerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": uerr.Error()})
			return
		}
		if strings.TrimSpace(body.Feedback) == "" {
			body.Feedback = "operator modified tool parameters via Edit & Allow"
		}
	}
	app, hyp, err := s.cfg.Scheduler.ResolveApproval(r.Context(), parts[0], body.Decision, body.By, body.Feedback)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if app.TaskID != "" && body.Decision == platform.ApprovalApproved {
		inProg := platform.BoardInProgress
		_, _ = s.cfg.Platform.Store().UpdateTask(r.Context(), app.TaskID, platform.UpdateTaskInput{BoardStatus: &inProg})
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": app, "hypothesis": hyp})
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	taskRef := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if taskRef != "" {
		if tk, err := s.cfg.Platform.Store().GetTask(r.Context(), taskRef); err == nil {
			taskRef = tk.ID
		}
	}
	items, err := s.cfg.Platform.Store().ListTraffic(r.Context(), platform.TrafficFilter{
		TaskID:    taskRef,
		RuntimeID: r.URL.Query().Get("runtime_id"),
		Host:      r.URL.Query().Get("host"),
		Query:     r.URL.Query().Get("query"),
		Limit:     150,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) handleRuntimes(w http.ResponseWriter, r *http.Request) {
	items, err := s.cfg.Platform.Store().ListRuntimes(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	tokens, _ := s.cfg.Platform.Store().ListHubRuntimeTokens(r.Context())
	publicURL := strings.TrimSpace(s.cfg.PublicURL)
	if publicURL == "" {
		scheme := "http"
		if s.tlsEnabled {
			scheme = "https"
		}
		if r.Host != "" {
			publicURL = scheme + "://" + r.Host
		} else {
			publicURL = s.URL()
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":        items,
		"tokens":       tokens,
		"snapshots":    s.allCLISnapshots(),
		"hubPublicUrl": publicURL,
		"fingerprint":  s.certFingerprint,
	})
}

func (s *Server) handleRuntimeTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tokens, err := s.cfg.Platform.Store().ListHubRuntimeTokens(r.Context())
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": tokens})
	case http.MethodPost:
		var body struct {
			Name      string `json:"name"`
			RuntimeID string `json:"runtimeId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		runtimeID := strings.TrimSpace(body.RuntimeID)
		if runtimeID == "" {
			runtimeID = platform.NewID("rt")
		}
		meta, plain, err := s.cfg.Platform.Store().CreateHubRuntimeToken(r.Context(), body.Name, runtimeID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		publicURL := strings.TrimSpace(s.cfg.PublicURL)
		if publicURL == "" {
			scheme := "http"
			if s.tlsEnabled {
				scheme = "https"
			}
			if r.Host != "" {
				publicURL = scheme + "://" + r.Host
			} else {
				publicURL = s.URL()
			}
		}
		cmd := fmt.Sprintf("/remote connect %s %s", publicURL, plain)
		cmd += " --runtime-id " + meta.RuntimeID
		if s.certFingerprint != "" {
			cmd += " --pin " + s.certFingerprint
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"token":          plain,
			"runtimeId":      meta.RuntimeID,
			"meta":           meta,
			"hubUrl":         publicURL,
			"fingerprint":    s.certFingerprint,
			"connectCommand": cmd,
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRuntimeTokenDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete && r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "DELETE required"})
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/v1/runtimes/tokens/"), "/")
	if err := s.cfg.Platform.Store().RevokeHubRuntimeToken(r.Context(), id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	if s.runtimeHub != nil {
		s.runtimeHub.DisconnectToken(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": id})
}

func (s *Server) handleCLIState(w http.ResponseWriter, r *http.Request) {
	rtID := strings.TrimSpace(r.URL.Query().Get("runtime_id"))
	snaps := s.allCLISnapshots()
	if rtID != "" {
		for _, sn := range snaps {
			if sn.RuntimeID == rtID {
				writeJSON(w, http.StatusOK, sn)
				return
			}
		}
	}
	if len(snaps) > 0 {
		writeJSON(w, http.StatusOK, snaps[0])
		return
	}
	writeJSON(w, http.StatusOK, CLISnapshot{RuntimeID: "none", RuntimeName: "No CLI connected"})
}

func (s *Server) sendPromptToCLI(ctx context.Context, runtimeID, taskRef, promptText string) error {
	return s.sendPromptToCLIWithConversation(ctx, runtimeID, taskRef, promptText, "")
}

// sendPromptToCLIWithConversation optionally switches the embedded (or pinned
// local) conversation before submitting the prompt. Remote runtimes receive the
// conversation ID on the command frame so their own controller can switch.
func (s *Server) sendPromptToCLIWithConversation(ctx context.Context, runtimeID, taskRef, promptText, conversationID string) error {
	runtimeID = strings.TrimSpace(runtimeID)
	conversationID = strings.TrimSpace(conversationID)
	if s.isLocalLiveRuntime(runtimeID) {
		if conversationID != "" {
			if err := s.switchLocalConversation(ctx, conversationID, true); err != nil {
				return err
			}
		}
		_, err := s.cfg.LiveController.SubmitPrompt(ctx, taskRef, promptText)
		return err
	}
	if s.runtimeHub != nil && s.cfg.LiveController != nil {
		// Stateless zero-key `pwnterm drone` nodes carry no LLM credentials (`Model == ""`).
		// When selected in the Web UI, route natural-language prompts through the
		// Coordinator Brain pinned to `@node` so the Coordinator's LLM executes tools on that Drone.
		if cr, rerr := s.runtimeHub.resolveConnected(runtimeID); rerr == nil && cr != nil {
			cr.mu.RLock()
			node := cr.node
			cr.mu.RUnlock()
			if strings.TrimSpace(node.Model) == "" {
				if conversationID != "" {
					if err := s.switchLocalConversation(ctx, conversationID, true); err != nil {
						return err
					}
				}
				pinnedPrompt := fmt.Sprintf("[Target Fleet Node: @%s (id=%s)] %s", firstStr(node.Name, node.ID), node.ID, promptText)
				_, err := s.cfg.LiveController.SubmitPrompt(ctx, taskRef, pinnedPrompt)
				return err
			}
		}
	}
	if s.runtimeHub != nil {
		return s.runtimeHub.DispatchCommand(ctx, runtimeID, RuntimeCommand{
			Action:         "prompt",
			TaskRef:        taskRef,
			Prompt:         promptText,
			ConversationID: conversationID,
		})
	}
	return errors.New("no connected CLI runtime")
}

func (s *Server) handleCLIPrompt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var body struct {
		RuntimeID      string `json:"runtimeId"`
		TaskID         string `json:"taskId"`
		Prompt         string `json:"prompt"`
		ConversationID string `json:"conversationId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(body.Prompt) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "prompt is required"})
		return
	}
	if err := s.sendPromptToCLIWithConversation(r.Context(), body.RuntimeID, body.TaskID, body.Prompt, body.ConversationID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": true})
}

func (s *Server) handleCLIInterrupt(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var body struct {
		RuntimeID string `json:"runtimeId"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	rtID := strings.TrimSpace(body.RuntimeID)
	if s.isLocalLiveRuntime(rtID) {
		s.cfg.LiveController.Interrupt()
		writeJSON(w, http.StatusOK, map[string]any{"interrupted": true})
		return
	}
	if s.runtimeHub != nil {
		if err := s.runtimeHub.DispatchCommand(r.Context(), rtID, RuntimeCommand{Action: "interrupt"}); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"interrupted": true})
		return
	}
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no connected CLI runtime"})
}

func (s *Server) handleCLIApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var body struct {
		RuntimeID     string `json:"runtimeId"`
		PromptID      string `json:"promptId"`
		Choice        string `json:"choice"` // y | a | n
		ModifiedInput string `json:"modifiedInput,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rtID := strings.TrimSpace(body.RuntimeID)
	promptID := strings.TrimSpace(body.PromptID)
	if promptID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "promptId is required"})
		return
	}
	choice := strings.ToLower(strings.TrimSpace(body.Choice))
	switch choice {
	case "y", "yes", "approve", "approved":
		choice = "y"
	case "a", "always":
		choice = "a"
	case "n", "no", "deny", "denied":
		choice = "n"
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "choice must be y, a or n"})
		return
	}
	var normalizedModified string
	if strings.TrimSpace(body.ModifiedInput) != "" {
		if choice == "n" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "modifiedInput cannot be combined with deny"})
			return
		}
		// Never grant session-wide blanket allow when executing modified parameters.
		choice = "y"
		_, norm, jerr := ParseStrictJSONObject(body.ModifiedInput)
		if jerr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": jerr.Error()})
			return
		}
		normalizedModified = norm
	}
	if s.isLocalLiveRuntime(rtID) || ((rtID == "" || rtID == "local" || rtID == "local-cli") && s.cfg.LiveController == nil) {
		if s.cfg.LiveController == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no local CLI runtime"})
			return
		}
		// The prompt must be currently pending on this runtime. An unknown,
		// stale or empty promptId must never resolve a different approval.
		snap := s.cfg.LiveController.Snapshot()
		if snap.PendingPrompt == nil || snap.PendingPrompt.ID != promptID {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "approval prompt is not pending for the local runtime"})
			return
		}
		if normalizedModified != "" {
			mod, ok := s.cfg.LiveController.(ApprovalInputModifier)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "local runtime does not support modified approval input"})
				return
			}
			if err := mod.ResolveApprovalPromptWithInput(promptID, choice, normalizedModified); err != nil {
				if errors.Is(err, ErrApprovalPromptNotPending) {
					writeJSON(w, http.StatusConflict, map[string]string{"error": "approval prompt could not be resolved"})
					return
				}
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"resolved": true, "promptId": promptID, "choice": choice, "modified": true})
			return
		}
		if !s.cfg.LiveController.ResolveApprovalPrompt(promptID, choice) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "approval prompt could not be resolved"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"resolved": true, "promptId": promptID, "choice": choice, "modified": normalizedModified != ""})
		return
	}
	if s.runtimeHub == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no connected CLI runtime"})
		return
	}
	// Only an explicit remote runtime ID is accepted; verify the prompt belongs
	// to that runtime before forwarding.
	snap, ok := s.runtimeHub.SnapshotFor(rtID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("runtime %q is not connected", rtID)})
		return
	}
	if snap.PendingPrompt == nil || snap.PendingPrompt.ID != promptID {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "approval prompt is not pending for that runtime"})
		return
	}
	if err := s.runtimeHub.DispatchCommand(r.Context(), rtID, RuntimeCommand{
		Action:        "approve",
		PromptID:      promptID,
		Choice:        choice,
		ModifiedInput: normalizedModified,
	}); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"resolved": true, "promptId": promptID, "choice": choice, "modified": normalizedModified != ""})
}

func (s *Server) handleInboundWebhookCommand(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if s.cfg.NotifyBridge == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "notify bridge not configured"})
		return
	}
	var body struct {
		Source string `json:"source"`
		Author string `json:"author"`
		Text   string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.Source == "" {
		body.Source = "webhook"
	}
	reply := s.cfg.NotifyBridge.HandleOperatorCommand(r.Context(), body.Source, body.Author, body.Text)
	writeJSON(w, http.StatusOK, map[string]string{"reply": reply})
}

func firstStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
