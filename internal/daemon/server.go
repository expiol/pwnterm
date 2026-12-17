// Package daemon exposes the optional HTTP/HTTPS + WebSocket remote control plane
// and embedded zero-dependency Web viewer (`go:embed ui/index.html`).
//
// Security posture for remote / public-network / split-frontend deployments:
//   - Non-loopback bindings require BOTH authentication (--token) AND TLS 1.3
//     (--tls-cert/--tls-key or --tls-auto, plus optional --tls-client-ca mTLS),
//     unless --insecure-allow-http is explicitly set behind a trusted tunnel.
//   - Session exchange via POST /api/v1/auth/login sets an HMAC-signed HttpOnly
//     session cookie with per-IP brute-force lockout (no URL ?token= query leaks).
//   - WebSocket upgrades enforce strict same-origin / --cors-origin checks (anti-CSWSH)
//     and optional --allow-cidr IP allowlisting.
package daemon

import (
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/notify"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/runtime"
)

//go:embed ui/index.html
var embeddedUI embed.FS

// Config configures the optional Web & remote control server.
type Config struct {
	ListenAddr        string   // Defaults to "127.0.0.1:8787"
	AuthToken         string   // Bearer / login secret (mandatory when non-loopback)
	AllowedCIDRs      []string // Optional source IP/CIDR allowlist
	AllowedOrigins    []string // Optional CORS/WS origin allowlist for split public Web frontend
	TLSCertFile       string
	TLSKeyFile        string
	TLSAuto           bool   // Auto-generate persistent ECDSA P-256 TLS 1.3 certificate
	TLSAutoDir        string // Directory for auto-generated TLS cert/key
	TLSClientCAFile   string // Optional mTLS client CA PEM
	InsecureAllowHTTP bool   // Explicit override for reverse-proxy / WireGuard / Tailscale tunnels

	Platform     *platform.Service
	Scheduler    *orchestrator.Scheduler
	Egress       *egress.Gateway
	Sessions     *runtime.SessionManager
	NotifyBridge *notify.Bridge
}

// Server owns the HTTP(S)/WebSocket control API and optional embedded Web viewer.
type Server struct {
	cfg             Config
	guard           *accessGuard
	tlsEnabled      bool
	certFingerprint string
	httpSrv         *http.Server
	listener        net.Listener
	upgrader        websocket.Upgrader

	wsMu    sync.Mutex
	clients map[*websocket.Conn]struct{}
	unsub   func()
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

	host, _, splitErr := net.SplitHostPort(cfg.ListenAddr)
	if splitErr == nil && !isLoopbackHost(host) {
		if strings.TrimSpace(cfg.AuthToken) == "" {
			return nil, fmt.Errorf("binding to non-loopback %q requires an access token (--token or PWNTERM_DAEMON_TOKEN)", cfg.ListenAddr)
		}
		if !tlsEnabled && !cfg.InsecureAllowHTTP {
			return nil, fmt.Errorf("binding to non-loopback %q requires TLS 1.3 (--tls-auto or --tls-cert/--tls-key); pass --insecure-allow-http only behind an encrypted tunnel", cfg.ListenAddr)
		}
	}

	guard, err := newAccessGuard(cfg.AuthToken, tlsEnabled, cfg.AllowedCIDRs, cfg.AllowedOrigins)
	if err != nil {
		return nil, err
	}

	rawLn, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen daemon %s: %w", cfg.ListenAddr, err)
	}
	ln := rawLn
	if tlsEnabled {
		ln = tls.NewListener(rawLn, tlsCfg)
	}

	s := &Server{
		cfg:             cfg,
		guard:           guard,
		tlsEnabled:      tlsEnabled,
		certFingerprint: fingerprint,
		listener:        ln,
		clients:         make(map[*websocket.Conn]struct{}),
	}
	s.upgrader = websocket.Upgrader{
		CheckOrigin: s.guard.originAllowed,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.withEdgeGuards(s.handleUI))
	mux.HandleFunc("/api/v1/auth/status", s.withEdgeGuards(s.handleAuthStatus))
	mux.HandleFunc("/api/v1/auth/login", s.withEdgeGuards(s.handleAuthLogin))
	mux.HandleFunc("/api/v1/auth/logout", s.withEdgeGuards(s.handleAuthLogout))
	mux.HandleFunc("/api/v1/ws", s.withAuth(s.handleWS))
	mux.HandleFunc("/api/v1/overview", s.withAuth(s.handleOverview))
	mux.HandleFunc("/api/v1/tasks", s.withAuth(s.handleTasks))
	mux.HandleFunc("/api/v1/tasks/", s.withAuth(s.handleTaskSubroutes))
	mux.HandleFunc("/api/v1/approvals", s.withAuth(s.handleApprovals))
	mux.HandleFunc("/api/v1/approvals/", s.withAuth(s.handleApprovalDecide))
	mux.HandleFunc("/api/v1/traffic", s.withAuth(s.handleTraffic))
	mux.HandleFunc("/api/v1/webhook/command", s.withAuth(s.handleInboundWebhookCommand))

	s.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	s.unsub = cfg.Scheduler.Subscribe(func(ev orchestrator.Event) {
		s.Broadcast(ev)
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

// Serve runs the HTTP(S)/WS server and optional Telegram long-polling loop until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if s.cfg.NotifyBridge != nil {
		go s.cfg.NotifyBridge.StartTelegramPolling(ctx)
	}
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
		return err
	}
}

// Shutdown closes WebSocket clients, unsubscribes hooks, and stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.unsub != nil {
		s.unsub()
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
		next(w, r)
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	ok, locked := s.guard.isAuthenticated(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": ok,
		"locked":        locked,
		"tokenRequired": s.guard.token != "",
		"tls":           s.tlsEnabled,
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
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if !s.guard.verifyToken(body.Token) {
		s.guard.recordAuthResult(r.RemoteAddr, false)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid access token"})
		return
	}
	s.guard.recordAuthResult(r.RemoteAddr, true)

	sameSite := http.SameSiteStrictMode
	if len(s.guard.allowedHosts) > 0 && s.tlsEnabled {
		sameSite = http.SameSiteNoneMode
	}
	//nolint:gosec // G124: Secure is true for all TLS/remote listeners; plain HTTP is restricted to 127.0.0.1 loopback only.
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    s.guard.mintSessionCookieValue(),
		Path:     "/",
		HttpOnly: true,
		Secure:   s.tlsEnabled,
		SameSite: sameSite,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	writeJSON(w, http.StatusOK, map[string]any{"authenticated": true})
}

func (s *Server) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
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

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	data, err := embeddedUI.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "embedded UI missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src *")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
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
	writeJSON(w, http.StatusOK, map[string]any{
		"dashboard":    dash,
		"egress":       egStats,
		"runningTasks": s.cfg.Scheduler.ActiveTaskIDs(),
		"sessions":     sessions,
	})
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	store := s.cfg.Platform.Store()
	switch r.Method {
	case http.MethodGet:
		items, err := store.ListTasks(r.Context(), platform.TaskFilter{
			Status: r.URL.Query().Get("status"),
			Query:  r.URL.Query().Get("query"),
			Limit:  100,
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
		writeJSON(w, http.StatusCreated, task)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleTaskSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/tasks/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "missing task id"})
		return
	}
	taskID := parts[0]
	action := ""
	if len(parts) > 1 {
		action = parts[1]
	}
	store := s.cfg.Platform.Store()

	switch action {
	case "", "board":
		task, err := store.GetTask(r.Context(), taskID)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		board, _ := store.BuildSituationBoard(r.Context(), taskID)
		hyps, _ := store.ListHypotheses(r.Context(), taskID, "all", 200)
		apvs, _ := store.ListApprovals(r.Context(), taskID, "all", 100)
		fnds, _ := store.ListFindings(r.Context(), platform.FindingFilter{TaskID: taskID, Limit: 100})
		asts, _ := store.ListAssets(r.Context(), taskID, "", 200)
		trf, _ := store.ListTraffic(r.Context(), platform.TrafficFilter{TaskID: taskID, Limit: 100})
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
			"task":       task,
			"running":    s.cfg.Scheduler.IsRunning(taskID),
			"situation":  board,
			"hypotheses": hyps,
			"approvals":  apvs,
			"findings":   fnds,
			"assets":     asts,
			"traffic":    trf,
			"identities": safeIdents,
		})
	case "start":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		if err := s.cfg.Scheduler.StartTask(context.Background(), taskID); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"taskId": taskID, "status": "running"})
	case "stop":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		stopped := s.cfg.Scheduler.StopTask(taskID)
		writeJSON(w, http.StatusOK, map[string]any{"taskId": taskID, "stopped": stopped})
	case "steer":
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		var body struct {
			Source      string `json:"source"`
			Author      string `json:"author"`
			Instruction string `json:"instruction"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		msg, err := s.cfg.Scheduler.Steer(r.Context(), taskID, body.Source, body.Author, body.Instruction)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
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
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown task endpoint"})
	}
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
		Decision string `json:"decision"`
		Feedback string `json:"feedback"`
		By       string `json:"by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if body.By == "" {
		body.By = "web-operator"
	}
	app, hyp, err := s.cfg.Scheduler.ResolveApproval(r.Context(), parts[0], body.Decision, body.By, body.Feedback)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approval": app, "hypothesis": hyp})
}

func (s *Server) handleTraffic(w http.ResponseWriter, r *http.Request) {
	items, err := s.cfg.Platform.Store().ListTraffic(r.Context(), platform.TrafficFilter{
		TaskID: r.URL.Query().Get("task_id"),
		Host:   r.URL.Query().Get("host"),
		Query:  r.URL.Query().Get("query"),
		Limit:  100,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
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

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
