package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "ap_session"
	csrfHeaderName    = "X-PwnTerm-CSRF"
	uiHeaderName      = "X-PwnTerm-UI"
	sessionTTL        = 12 * time.Hour
	// Renew a valid session when less than this much lifetime remains, so an
	// active operator is not logged out at the fixed 12h mark. Idle sessions
	// still expire at sessionTTL.
	sessionRenewWindow   = 3 * time.Hour
	maxFailedAuthPerIP   = 5
	authLockoutWindow    = 5 * time.Minute
	authFailureResetSpan = 5 * time.Minute
)

// GenerateRandomToken returns a cryptographically random 256-bit access token ("ap_<64-hex>").
func GenerateRandomToken() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "ap_" + hex.EncodeToString(buf[:]), nil
}

// isLoopbackHost reports whether host is a local loopback interface.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// buildTLSConfig constructs a TLS 1.3 server configuration from explicit PEM files
// or auto-generated persistent ECDSA P-256 credentials, plus optional client-CA mTLS.
// It also returns the leaf certificate's SHA-256 fingerprint in hex.
func buildTLSConfig(cfg Config) (*tls.Config, string, error) {
	var cert tls.Certificate
	var err error

	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return nil, "", fmt.Errorf("both --tls-cert and --tls-key must be provided together")
		}
		cert, err = tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, "", fmt.Errorf("load TLS keypair: %w", err)
		}
	} else if cfg.TLSAuto {
		cert, err = loadOrGenerateSelfSignedCert(cfg.TLSAutoDir, cfg.ListenAddr)
		if err != nil {
			return nil, "", fmt.Errorf("prepare auto TLS certificate: %w", err)
		}
	} else {
		return nil, "", nil
	}

	fingerprint := ""
	if len(cert.Certificate) > 0 {
		sum := sha256.Sum256(cert.Certificate[0])
		fingerprint = hex.EncodeToString(sum[:])
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}

	if caPath := strings.TrimSpace(cfg.TLSClientCAFile); caPath != "" {
		caPEM, rerr := os.ReadFile(caPath)
		if rerr != nil {
			return nil, "", fmt.Errorf("read TLS client CA %s: %w", caPath, rerr)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, "", fmt.Errorf("no valid PEM certificates found in client CA %s", caPath)
		}
		tlsCfg.ClientCAs = pool
		tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	return tlsCfg, fingerprint, nil
}

func loadOrGenerateSelfSignedCert(dir, listenAddr string) (tls.Certificate, error) {
	if strings.TrimSpace(dir) != "" {
		certPath := filepath.Join(dir, "daemon.crt")
		keyPath := filepath.Join(dir, "daemon.key")
		if _, err := os.Stat(certPath); err == nil {
			if existing, lerr := tls.LoadX509KeyPair(certPath, keyPath); lerr == nil {
				return existing, nil
			}
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return tls.Certificate{}, err
		}
		certPEM, keyPEM, gerr := generateECDSACertPEM(listenAddr)
		if gerr != nil {
			return tls.Certificate{}, gerr
		}
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			return tls.Certificate{}, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return tls.Certificate{}, err
		}
		return tls.X509KeyPair(certPEM, keyPEM)
	}
	certPEM, keyPEM, err := generateECDSACertPEM(listenAddr)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

func generateECDSACertPEM(listenAddr string) ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "PwnTerm-Go-Daemon",
			Organization: []string{"PwnTerm Local CA"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if host, _, serr := net.SplitHostPort(listenAddr); serr == nil && host != "" && host != "0.0.0.0" && host != "::" {
		if ip := net.ParseIP(host); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, host)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

// ---------------------------------------------------------------------------
// IP Allowlist, Brute-Force Limiter, Signed Session Cookies, and Origin Guards

type ipAttempt struct {
	failures    int
	firstFailed time.Time
	lockedUntil time.Time
}

type accessGuard struct {
	token        string
	requireAuth  bool
	cookieSecret []byte
	tlsEnabled   bool
	allowedNets  []*net.IPNet
	allowedHosts map[string]bool // normalized origins for split Web deployment

	mu       sync.Mutex
	attempts map[string]*ipAttempt
}

func newAccessGuard(token string, tlsEnabled bool, allowedCIDRs, allowedOrigins []string) (*accessGuard, error) {
	return newAccessGuardWithSecretFile(token, tlsEnabled, allowedCIDRs, allowedOrigins, "")
}

// newAccessGuardWithSecretFile is newAccessGuard plus optional persistent
// cookie-secret storage. The daemon passes ~/.pwnterm/cookie-secret.hex so
// sessions survive full service restarts without a server-specific env var.
func newAccessGuardWithSecretFile(token string, tlsEnabled bool, allowedCIDRs, allowedOrigins []string, secretFile string) (*accessGuard, error) {
	var secret [32]byte
	if hexStr := strings.TrimSpace(os.Getenv("PWNTERM_COOKIE_SECRET_HEX")); hexStr != "" {
		if decoded, derr := hex.DecodeString(hexStr); derr == nil && len(decoded) == 32 {
			copy(secret[:], decoded)
		} else if _, rerr := rand.Read(secret[:]); rerr != nil {
			return nil, rerr
		}
	} else if loaded, ok := loadOrCreateCookieSecretFile(secretFile); ok {
		copy(secret[:], loaded)
	} else if _, rerr := rand.Read(secret[:]); rerr != nil {
		return nil, rerr
	}
	var nets []*net.IPNet
	for _, raw := range allowedCIDRs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "/") {
			ip := net.ParseIP(raw)
			if ip == nil {
				return nil, fmt.Errorf("invalid allow-cidr IP %q", raw)
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			raw = fmt.Sprintf("%s/%d", ip.String(), bits)
		}
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid allow-cidr %q: %w", raw, err)
		}
		nets = append(nets, network)
	}
	origins := make(map[string]bool)
	for _, o := range allowedOrigins {
		o = strings.TrimRight(strings.ToLower(strings.TrimSpace(o)), "/")
		if o != "" {
			origins[o] = true
		}
	}
	return &accessGuard{
		token:        strings.TrimSpace(token),
		requireAuth:  strings.TrimSpace(token) != "",
		cookieSecret: secret[:],
		tlsEnabled:   tlsEnabled,
		allowedNets:  nets,
		allowedHosts: origins,
		attempts:     make(map[string]*ipAttempt),
	}, nil
}

// loadOrCreateCookieSecretFile loads a 32-byte hex cookie secret, creating it
// with 0600 permissions when absent. Empty paths, malformed files and I/O
// failures return ok=false so the caller can fall back to an ephemeral secret.
func loadOrCreateCookieSecretFile(path string) ([]byte, bool) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, false
	}
	if raw, err := os.ReadFile(path); err == nil {
		if decoded, derr := hex.DecodeString(strings.TrimSpace(string(raw))); derr == nil && len(decoded) == 32 {
			return decoded, true
		}
		return nil, false
	}
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return nil, false
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(buf[:])+"\n"), 0o600); err != nil {
		return nil, false
	}
	return buf[:], true
}

func clientIPFromAddr(remoteAddr string) string {
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return host
	}
	return remoteAddr
}

func (g *accessGuard) checkIPAllowed(remoteAddr string) bool {
	if len(g.allowedNets) == 0 {
		return true
	}
	ip := net.ParseIP(clientIPFromAddr(remoteAddr))
	if ip == nil {
		return false
	}
	for _, n := range g.allowedNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (g *accessGuard) isLockedOut(remoteAddr string) (bool, time.Duration) {
	ip := clientIPFromAddr(remoteAddr)
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.attempts[ip]
	if !ok {
		return false, 0
	}
	now := time.Now()
	if now.Before(rec.lockedUntil) {
		return true, time.Until(rec.lockedUntil).Round(time.Second)
	}
	return false, 0
}

func (g *accessGuard) recordAuthResult(remoteAddr string, success bool) {
	ip := clientIPFromAddr(remoteAddr)
	g.mu.Lock()
	defer g.mu.Unlock()
	if success {
		delete(g.attempts, ip)
		return
	}
	now := time.Now()
	rec, ok := g.attempts[ip]
	if !ok || now.Sub(rec.firstFailed) > authFailureResetSpan {
		rec = &ipAttempt{firstFailed: now}
		g.attempts[ip] = rec
	}
	rec.failures++
	if rec.failures >= maxFailedAuthPerIP {
		rec.lockedUntil = now.Add(authLockoutWindow)
	}
}

func (g *accessGuard) verifyToken(candidate string) bool {
	if g.token == "" {
		return !g.requireAuth
	}
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(g.token)) == 1
}

func (g *accessGuard) mintSessionCookieValue() string {
	return g.mintSessionCookieValueAt(time.Now().Add(sessionTTL))
}

// mintSessionCookieValueAt signs an explicit expiry; tests use it to exercise
// the renewal window without sleeping.
func (g *accessGuard) mintSessionCookieValueAt(expiry time.Time) string {
	exp := strconv.FormatInt(expiry.Unix(), 10)
	mac := hmac.New(sha256.New, g.cookieSecret)
	_, _ = mac.Write([]byte("session:" + exp))
	sig := hex.EncodeToString(mac.Sum(nil))
	return exp + "." + sig
}

func (g *accessGuard) sessionCookieExpiry(r *http.Request) (time.Time, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return time.Time{}, false
	}
	expStr, sigHex, ok := strings.Cut(c.Value, ".")
	if !ok {
		return time.Time{}, false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return time.Time{}, false
	}
	mac := hmac.New(sha256.New, g.cookieSecret)
	_, _ = mac.Write([]byte("session:" + expStr))
	expectedSig := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(sigHex), []byte(expectedSig)) != 1 {
		return time.Time{}, false
	}
	return time.Unix(expUnix, 0), true
}

func (g *accessGuard) verifySessionCookie(r *http.Request) bool {
	_, ok := g.sessionCookieExpiry(r)
	return ok
}

// shouldRenewSessionCookie reports whether a valid session is inside the
// renewal window. It never renews an expired or invalid cookie.
func (g *accessGuard) shouldRenewSessionCookie(r *http.Request) bool {
	expiry, ok := g.sessionCookieExpiry(r)
	if !ok {
		return false
	}
	remaining := time.Until(expiry)
	return remaining > 0 && remaining <= sessionRenewWindow
}

func (g *accessGuard) mintCSRFTokenForValue(sessionVal string) string {
	if strings.TrimSpace(sessionVal) == "" {
		sessionVal = "open"
	}
	mac := hmac.New(sha256.New, g.cookieSecret)
	_, _ = mac.Write([]byte("csrf:" + sessionVal))
	return hex.EncodeToString(mac.Sum(nil))
}

func (g *accessGuard) mintCSRFToken(r *http.Request) string {
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" && g.verifySessionCookie(r) {
		return g.mintCSRFTokenForValue(c.Value)
	}
	if !g.requireAuth && g.token == "" {
		return g.mintCSRFTokenForValue("open")
	}
	return ""
}

func (g *accessGuard) verifyCSRFToken(r *http.Request) bool {
	candidate := strings.TrimSpace(r.Header.Get(csrfHeaderName))
	if candidate == "" {
		return false
	}
	expected := g.mintCSRFToken(r)
	if expected == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

func (g *accessGuard) hasValidBearerToken(r *http.Request) bool {
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		return false
	}
	return g.verifyToken(strings.TrimSpace(authHdr[7:]))
}

func (g *accessGuard) isAuthenticated(r *http.Request) (bool, bool) {
	if !g.requireAuth && g.token == "" {
		return true, false
	}
	if locked, _ := g.isLockedOut(r.RemoteAddr); locked {
		return false, true
	}
	if g.verifySessionCookie(r) {
		return true, false
	}
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		tok := strings.TrimSpace(authHdr[7:])
		ok := g.verifyToken(tok)
		g.recordAuthResult(r.RemoteAddr, ok)
		return ok, false
	}
	return false, false
}

// originAllowed prevents Cross-Site WebSocket Hijacking (CSWSH) and validates
// optional split-frontend CORS origins.
func (g *accessGuard) originAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Non-browser CLI / curl / script clients omit Origin
		return true
	}
	normalized := strings.TrimRight(strings.ToLower(origin), "/")
	if g.allowedHosts[normalized] {
		return true
	}
	return sameOrigin(origin, r.Host, r.TLS != nil)
}

func (g *accessGuard) applySecurityHeaders(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	if g.tlsEnabled {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		normalized := strings.TrimRight(strings.ToLower(origin), "/")
		corsAllowed := g.allowedHosts[normalized] || sameOrigin(origin, r.Host, r.TLS != nil)
		if corsAllowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-PwnTerm-CSRF, X-PwnTerm-UI")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, PUT, DELETE, OPTIONS")
			w.Header().Set("Vary", "Origin")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return true
			}
		}
	}
	return false
}

// isStateChangingMethod reports whether method can mutate server state and
// therefore needs Origin/Sec-Fetch-Site and JSON Content-Type validation.
func isStateChangingMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	default:
		return false
	}
}

// stateOriginAllowed enforces CSRF protection for state-changing requests:
//   - Browser requests with an Origin must be same-origin or an explicitly
//     allowlisted split-frontend origin; `Origin: null` is rejected.
//   - Requests without Origin but with a browser Sec-Fetch-Site header are only
//     accepted for same-origin/none; cross-site/same-site browser requests must
//     present an allowlisted Origin.
//   - Non-browser clients (CLI/curl) without Origin/Sec-Fetch-Site remain
//     usable with Bearer auth; cookie-authenticated cross-site browsers cannot
//     suppress these headers in modern browsers.
func (g *accessGuard) stateOriginAllowed(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	normalizedOrigin := strings.TrimRight(strings.ToLower(origin), "/")
	secFetch := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))

	// Non-ambient Bearer token authentication cannot be forged via browser CSRF.
	if g.hasValidBearerToken(r) {
		return true
	}

	// Cryptographic session-bound X-PwnTerm-CSRF header: custom headers are
	// non-CORS-safelisted (requiring a preflight that cross-origin sites fail)
	// and the HMAC is derived from the HttpOnly session cookie. Accepting this
	// whenever Sec-Fetch-Site is not cross-site (or Origin is allowlisted)
	// prevents false positives from Clash fake-IP, privacy extensions rewriting
	// Origin: null, reverse proxies, or loopback hostname aliases.
	if secFetch != "cross-site" || g.allowedHosts[normalizedOrigin] {
		if g.verifyCSRFToken(r) {
			return true
		}
		if r.URL != nil && r.URL.Path == "/api/v1/auth/login" && strings.TrimSpace(r.Header.Get(uiHeaderName)) == "1" {
			return true
		}
	}

	if origin != "" {
		if strings.EqualFold(origin, "null") {
			return false
		}
		if g.allowedHosts[normalizedOrigin] {
			return true
		}
		return sameOrigin(origin, r.Host, r.TLS != nil)
	}
	switch secFetch {
	case "", "same-origin", "none":
		return true
	default:
		return false
	}
}

// stateRequestNeedsJSON reports whether a state-changing request must carry an
// application/json Content-Type. POST/PUT/PATCH always do; DELETE only when a
// body is present (bodyless DELETE remains usable by token-authenticated CLI).
func stateRequestNeedsJSON(r *http.Request) bool {
	switch strings.ToUpper(strings.TrimSpace(r.Method)) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	case http.MethodDelete:
		return r.ContentLength > 0
	default:
		return false
	}
}

func isJSONContentType(r *http.Request) bool {
	raw := strings.TrimSpace(r.Header.Get("Content-Type"))
	if raw == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(raw)
	if err != nil {
		return false
	}
	mediaType = strings.ToLower(mediaType)
	return mediaType == "application/json" || strings.HasSuffix(mediaType, "+json")
}

// sameOrigin reports whether an Origin URL is same-origin with the request
// (request host plus scheme derived from whether the connection is TLS).
// Literal loopback aliases (127.0.0.1, localhost, ::1) are considered
// equivalent only when the scheme and the port match exactly. DNS is never
// consulted and different ports (e.g. :3000 -> :8787) are always rejected.
func sameOrigin(originRaw, requestHost string, requestTLS bool) bool {
	u, err := url.Parse(strings.TrimSpace(originRaw))
	if err != nil || u.Host == "" {
		return false
	}
	originScheme := strings.ToLower(u.Scheme)
	reqScheme := "http"
	if requestTLS {
		reqScheme = "https"
	}
	if originScheme != reqScheme {
		return false
	}
	oh, op := splitHostPortDefault(u.Host, originScheme)
	rh, rp := splitHostPortDefault(requestHost, reqScheme)
	if op != rp {
		return false
	}
	noh := normalizeLoopbackHost(oh)
	nrh := normalizeLoopbackHost(rh)
	if noh == nrh {
		return true
	}
	return isLoopbackAlias(noh) && isLoopbackAlias(nrh)
}

// splitHostPortDefault splits host[:port], folding absent ports to the
// scheme default (80 for http, 443 for https). IPv6 literals are returned
// without brackets.
func splitHostPortDefault(hostport, scheme string) (string, string) {
	hostport = strings.TrimSpace(hostport)
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return h, p
	}
	if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]"), defaultPortForScheme(scheme)
	}
	return hostport, defaultPortForScheme(scheme)
}

func defaultPortForScheme(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

func normalizeLoopbackHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	return host
}

func isLoopbackAlias(host string) bool {
	switch normalizeLoopbackHost(host) {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}
