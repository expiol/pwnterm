package daemon

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const bootstrapNonceTTL = 60 * time.Second

// IssueBootstrapNonce mints a short-lived, loopback-only one-click login URL.
// The nonce is redeemable (idempotently) for bootstrapNonceTTL so that browser
// prefetch/link-preview probes do not burn a strictly single-use token before
// the operator's real navigation arrives. It is never valid in HubMode.
func (s *Server) IssueBootstrapNonce() (nonce, redirectURL string, err error) {
	if s == nil {
		return "", "", errNilServer
	}
	if s.cfg.HubMode {
		return "", "", errBootstrapUnavailable
	}
	var buf [32]byte
	if _, rerr := rand.Read(buf[:]); rerr != nil {
		return "", "", rerr
	}
	nonce = hex.EncodeToString(buf[:])

	now := time.Now()
	s.bootstrapMu.Lock()
	// Opportunistically prune expired entries while minting a new one.
	for k, exp := range s.bootstraps {
		if now.After(exp) {
			delete(s.bootstraps, k)
		}
	}
	s.bootstraps[nonce] = now.Add(bootstrapNonceTTL)
	s.bootstrapMu.Unlock()

	redirectURL = strings.TrimRight(s.URL(), "/") + "/api/v1/auth/bootstrap?nonce=" + url.QueryEscape(nonce)
	return nonce, redirectURL, nil
}

func (s *Server) handleAuthBootstrap(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.cfg.HubMode {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}

	ip := net.ParseIP(clientIPFromAddr(r.RemoteAddr))
	if ip == nil || !ip.IsLoopback() {
		// A bootstrap nonce plants an authenticated session cookie, so it must
		// only ever be redeemable from the local loopback interface.
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "bootstrap login is loopback-only"})
		return
	}

	nonce := strings.TrimSpace(r.URL.Query().Get("nonce"))
	if nonce == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing bootstrap nonce"})
		return
	}

	s.bootstrapMu.Lock()
	exp, ok := s.bootstraps[nonce]
	now := time.Now()
	if ok && now.After(exp) {
		delete(s.bootstraps, nonce)
		ok = false
	}
	s.bootstrapMu.Unlock()

	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired bootstrap nonce"})
		return
	}

	// SameSite=Lax: the bootstrap URL is opened as a top-level GET navigation
	// (address bar / `open`), and Lax is the OWASP baseline for session cookies.
	s.setSessionCookie(w, http.SameSiteLaxMode)

	w.Header().Set("Location", "/")
	w.WriteHeader(http.StatusSeeOther)
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(`<a href="/">redirecting…</a>`))
	}
}

var (
	errNilServer            = errSentinel("daemon server is nil")
	errBootstrapUnavailable = errSentinel("bootstrap login unavailable in hub mode")
)

type errSentinel string

func (e errSentinel) Error() string { return string(e) }
