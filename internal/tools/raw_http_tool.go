package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

const (
	toolRawHTTPRequest = "raw_http_request"
	toolHTTPRaceProbe  = "http_race_probe"
	toolRequestMutator = "request_mutator"
	toolJSRecon        = "js_recon"
	toolOpenAPIDiff    = "openapi_diff"

	rawHTTPMaxHeaderLineBytes = 64 * 1024
	rawHTTPMaxHeaderLines     = 256
	rawHTTPMax1xxResponses    = 32
	rawHTTPMaxBodyBytes       = 1024 * 1024
)

// NewSecOpsTools builds the protocol conformance, concurrency, request signing,
// WebSocket/SSE, identity lifecycle, ID flow graph, static route recon, and
// SemVer vulnerability intelligence tools for an engagement workspace.
func NewSecOpsTools(set *platformToolset) []types.Tool {
	return NewSecOpsToolsWithBrowser(set, nil)
}

// NewSecOpsToolsWithBrowser builds the full SecOps toolset, optionally wired to
// the local browser manager for zero-leak browser-to-identity session sync.
func NewSecOpsToolsWithBrowser(set *platformToolset, browserMgr *browser.Manager) []types.Tool {
	if set == nil {
		return nil
	}
	return []types.Tool{
		newRawHTTPRequestTool(set),
		newHTTPRaceProbeTool(set),
		newRequestMutatorTool(set),
		newJSReconTool(set),
		newOpenAPIDiffTool(set),
		newWSProbeTool(set),
		newCodeRouteReconTool(set),
		newIdentitySessionTool(set, browserMgr),
		newIDFlowGraphTool(set),
		newVulnIntelTool(set),
		newADTriageTool(),
		newCloudAuditTool(),
		newBinTriageTool(),
	}
}

// enforceTargetGate verifies that a discovered host is not pending or denied by
// the operator target approval gate before any network socket is opened.
func enforceTargetGate(ctx context.Context, store *platform.Store, taskID, target string) error {
	if store == nil {
		return fmt.Errorf("platform store is unavailable")
	}
	dec, err := store.CheckTargetGate(ctx, taskID, target)
	if err != nil {
		return fmt.Errorf("target approval gate check failed: %w", err)
	}
	if !dec.Allowed {
		return fmt.Errorf("target %q blocked by operator target approval gate (state=%s): %s", dec.Host, dec.State, dec.Reason)
	}
	return nil
}

type rawURLParts struct {
	Scheme        string
	Authority     string
	Host          string
	Port          string
	RequestTarget string // exact raw path + query on wire
	PathOnly      string
}

// extractRawHTTPURLParts splits an http(s) URL into scheme, authority, and the
// exact wire request-target without calling url.URL.EscapedPath() or path.Clean()
// on the wire path, preserving dot-segments, double slashes, and percent casing.
func extractRawHTTPURLParts(rawURL, rawPathOverride string) (rawURLParts, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return rawURLParts{}, fmt.Errorf("url is required")
	}
	if strings.ContainsAny(trimmed, "\r\n\x00 ") {
		return rawURLParts{}, fmt.Errorf("url must not contain whitespace, CR/LF, or NUL bytes")
	}
	// Strip fragment (never transmitted on wire).
	if hash := strings.IndexByte(trimmed, '#'); hash >= 0 {
		trimmed = trimmed[:hash]
	}
	idx := strings.Index(trimmed, "://")
	if idx <= 0 {
		return rawURLParts{}, fmt.Errorf("url must include scheme (http:// or https://)")
	}
	scheme := strings.ToLower(trimmed[:idx])
	if scheme != "http" && scheme != "https" {
		return rawURLParts{}, fmt.Errorf("unsupported scheme %q (only http and https are allowed)", scheme)
	}
	rest := trimmed[idx+3:]
	if rest == "" {
		return rawURLParts{}, fmt.Errorf("url must include a host")
	}

	var authority, reqTarget string
	slashIdx := strings.IndexByte(rest, '/')
	queryIdx := strings.IndexByte(rest, '?')
	switch {
	case slashIdx >= 0 && (queryIdx < 0 || slashIdx < queryIdx):
		authority = rest[:slashIdx]
		reqTarget = rest[slashIdx:]
	case queryIdx >= 0:
		authority = rest[:queryIdx]
		reqTarget = "/" + rest[queryIdx:]
	default:
		authority = rest
		reqTarget = "/"
	}
	if authority == "" {
		return rawURLParts{}, fmt.Errorf("url must include a host")
	}
	if strings.Contains(authority, "@") {
		return rawURLParts{}, fmt.Errorf("url must not embed userinfo credentials; use role or headers instead")
	}

	host, port, splitErr := splitAuthorityHostPort(authority, scheme)
	if splitErr != nil {
		return rawURLParts{}, splitErr
	}

	if override := strings.TrimSpace(rawPathOverride); override != "" {
		if strings.ContainsAny(override, "\r\n\x00 ") {
			return rawURLParts{}, fmt.Errorf("raw_path must not contain whitespace, CR/LF, or NUL bytes")
		}
		if !strings.HasPrefix(override, "/") && override != "*" {
			return rawURLParts{}, fmt.Errorf("raw_path must start with '/' (or '*' for OPTIONS)")
		}
		reqTarget = override
	}

	pathOnly := reqTarget
	if q := strings.IndexByte(pathOnly, '?'); q >= 0 {
		pathOnly = pathOnly[:q]
	}
	return rawURLParts{
		Scheme:        scheme,
		Authority:     authority,
		Host:          host,
		Port:          port,
		RequestTarget: reqTarget,
		PathOnly:      pathOnly,
	}, nil
}

func splitAuthorityHostPort(authority, scheme string) (string, string, error) {
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	if strings.HasPrefix(authority, "[") {
		if strings.HasSuffix(authority, "]") {
			h := strings.Trim(authority, "[]")
			if h == "" {
				return "", "", fmt.Errorf("empty IPv6 host")
			}
			return h, defaultPort, nil
		}
		h, p, err := net.SplitHostPort(authority)
		if err != nil || h == "" || p == "" {
			return "", "", fmt.Errorf("invalid authority %q", authority)
		}
		if pNum, perr := strconv.Atoi(p); perr != nil || pNum < 1 || pNum > 65535 {
			return "", "", fmt.Errorf("invalid port %q", p)
		}
		return h, p, nil
	}
	if strings.Count(authority, ":") == 1 {
		h, p, err := net.SplitHostPort(authority)
		if err != nil || h == "" || p == "" {
			return "", "", fmt.Errorf("invalid authority %q", authority)
		}
		if pNum, perr := strconv.Atoi(p); perr != nil || pNum < 1 || pNum > 65535 {
			return "", "", fmt.Errorf("invalid port %q", p)
		}
		return h, p, nil
	}
	if strings.Contains(authority, ":") {
		return "", "", fmt.Errorf("IPv6 host in authority %q must be bracketed", authority)
	}
	return authority, defaultPort, nil
}

// validateRawScopeAndGate checks both the literal URL and the dot-collapsed URL
// against EvaluateScope (so "/public/../admin" cannot bypass an excluded "/admin"
// scope rule) and enforces the operator target approval gate.
func validateRawScopeAndGate(ctx context.Context, store *platform.Store, task platform.Task, parts rawURLParts) error {
	if len(task.ScopePolicy.Include) == 0 {
		return fmt.Errorf("task %s has no authorized scope; add scope before sending requests", task.ID)
	}
	rawCheckURL := parts.Scheme + "://" + parts.Authority + parts.RequestTarget
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawCheckURL); !ok {
		return fmt.Errorf("target %q is outside the authorized scope (%s)", platform.RedactURL(rawCheckURL), reason)
	}
	cleanedPath := parts.PathOnly
	if cleanedPath != "*" {
		if unesc, uerr := url.PathUnescape(cleanedPath); uerr == nil && unesc != "" {
			cleanedPath = unesc
		}
		cleanedPath = path.Clean("/" + strings.TrimPrefix(cleanedPath, "/"))
	}
	normalizedCheckURL := parts.Scheme + "://" + parts.Authority + cleanedPath
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, normalizedCheckURL); !ok {
		return fmt.Errorf("normalized target %q is outside the authorized scope (%s)", platform.RedactURL(normalizedCheckURL), reason)
	}
	roeVer, rerr := store.GetActiveRoE(ctx, task.ID)
	if rerr != nil {
		return fmt.Errorf("cannot load active RoE for task %s: %w", task.ID, rerr)
	}
	if !strings.HasPrefix(roeVer.ID, "default:") {
		enforce := len(roeVer.RoE.Targets.Include) > 0 || len(roeVer.RoE.TimeWindows) > 0 ||
			len(roeVer.RoE.Targets.ForbiddenSystems) > 0 || roeVer.RoE.Authorization.KillSwitch ||
			strings.TrimSpace(roeVer.RoE.Authorization.ExpiresAt) != ""
		if enforce {
			portNum, _ := strconv.Atoi(parts.Port)
			dec := roeVer.RoE.EvaluateNetworkTarget(normalizedCheckURL, nil, portNum, nil, time.Now())
			if dec.Outcome == platform.DecisionDeny {
				return fmt.Errorf("active RoE denied target %q [%s]: %s", platform.RedactURL(normalizedCheckURL), dec.RuleID, dec.Reason)
			}
		}
	}
	return enforceTargetGate(ctx, store, task.ID, normalizedCheckURL)
}

// resolveRoleHeadersForSecOps resolves an optional task identity role for raw_http_request / http_race_probe.
func resolveRoleHeadersForSecOps(ctx context.Context, store *platform.Store, taskID, role string, inputHeaders map[string]string) (map[string]string, string, error) {
	effective := make(map[string]string, len(inputHeaders)+4)
	for k, v := range inputHeaders {
		effective[k] = v
	}
	role = strings.TrimSpace(role)
	if role == "" {
		if requestHasCredentialHeader(effective) {
			return effective, "", nil
		}
		return effective, platform.EndpointRoleUnauth, nil
	}
	if isUnauthRoleLabel(role) {
		return stripUnauthHeaders(effective), platform.EndpointRoleUnauth, nil
	}
	ident, err := store.GetIdentityByRole(ctx, taskID, role)
	if err != nil {
		if identities, lerr := store.ListIdentities(ctx, taskID); lerr == nil {
			for _, cand := range identities {
				if strings.EqualFold(strings.TrimSpace(cand.RoleName), role) {
					ident, err = cand, nil
					break
				}
			}
		}
	}
	if err != nil {
		return nil, "", fmt.Errorf("identity role %q is not registered for task %s; register it with upsert_identity first", role, taskID)
	}
	for k, v := range ident.Headers {
		effective[k] = v
	}
	if strings.TrimSpace(ident.CookiesRaw) != "" {
		effective["Cookie"] = ident.CookiesRaw
	}
	return effective, ident.RoleName, nil
}

// dialRawHTTP11Conn opens an HTTP/1.1 TCP or TLS socket honoring task proxy routes,
// active egress gateway hooks, loopback-restricted SOCKS5 / HTTP CONNECT proxy URLs,
// and IP scope guards.
func dialRawHTTP11Conn(ctx context.Context, toolName string, task platform.Task, parts rawURLParts, proxyProfile, proxyURLOverride string, timeout time.Duration, insecure bool) (net.Conn, string, error) {
	return dialRawConnWithNextProtos(ctx, toolName, task, parts, proxyProfile, proxyURLOverride, timeout, insecure, []string{"http/1.1"})
}

func dialRawConnWithNextProtos(ctx context.Context, toolName string, task platform.Task, parts rawURLParts, proxyProfile, proxyURLOverride string, timeout time.Duration, insecure bool, nextProtos []string) (net.Conn, string, error) {
	targetURL := parts.Scheme + "://" + parts.Authority + parts.PathOnly
	destAddr := net.JoinHostPort(parts.Host, parts.Port)

	proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, toolName, proxyProfile, task.ID, false)
	if proxyErr != nil {
		return nil, "", proxyErr
	}

	var rawConn net.Conn
	var err error
	profileID := proxyRoute.ProfileID
	trimmedProxyURL := strings.TrimSpace(proxyURLOverride)
	envProxy := configuredEnvProxyURL()

	switch {
	case trimmedProxyURL != "":
		if trimmedProxyURL != envProxy {
			hookMu.RLock()
			hasPinned := egressPinnedHook
			hookMu.RUnlock()
			if hasPinned != nil && hasPinned() {
				return nil, profileID, fmt.Errorf("%w: explicit proxy_url override is not allowed when an operator egress proxy or kill-switch is active", errSecOpsPolicyBlocked)
			}
			if haveProxyRoute && !proxyRoute.IsDefault() {
				return nil, profileID, fmt.Errorf("%w: explicit proxy_url override cannot be combined with proxy_profile %q", errSecOpsPolicyBlocked, proxyRoute.ProfileID)
			}
			parsedProxy, resolvedProxyAddr, verr := validateLoopbackProxyURL(ctx, trimmedProxyURL)
			if verr != nil {
				return nil, profileID, verr
			}
			if ipErr := preValidateTargetHostIPs(ctx, task.ScopePolicy, parts.Host); ipErr != nil {
				return nil, profileID, ipErr
			}
			rawConn, err = dialThroughValidatedProxy(ctx, parsedProxy, resolvedProxyAddr, destAddr, timeout)
		} else {
			rawConn, err = dialThroughExplicitProxy(ctx, trimmedProxyURL, destAddr, timeout)
		}
	case haveProxyRoute && !proxyRoute.IsDefault():
		rawConn, err = currentProxyRouteResolver().DialProxyRoute(ctx, proxyRoute, targetURL, destAddr)
	default:
		if conn, used, derr := dialScopedIfActive(ctx, targetURL, destAddr); used {
			rawConn, err = conn, derr
		} else if conn, used, derr := dialPinnedEgressIfActive(ctx, targetURL, destAddr); used {
			rawConn, err = conn, derr
		} else if envProxy != "" {
			rawConn, err = dialThroughExplicitProxy(ctx, envProxy, destAddr, timeout)
		} else {
			rawConn, err = dialDirectWithIPScopeGuard(ctx, task.ScopePolicy, parts.Host, parts.Port, timeout)
		}
	}
	if err != nil {
		return nil, profileID, err
	}

	if parts.Scheme == "https" {
		if len(nextProtos) == 0 {
			nextProtos = []string{"http/1.1"}
		}
		tlsCfg := &tls.Config{
			ServerName:         parts.Host,
			InsecureSkipVerify: insecure,
			NextProtos:         nextProtos,
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		handshakeCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if herr := tlsConn.HandshakeContext(handshakeCtx); herr != nil {
			_ = rawConn.Close()
			return nil, profileID, fmt.Errorf("TLS handshake with %s failed: %w", destAddr, herr)
		}
		return tlsConn, profileID, nil
	}
	return rawConn, profileID, nil
}

func configuredEnvProxyURL() string {
	hookMu.RLock()
	envHook := commandEnvHook
	hookMu.RUnlock()
	if envHook == nil {
		return ""
	}
	for _, entry := range envHook(nil) {
		k, v, ok := strings.Cut(entry, "=")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		switch k {
		case "PWNTERM_EGRESS_PROXY", "ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY":
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func dialDirectWithIPScopeGuard(ctx context.Context, policy platform.ScopePolicy, host, port string, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	if ip := net.ParseIP(host); ip != nil {
		if ok, reason := platform.ValidateDialIP(policy, host, ip); !ok {
			return nil, fmt.Errorf("scope IP guard blocked %s: %s", ip, reason)
		}
		return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	var lastReason string
	for _, cand := range addrs {
		if ok, reason := platform.ValidateDialIP(policy, host, cand.IP); ok {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(cand.IP.String(), port))
		} else {
			lastReason = reason
		}
	}
	return nil, fmt.Errorf("scope IP guard blocked %s: %s", host, lastReason)
}

func validateLoopbackProxyURL(ctx context.Context, rawProxyURL string) (*url.URL, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawProxyURL))
	if err != nil || u == nil || u.Host == "" {
		return nil, "", fmt.Errorf("%w: invalid proxy_url", errSecOpsPolicyBlocked)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, "", fmt.Errorf("%w: unsupported proxy_url scheme %q", errSecOpsPolicyBlocked, u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, "", fmt.Errorf("%w: proxy_url host is required", errSecOpsPolicyBlocked)
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "socks5", "socks5h":
			port = "1080"
		default:
			port = "8080"
		}
	} else {
		pNum, perr := strconv.Atoi(port)
		if perr != nil || pNum < 1 || pNum > 65535 {
			return nil, "", fmt.Errorf("%w: invalid proxy_url port %q", errSecOpsPolicyBlocked, port)
		}
	}

	if ip := net.ParseIP(host); ip != nil {
		if !ip.IsLoopback() {
			return nil, "", fmt.Errorf("%w: proxy_url host %q is rejected; explicit proxy_url must be loopback (127.0.0.0/8, ::1, or localhost) — use operator-configured proxy_profile for remote proxies", errSecOpsPolicyBlocked, host)
		}
		return u, net.JoinHostPort(ip.String(), port), nil
	}
	if !strings.EqualFold(host, "localhost") {
		return nil, "", fmt.Errorf("%w: proxy_url host %q is rejected; explicit proxy_url must be loopback (127.0.0.0/8, ::1, or localhost) — use operator-configured proxy_profile for remote proxies", errSecOpsPolicyBlocked, host)
	}
	addrs, lerr := net.DefaultResolver.LookupIPAddr(ctx, host)
	if lerr != nil || len(addrs) == 0 {
		return nil, "", fmt.Errorf("%w: failed to resolve loopback proxy_url host %q", errSecOpsPolicyBlocked, host)
	}
	for _, cand := range addrs {
		if cand.IP == nil || !cand.IP.IsLoopback() {
			return nil, "", fmt.Errorf("%w: proxy_url host %q resolved to non-loopback address %v", errSecOpsPolicyBlocked, host, cand.IP)
		}
	}
	return u, net.JoinHostPort(addrs[0].IP.String(), port), nil
}

func preValidateTargetHostIPs(ctx context.Context, policy platform.ScopePolicy, host string) error {
	if ip := net.ParseIP(host); ip != nil {
		if ok, reason := platform.ValidateDialIP(policy, host, ip); !ok {
			return fmt.Errorf("%w: scope IP guard blocked %s: %s", errSecOpsPolicyBlocked, ip, reason)
		}
		return nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("resolve target host %s for scope IP guard: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("no IP addresses resolved for target host %s", host)
	}
	for _, cand := range addrs {
		if ok, reason := platform.ValidateDialIP(policy, host, cand.IP); !ok {
			return fmt.Errorf("%w: scope IP guard blocked resolved IP %s for %s: %s", errSecOpsPolicyBlocked, cand.IP, host, reason)
		}
	}
	return nil
}

// dialThroughExplicitProxy tunnels a TCP connection through an HTTP CONNECT or
// SOCKS5/SOCKS5h proxy URL.
func dialThroughExplicitProxy(ctx context.Context, rawProxyURL, destAddr string, timeout time.Duration) (net.Conn, error) {
	u, err := url.Parse(strings.TrimSpace(rawProxyURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid proxy URL")
	}
	scheme := strings.ToLower(u.Scheme)
	proxyAddr := u.Host
	if _, _, serr := net.SplitHostPort(proxyAddr); serr != nil {
		switch scheme {
		case "https":
			proxyAddr = net.JoinHostPort(proxyAddr, "443")
		case "socks5", "socks5h":
			proxyAddr = net.JoinHostPort(proxyAddr, "1080")
		default:
			proxyAddr = net.JoinHostPort(proxyAddr, "8080")
		}
	}
	return dialThroughValidatedProxy(ctx, u, proxyAddr, destAddr, timeout)
}

func dialThroughValidatedProxy(ctx context.Context, u *url.URL, proxyAddr, destAddr string, timeout time.Duration) (net.Conn, error) {
	scheme := strings.ToLower(u.Scheme)
	dialer := &net.Dialer{Timeout: timeout}

	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial proxy %s: %w", proxyAddr, err)
	}
	if scheme == "https" {
		tlsProxy := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true})
		if herr := tlsProxy.HandshakeContext(ctx); herr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy TLS handshake: %w", herr)
		}
		conn = tlsProxy
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	switch scheme {
	case "http", "https":
		var req bytes.Buffer
		fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n", destAddr, destAddr)
		if u.User != nil {
			pass, _ := u.User.Password()
			cred := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
			fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", cred)
		}
		req.WriteString("\r\n")
		if _, werr := conn.Write(req.Bytes()); werr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("write HTTP CONNECT: %w", werr)
		}
		br := bufio.NewReader(conn)
		statusLine, rerr := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
		if rerr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read HTTP CONNECT status: %w", rerr)
		}
		code, _, perr := parseHTTP1StatusLine(statusLine)
		if perr != nil || code < 200 || code >= 300 {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT rejected (%s)", statusLine)
		}
		for {
			line, lerr := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
			if lerr != nil {
				_ = conn.Close()
				return nil, fmt.Errorf("read HTTP CONNECT headers: %w", lerr)
			}
			if line == "" {
				break
			}
		}
		return &bufferedConn{Conn: conn, br: br}, nil

	case "socks5", "socks5h":
		if serr := socks5Handshake(conn, u.User, destAddr); serr != nil {
			_ = conn.Close()
			return nil, serr
		}
		return conn, nil

	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported proxy scheme %q", scheme)
	}
}

func socks5Handshake(conn net.Conn, user *url.Userinfo, destAddr string) error {
	methods := []byte{0x05, 0x01, 0x00}
	hasAuth := user != nil && user.Username() != ""
	if hasAuth {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(methods); err != nil {
		return fmt.Errorf("socks5 greeting write: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5 greeting read: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("invalid socks5 version %d", resp[0])
	}
	if resp[1] == 0x02 {
		if !hasAuth {
			return fmt.Errorf("socks5 proxy requires authentication")
		}
		uname := user.Username()
		pass, _ := user.Password()
		if len(uname) > 255 || len(pass) > 255 {
			return fmt.Errorf("socks5 credentials exceed 255 bytes")
		}
		authBuf := make([]byte, 0, 3+len(uname)+len(pass))
		authBuf = append(authBuf, 0x01, byte(len(uname)))
		authBuf = append(authBuf, uname...)
		authBuf = append(authBuf, byte(len(pass)))
		authBuf = append(authBuf, pass...)
		if _, err := conn.Write(authBuf); err != nil {
			return fmt.Errorf("socks5 auth write: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5 auth read: %w", err)
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("socks5 authentication rejected")
		}
	} else if resp[1] != 0x00 {
		return fmt.Errorf("socks5 proxy offered unsupported auth method 0x%02x", resp[1])
	}

	host, portStr, err := net.SplitHostPort(destAddr)
	if err != nil {
		return err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid destination port %q", portStr)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("socks5 hostname exceeds 255 bytes")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	req = append(req, portBytes[:]...)

	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("socks5 connect write: %w", err)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("socks5 connect read: %w", err)
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed with reply code 0x%02x", hdr[1])
	}
	var skip int
	switch hdr[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return err
		}
		skip = int(dlen[0]) + 2
	default:
		return fmt.Errorf("socks5 unknown atyp 0x%02x", hdr[3])
	}
	discard := make([]byte, skip)
	_, err = io.ReadFull(conn, discard)
	return err
}

type bufferedConn struct {
	net.Conn
	br *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.br.Read(p)
}

// buildRawHTTP11RequestBytes serializes an HTTP/1.1 request onto the wire while
// preserving the exact requestTarget bytes and rejecting CRLF injection.
func buildRawHTTP11RequestBytes(method, requestTarget, authority string, headers map[string]string, body string, updateCL bool) ([]byte, map[string]string, error) {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = http.MethodGet
	}
	if !isHTTP1Token(method) {
		return nil, nil, fmt.Errorf("invalid HTTP method token %q", method)
	}
	if strings.ContainsAny(requestTarget, "\r\n\x00 ") {
		return nil, nil, fmt.Errorf("request target contains forbidden whitespace or control bytes")
	}

	wireHdrs := make(map[string]string, len(headers)+4)
	hasHost := false
	hasUA := false
	hasConn := false
	hasCL := false
	hasTE := false

	for k, v := range headers {
		name := strings.TrimSpace(k)
		if name == "" {
			continue
		}
		if !isHTTP1Token(name) {
			return nil, nil, fmt.Errorf("invalid HTTP header name %q", name)
		}
		if strings.ContainsAny(v, "\r\n\x00") {
			return nil, nil, fmt.Errorf("header %q value contains forbidden CR/LF/NUL bytes", name)
		}
		wireHdrs[name] = v
		switch strings.ToLower(name) {
		case "host":
			hasHost = true
		case "user-agent":
			hasUA = true
		case "connection":
			hasConn = true
		case "content-length":
			hasCL = true
		case "transfer-encoding":
			hasTE = true
		}
	}
	if !hasHost {
		wireHdrs["Host"] = authority
	}
	if !hasUA {
		wireHdrs["User-Agent"] = "PwnTerm-RawHTTP/1.1"
	}
	if !hasConn {
		wireHdrs["Connection"] = "close"
	}
	if updateCL && len(body) > 0 && !hasCL && !hasTE {
		wireHdrs["Content-Length"] = strconv.Itoa(len(body))
	}

	keys := make([]string, 0, len(wireHdrs))
	for k := range wireHdrs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if strings.EqualFold(keys[i], "Host") {
			return true
		}
		if strings.EqualFold(keys[j], "Host") {
			return false
		}
		return keys[i] < keys[j]
	})

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s HTTP/1.1\r\n", method, requestTarget)
	for _, k := range keys {
		fmt.Fprintf(&buf, "%s: %s\r\n", k, wireHdrs[k])
	}
	buf.WriteString("\r\n")
	if len(body) > 0 {
		buf.WriteString(body)
	}
	return buf.Bytes(), wireHdrs, nil
}

func isHTTP1Token(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '!' || c == '#' || c == '$' || c == '%' || c == '&' || c == '\'' ||
			c == '*' || c == '+' || c == '-' || c == '.' || c == '^' || c == '_' ||
			c == '`' || c == '|' || c == '~':
		default:
			return false
		}
	}
	return true
}

type rawHTTP11Response struct {
	Proto           string
	StatusCode      int
	Reason          string
	Interim1xxCount int
	HeaderLines     []string
	Headers         http.Header
	Body            []byte
	Truncated       bool
	Chunked         bool
}

var errFramingViolation = errors.New("HTTP/1.1 response framing conformance error")

// readStrictHTTP11Response parses an HTTP/1.1 response from conn, enforcing:
//   - max 64 KiB per status/header line
//   - max 32 interim 1xx responses
//   - rejection of ambiguous Transfer-Encoding + Content-Length
//   - rejection of conflicting or non-decimal Content-Length headers
//   - strict HTTP/1.1 chunked transfer-coding decoding
func readStrictHTTP11Response(r io.Reader, requestMethod string) (rawHTTP11Response, error) {
	br := bufio.NewReaderSize(r, 32*1024)
	var out rawHTTP11Response

	for {
		statusLine, err := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
		if err != nil {
			return out, fmt.Errorf("read status line: %w", err)
		}
		code, proto, reason, perr := parseHTTP1StatusFull(statusLine)
		if perr != nil {
			return out, fmt.Errorf("%w: %w", errFramingViolation, perr)
		}

		hdr := make(http.Header)
		var lines []string
		for lineNum := 0; ; lineNum++ {
			if lineNum > rawHTTPMaxHeaderLines {
				return out, fmt.Errorf("%w: response exceeded %d header lines", errFramingViolation, rawHTTPMaxHeaderLines)
			}
			line, lerr := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
			if lerr != nil {
				return out, fmt.Errorf("%w: %w", errFramingViolation, lerr)
			}
			if line == "" {
				break
			}
			if line[0] == ' ' || line[0] == '\t' {
				return out, fmt.Errorf("%w: obsolete line folding (obs-fold) rejected by strict HTTP/1.1 parser", errFramingViolation)
			}
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				return out, fmt.Errorf("%w: malformed header line %q", errFramingViolation, truncateForLog(line, 80))
			}
			name := line[:colon]
			if !isHTTP1Token(name) {
				return out, fmt.Errorf("%w: invalid header field name %q", errFramingViolation, truncateForLog(name, 64))
			}
			val := strings.TrimSpace(line[colon+1:])
			hdr.Add(name, val)
			lines = append(lines, name+": "+val)
		}

		if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
			out.Interim1xxCount++
			if out.Interim1xxCount > rawHTTPMax1xxResponses {
				return out, fmt.Errorf("%w: exceeded maximum %d 1xx interim responses", errFramingViolation, rawHTTPMax1xxResponses)
			}
			continue
		}

		out.Proto = proto
		out.StatusCode = code
		out.Reason = reason
		out.Headers = hdr
		out.HeaderLines = lines
		break
	}

	teValues := out.Headers.Values("Transfer-Encoding")
	clValues := out.Headers.Values("Content-Length")

	if len(teValues) > 0 && len(clValues) > 0 {
		return out, fmt.Errorf("%w: ambiguous response carries both Transfer-Encoding and Content-Length (RFC 9112 §6.3)", errFramingViolation)
	}

	var parsedCL int64 = -1
	if len(clValues) > 0 {
		for _, rawVal := range clValues {
			for _, part := range strings.Split(rawVal, ",") {
				tok := strings.TrimSpace(part)
				if tok == "" || !isAllASCIIDigits(tok) {
					return out, fmt.Errorf("%w: malformed Content-Length %q", errFramingViolation, truncateForLog(rawVal, 40))
				}
				n, err := strconv.ParseInt(tok, 10, 64)
				if err != nil || n < 0 {
					return out, fmt.Errorf("%w: invalid Content-Length %q", errFramingViolation, tok)
				}
				if parsedCL >= 0 && parsedCL != n {
					return out, fmt.Errorf("%w: conflicting Content-Length values (%d vs %d)", errFramingViolation, parsedCL, n)
				}
				parsedCL = n
			}
		}
	}

	if strings.EqualFold(requestMethod, http.MethodHead) ||
		out.StatusCode == http.StatusNoContent ||
		out.StatusCode == http.StatusNotModified ||
		out.StatusCode == http.StatusSwitchingProtocols {
		return out, nil
	}

	if len(teValues) > 0 {
		var codings []string
		for _, tv := range teValues {
			for _, c := range strings.Split(tv, ",") {
				if trimmed := strings.ToLower(strings.TrimSpace(c)); trimmed != "" {
					codings = append(codings, trimmed)
				}
			}
		}
		if len(codings) == 0 || codings[len(codings)-1] != "chunked" {
			return out, fmt.Errorf("%w: Transfer-Encoding %v does not end with chunked", errFramingViolation, teValues)
		}
		for _, c := range codings[:len(codings)-1] {
			if c == "chunked" {
				return out, fmt.Errorf("%w: chunked applied multiple times in Transfer-Encoding", errFramingViolation)
			}
		}
		out.Chunked = true
		body, truncated, cerr := readStrictChunkedBody(br, rawHTTPMaxBodyBytes)
		if cerr != nil {
			return out, cerr
		}
		out.Body = body
		out.Truncated = truncated
		return out, nil
	}

	if parsedCL >= 0 {
		if parsedCL == 0 {
			return out, nil
		}
		toRead := parsedCL
		if toRead > rawHTTPMaxBodyBytes {
			toRead = rawHTTPMaxBodyBytes
			out.Truncated = true
		}
		buf := make([]byte, toRead)
		n, rerr := io.ReadFull(br, buf)
		if rerr != nil && !errors.Is(rerr, io.ErrUnexpectedEOF) && !errors.Is(rerr, io.EOF) {
			return out, fmt.Errorf("read fixed-length body: %w", rerr)
		}
		out.Body = buf[:n]
		if int64(n) < toRead && !out.Truncated {
			return out, fmt.Errorf("%w: truncated response body (read %d of %d Content-Length bytes)", errFramingViolation, n, parsedCL)
		}
		return out, nil
	}

	// Close-delimited HTTP/1.1 body.
	raw, rerr := io.ReadAll(io.LimitReader(br, rawHTTPMaxBodyBytes+1))
	if rerr != nil {
		return out, fmt.Errorf("read close-delimited body: %w", rerr)
	}
	if len(raw) > rawHTTPMaxBodyBytes {
		raw = raw[:rawHTTPMaxBodyBytes]
		out.Truncated = true
	}
	out.Body = raw
	return out, nil
}

func readStrictChunkedBody(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var body bytes.Buffer
	truncated := false

	for {
		sizeLine, err := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
		if err != nil {
			return nil, false, fmt.Errorf("%w: read chunk size line: %w", errFramingViolation, err)
		}
		sizeHex := sizeLine
		if semi := strings.IndexByte(sizeHex, ';'); semi >= 0 {
			sizeHex = sizeHex[:semi]
		}
		sizeHex = strings.TrimSpace(sizeHex)
		if sizeHex == "" {
			return nil, false, fmt.Errorf("%w: empty chunk size", errFramingViolation)
		}
		chunkSize, perr := strconv.ParseUint(sizeHex, 16, 64)
		if perr != nil {
			return nil, false, fmt.Errorf("%w: invalid chunk size %q", errFramingViolation, truncateForLog(sizeHex, 32))
		}
		if chunkSize > 64*1024*1024 {
			return nil, false, fmt.Errorf("%w: chunk size %d exceeds 64MiB safety cap", errFramingViolation, chunkSize)
		}
		if chunkSize == 0 {
			// Consume optional trailer lines until empty line.
			for trailers := 0; ; trailers++ {
				if trailers > rawHTTPMaxHeaderLines {
					return nil, false, fmt.Errorf("%w: too many chunk trailer lines", errFramingViolation)
				}
				tline, terr := readBoundedCRLFLine(br, rawHTTPMaxHeaderLineBytes)
				if terr != nil {
					return nil, false, fmt.Errorf("%w: read chunk trailer: %w", errFramingViolation, terr)
				}
				if tline == "" {
					return body.Bytes(), truncated, nil
				}
			}
		}

		remaining := int64(chunkSize)
		for remaining > 0 {
			step := remaining
			if step > 32*1024 {
				step = 32 * 1024
			}
			tmp := make([]byte, step)
			if _, rerr := io.ReadFull(br, tmp); rerr != nil {
				return nil, false, fmt.Errorf("%w: premature EOF inside chunk data", errFramingViolation)
			}
			remaining -= step
			if body.Len() < maxBytes {
				room := maxBytes - body.Len()
				if len(tmp) <= room {
					_, _ = body.Write(tmp)
				} else {
					_, _ = body.Write(tmp[:room])
					truncated = true
				}
			} else {
				truncated = true
			}
		}
		// Require exact CRLF after chunk payload.
		var crlf [2]byte
		if _, rerr := io.ReadFull(br, crlf[:]); rerr != nil || crlf[0] != '\r' || crlf[1] != '\n' {
			return nil, false, fmt.Errorf("%w: missing CRLF terminator after chunk data", errFramingViolation)
		}
	}
}

func readBoundedCRLFLine(br *bufio.Reader, maxLen int) (string, error) {
	var buf bytes.Buffer
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) && buf.Len() > 0 {
				return strings.TrimSuffix(buf.String(), "\r"), nil
			}
			return "", err
		}
		if b == '\n' {
			s := buf.String()
			s = strings.TrimSuffix(s, "\r")
			return s, nil
		}
		if buf.Len() >= maxLen {
			return "", fmt.Errorf("%w: header/status line exceeds %d byte limit", errFramingViolation, maxLen)
		}
		_ = buf.WriteByte(b)
	}
}

func parseHTTP1StatusLine(line string) (int, string, error) {
	code, proto, _, err := parseHTTP1StatusFull(line)
	return code, proto, err
}

func parseHTTP1StatusFull(line string) (int, string, string, error) {
	if !strings.HasPrefix(line, "HTTP/1.") {
		return 0, "", "", fmt.Errorf("expected HTTP/1.x status line, got %q", truncateForLog(line, 64))
	}
	sp1 := strings.IndexByte(line, ' ')
	if sp1 < 7 {
		return 0, "", "", fmt.Errorf("malformed status line %q", truncateForLog(line, 64))
	}
	proto := line[:sp1]
	rest := strings.TrimLeft(line[sp1+1:], " ")
	if len(rest) < 3 || !isAllASCIIDigits(rest[:3]) {
		return 0, "", "", fmt.Errorf("invalid status code in %q", truncateForLog(line, 64))
	}
	if len(rest) > 3 && rest[3] != ' ' {
		return 0, "", "", fmt.Errorf("status code must be 3 digits in %q", truncateForLog(line, 64))
	}
	code, _ := strconv.Atoi(rest[:3])
	reason := ""
	if len(rest) > 4 {
		reason = rest[4:]
	}
	return code, proto, reason, nil
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func truncateForLog(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// ---------------------------------------------------------------------------
// raw_http_request tool

type rawHTTPRequestTool struct {
	*BaseTool
	set *platformToolset
}

func newRawHTTPRequestTool(set *platformToolset) *rawHTTPRequestTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":               map[string]any{"type": "string", "description": "optional task id (defaults to bound task)"},
			"method":                map[string]any{"type": "string", "description": "HTTP method token (default GET)"},
			"url":                   map[string]any{"type": "string", "description": "in-scope http(s) target URL; raw path bytes (dot-segments, double slashes, percent-encodings) are preserved without net/url collapsing"},
			"raw_path":              map[string]any{"type": "string", "description": "optional explicit wire request-target override (e.g. '/api/v1/%2e%2e/health' or '/api//v1/items?a=1')"},
			"headers":               map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"}, "description": "request headers (CR/LF prohibited)"},
			"body":                  map[string]any{"type": "string", "description": "optional request body"},
			"role":                  map[string]any{"type": "string", "description": "optional registered identity role name or 'unauth'"},
			"mutator_id":            map[string]any{"type": "string", "description": "optional task request_mutator id or name to sign/transform the request before sending"},
			"proxy_profile":         map[string]any{"type": "string", "description": "optional operator-configured egress proxy profile id"},
			"proxy_url":             map[string]any{"type": "string", "description": "optional loopback-only SOCKS5 (socks5://127.0.0.1:port) or HTTP CONNECT (http://127.0.0.1:port) proxy URL for local lab routing"},
			"timeout_seconds":       map[string]any{"type": "integer", "description": "socket timeout in seconds (default 20, max 60)"},
			"insecure":              map[string]any{"type": "boolean", "description": "skip TLS certificate verification for lab targets (default true)"},
			"update_content_length": map[string]any{"type": "boolean", "description": "auto-compute Content-Length when body is non-empty (default true)"},
			"force_retest":          map[string]any{"type": "boolean", "description": "bypass the recent-duplicate GET/HEAD preflight and send a fresh request; use only for retests after a state change or when fresh evidence is explicitly required"},
		},
		"required":             []string{"url"},
		"additionalProperties": false,
	}
	return &rawHTTPRequestTool{
		BaseTool: newPlatformBase(toolRawHTTPRequest,
			"Send a scope-checked raw HTTP/1.1 request over TCP/TLS preserving exact request-target path bytes (no net/url dot-segment collapsing), "+
				"enforce RFC 9112 response framing conformance (rejecting ambiguous Transfer-Encoding + Content-Length, conflicting Content-Length, >64KiB header lines, or >32 1xx responses), "+
				"and record the exchange in workspace traffic.",
			schema),
		set: set,
	}
}

func (t *rawHTTPRequestTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in struct {
		TaskID              string            `json:"task_id"`
		Method              string            `json:"method"`
		URL                 string            `json:"url"`
		RawPath             string            `json:"raw_path"`
		Headers             map[string]string `json:"headers"`
		Body                string            `json:"body"`
		Role                string            `json:"role"`
		MutatorID           string            `json:"mutator_id"`
		ProxyProfile        string            `json:"proxy_profile"`
		ProxyURL            string            `json:"proxy_url"`
		TimeoutSeconds      int               `json:"timeout_seconds"`
		Insecure            *bool             `json:"insecure"`
		UpdateContentLength *bool             `json:"update_content_length"`
		ForceRetest         bool              `json:"force_retest"`
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid raw_http_request input: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("invalid raw_http_request input: unexpected trailing content")
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, err
	}

	parts, err := extractRawHTTPURLParts(in.URL, in.RawPath)
	if err != nil {
		return nil, err
	}
	if err := validateRawScopeAndGate(ctx, store, task, parts); err != nil {
		return nil, err
	}

	explicitHeaders := len(in.Headers) > 0
	headers, identityRole, err := resolveRoleHeadersForSecOps(ctx, store, task.ID, in.Role, in.Headers)
	if err != nil {
		return nil, err
	}

	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = http.MethodGet
	}
	reqTarget := parts.RequestTarget
	body := in.Body

	if strings.TrimSpace(in.MutatorID) != "" {
		mutated, merr := applyTaskRequestMutator(ctx, store, task.ID, in.MutatorID, mutatorRequestInput{
			Method:  method,
			URL:     parts.Scheme + "://" + parts.Authority + reqTarget,
			Path:    reqTarget,
			Headers: headers,
			Body:    body,
		})
		if merr != nil {
			return nil, merr
		}
		headers = mutated.Headers
		body = mutated.Body
		if strings.TrimSpace(mutated.Path) != "" && mutated.Path != reqTarget {
			if strings.HasPrefix(mutated.Path, "//") || strings.Contains(mutated.Path, "#") || (mutated.Path == "*" && !strings.EqualFold(method, http.MethodOptions)) {
				return nil, fmt.Errorf("mutator produced invalid request-target path %q", truncateForLog(mutated.Path, 80))
			}
			updatedParts, perr := extractRawHTTPURLParts(parts.Scheme+"://"+parts.Authority+parts.RequestTarget, mutated.Path)
			if perr != nil {
				return nil, fmt.Errorf("mutator produced invalid path: %w", perr)
			}
			if serr := validateRawScopeAndGate(ctx, store, task, updatedParts); serr != nil {
				return nil, fmt.Errorf("mutator modified path outside authorized scope: %w", serr)
			}
			parts = updatedParts
			reqTarget = updatedParts.RequestTarget
		}
	}

	updateCL := true
	if in.UpdateContentLength != nil {
		updateCL = *in.UpdateContentLength
	}
	if !in.ForceRetest && !explicitHeaders && strings.TrimSpace(in.RawPath) == "" &&
		strings.TrimSpace(in.MutatorID) == "" && strings.TrimSpace(in.ProxyProfile) == "" &&
		strings.TrimSpace(in.ProxyURL) == "" && strings.TrimSpace(body) == "" &&
		(method == http.MethodGet || method == http.MethodHead) {
		wireURL := parts.Scheme + "://" + parts.Authority + reqTarget
		if recent, age, ok := recentDuplicateGET(ctx, store, task.ID, method, wireURL, identityRole); ok {
			return &types.ToolResult{Output: formatRawDuplicateReuse(*recent, age), ToolUseID: toolUseID(toolCtx)}, nil
		}
	}
	wireReq, wireHdrs, err := buildRawHTTP11RequestBytes(method, reqTarget, parts.Authority, headers, body, updateCL)
	if err != nil {
		return nil, err
	}

	timeoutSec := in.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 20
	}
	if timeoutSec > 60 {
		timeoutSec = 60
	}
	timeout := time.Duration(timeoutSec) * time.Second
	insecure := true
	if in.Insecure != nil {
		insecure = *in.Insecure
	}

	start := time.Now()
	conn, profileID, err := dialRawHTTP11Conn(ctx, toolRawHTTPRequest, task, parts, in.ProxyProfile, in.ProxyURL, timeout, insecure)
	if err != nil {
		return nil, fmt.Errorf("dial target %s: %w", parts.Authority, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	if _, err := conn.Write(wireReq); err != nil {
		return nil, fmt.Errorf("write raw HTTP/1.1 request: %w", err)
	}

	resp, rerr := readStrictHTTP11Response(conn, method)
	elapsed := time.Since(start).Milliseconds()
	if rerr != nil {
		return nil, rerr
	}

	fullWireURL := parts.Scheme + "://" + parts.Authority + reqTarget
	respBodyStr := string(resp.Body)
	if resp.Truncated {
		respBodyStr += "\n...[truncated]"
	}
	trf, terr := store.AddTraffic(ctx, platform.Traffic{
		TaskID:          task.ID,
		Method:          method,
		URL:             fullWireURL,
		Host:            parts.Authority,
		Path:            parts.PathOnly,
		StatusCode:      resp.StatusCode,
		RequestHeaders:  mapToHeaderText(platform.RedactHeadersMap(wireHdrs)),
		RequestBody:     body,
		ResponseHeaders: headerToText(resp.Headers),
		ResponseBody:    respBodyStr,
		DurationMS:      elapsed,
		Source:          toolRawHTTPRequest,
		ProxyProfile:    profileID,
		IdentityRole:    identityRole,
	})
	if terr != nil {
		return nil, fmt.Errorf("record traffic: %w", terr)
	}

	redactedRespHdrs := make(map[string]string, len(resp.Headers))
	for k, vals := range resp.Headers {
		redactedRespHdrs[k] = platform.RedactHeaderValue(k, strings.Join(vals, ", "))
	}
	bodyPreview := clipString(respBodyStr, maxHTTPOutputChars)
	if trf.IsBinary {
		bodyPreview = fmt.Sprintf("[binary response: %d bytes, blob_ref=%s]", len(resp.Body), trf.ResponseBlobRef)
	}

	out := map[string]any{
		"traffic_id":        trf.ID,
		"protocol":          resp.Proto,
		"status_code":       resp.StatusCode,
		"reason":            resp.Reason,
		"raw_path_sent":     reqTarget,
		"interim_1xx_count": resp.Interim1xxCount,
		"chunked":           resp.Chunked,
		"duration_ms":       elapsed,
		"response_headers":  redactedRespHdrs,
		"body_bytes":        len(resp.Body),
		"is_binary":         trf.IsBinary,
		"response_blob_ref": trf.ResponseBlobRef,
		"body_preview":      bodyPreview,
	}
	pretty, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return nil, err
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}
