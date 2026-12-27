package egress

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrProxyKillSwitch is returned for all outbound traffic once a pinned
// upstream proxy disconnects. Egress stays fail-closed (never falling back to
// direct local NIC connections) until the operator reconnects or clears it.
var ErrProxyKillSwitch = errors.New("egress kill-switch locked: upstream proxy disconnected")

const defaultProxyHealthInterval = 2500 * time.Millisecond

// UpstreamConfig defines a hard-pinned outbound proxy for all egress traffic.
type UpstreamConfig struct {
	URL           string
	IncludeLLM    bool
	ProbeInterval time.Duration
}

// UpstreamStatus describes the live state of the pinned upstream proxy and
// fail-closed kill-switch.
type UpstreamStatus struct {
	Enabled     bool      `json:"enabled"`
	URL         string    `json:"url,omitempty"` // credentials redacted
	Scheme      string    `json:"scheme,omitempty"`
	Addr        string    `json:"addr,omitempty"`
	HasAuth     bool      `json:"hasAuth,omitempty"`
	IncludeLLM  bool      `json:"includeLlm,omitempty"`
	Locked      bool      `json:"locked"`
	LockReason  string    `json:"lockReason,omitempty"`
	LockedAt    time.Time `json:"lockedAt,omitempty"`
	LastHealthy time.Time `json:"lastHealthy,omitempty"`
}

type parsedUpstream struct {
	rawURL        string
	redactedURL   string
	scheme        string // socks5 | socks5h | http | https
	hostPort      string
	serverName    string
	username      string
	password      string
	includeLLM    bool
	probeInterval time.Duration
}

type upstreamTransportError struct {
	err error
}

func (e *upstreamTransportError) Error() string { return e.err.Error() }
func (e *upstreamTransportError) Unwrap() error { return e.err }

func wrapUpstreamErr(err error) error {
	if err == nil {
		return nil
	}
	return &upstreamTransportError{err: err}
}

func isUpstreamTransportErr(err error) bool {
	var target *upstreamTransportError
	return errors.As(err, &target)
}

func parseUpstreamConfig(cfg UpstreamConfig) (*parsedUpstream, error) {
	raw := strings.TrimSpace(cfg.URL)
	if raw == "" {
		return nil, fmt.Errorf("proxy URL is required (e.g. socks5://127.0.0.1:1080 or http://127.0.0.1:8080)")
	}
	if !strings.Contains(raw, "://") {
		return nil, fmt.Errorf("proxy URL %q must include scheme (socks5://, socks5h://, http://, or https://)", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid proxy URL: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "socks5", "socks5h", "http", "https":
	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q; supported: socks5, socks5h, http, https", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return nil, fmt.Errorf("proxy URL %q is missing host", raw)
	}
	port := strings.TrimSpace(u.Port())
	if port == "" {
		switch scheme {
		case "socks5", "socks5h":
			port = "1080"
		case "https":
			port = "443"
		default:
			port = "8080"
		}
	}
	if n, perr := strconv.Atoi(port); perr != nil || n <= 0 || n > 65535 {
		return nil, fmt.Errorf("invalid proxy port %q", port)
	}

	var user, pass string
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	redacted := *u
	// Never echo URL paths/queries/fragments in status, errors or lock reasons:
	// some proxies embed tokens there. Only scheme://[user@]host:port is shown.
	redacted.Path = ""
	redacted.RawPath = ""
	redacted.RawQuery = ""
	redacted.ForceQuery = false
	redacted.Fragment = ""
	if u.User != nil {
		if user != "" {
			redacted.User = url.User(user)
		} else {
			redacted.User = nil
		}
	}

	interval := cfg.ProbeInterval
	if interval <= 0 {
		interval = defaultProxyHealthInterval
	}

	return &parsedUpstream{
		rawURL:        raw,
		redactedURL:   redacted.String(),
		scheme:        scheme,
		hostPort:      net.JoinHostPort(host, port),
		serverName:    host,
		username:      user,
		password:      pass,
		includeLLM:    cfg.IncludeLLM,
		probeInterval: interval,
	}, nil
}

// trackedConn wraps an active outbound connection so the gateway can sever all
// open tunnels instantaneously the moment the upstream proxy kill-switch trips.
type trackedConn struct {
	net.Conn
	gw   *Gateway
	once sync.Once
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		if c.gw != nil {
			c.gw.untrackConn(c)
		}
		err = c.Conn.Close()
	})
	return err
}

func (g *Gateway) trackConn(conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	tc := &trackedConn{Conn: conn, gw: g}
	g.connMu.Lock()
	if g.activeConns == nil {
		g.activeConns = make(map[*trackedConn]struct{})
	}
	g.activeConns[tc] = struct{}{}
	g.connMu.Unlock()
	return tc
}

func (g *Gateway) untrackConn(tc *trackedConn) {
	g.connMu.Lock()
	delete(g.activeConns, tc)
	g.connMu.Unlock()
}

// CloseActiveConns immediately terminates every in-flight outbound tunnel/socket.
func (g *Gateway) CloseActiveConns() int {
	if g == nil {
		return 0
	}
	g.connMu.Lock()
	conns := make([]*trackedConn, 0, len(g.activeConns))
	for tc := range g.activeConns {
		conns = append(conns, tc)
	}
	g.activeConns = make(map[*trackedConn]struct{})
	g.connMu.Unlock()

	for _, tc := range conns {
		_ = tc.Conn.Close()
	}
	return len(conns)
}

// SetUpstream validates, probes, and pins an upstream outbound proxy. If the
// initial probe fails, SetUpstream returns an error without mutating an
// uncluttered session — unless lockOnFail is true (used at startup when a
// required proxy was passed via --proxy), which immediately engages the
// fail-closed kill-switch so zero packets ever leak out directly.
func (g *Gateway) SetUpstream(ctx context.Context, cfg UpstreamConfig, lockOnFail bool) (UpstreamStatus, error) {
	if g == nil {
		return UpstreamStatus{}, fmt.Errorf("egress gateway is not initialized")
	}
	parsed, err := parseUpstreamConfig(cfg)
	if err != nil {
		return UpstreamStatus{}, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	probeErr := probeUpstreamEndpoint(ctx, parsed, minDuration(g.cfg.DialTimeout, 6*time.Second))
	if probeErr != nil && !lockOnFail {
		return g.UpstreamStatus(), fmt.Errorf("upstream proxy %s unreachable: %w", parsed.redactedURL, probeErr)
	}

	g.stopWatchdog()
	g.CloseActiveConns()

	g.upMu.Lock()
	g.upstream = parsed
	if probeErr != nil {
		g.killSwitchLocked = true
		g.killSwitchReason = fmt.Sprintf("startup proxy %s unreachable: %v", parsed.redactedURL, probeErr)
		g.killSwitchAt = time.Now()
	} else {
		g.killSwitchLocked = false
		g.killSwitchReason = ""
		g.killSwitchAt = time.Time{}
		g.lastHealthyAt = time.Now()
	}
	status := g.upstreamStatusLocked()
	g.upMu.Unlock()

	if probeErr == nil {
		g.startWatchdog(parsed)
		return status, nil
	}
	return status, fmt.Errorf("upstream proxy %s unreachable (kill-switch locked): %w", parsed.redactedURL, probeErr)
}

// ReconnectUpstream re-probes the currently configured upstream proxy and
// unlocks the kill-switch only if connectivity is restored.
func (g *Gateway) ReconnectUpstream(ctx context.Context) (UpstreamStatus, error) {
	if g == nil {
		return UpstreamStatus{}, fmt.Errorf("egress gateway is not initialized")
	}
	g.upMu.RLock()
	up := g.upstream
	g.upMu.RUnlock()
	if up == nil {
		return g.UpstreamStatus(), fmt.Errorf("no upstream proxy is configured")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := probeUpstreamEndpoint(ctx, up, minDuration(g.cfg.DialTimeout, 6*time.Second)); err != nil {
		return g.UpstreamStatus(), fmt.Errorf("proxy %s is still unreachable: %w", up.redactedURL, err)
	}

	g.stopWatchdog()
	g.upMu.Lock()
	g.killSwitchLocked = false
	g.killSwitchReason = ""
	g.killSwitchAt = time.Time{}
	g.lastHealthyAt = time.Now()
	status := g.upstreamStatusLocked()
	g.upMu.Unlock()

	g.startWatchdog(up)
	return status, nil
}

// ClearUpstream explicitly removes the pinned upstream proxy, unlocks the
// kill-switch, and closes existing proxy tunnels.
func (g *Gateway) ClearUpstream() UpstreamStatus {
	if g == nil {
		return UpstreamStatus{}
	}
	g.stopWatchdog()
	g.CloseActiveConns()

	g.upMu.Lock()
	g.upstream = nil
	g.killSwitchLocked = false
	g.killSwitchReason = ""
	g.killSwitchAt = time.Time{}
	g.lastHealthyAt = time.Time{}
	status := g.upstreamStatusLocked()
	g.upMu.Unlock()
	return status
}

// SetUpstreamIncludeLLM updates whether model API calls also route through the
// currently pinned upstream proxy.
func (g *Gateway) SetUpstreamIncludeLLM(include bool) (UpstreamStatus, error) {
	if g == nil {
		return UpstreamStatus{}, fmt.Errorf("egress gateway is not initialized")
	}
	g.upMu.Lock()
	defer g.upMu.Unlock()
	if g.upstream == nil {
		return g.upstreamStatusLocked(), fmt.Errorf("no upstream proxy is configured")
	}
	cp := *g.upstream
	cp.includeLLM = include
	g.upstream = &cp
	return g.upstreamStatusLocked(), nil
}

// UpstreamStatus returns a thread-safe snapshot of upstream proxy & kill-switch state.
func (g *Gateway) UpstreamStatus() UpstreamStatus {
	if g == nil {
		return UpstreamStatus{}
	}
	g.upMu.RLock()
	defer g.upMu.RUnlock()
	return g.upstreamStatusLocked()
}

// HasPinnedUpstreamOrLock reports whether outbound traffic must be routed
// through an upstream proxy or blocked by an engaged kill-switch.
func (g *Gateway) HasPinnedUpstreamOrLock() bool {
	if g == nil {
		return false
	}
	g.upMu.RLock()
	defer g.upMu.RUnlock()
	return g.upstream != nil || g.killSwitchLocked
}

func (g *Gateway) upstreamStatusLocked() UpstreamStatus {
	st := UpstreamStatus{
		Locked:      g.killSwitchLocked,
		LockReason:  g.killSwitchReason,
		LockedAt:    g.killSwitchAt,
		LastHealthy: g.lastHealthyAt,
	}
	if g.upstream != nil {
		st.Enabled = true
		st.URL = g.upstream.redactedURL
		st.Scheme = g.upstream.scheme
		st.Addr = g.upstream.hostPort
		st.HasAuth = g.upstream.username != ""
		st.IncludeLLM = g.upstream.includeLLM
	}
	return st
}

func (g *Gateway) checkKillSwitch() error {
	g.upMu.RLock()
	locked := g.killSwitchLocked
	reason := g.killSwitchReason
	g.upMu.RUnlock()
	if !locked {
		return nil
	}
	if reason != "" {
		return fmt.Errorf("%w (%s)", ErrProxyKillSwitch, reason)
	}
	return ErrProxyKillSwitch
}

func (g *Gateway) tripKillSwitch(reason string) {
	g.upMu.Lock()
	if g.killSwitchLocked {
		g.upMu.Unlock()
		return
	}
	g.killSwitchLocked = true
	g.killSwitchReason = strings.TrimSpace(reason)
	g.killSwitchAt = time.Now()
	status := g.upstreamStatusLocked()
	g.upMu.Unlock()

	// Sever every open proxy/outbound TCP socket immediately.
	g.CloseActiveConns()
	g.stopWatchdog()

	if g.cfg.OnProxyDisconnect != nil {
		onDisc := g.cfg.OnProxyDisconnect
		g.spawnCallback(func() { onDisc(status) })
	}
}

func (g *Gateway) startWatchdog(up *parsedUpstream) {
	if g == nil || up == nil {
		return
	}
	g.wdMu.Lock()
	if g.wdCancel != nil {
		g.wdCancel()
	}
	wdCtx, cancel := context.WithCancel(g.ctx)
	done := make(chan struct{})
	g.wdCancel = cancel
	g.wdDone = done
	g.wdMu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(up.probeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-wdCtx.Done():
				return
			case <-ticker.C:
				g.upMu.RLock()
				current := g.upstream
				locked := g.killSwitchLocked
				g.upMu.RUnlock()
				if locked || current != up {
					return
				}
				probeTimeout := minDuration(g.cfg.DialTimeout, 3*time.Second)
				if err := probeUpstreamEndpoint(wdCtx, up, probeTimeout); err != nil {
					if wdCtx.Err() != nil {
						return
					}
					g.tripKillSwitch(fmt.Sprintf("proxy %s disconnected: %v", up.redactedURL, err))
					return
				}
				g.upMu.Lock()
				if g.upstream == up && !g.killSwitchLocked {
					g.lastHealthyAt = time.Now()
				}
				g.upMu.Unlock()
			}
		}
	}()
}

func (g *Gateway) stopWatchdog() {
	if g == nil {
		return
	}
	g.wdMu.Lock()
	cancel := g.wdCancel
	done := g.wdDone
	g.wdCancel = nil
	g.wdDone = nil
	g.wdMu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// DialUpstreamOnly dials targetHostPort strictly through the pinned upstream
// proxy without applying target ScopePolicy domain checks. It is used for model
// API calls when IncludeLLM is enabled: DNS resolves on the upstream proxy and
// any proxy disconnect immediately engages the fail-closed kill-switch.
func (g *Gateway) DialUpstreamOnly(ctx context.Context, network, targetHostPort string) (net.Conn, error) {
	if g == nil {
		return nil, fmt.Errorf("egress gateway unavailable")
	}
	if err := g.checkKillSwitch(); err != nil {
		return nil, err
	}
	g.upMu.RLock()
	up := g.upstream
	g.upMu.RUnlock()
	if up == nil {
		dialer := &net.Dialer{Timeout: g.cfg.DialTimeout}
		conn, err := dialer.DialContext(ctx, network, targetHostPort)
		if err != nil {
			return nil, err
		}
		return g.trackConn(conn), nil
	}
	return g.dialThroughUpstream(ctx, up, targetHostPort)
}

func (g *Gateway) dialThroughUpstream(ctx context.Context, up *parsedUpstream, targetHostPort string) (net.Conn, error) {
	if err := g.checkKillSwitch(); err != nil {
		return nil, err
	}
	conn, err := dialUpstreamTunnel(ctx, up, targetHostPort, g.cfg.DialTimeout)
	if err != nil {
		if ctx.Err() == nil && isUpstreamTransportErr(err) {
			g.tripKillSwitch(fmt.Sprintf("proxy %s transport failure: %v", up.redactedURL, err))
			return nil, fmt.Errorf("%w: %w", ErrProxyKillSwitch, err)
		}
		return nil, err
	}
	g.upMu.Lock()
	if g.upstream == up && !g.killSwitchLocked {
		g.lastHealthyAt = time.Now()
	}
	g.upMu.Unlock()
	return g.trackConn(conn), nil
}

func probeUpstreamEndpoint(ctx context.Context, up *parsedUpstream, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", up.hostPort)
	if err != nil {
		return err
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	if up.scheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: up.serverName})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return err
		}
		_ = tlsConn.Close()
		return nil
	}
	if up.scheme == "socks5" || up.scheme == "socks5h" {
		// Perform SOCKS5 method negotiation + optional auth so a broken SSH -D
		// tunnel or dead SOCKS5 backend is caught immediately even if the local
		// listener still accepts TCP sockets.
		if err := negotiateSOCKS5Auth(rawConn, up.username, up.password); err != nil {
			return err
		}
	}
	return nil
}

func dialUpstreamTunnel(ctx context.Context, up *parsedUpstream, targetHostPort string, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	rawConn, err := dialer.DialContext(ctx, "tcp", up.hostPort)
	if err != nil {
		return nil, wrapUpstreamErr(fmt.Errorf("connect proxy %s: %w", up.hostPort, err))
	}

	conn := rawConn
	if up.scheme == "https" {
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: up.serverName})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, wrapUpstreamErr(fmt.Errorf("TLS handshake with proxy %s: %w", up.hostPort, err))
		}
		conn = tlsConn
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	switch up.scheme {
	case "socks5", "socks5h":
		if err := handshakeSOCKS5Connect(conn, targetHostPort, up.username, up.password); err != nil {
			_ = conn.Close()
			return nil, err
		}
	case "http", "https":
		bufferedConn, err := handshakeHTTPConnect(conn, targetHostPort, up.username, up.password)
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = bufferedConn
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func negotiateSOCKS5Auth(conn net.Conn, username, password string) error {
	var greeting []byte
	if username != "" {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return wrapUpstreamErr(fmt.Errorf("write SOCKS5 greeting: %w", err))
	}
	choice := make([]byte, 2)
	if _, err := io.ReadFull(conn, choice); err != nil {
		return wrapUpstreamErr(fmt.Errorf("read SOCKS5 greeting reply: %w", err))
	}
	if choice[0] != 0x05 {
		return wrapUpstreamErr(fmt.Errorf("invalid SOCKS5 version 0x%02x from proxy", choice[0]))
	}
	switch choice[1] {
	case 0x00:
		return nil
	case 0x02:
		if len(username) > 255 || len(password) > 255 {
			return wrapUpstreamErr(fmt.Errorf("SOCKS5 credentials exceed 255 bytes"))
		}
		authReq := make([]byte, 0, 3+len(username)+len(password))
		authReq = append(authReq, 0x01, byte(len(username)))
		authReq = append(authReq, []byte(username)...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, []byte(password)...)
		if _, err := conn.Write(authReq); err != nil {
			return wrapUpstreamErr(fmt.Errorf("write SOCKS5 auth: %w", err))
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			return wrapUpstreamErr(fmt.Errorf("read SOCKS5 auth reply: %w", err))
		}
		if authResp[1] != 0x00 {
			return wrapUpstreamErr(fmt.Errorf("SOCKS5 proxy authentication rejected"))
		}
		return nil
	default:
		return wrapUpstreamErr(fmt.Errorf("SOCKS5 proxy rejected authentication methods (0x%02x)", choice[1]))
	}
}

func handshakeSOCKS5Connect(conn net.Conn, targetHostPort, username, password string) error {
	if err := negotiateSOCKS5Auth(conn, username, password); err != nil {
		return err
	}
	host, portStr, err := net.SplitHostPort(targetHostPort)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", targetHostPort, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return fmt.Errorf("invalid target port %q", portStr)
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
			return fmt.Errorf("target hostname %q exceeds 255 bytes", host)
		}
		// Always use ATYP=0x03 domain addressing so DNS resolves on the proxy
		// exit node with zero host-side DNS leak.
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	req = append(req, portBytes[:]...)

	if _, err := conn.Write(req); err != nil {
		return wrapUpstreamErr(fmt.Errorf("write SOCKS5 CONNECT: %w", err))
	}

	respHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, respHdr); err != nil {
		return wrapUpstreamErr(fmt.Errorf("read SOCKS5 CONNECT reply: %w", err))
	}
	if respHdr[0] != 0x05 {
		return wrapUpstreamErr(fmt.Errorf("invalid SOCKS5 reply version 0x%02x", respHdr[0]))
	}

	// Drain BND.ADDR + BND.PORT before inspecting REP.
	var addrLen int
	switch respHdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return wrapUpstreamErr(fmt.Errorf("read SOCKS5 bind domain len: %w", err))
		}
		addrLen = int(lb[0])
	default:
		return wrapUpstreamErr(fmt.Errorf("unknown SOCKS5 address type 0x%02x", respHdr[3]))
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return wrapUpstreamErr(fmt.Errorf("read SOCKS5 bind address: %w", err))
	}

	if respHdr[1] != 0x00 {
		// Note: target-level errors (e.g. 0x05 connection refused by target
		// port) come from a healthy proxy and must NOT trip the proxy
		// disconnect kill-switch.
		return fmt.Errorf("SOCKS5 target connect failed (code 0x%02x) for %s", respHdr[1], targetHostPort)
	}
	return nil
}

type bufferedNetConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedNetConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func handshakeHTTPConnect(conn net.Conn, targetHostPort, username, password string) (net.Conn, error) {
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetHostPort, targetHostPort)
	if username != "" || password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", token)
	}
	req.WriteString("Proxy-Connection: Keep-Alive\r\n\r\n")

	if _, err := io.WriteString(conn, req.String()); err != nil {
		return nil, wrapUpstreamErr(fmt.Errorf("write HTTP CONNECT to proxy: %w", err))
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, wrapUpstreamErr(fmt.Errorf("read HTTP CONNECT reply from proxy: %w", err))
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}
	if resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, wrapUpstreamErr(fmt.Errorf("HTTP proxy authentication required (407)"))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP proxy CONNECT %s returned %s", targetHostPort, resp.Status)
	}
	if br.Buffered() > 0 {
		return &bufferedNetConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if a < b {
		return a
	}
	return b
}

// UpstreamProbeReport summarizes a non-mutating pre-flight connectivity check
// against a candidate outbound proxy endpoint and optional Model API host:port.
type UpstreamProbeReport struct {
	ResolvedURL      string
	RedactedURL      string
	Scheme           string
	AutoDetected     bool
	HandshakeOK      bool
	HandshakeLatency time.Duration
	HandshakeErr     string
	LLMTarget        string
	LLMTested        bool
	LLMReachable     bool
	LLMLatency       time.Duration
	LLMErr           string
}

// ProbeUpstream validates proxy reachability (and auto-detects socks5h:// vs
// http:// when rawURL has no scheme) plus optional tunnel reachability to
// llmTargetHostPort without mutating active gateway state.
func ProbeUpstream(ctx context.Context, rawURL, llmTargetHostPort string) (UpstreamProbeReport, error) {
	raw := strings.TrimSpace(rawURL)
	if raw == "" {
		return UpstreamProbeReport{}, fmt.Errorf("proxy_url is required")
	}

	var candidates []string
	autoDetect := false
	if strings.Contains(raw, "://") {
		candidates = []string{raw}
	} else {
		autoDetect = true
		candidates = []string{"socks5h://" + raw, "http://" + raw}
	}

	var chosen *parsedUpstream
	var hsLatency time.Duration
	var lastErr error
	for _, cand := range candidates {
		up, perr := parseUpstreamConfig(UpstreamConfig{URL: cand})
		if perr != nil {
			lastErr = perr
			continue
		}
		start := time.Now()
		if err := probeUpstreamEndpoint(ctx, up, 2500*time.Millisecond); err != nil {
			lastErr = err
			if chosen == nil {
				chosen = up
				hsLatency = time.Since(start)
			}
			continue
		}
		// For HTTP proxies without TLS/SOCKS5 greeting, probeUpstreamEndpoint only
		// verifies TCP accept; when auto-detecting scheme, socks5h:// is tested first,
		// so falling through to http:// means the listener accepted TCP cleanly.
		chosen = up
		hsLatency = time.Since(start)
		lastErr = nil
		break
	}

	if chosen == nil {
		return UpstreamProbeReport{}, lastErr
	}
	rep := UpstreamProbeReport{
		ResolvedURL:      chosen.rawURL,
		RedactedURL:      chosen.redactedURL,
		Scheme:           chosen.scheme,
		AutoDetected:     autoDetect,
		HandshakeOK:      lastErr == nil,
		HandshakeLatency: hsLatency,
	}
	if lastErr != nil {
		rep.HandshakeErr = lastErr.Error()
		return rep, nil
	}

	llmHostPort := strings.TrimSpace(llmTargetHostPort)
	if llmHostPort != "" {
		rep.LLMTarget = llmHostPort
		rep.LLMTested = true
		start := time.Now()
		conn, terr := dialUpstreamTunnel(ctx, chosen, llmHostPort, 3500*time.Millisecond)
		rep.LLMLatency = time.Since(start)
		if terr != nil {
			rep.LLMReachable = false
			rep.LLMErr = terr.Error()
		} else {
			_ = conn.Close()
			rep.LLMReachable = true
		}
	}
	return rep, nil
}
