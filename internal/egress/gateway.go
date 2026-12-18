// Package egress implements an in-process scope-enforcing outbound proxy
// (HTTP forward proxy, HTTPS CONNECT tunnel, and SOCKS5 on a single local port).
//
// All external tools (Bash subprocesses, Python/Node MCP servers, container
// runners) route outbound traffic through this gateway so that:
//  1. Out-of-scope domains, excluded paths, and unauthorized ports are blocked at the network edge.
//  2. DNS resolution happens inside the gateway and resolved IPs are checked before dialing,
//     preventing DNS rebinding, 302 redirect escapes, and cloud-metadata SSRF pivots.
//  3. Per-host request rates are throttled and 403/429 WAF storms trigger an automatic cooldown.
//  4. Plain HTTP exchanges are automatically redacted and recorded in the workspace traffic store.
package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	// maxCapturedBodyBytes limits only what is stored in the traffic capture.
	// Forwarded request/response bodies are streamed in full (the previous code
	// silently forwarded only this many bytes and rewrote Content-Length, which
	// corrupted large uploads/downloads/evidence).
	maxCapturedBodyBytes = 256 * 1024
	// Responses up to this size are read fully so the traffic record is
	// committed before the client sees the last byte (clients query the store
	// immediately after a request). Larger/unknown-length bodies stream through
	// without truncation and are recorded after the final byte is forwarded.
	maxBufferedResponseBytes = 4 * 1024 * 1024
	defaultWAFWindowSize     = 10
	defaultWAFCoolDown       = 25 * time.Second
)

// captureBuffer tees a streamed body into a bounded capture buffer while
// always reporting the full byte count so truncation can be recorded explicitly.
type captureBuffer struct {
	buf       bytes.Buffer
	limit     int
	total     int64
	truncated bool
}

func (c *captureBuffer) Write(p []byte) (int, error) {
	c.total += int64(len(p))
	if remaining := c.limit - c.buf.Len(); remaining > 0 {
		if len(p) <= remaining {
			_, _ = c.buf.Write(p)
		} else {
			_, _ = c.buf.Write(p[:remaining])
		}
	}
	if c.total > int64(c.buf.Len()) {
		c.truncated = true
	}
	return len(p), nil
}

func (c *captureBuffer) String() string { return c.buf.String() }

// appendCaptureMetadata appends explicit truncation markers to captured headers
// so evidence viewers and traffic search never mistake a bounded capture for the
// complete exchange.
func appendCaptureMetadata(headers string, capture *captureBuffer) string {
	if capture == nil || !capture.truncated {
		return headers
	}
	marker := fmt.Sprintf("X-Pwnterm-Capture-Truncated: true\nX-Pwnterm-Captured-Bytes: %d\nX-Pwnterm-Original-Bytes: %d",
		capture.buf.Len(), capture.total)
	if strings.TrimSpace(headers) == "" {
		return marker
	}
	return headers + "\n" + marker
}

// ErrScopeDenied is returned when a target violates the active ScopePolicy.
var ErrScopeDenied = errors.New("egress scope denied")

// ErrWAFCircuitOpen is returned when a target host is cooling down after a 403/429 storm.
var ErrWAFCircuitOpen = errors.New("egress WAF circuit breaker open")

// BlockedEvent records a single denied connection or request for telemetry and audit.
type BlockedEvent struct {
	TaskID    string    `json:"taskId,omitempty"`
	Target    string    `json:"target"`
	Reason    string    `json:"reason"`
	Timestamp time.Time `json:"timestamp"`
}

// Stats summarizes gateway enforcement metrics.
type Stats struct {
	ListenAddr      string         `json:"listenAddr"`
	AllowedRequests int64          `json:"allowedRequests"`
	BlockedRequests int64          `json:"blockedRequests"`
	WAFBlocks       int64          `json:"wafBlocks"`
	RecentBlocked   []BlockedEvent `json:"recentBlocked,omitempty"`
	Upstream        UpstreamStatus `json:"upstream"`
}

// PolicyResolver returns the currently active task ID and ScopePolicy.
// Returning taskID == "" with an empty policy indicates no engagement is bound.
type PolicyResolver func(ctx context.Context) (taskID string, policy platform.ScopePolicy, enforce bool, err error)

// Config configures a Gateway instance.
type Config struct {
	ListenAddr   string // defaults to "127.0.0.1:0"
	Resolver     PolicyResolver
	TrafficStore *platform.Store
	DialTimeout  time.Duration
	WAFCoolDown  time.Duration
	// LookupIP overrides DNS lookup in tests.
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
	// OnBlock is notified asynchronously whenever a request is blocked or WAF circuit trips.
	OnBlock func(BlockedEvent)
	// OnProxyDisconnect is invoked once whenever a pinned upstream proxy disconnects
	// and engages the fail-closed egress kill-switch.
	OnProxyDisconnect func(UpstreamStatus)
}

type hostGuard struct {
	mu           sync.Mutex
	nextSlot     time.Time
	recentCodes  []int
	cooldownTill time.Time
}

// Gateway is the local multiplexing HTTP/CONNECT/SOCKS5 scope proxy.
type Gateway struct {
	cfg      Config
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	allowedCount atomic.Int64
	blockedCount atomic.Int64
	wafCount     atomic.Int64

	mu            sync.Mutex
	hosts         map[string]*hostGuard
	recentBlocked []BlockedEvent

	upMu             sync.RWMutex
	upstream         *parsedUpstream
	killSwitchLocked bool
	killSwitchReason string
	killSwitchAt     time.Time
	lastHealthyAt    time.Time

	wdMu     sync.Mutex
	wdCancel context.CancelFunc
	wdDone   chan struct{}

	connMu      sync.Mutex
	activeConns map[*trackedConn]struct{}
}

// New creates and starts an egress Gateway on a local loopback port.
func New(parentCtx context.Context, cfg Config) (*Gateway, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.WAFCoolDown <= 0 {
		cfg.WAFCoolDown = defaultWAFCoolDown
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen egress gateway: %w", err)
	}
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	g := &Gateway{
		cfg:      cfg,
		listener: ln,
		ctx:      ctx,
		cancel:   cancel,
		hosts:    make(map[string]*hostGuard),
	}
	g.wg.Add(1)
	go g.acceptLoop()
	return g, nil
}

// Addr returns the bound "127.0.0.1:<port>" address.
func (g *Gateway) Addr() string {
	if g == nil || g.listener == nil {
		return ""
	}
	return g.listener.Addr().String()
}

// HTTPProxyURL returns "http://127.0.0.1:<port>".
func (g *Gateway) HTTPProxyURL() string {
	if addr := g.Addr(); addr != "" {
		return "http://" + addr
	}
	return ""
}

// SOCKS5ProxyURL returns "socks5h://127.0.0.1:<port>" (remote DNS resolution).
func (g *Gateway) SOCKS5ProxyURL() string {
	if addr := g.Addr(); addr != "" {
		return "socks5h://" + addr
	}
	return ""
}

// ApplyEnv injects proxy environment variables into a subprocess env slice and
// clears NO_PROXY so shell tools cannot bypass scope enforcement.
func (g *Gateway) ApplyEnv(env []string) []string {
	if g == nil || g.Addr() == "" {
		return env
	}
	httpURL := g.HTTPProxyURL()
	socksURL := g.SOCKS5ProxyURL()
	overrides := map[string]string{
		"HTTP_PROXY":           httpURL,
		"http_proxy":           httpURL,
		"HTTPS_PROXY":          httpURL,
		"https_proxy":          httpURL,
		"ALL_PROXY":            socksURL,
		"all_proxy":            socksURL,
		"NO_PROXY":             "",
		"no_proxy":             "",
		"PWNTERM_EGRESS_PROXY": httpURL,
	}
	out := make([]string, 0, len(env)+len(overrides))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			out = append(out, entry)
			continue
		}
		if _, exists := overrides[key]; exists {
			continue
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}

// Stats returns a snapshot of gateway counters and recent blocked events.
func (g *Gateway) Stats() Stats {
	if g == nil {
		return Stats{}
	}
	g.mu.Lock()
	recent := append([]BlockedEvent(nil), g.recentBlocked...)
	g.mu.Unlock()
	return Stats{
		ListenAddr:      g.Addr(),
		AllowedRequests: g.allowedCount.Load(),
		BlockedRequests: g.blockedCount.Load(),
		WAFBlocks:       g.wafCount.Load(),
		RecentBlocked:   recent,
		Upstream:        g.UpstreamStatus(),
	}
}

// Close shuts down the listener and active loops cleanly.
func (g *Gateway) Close() error {
	if g == nil {
		return nil
	}
	g.stopWatchdog()
	g.CloseActiveConns()
	g.cancel()
	var err error
	if g.listener != nil {
		err = g.listener.Close()
	}
	g.wg.Wait()
	return err
}

// DialScoped validates targetURLOrAddr against the active ScopePolicy, enforces
// rate-limiting and WAF circuit breaking, and either tunnels through the
// hard-pinned upstream proxy (with remote DNS resolution and zero direct
// fallback) or resolves DNS locally, validates the destination IP against
// DNS-rebinding/metadata pivots, and dials the validated IP directly.
func (g *Gateway) DialScoped(ctx context.Context, targetForScope, hostPort string) (net.Conn, string, error) {
	taskID, policy, enforce, err := g.resolvePolicy(ctx)
	if err != nil {
		g.recordBlock(taskID, targetForScope, "policy resolution error: "+err.Error(), false)
		return nil, taskID, fmt.Errorf("%w: %w", ErrScopeDenied, err)
	}

	if ksErr := g.checkKillSwitch(); ksErr != nil {
		g.recordBlock(taskID, targetForScope, ksErr.Error(), false)
		return nil, taskID, ksErr
	}

	host, port, splitErr := net.SplitHostPort(hostPort)
	if splitErr != nil {
		host = hostPort
		port = "80"
	}

	if enforce {
		if ok, reason := platform.EvaluateScope(policy, targetForScope); !ok {
			g.recordBlock(taskID, targetForScope, reason, false)
			return nil, taskID, fmt.Errorf("%w: %s", ErrScopeDenied, reason)
		}
		if err := g.checkHostGuard(ctx, host, policy); err != nil {
			isWAF := errors.Is(err, ErrWAFCircuitOpen)
			g.recordBlock(taskID, targetForScope, err.Error(), isWAF)
			return nil, taskID, err
		}
	}

	g.upMu.RLock()
	up := g.upstream
	g.upMu.RUnlock()

	if up != nil {
		// Still block literal cloud-metadata or unauthorized private literal IPs
		// before handing the address to the upstream proxy; domain names skip
		// local DNS so resolution happens solely on the proxy exit node.
		if ip := net.ParseIP(host); ip != nil && enforce {
			if ok, reason := platform.ValidateDialIP(policy, host, ip); !ok {
				g.recordBlock(taskID, targetForScope, reason, false)
				return nil, taskID, fmt.Errorf("%w: %s", ErrScopeDenied, reason)
			}
		}
		conn, uerr := g.dialThroughUpstream(ctx, up, net.JoinHostPort(host, port))
		if uerr != nil {
			if errors.Is(uerr, ErrProxyKillSwitch) {
				g.recordBlock(taskID, targetForScope, uerr.Error(), false)
			}
			return nil, taskID, uerr
		}
		g.allowedCount.Add(1)
		return conn, taskID, nil
	}

	// Re-check kill-switch right before direct DNS/dial so a race never leaks.
	if ksErr := g.checkKillSwitch(); ksErr != nil {
		g.recordBlock(taskID, targetForScope, ksErr.Error(), false)
		return nil, taskID, ksErr
	}

	ips, err := g.lookupIPs(ctx, host)
	if err != nil {
		return nil, taskID, fmt.Errorf("resolve %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, taskID, fmt.Errorf("resolve %q returned no addresses", host)
	}

	var validatedIP net.IP
	var denyReason string
	for _, ip := range ips {
		if !enforce {
			validatedIP = ip
			break
		}
		if ok, reason := platform.ValidateDialIP(policy, host, ip); ok {
			validatedIP = ip
			break
		} else {
			denyReason = reason
		}
	}
	if validatedIP == nil {
		g.recordBlock(taskID, targetForScope, denyReason, false)
		return nil, taskID, fmt.Errorf("%w: %s", ErrScopeDenied, denyReason)
	}

	dialer := &net.Dialer{Timeout: g.cfg.DialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(validatedIP.String(), port))
	if err != nil {
		return nil, taskID, err
	}
	g.allowedCount.Add(1)
	return g.trackConn(conn), taskID, nil
}

func (g *Gateway) resolvePolicy(ctx context.Context) (string, platform.ScopePolicy, bool, error) {
	if g.cfg.Resolver == nil {
		return "", platform.ScopePolicy{}, false, nil
	}
	return g.cfg.Resolver(ctx)
}

func (g *Gateway) lookupIPs(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if g.cfg.LookupIP != nil {
		return g.cfg.LookupIP(ctx, host)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.IP)
	}
	return out, nil
}

func (g *Gateway) guardForHost(host string) *hostGuard {
	key := strings.ToLower(strings.TrimSpace(host))
	g.mu.Lock()
	defer g.mu.Unlock()
	hg, ok := g.hosts[key]
	if !ok {
		hg = &hostGuard{}
		g.hosts[key] = hg
	}
	return hg
}

func (g *Gateway) checkHostGuard(ctx context.Context, host string, policy platform.ScopePolicy) error {
	hg := g.guardForHost(host)
	hg.mu.Lock()
	now := time.Now()
	if now.Before(hg.cooldownTill) {
		remaining := time.Until(hg.cooldownTill).Round(time.Second)
		hg.mu.Unlock()
		return fmt.Errorf("%w: host %s cooling down for %s after repeated 403/429 responses", ErrWAFCircuitOpen, host, remaining)
	}
	var wait time.Duration
	if policy.MaxRPS > 0 {
		interval := time.Duration(float64(time.Second) / policy.MaxRPS)
		if interval > 0 {
			if hg.nextSlot.Before(now) {
				hg.nextSlot = now.Add(interval)
			} else {
				wait = hg.nextSlot.Sub(now)
				hg.nextSlot = hg.nextSlot.Add(interval)
			}
		}
	}
	hg.mu.Unlock()

	if wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
		}
	}
	return nil
}

// ObserveStatus feeds an HTTP status code into the host's WAF circuit breaker
// only when the operator explicitly configured policy.WAFErrorRatio > 0.
func (g *Gateway) ObserveStatus(taskID, host string, statusCode int, policy platform.ScopePolicy) {
	threshold := policy.WAFErrorRatio
	if threshold <= 0 {
		return
	}
	hg := g.guardForHost(host)
	hg.mu.Lock()
	hg.recentCodes = append(hg.recentCodes, statusCode)
	if len(hg.recentCodes) > defaultWAFWindowSize {
		hg.recentCodes = hg.recentCodes[len(hg.recentCodes)-defaultWAFWindowSize:]
	}
	tripped := false
	if len(hg.recentCodes) >= defaultWAFWindowSize {
		blocked := 0
		for _, code := range hg.recentCodes {
			if code == http.StatusForbidden || code == http.StatusTooManyRequests || code == 503 {
				blocked++
			}
		}
		if float64(blocked)/float64(len(hg.recentCodes)) >= threshold {
			hg.cooldownTill = time.Now().Add(g.cfg.WAFCoolDown)
			hg.recentCodes = nil
			tripped = true
		}
	}
	hg.mu.Unlock()

	if tripped {
		g.recordBlock(taskID, host, "WAF/rate-limit storm detected (403/429 circuit breaker opened)", true)
	}
}

func (g *Gateway) recordBlock(taskID, target, reason string, isWAF bool) {
	g.blockedCount.Add(1)
	if isWAF {
		g.wafCount.Add(1)
	}
	ev := BlockedEvent{
		TaskID:    taskID,
		Target:    target,
		Reason:    reason,
		Timestamp: time.Now(),
	}
	g.mu.Lock()
	g.recentBlocked = append(g.recentBlocked, ev)
	if len(g.recentBlocked) > 50 {
		g.recentBlocked = g.recentBlocked[len(g.recentBlocked)-50:]
	}
	g.mu.Unlock()
	if g.cfg.OnBlock != nil {
		go g.cfg.OnBlock(ev)
	}
}

func (g *Gateway) acceptLoop() {
	defer g.wg.Done()
	for {
		conn, err := g.listener.Accept()
		if err != nil {
			if g.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		g.wg.Add(1)
		go func(c net.Conn) {
			defer g.wg.Done()
			g.handleConn(c)
		}(conn)
	}
}

func (g *Gateway) handleConn(clientConn net.Conn) {
	defer clientConn.Close()
	br := bufio.NewReader(clientConn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		g.handleSOCKS5(clientConn, br)
		return
	}
	g.handleHTTPProxy(clientConn, br)
}

func (g *Gateway) handleHTTPProxy(clientConn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer req.Body.Close()

	if req.Method == http.MethodConnect {
		hostPort := req.Host
		if !strings.Contains(hostPort, ":") {
			hostPort += ":443"
		}
		scopeTarget := "https://" + hostPort
		upstream, _, dialErr := g.DialScoped(g.ctx, scopeTarget, hostPort)
		if dialErr != nil {
			status := http.StatusForbidden
			if errors.Is(dialErr, ErrWAFCircuitOpen) {
				status = http.StatusTooManyRequests
			}
			_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n\r\n%s\n",
				status, http.StatusText(status), dialErr.Error())
			return
		}
		defer upstream.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		pipeBidirectional(clientConn, br, upstream)
		return
	}

	// Plain HTTP forward proxy request
	if req.URL.Scheme == "" {
		req.URL.Scheme = "http"
	}
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	fullURL := req.URL.String()
	hostPort := req.URL.Host
	if !strings.Contains(hostPort, ":") {
		hostPort += ":80"
	}

	// Stream the request body in full to the upstream while capturing only the
	// first maxCapturedBodyBytes for the traffic store.
	reqCapture := &captureBuffer{limit: maxCapturedBodyBytes}
	if req.Body != nil {
		req.Body = io.NopCloser(io.TeeReader(req.Body, reqCapture))
	}
	req.RequestURI = ""
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")

	start := time.Now()
	_, policy, _, _ := g.resolvePolicy(g.ctx)
	var taskID string

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			c, tid, derr := g.DialScoped(dialCtx, fullURL, addr)
			taskID = tid
			return c, derr
		},
	}
	resp, roundErr := tr.RoundTrip(req)
	if roundErr != nil {
		status := http.StatusBadGateway
		if errors.Is(roundErr, ErrScopeDenied) {
			status = http.StatusForbidden
		} else if errors.Is(roundErr, ErrWAFCircuitOpen) {
			status = http.StatusTooManyRequests
		}
		_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n\r\n%s\n",
			status, http.StatusText(status), roundErr.Error())
		return
	}
	defer resp.Body.Close()

	hostOnly, _, splitErr := net.SplitHostPort(hostPort)
	if splitErr != nil {
		hostOnly = hostPort
	}
	g.ObserveStatus(taskID, hostOnly, resp.StatusCode, policy)

	// Forward the response body without truncating it. Small/medium responses
	// are buffered (up to maxBufferedResponseBytes) so the traffic record is
	// committed before the client can observe completion; larger or
	// unknown-length responses stream through in full while the capture keeps
	// the bounded prefix and explicit truncation markers.
	recordTraffic := func(respCapture *captureBuffer, elapsed int64) {
		if g.cfg.TrafficStore == nil || taskID == "" {
			return
		}
		_, _ = g.cfg.TrafficStore.AddTraffic(g.ctx, platform.Traffic{
			TaskID:          taskID,
			Method:          req.Method,
			URL:             fullURL,
			Host:            req.URL.Host,
			Path:            req.URL.Path,
			StatusCode:      resp.StatusCode,
			RequestHeaders:  appendCaptureMetadata(formatHeader(req.Header), reqCapture),
			RequestBody:     reqCapture.String(),
			ResponseHeaders: appendCaptureMetadata(formatHeader(resp.Header), respCapture),
			ResponseBody:    respCapture.String(),
			DurationMS:      elapsed,
			Source:          "egress_proxy",
		})
	}

	buffered, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBufferedResponseBytes+1))
	if readErr != nil {
		_, _ = fmt.Fprintf(clientConn, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n\r\n%s\n",
			http.StatusBadGateway, http.StatusText(http.StatusBadGateway), "upstream response read failed")
		return
	}
	if len(buffered) <= maxBufferedResponseBytes {
		respCapture := &captureBuffer{limit: maxCapturedBodyBytes}
		_, _ = respCapture.Write(buffered)
		recordTraffic(respCapture, time.Since(start).Milliseconds())

		resp.Body = io.NopCloser(bytes.NewReader(buffered))
		resp.ContentLength = int64(len(buffered))
		_ = resp.Write(clientConn)
		return
	}

	// Larger than the buffering threshold: forward buffered prefix + remaining
	// stream unchanged. Capture is bounded and marked truncated.
	respCapture := &captureBuffer{limit: maxCapturedBodyBytes}
	stream := io.MultiReader(bytes.NewReader(buffered), resp.Body)
	resp.Body = io.NopCloser(io.TeeReader(stream, respCapture))
	_ = resp.Write(clientConn)
	recordTraffic(respCapture, time.Since(start).Milliseconds())
}

func (g *Gateway) handleSOCKS5(clientConn net.Conn, br *bufio.Reader) {
	// Greeting: VER(1) NMETHODS(1) METHODS(N)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply: NO AUTH REQUIRED (0x00)
	if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	reqHdr := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHdr); err != nil || reqHdr[0] != 0x05 {
		return
	}
	if reqHdr[1] != 0x01 { // Only CONNECT (0x01) supported
		_, _ = clientConn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01: // IPv4
		ipBuf := make([]byte, 4)
		if _, err := io.ReadFull(br, ipBuf); err != nil {
			return
		}
		host = net.IP(ipBuf).String()
	case 0x03: // Domain name
		lenByte, err := br.ReadByte()
		if err != nil {
			return
		}
		domBuf := make([]byte, int(lenByte))
		if _, err := io.ReadFull(br, domBuf); err != nil {
			return
		}
		host = string(domBuf)
	case 0x04: // IPv6
		ipBuf := make([]byte, 16)
		if _, err := io.ReadFull(br, ipBuf); err != nil {
			return
		}
		host = net.IP(ipBuf).String()
	default:
		_, _ = clientConn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := strconv.Itoa(int(binary.BigEndian.Uint16(portBuf)))
	hostPort := net.JoinHostPort(host, port)

	upstream, _, err := g.DialScoped(g.ctx, hostPort, hostPort)
	if err != nil {
		rep := byte(0x05) // connection refused
		if errors.Is(err, ErrScopeDenied) {
			rep = 0x02 // connection not allowed by ruleset (RFC 1928!)
		}
		_, _ = clientConn.Write([]byte{0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	// Success reply
	if _, err := clientConn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	pipeBidirectional(clientConn, br, upstream)
}

func pipeBidirectional(clientConn net.Conn, clientReader io.Reader, upstream net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, clientReader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(clientConn, upstream)
		if tc, ok := clientConn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

func formatHeader(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			b.WriteString(k)
			b.WriteString(": ")
			b.WriteString(platform.RedactHeaderValue(k, v))
			b.WriteString("\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
