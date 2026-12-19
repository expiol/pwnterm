package mcplauncher

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/plugin"
)

// mcpProtocolVersion is the MCP revision this minimal client speaks.
const mcpProtocolVersion = "2024-11-05"

// httpTransport is a minimal MCP "Streamable HTTP" client: one JSON-RPC POST
// per request, optional Mcp-Session-Id propagation, and plain JSON or SSE
// (`text/event-stream`) response bodies. It never retries, never follows
// redirects, only talks to permissions.network allowlisted host:port targets
// and pins the dialer to the vetted IP addresses so a DNS answer cannot
// silently point at metadata/link-local/private space.
type httpTransport struct {
	endpoint string
	allow    map[string]bool
	client   *http.Client
	frameCap int

	mu        sync.Mutex
	nextID    int64
	sessionID string
	closed    bool
}

// newHTTPTransport validates the launch policy's HTTP endpoint against the
// v3.3 URL policy (https or loopback http) and permissions.network allowlist
// and builds an isolated HTTP client. It never uses proxy environment variables
// and has no cookie jar.
func newHTTPTransport(policy plugin.LaunchPolicy, frameCap int) (*httpTransport, error) {
	if policy.Kind != plugin.KindHTTPMCP || policy.Mode != plugin.LaunchModeHTTP {
		return nil, fmt.Errorf("%w: http transport requires kind=http-mcp mode=http (got kind=%s mode=%s)", ErrLaunchDenied, policy.Kind, policy.Mode)
	}
	if frameCap <= 0 {
		frameCap = DefaultMaxFrameBytes
	}
	hostPort, err := plugin.ValidateHTTPMCPURL(policy.HTTPURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHTTPNotAllowed, err)
	}
	allow := make(map[string]bool, len(policy.Network))
	for _, entry := range policy.Network {
		canonical, _, _, cerr := canonicalHostPort(entry)
		if cerr != nil {
			return nil, fmt.Errorf("%w: invalid permissions.network entry %q", ErrHTTPNotAllowed, entry)
		}
		allow[canonical] = true
	}
	if !allow[hostPort] {
		return nil, fmt.Errorf("%w: %s is not listed in permissions.network", ErrHTTPNotAllowed, hostPort)
	}
	u, perr := url.Parse(policy.HTTPURL)
	if perr != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid entrypoint.url", ErrHTTPNotAllowed)
	}
	// Defense in depth: repeat the scheme/host rule rather than trusting that
	// the manifest was validated at install time.
	if !httpURLAllowed(u) {
		return nil, fmt.Errorf("%w: entrypoint.url must be https or loopback http", ErrHTTPNotAllowed)
	}

	base := &http.Transport{
		// Never inherit HTTP_PROXY/HTTPS_PROXY/ALL_PROXY from the host: a plugin
		// MCP request must go only to the allowlisted endpoint.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialAllowListed(ctx, network, addr, allow)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          2,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	client := &http.Client{
		Transport: base,
		// Plugin MCP endpoints never redirect: neither to another host nor to
		// the same host under a different scheme/port.
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return ErrHTTPRedirect },
	}
	return &httpTransport{
		endpoint: policy.HTTPURL,
		allow:    allow,
		client:   client,
		frameCap: frameCap,
	}, nil
}

func httpURLAllowed(u *url.URL) bool {
	if u == nil || u.User != nil || u.Hostname() == "" || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if isMetadataHostName(host) || host == "0.0.0.0" || host == "::" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return true
	case "http":
		ip := net.ParseIP(host)
		return host == "localhost" || strings.HasSuffix(host, ".localhost") || (ip != nil && ip.IsLoopback())
	default:
		return false
	}
}

func canonicalHostPort(addr string) (canonical, host, port string, err error) {
	h, p, splitErr := net.SplitHostPort(strings.TrimSpace(addr))
	if splitErr != nil {
		return "", "", "", splitErr
	}
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return "", "", "", fmt.Errorf("empty host")
	}
	if p == "" {
		return "", "", "", fmt.Errorf("empty port")
	}
	return net.JoinHostPort(h, p), h, p, nil
}

func isLoopbackHostName(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

var blockedMetadataIPs = []net.IP{
	net.ParseIP("169.254.169.254"),
	net.ParseIP("100.100.100.200"),
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("fd00:ec2::254").To4(),
}

func isMetadataHostName(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "metadata.google.internal", "metadata", "metadata.goog", "instance-data":
		return true
	}
	return false
}

// dialIPAllowed decides whether a resolved address may be dialed for host.
//   - link-local, multicast, unspecified and cloud-metadata addresses are
//     always rejected, even when written literally in the allowlist;
//   - loopback is only allowed when the allowlisted host itself is a loopback
//     name/address;
//   - private addresses are only allowed when the allowlist entry is that
//     literal IP (so a public allowlisted domain cannot rebind into RFC1918).
func dialIPAllowed(host string, ip net.IP, loopbackHost bool) bool {
	if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, blocked := range blockedMetadataIPs {
		if blocked != nil && ip.Equal(blocked) {
			return false
		}
	}
	if isMetadataHostName(host) {
		return false
	}
	if ip.IsLoopback() {
		return loopbackHost
	}
	if ip.IsPrivate() {
		return net.ParseIP(strings.Trim(host, "[]")) != nil
	}
	return true
}

// dialAllowListed is the pinned DialContext. It canonicalizes addr, requires it
// to be in the manifest permissions.network allowlist, resolves the host once,
// filters every resolved IP with dialIPAllowed and dials the vetted IP literal.
func dialAllowListed(ctx context.Context, network, addr string, allow map[string]bool) (net.Conn, error) {
	canonical, host, port, err := canonicalHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid dial address", ErrHTTPNotAllowed)
	}
	if !allow[canonical] {
		return nil, fmt.Errorf("%w: dial address %s is not in permissions.network", ErrHTTPNotAllowed, canonical)
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	loopbackHost := isLoopbackHostName(host)
	if hostIP := net.ParseIP(strings.Trim(host, "[]")); hostIP != nil {
		if !dialIPAllowed(host, hostIP, loopbackHost) {
			return nil, fmt.Errorf("%w: address %s is blocked", ErrHTTPNotAllowed, canonical)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(hostIP.String(), port))
	}
	ips, lerr := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if lerr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: cannot resolve %s", ErrHTTPNotAllowed, canonical)
	}
	var lastErr error
	for _, ip := range ips {
		if !dialIPAllowed(host, ip, loopbackHost) {
			continue
		}
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if lastErr != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: connect to %s failed", ErrHTTPRequest, canonical)
	}
	return nil, fmt.Errorf("%w: no allowed address for %s", ErrHTTPNotAllowed, canonical)
}

// Call performs exactly one JSON-RPC request over HTTP POST. It never retries.
func (t *httpTransport) Call(ctx context.Context, method string, params any, result any) error {
	return t.do(ctx, method, params, false, result)
}

// Notify performs exactly one JSON-RPC notification POST.
func (t *httpTransport) Notify(ctx context.Context, method string, params any) error {
	return t.do(ctx, method, params, true, nil)
}

func (t *httpTransport) do(ctx context.Context, method string, params any, notification bool, result any) error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return fmt.Errorf("%w: HTTP transport is closed", ErrHTTPRequest)
	}
	id := t.nextID
	t.nextID++
	sessionID := t.sessionID
	t.mu.Unlock()

	var idp *int64
	if !notification {
		idp = &id
	}
	body, err := json.Marshal(newRPCRequest(idp, method, params))
	if err != nil {
		return fmt.Errorf("%w: encode request", ErrProtocol)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: build request", ErrHTTPRequest)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", mcpProtocolVersion)
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	resp, err := t.client.Do(req)
	if err != nil {
		if errors.Is(err, ErrHTTPRedirect) {
			return fmt.Errorf("%w: redirect refused", ErrHTTPRedirect)
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w", ErrRPCTimeout)
		}
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return fmt.Errorf("plugin MCP request canceled: %w", context.Canceled)
		}
		// Redact the underlying transport error: it can contain resolver
		// details; only the stable class and allowlisted host:port are useful.
		return fmt.Errorf("%w: transport error", ErrHTTPRequest)
	}
	defer func() { _ = resp.Body.Close() }()

	if sid := strings.TrimSpace(resp.Header.Get("Mcp-Session-Id")); sid != "" {
		t.mu.Lock()
		t.sessionID = sid
		t.mu.Unlock()
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("%w: HTTP status %d", ErrHTTPRequest, resp.StatusCode)
	}
	if notification {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, int64(t.frameCap)+1))
		return nil
	}
	data, rerr := io.ReadAll(io.LimitReader(resp.Body, int64(t.frameCap)+1))
	if rerr != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w", ErrRPCTimeout)
		}
		if errors.Is(ctx.Err(), context.Canceled) {
			return fmt.Errorf("plugin MCP request canceled: %w", context.Canceled)
		}
		return fmt.Errorf("%w: read response failed", ErrHTTPRequest)
	}
	if len(data) > t.frameCap {
		return fmt.Errorf("%w: HTTP response body exceeded %d bytes", ErrFrameTooLarge, t.frameCap)
	}
	envelopes, derr := decodeHTTPResponse(data, resp.Header.Get("Content-Type"), t.frameCap)
	if derr != nil {
		return derr
	}
	var chosen *rpcEnvelope
	for i := range envelopes {
		e := &envelopes[i]
		if e.Method != "" {
			continue // server notification/request; ignored
		}
		eid, ok := requestID(e.ID)
		if !ok || eid != id {
			continue
		}
		chosen = e
		break
	}
	if chosen == nil {
		return fmt.Errorf("%w: no JSON-RPC response for request", ErrProtocol)
	}
	if chosen.Error != nil {
		return &RPCError{Code: chosen.Error.Code, Message: chosen.Error.Message}
	}
	if result == nil || len(chosen.Result) == 0 {
		return nil
	}
	if err := json.Unmarshal(chosen.Result, result); err != nil {
		return fmt.Errorf("%w: invalid %s result payload", ErrProtocol, method)
	}
	return nil
}

// decodeHTTPResponse parses either a plain JSON body (single response or batch)
// or an SSE stream containing JSON-RPC response events.
func decodeHTTPResponse(data []byte, contentType string, frameCap int) ([]rpcEnvelope, error) {
	if strings.Contains(strings.ToLower(contentType), "text/event-stream") {
		return decodeSSE(data, frameCap)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("%w: empty HTTP response body", ErrProtocol)
	}
	if trimmed[0] == '[' {
		var batch []rpcEnvelope
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil, fmt.Errorf("%w: invalid JSON-RPC batch response", ErrProtocol)
		}
		return batch, nil
	}
	var env rpcEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON-RPC response", ErrProtocol)
	}
	return []rpcEnvelope{env}, nil
}

// decodeSSE scans `data:` events for JSON-RPC envelopes. Comment lines and
// non-data fields (event/id/retry) are ignored. Malformed JSON in a data event
// is a protocol error (fail closed); no partial content is surfaced.
func decodeSSE(data []byte, frameCap int) ([]rpcEnvelope, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), frameCap)
	var envelopes []rpcEnvelope
	var dataLines []string
	flush := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		var env rpcEnvelope
		if err := json.Unmarshal([]byte(payload), &env); err != nil {
			return fmt.Errorf("%w: invalid JSON in SSE event", ErrProtocol)
		}
		envelopes = append(envelopes, env)
		if len(envelopes) > 64 {
			return fmt.Errorf("%w: too many SSE events", ErrProtocol)
		}
		return nil
	}
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			value := strings.TrimPrefix(line, "data:")
			value = strings.TrimPrefix(value, " ")
			dataLines = append(dataLines, value)
		}
	}
	if err := scanner.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, fmt.Errorf("%w: SSE event exceeded %d bytes", ErrFrameTooLarge, frameCap)
		}
		return nil, fmt.Errorf("%w: SSE read failed", ErrProtocol)
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(envelopes) == 0 {
		return nil, fmt.Errorf("%w: SSE response contained no JSON-RPC events", ErrProtocol)
	}
	return envelopes, nil
}

// Dead reports whether the transport was closed. HTTP transports have no
// child process, so an HTTP error never trips the stdio crash circuit.
func (t *httpTransport) Dead() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closed
}

// Close marks the transport closed and releases idle connections.
func (t *httpTransport) Close() {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return
	}
	t.closed = true
	t.mu.Unlock()
	t.client.CloseIdleConnections()
}
