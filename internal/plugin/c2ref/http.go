package c2ref

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

const (
	// maxUpstreamBodyBytes caps a single HTTP response body read from the
	// provider/bridge; the reference adapters do not stream.
	maxUpstreamBodyBytes = 4 << 20
	// upstreamPerRequestTimeout is a backstop below the broker's 30s RPC
	// budget. The broker enforces the real deadline by killing the adapter
	// process; the HTTP client timeout just avoids a hung request lingering.
	upstreamPerRequestTimeout = 12 * time.Second
	// listPageSize / listMaxPages / listMaxItems bound defensive pagination.
	listPageSize = 100
	listMaxPages = 20
	listMaxItems = 2000
)

// apiTarget is the network-gated HTTP endpoint shared by the reference
// adapters. The endpoint must be covered by PWNTERM_C2_NETWORK, the verified
// manifest's permissions.network allowlist injected by the broker; an empty
// allowlist fails closed.
type apiTarget struct {
	provider string
	base     *url.URL
	network  map[string]bool
	client   *http.Client
	headers  http.Header
}

func parseNetworkAllowlist(raw string) map[string]bool {
	out := map[string]bool{}
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		canonical, _, _, err := canonicalHostPort(entry)
		if err != nil {
			continue
		}
		out[canonical] = true
	}
	return out
}

// newAPITarget resolves the provider endpoint from env (`urlEnv`) or, when
// unset, from the single permissions.network entry (https for non-loopback,
// http for loopback), and refuses anything outside the manifest-declared
// network allowlist. The HTTP client is pinned:
//
//   - https for non-loopback endpoints (http only for explicit loopback);
//   - redirects are refused (CheckRedirect always errors);
//   - TLSDialContext is dialAllowListed (allowlist + resolved-IP filtering +
//     pinned IP dial: DNS-rebinding / metadata / link-local / private defence);
//   - proxy env vars are not inherited (Transport.Proxy = nil);
//   - no redirect, cookie jar, or retry is configured.
func newAPITarget(provider, urlEnv string, headers map[string]string) (*apiTarget, error) {
	network := parseNetworkAllowlist(os.Getenv("PWNTERM_C2_NETWORK"))
	if len(network) == 0 {
		return nil, fmt.Errorf("%s: PWNTERM_C2_NETWORK is empty; the manifest must declare permissions.network and the broker must inject the verified allowlist", provider)
	}
	raw := envLookup(urlEnv)
	if raw == "" {
		if len(network) != 1 {
			return nil, fmt.Errorf("%s: %s is not set and permissions.network has %d entries; cannot choose a default endpoint", provider, urlEnv, len(network))
		}
		for hp := range network {
			scheme := "https"
			if _, host, _, err := canonicalHostPort(hp); err == nil && isLoopbackHostName(host) {
				scheme = "http"
			}
			raw = scheme + "://" + hp
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %s is not a valid URL: %w", provider, urlEnv, err)
	}
	if err := validateC2EndpointURL(provider, urlEnv, u); err != nil {
		return nil, err
	}
	hostPort := strings.ToLower(u.Host)
	if _, _, splitErr := net.SplitHostPort(hostPort); splitErr != nil {
		port := "80"
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		}
		hostPort = net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	}
	hostPort = strings.ToLower(hostPort)
	if !network[hostPort] {
		return nil, fmt.Errorf("%s: endpoint host %q is not in permissions.network", provider, hostPort)
	}
	u.RawQuery, u.Fragment = "", ""
	h := http.Header{}
	for k, v := range headers {
		if strings.TrimSpace(v) != "" {
			h.Set(k, v)
		}
	}

	allow := network
	transport := &http.Transport{
		// Never inherit HTTP_PROXY/HTTPS_PROXY/ALL_PROXY: the adapter must talk
		// only to the allowlisted endpoint; host proxy policy is enforced by
		// the broker egress guard (fail closed), not silently bypassed.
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
		Transport: transport,
		Timeout:   upstreamPerRequestTimeout,
		// C2/provider endpoints never redirect: a 3xx could move the request to
		// another host/scheme (or into metadata/loopback space).
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			from := ""
			if len(via) > 0 {
				from = via[len(via)-1].URL.Host
			}
			return fmt.Errorf("%w: %s -> %s", errRedirectRefused, from, req.URL.Host)
		},
	}
	return &apiTarget{
		provider: provider,
		base:     u,
		network:  network,
		client:   client,
		headers:  h,
	}, nil
}

func (t *apiTarget) endpoint(path string, query url.Values) string {
	base := t.base.Scheme + "://" + t.base.Host
	if p := strings.TrimRight(t.base.EscapedPath(), "/"); p != "" && p != "/" {
		base += p
	}
	u := base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	return u
}

// do performs one JSON request and maps transport/HTTP errors to stable
// pwnterm-c2/1 error codes. It never follows redirects (the allowlist is
// authoritative for the exact endpoint).
func (t *apiTarget) do(ctx context.Context, method, path string, query url.Values, payload any) ([]byte, *c2protocol.RPCError) {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, c2protocol.NewRPCError(c2protocol.CodeInternalError, "encode_failed", "failed to encode upstream request")
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, t.endpoint(path, query), body)
	if err != nil {
		return nil, c2protocol.NewRPCError(c2protocol.CodeInternalError, "request_build_failed", "failed to build upstream request")
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, vs := range t.headers {
		for _, v := range vs {
			req.Header.Set(k, v)
		}
	}
	resp, err := t.client.Do(req)
	if err != nil {
		switch {
		case errors.Is(err, errRedirectRefused):
			return nil, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "redirect_refused",
				t.provider+": upstream redirect refused (C2 adapters never follow redirects)")
		case errors.Is(err, errDialNotAllowed):
			return nil, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_address_blocked",
				t.provider+": "+c2protocol.SanitizeSingleLine(err.Error(), 300))
		}
		return nil, upstreamTransportError(t.provider, ctx, err)
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamBodyBytes+1))
	if readErr != nil {
		return nil, upstreamTransportError(t.provider, ctx, readErr)
	}
	if len(raw) > maxUpstreamBodyBytes {
		return nil, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_response_too_large",
			t.provider+": upstream response exceeds the bounded read limit")
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// Defensive: CheckRedirect already refuses redirects, but a 3xx that is
		// returned without a Location (or with redirect handling disabled) must
		// never be treated as success.
		return nil, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "redirect_refused",
			t.provider+": upstream redirect refused (C2 adapters never follow redirects)")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, upstreamHTTPError(t.provider, resp.StatusCode, raw)
	}
	return raw, nil
}

func upstreamTransportError(provider string, ctx context.Context, err error) *c2protocol.RPCError {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return c2protocol.NewRPCError(c2protocol.CodeTimeout, "upstream_timeout", provider+": upstream request timed out")
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return c2protocol.NewRPCError(c2protocol.CodeTimeout, "upstream_timeout", provider+": upstream request timed out")
	}
	return c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_unreachable", provider+": upstream request failed")
}

// upstreamHTTPError maps provider status codes to stable error codes. The
// response body is only included as a bounded, sanitized hint.
func upstreamHTTPError(provider string, status int, body []byte) *c2protocol.RPCError {
	code := "upstream_error"
	msg := "upstream returned HTTP " + strconv.Itoa(status)
	switch {
	case status == 400 || status == 422:
		code, msg = "upstream_invalid_request", "upstream rejected the request (HTTP "+strconv.Itoa(status)+")"
	case status == 401:
		code, msg = "upstream_unauthorized", "upstream rejected the API key (HTTP 401)"
	case status == 403:
		code, msg = "upstream_forbidden", "upstream denied access (HTTP 403)"
	case status == 404:
		code, msg = "not_found", "upstream resource not found (HTTP 404)"
	case status == 409:
		code, msg = "conflict", "upstream reported a conflict (HTTP 409)"
	case status == 429:
		code, msg = "upstream_rate_limited", "upstream rate limited the request (HTTP 429)"
	case status >= 500:
		code, msg = "upstream_error", "upstream server error (HTTP "+strconv.Itoa(status)+")"
	}
	hint := extractUpstreamErrorMessage(body)
	if hint != "" {
		msg += ": " + hint
	}
	return c2protocol.NewRPCError(c2protocol.CodeUpstreamError, code, msg)
}

func extractUpstreamErrorMessage(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal(trimmed, &obj) == nil {
		for _, key := range []string{"error", "message", "detail", "msg"} {
			if v, ok := obj[key]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return c2protocol.SanitizeSingleLine(s, 160)
				}
			}
		}
		return ""
	}
	return c2protocol.SanitizeSingleLine(string(trimmed), 160)
}

// getList fetches a collection endpoint. Real Caldera API v2 returns a bare
// JSON array; to remain compatible with reverse proxies / newer pagination we
// also decode a paginated envelope ({"items":[...],"next":2}) and follow
// numeric `next` pointers up to listMaxPages. Page 1 sends no pagination query
// parameters so a stock Caldera server never sees unknown query keys.
func (t *apiTarget) getList(ctx context.Context, path string, limit int) ([]json.RawMessage, *c2protocol.RPCError) {
	items := make([]json.RawMessage, 0, 16)
	for page := 1; page <= listMaxPages; page++ {
		q := url.Values{}
		if page > 1 {
			q.Set("page", strconv.Itoa(page))
			q.Set("limit", strconv.Itoa(listPageSize))
		}
		body, rpcErr := t.do(ctx, http.MethodGet, path, q, nil)
		if rpcErr != nil {
			return nil, rpcErr
		}
		pageItems, next, err := decodeListPage(body, page)
		if err != nil {
			return nil, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_bad_response", t.provider+": "+err.Error())
		}
		items = append(items, pageItems...)
		if limit > 0 && len(items) >= limit {
			return items[:limit], nil
		}
		if len(items) >= listMaxItems {
			return items[:listMaxItems], nil
		}
		if next <= page {
			return items, nil
		}
	}
	return nil, c2protocol.NewRPCError(c2protocol.CodeUpstreamError, "upstream_pagination_limit",
		t.provider+": upstream pagination exceeded "+strconv.Itoa(listMaxPages)+" pages")
}

func decodeListPage(body []byte, page int) ([]json.RawMessage, int, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, 0, nil
	}
	switch trimmed[0] {
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, 0, fmt.Errorf("invalid JSON array in upstream list response")
		}
		return arr, 0, nil
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, 0, fmt.Errorf("invalid JSON object in upstream list response")
		}
		var items []json.RawMessage
		found := false
		for _, key := range []string{"items", "data", "results", "entries", "agents", "abilities", "operations", "adversaries", "sessions", "listeners", "contacts"} {
			raw, ok := obj[key]
			if !ok {
				continue
			}
			rt := bytes.TrimSpace(raw)
			if len(rt) == 0 || rt[0] != '[' {
				continue
			}
			if err := json.Unmarshal(raw, &items); err != nil {
				continue
			}
			found = true
			break
		}
		if !found {
			return nil, 0, fmt.Errorf("upstream list response has no items array")
		}
		return items, parseNextPage(page, obj), nil
	default:
		return nil, 0, fmt.Errorf("unexpected upstream list response")
	}
}

func parseNextPage(page int, obj map[string]json.RawMessage) int {
	for _, key := range []string{"next", "nextPage", "next_page"} {
		raw, ok := obj[key]
		if !ok {
			continue
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		if trimmed[0] == '"' {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
					return n
				}
			}
			continue
		}
		var n int
		if json.Unmarshal(raw, &n) == nil && n > 0 {
			return n
		}
	}
	for _, key := range []string{"hasMore", "has_more"} {
		if raw, ok := obj[key]; ok {
			var b bool
			if json.Unmarshal(raw, &b) == nil && b {
				return page + 1
			}
		}
	}
	return 0
}

// sanitizeTimestamp normalizes an upstream timestamp to a bounded single-line
// string. It does not attempt to parse provider-specific formats.
func sanitizeTimestamp(raw string) string {
	return c2protocol.SanitizeSingleLine(raw, 64)
}

// upstreamTimestampNow is the adapter's RFC3339 UTC clock (overridable in
// tests through the package var if needed).
var upstreamTimestampNow = func() string { return time.Now().UTC().Format(time.RFC3339) }
