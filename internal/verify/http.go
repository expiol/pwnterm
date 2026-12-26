package verify

// Proof replay HTTP prober.
//
// It performs one live, scope-gated HTTP probe per oracle ProbeSpec. Every
// request dials ONLY through the injected Dial function (the standalone proof
// egress gateway's DialScoped); there is no direct-dial fallback. Every planned
// URL, every injected actual URL and every redirect hop is passed through
// ValidateURL (capsule scope snapshot + current task scope) before use.
//
// Redirects are not followed: like the run_oracle prober, the hop target is
// scope-checked and the 3xx response itself is returned, so a cross-host
// redirect can never be dialed and the oracle assertions stay identical.
//
// Transport error strings are scrubbed of the actual (secret-injected) URL and
// of every resolved secret value before they are placed in a receipt.

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	// maxProofResponseBytes matches the run_oracle 512KiB probe limit.
	maxProofResponseBytes = 512 * 1024
	// proofReplayUserAgent identifies proof replay traffic to the target.
	proofReplayUserAgent = "PwnTerm-ProofReplay/1"
)

// RequestMutatorFunc transforms or signs a live probe after role credentials,
// safe capsule headers and Content-Type are assembled. Returning an empty
// newURL keeps the probe URL; returning nil newHeaders keeps headers; newBody
// becomes the wire request body (pass spec.Body when unchanged). A non-nil
// error aborts the probe fail-closed.
type RequestMutatorFunc = func(ctx context.Context, spec ProbeSpec, headers map[string]string) (newURL string, newHeaders map[string]string, newBody string, err error)

// HTTPExchange is the sanitized record of one successful probe response,
// handed to an optional OnExchange callback (used by --record to persist a
// redacted traffic row). URL is the redacted plan URL; RequestHeaders are
// redacted; RequestBody is scrubbed of resolved secrets; ResponseBody is the
// raw response body.
type HTTPExchange struct {
	RequestID       string
	Role            string
	Method          string
	URL             string
	StatusCode      int
	RequestHeaders  map[string]string
	RequestBody     string
	ResponseHeaders http.Header
	ResponseBody    []byte
	DurationMS      int64
}

// HTTPProberOptions configures a proof replay prober. Dial and ValidateURL are
// required; a nil ValidateURL or nil Dial makes every probe fail closed.
type HTTPProberOptions struct {
	Timeout          time.Duration
	HeadersByRole    map[string]map[string]string
	CookiesByRole    map[string]string
	SafeHeadersByReq map[string]map[string]string
	// URLByRequest maps request id -> actual URL after redacted query secrets
	// were injected. Requests absent from the map use spec.URL unchanged.
	URLByRequest map[string]string
	// ValidateURL enforces the capsule scope snapshot AND the live task scope.
	// It is called before the request and for every redirect hop.
	ValidateURL func(rawURL string) error
	// Dial is the ONLY way to open a TCP connection (gateway.DialScoped).
	Dial func(ctx context.Context, targetForScope, addr string) (net.Conn, error)
	// Secrets, when set, is used to scrub transport errors of credential
	// values. It is never logged or persisted.
	Secrets   *ResolvedIdentities
	UserAgent string
	// MutateRequest optionally transforms/signs each live probe AFTER role headers
	// and Content-Type are attached (used when replaying capsules with Params.MutatorID).
	MutateRequest RequestMutatorFunc
	// OnExchange, when set, is called once per response that was received and
	// read; its return value becomes ProbeResult.TrafficID (for receipts).
	OnExchange func(HTTPExchange) string
}

// HTTPProber is the proof replay Prober implementation.
type HTTPProber struct {
	opts HTTPProberOptions
	// MutateRequest optionally transforms/signs each live probe AFTER role headers
	// and Content-Type are attached (used when replaying capsules with Params.MutatorID).
	MutateRequest RequestMutatorFunc
}

// NewHTTPProber validates the mandatory fail-closed options.
func NewHTTPProber(opts HTTPProberOptions) (*HTTPProber, error) {
	if opts.Dial == nil {
		return nil, fmt.Errorf("proof replay prober requires an egress dialer; refusing direct dial")
	}
	if opts.ValidateURL == nil {
		return nil, fmt.Errorf("proof replay prober requires a URL scope validator")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 20 * time.Second
	}
	if strings.TrimSpace(opts.UserAgent) == "" {
		opts.UserAgent = proofReplayUserAgent
	}
	return &HTTPProber{opts: opts, MutateRequest: opts.MutateRequest}, nil
}

func (p *HTTPProber) mutator() RequestMutatorFunc {
	if p == nil {
		return nil
	}
	if p.MutateRequest != nil {
		return p.MutateRequest
	}
	return p.opts.MutateRequest
}

func (p *HTTPProber) scrub(s string) string {
	s = ScrubSecrets(s, p.opts.Secrets)
	return s
}

func (p *HTTPProber) Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	actualURL := spec.URL
	if u, ok := p.opts.URLByRequest[spec.ID]; ok && strings.TrimSpace(u) != "" {
		actualURL = u
	}
	if verr := p.opts.ValidateURL(actualURL); verr != nil {
		return ProbeResult{}, fmt.Errorf("%w: %w", ErrReplayDenied, verr)
	}

	baseHeader := make(http.Header)
	if spec.ContentType != "" {
		baseHeader.Set("Content-Type", spec.ContentType)
	}
	for k, v := range p.opts.SafeHeadersByReq[spec.ID] {
		baseHeader.Set(k, v)
	}
	if !isUnauthRole(spec.Role) {
		for k, v := range p.opts.HeadersByRole[spec.Role] {
			baseHeader.Set(k, v)
		}
		if cookies := strings.TrimSpace(p.opts.CookiesByRole[spec.Role]); cookies != "" {
			baseHeader.Set("Cookie", cookies)
		}
	}
	hdrs := make(map[string]string, len(baseHeader))
	for k := range baseHeader {
		hdrs[k] = baseHeader.Get(k)
	}

	effectiveBody := spec.Body
	if mut := p.mutator(); mut != nil {
		mutSpec := spec
		mutSpec.URL = actualURL
		newURL, newHeaders, newBody, merr := mut(ctx, mutSpec, hdrs)
		if merr != nil {
			return ProbeResult{}, merr
		}
		if strings.TrimSpace(newURL) != "" {
			actualURL = strings.TrimSpace(newURL)
			if verr := p.opts.ValidateURL(actualURL); verr != nil {
				return ProbeResult{}, fmt.Errorf("%w: %w", ErrReplayDenied, verr)
			}
		}
		if newHeaders != nil {
			hdrs = newHeaders
		}
		effectiveBody = newBody
	}

	var bodyReader io.Reader
	if effectiveBody != "" {
		bodyReader = strings.NewReader(effectiveBody)
	}
	req, err := http.NewRequestWithContext(ctx, spec.Method, actualURL, bodyReader)
	if err != nil {
		// Never echo the actual URL (it may carry injected query secrets).
		return ProbeResult{}, fmt.Errorf("%w: build replay request for %s: %v", ErrReplayInvalid, platform.RedactURL(spec.URL), p.scrub(err.Error()))
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", p.opts.UserAgent)
	}

	parsed, perr := url.Parse(actualURL)
	if perr != nil || parsed.Host == "" {
		return ProbeResult{}, fmt.Errorf("%w: invalid replay request url", ErrReplayInvalid)
	}

	transport := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // parity with run_oracle: scope is enforced at dial; transport identity is not the proof claim
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			return p.opts.Dial(dialCtx, actualURL, addr)
		},
	}
	client := &http.Client{
		Timeout:   p.opts.Timeout,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("%w: too many redirects", ErrReplayDenied)
			}
			// Validate the hop against capsule + live scope BEFORE it can be
			// dialed. Redirects are not followed: return the 3xx response.
			if verr := p.opts.ValidateURL(next.URL.String()); verr != nil {
				return fmt.Errorf("%w: redirect target refused: %w", ErrReplayDenied, verr)
			}
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, derr := client.Do(req)
	if derr != nil {
		// Enforcement refusals (scope/RoE/kill-switch/WAF/redirect recheck)
		// abort the whole replay with the SCOPE outcome.
		if errors.Is(derr, ErrReplayDenied) {
			msg := p.scrub(derr.Error())
			msg = strings.ReplaceAll(msg, actualURL, platform.RedactURL(spec.URL))
			return ProbeResult{}, fmt.Errorf("%w: %s", ErrReplayDenied, msg)
		}
		msg := p.scrub(derr.Error())
		msg = strings.ReplaceAll(msg, actualURL, platform.RedactURL(spec.URL))
		return ProbeResult{Error: msg}, nil
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxProofResponseBytes+1))
	elapsed := time.Since(start).Milliseconds()
	if elapsed < 0 {
		elapsed = 0
	}
	transport.CloseIdleConnections()
	if rerr != nil {
		msg := p.scrub(rerr.Error())
		return ProbeResult{StatusCode: resp.StatusCode, DurationMS: elapsed, Error: "read response body: " + msg}, nil
	}
	res := ProbeResult{StatusCode: resp.StatusCode, Body: raw, DurationMS: elapsed}
	if len(raw) > maxProofResponseBytes {
		raw = raw[:maxProofResponseBytes]
		res.Body = raw
		res.Error = "response body exceeded the 512KiB oracle probe limit and was truncated; rerun on a narrower endpoint"
	}
	if p.opts.OnExchange != nil {
		hdr := make(map[string]string, len(req.Header))
		for k := range req.Header {
			hdr[k] = req.Header.Get(k)
		}
		hdr = platform.RedactHeadersMap(hdr)
		trafficID := p.opts.OnExchange(HTTPExchange{
			RequestID:       spec.ID,
			Role:            spec.Role,
			Method:          spec.Method,
			URL:             platform.RedactURL(spec.URL),
			StatusCode:      resp.StatusCode,
			RequestHeaders:  hdr,
			RequestBody:     p.scrub(effectiveBody),
			ResponseHeaders: resp.Header,
			ResponseBody:    append([]byte(nil), raw...),
			DurationMS:      elapsed,
		})
		if trafficID != "" {
			res.TrafficID = trafficID
		}
	}
	return res, nil
}
