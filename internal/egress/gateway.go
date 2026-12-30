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
	"net/url"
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

// ErrScopeDenied is returned when a target violates the active ScopePolicy or RoE.
var ErrScopeDenied = errors.New("egress scope denied")

// ErrOutsideTimeWindow wraps ErrScopeDenied when an action is blocked specifically
// because the current time is outside authorized RoE timeWindows.
var ErrOutsideTimeWindow = errors.New("egress outside RoE time window")

// ErrWAFCircuitOpen is returned when a target host is cooling down after a 403/429 storm.
var ErrWAFCircuitOpen = errors.New("egress WAF circuit breaker open")

// ErrTargetPendingApproval is returned when a target host was discovered (a
// target_approvals row exists) but the operator has not approved it yet. The
// target gate runs after scope/RoE/hostguard and before any dial, so no traffic
// leaves the host.
var ErrTargetPendingApproval = errors.New("egress target pending operator approval")

// ErrTargetDenied is returned when the operator denied the target host.
var ErrTargetDenied = errors.New("egress target denied by operator")

// ErrTargetUnregistered is returned when a target has no approval record and is
// not explicitly enumerated as an exact host in the task's scope. The gate fails
// closed so wildcard/CIDR/path patterns cannot authorize a first contact.
var ErrTargetUnregistered = errors.New("egress target not registered or explicitly authorized")

// BlockedEvent records a single denied connection or request for telemetry and audit.
type BlockedEvent struct {
	TaskID string `json:"taskId,omitempty"`
	Target string `json:"target"`
	Reason string `json:"reason"`
	RuleID string `json:"ruleId,omitempty"`
	// ProxyProfile attributes the block to a named egress profile id ("" for
	// the default/global route). Only the id is recorded, never the URL.
	ProxyProfile string    `json:"proxyProfile,omitempty"`
	RoEHash      string    `json:"roeHash,omitempty"`
	RoEVersion   int       `json:"roeVersion,omitempty"`
	Timestamp    time.Time `json:"timestamp"`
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

// RoEResolver returns the active versioned RoE for full 2.0 pre-dial enforcement
// (timeWindows, expiresAt, killSwitch, forbiddenSystems, ports, CIDR/domain).
type RoEResolver func(ctx context.Context) (taskID string, roeVer *platform.RoEVersion, enforce bool, err error)

// Config configures a Gateway instance.
type Config struct {
	ListenAddr   string // defaults to "127.0.0.1:0"
	Resolver     PolicyResolver
	RoEResolver  RoEResolver
	TrafficStore *platform.Store
	// TrafficSink, when TrafficStore is nil, receives every allowed proxy
	// exchange the gateway records. It lets a drone (which has no platform DB)
	// forward bounded traffic captures to the coordinator. The sink is invoked
	// synchronously from the proxy handler, must not block, and must be safe for
	// concurrent use; it never influences allow/deny decisions. When
	// TrafficStore is set it wins and TrafficSink is not called.
	TrafficSink func(platform.Traffic)
	DialTimeout time.Duration
	WAFCoolDown time.Duration
	// NowFunc overrides wall clock in tests (e.g., deterministic RoE time-window gates).
	NowFunc func() time.Time
	// LookupIP overrides DNS lookup in tests.
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)
	// OnBlock is notified asynchronously whenever a request is blocked or WAF circuit trips.
	OnBlock func(BlockedEvent)
	// OnDrift is notified asynchronously when denials form a systemic pattern
	// (many distinct hosts/subnets), which usually means the RoE scope no
	// longer matches the engagement. It fires at most once per cooldown.
	OnDrift func(DriftVerdict)
	// DriftConfig tunes the detector; the zero value uses conservative defaults.
	DriftConfig DriftConfig
	// OnPolicyDecision emits every allow/deny pre-dial RoE evaluation for run_events audit.
	OnPolicyDecision func(taskID string, decision platform.PolicyDecision)
	// OnProxyDisconnect is invoked once whenever a pinned upstream proxy disconnects
	// and engages the fail-closed egress kill-switch.
	OnProxyDisconnect func(UpstreamStatus)
	// ProfileID attributes traffic/blocked events to a named operator-defined
	// proxy profile ("", the zero value, is the default/global route). Profile
	// gateway instances leave OnProxyDisconnect nil so a profile failure never
	// triggers the global kill-switch cleanup (scratchpad wipe / task pause).
	ProfileID string
	// ProfileLocalDNSGuard, when true (set for profile gateways whose upstream
	// is not explicitly remote-DNS), resolves the target hostname locally and
	// validates every resolved IP against the active ScopePolicy and RoE before
	// any connection to the upstream proxy is attempted. This closes the
	// local-Burp SSRF gap where an authorized hostname resolving to
	// 127.0.0.1/169.254.169.254 was previously not checked.
	ProfileLocalDNSGuard bool
	// GlobalLock, when set, is consulted before every profile dial and returns
	// a non-nil error while the global /proxy kill-switch is locked. All
	// profile routes fail closed in that state.
	GlobalLock func() error
	// SharedGuards lets multiple gateway instances share per-host rate-limit
	// and WAF cooldown state so switching profiles cannot bypass cooldowns.
	// When nil the gateway creates its own registry.
	SharedGuards *GuardRegistry
	// AuthToken, when non-empty, requires Proxy-Authorization (Basic, password
	// = token) for HTTP proxy requests and SOCKS5 username/password auth for
	// SOCKS5 clients. Profile gateways use a random per-gateway token; the
	// default/global gateway leaves it empty (unchanged behaviour).
	AuthToken string
	// BoundTaskID fixes a listener gateway to one engagement task. Every
	// HTTP/SOCKS5 request accepted by this listener is enforced and attributed
	// as that task even without per-request credentials. Per-session browser
	// profile gateways use this because Chrome cannot answer a proxy auth
	// challenge; task-scoped tokens from ApplyEnvForTask take precedence.
	BoundTaskID string
}

// GuardRegistry holds per-host rate-limit slots and WAF circuit state. It is
// shared by the default gateway and every profile gateway so changing the
// egress profile cannot evade a cooldown or rate limit.
type GuardRegistry struct {
	mu    sync.Mutex
	hosts map[string]*hostGuard
}

func newGuardRegistry() *GuardRegistry {
	return &GuardRegistry{hosts: make(map[string]*hostGuard)}
}

func (r *GuardRegistry) guardFor(host string) *hostGuard {
	key := strings.ToLower(strings.TrimSpace(host))
	r.mu.Lock()
	defer r.mu.Unlock()
	hg, ok := r.hosts[key]
	if !ok {
		hg = &hostGuard{}
		r.hosts[key] = hg
	}
	return hg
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
	closing       bool
	callbackWg    sync.WaitGroup
	recentBlocked []BlockedEvent
	guards        *GuardRegistry
	// drift scores the *pattern* of denials (many hosts/subnets) so an
	// engagement probing well beyond its stated scope is surfaced for RoE
	// re-review instead of being silently rejected forever. It never widens
	// scope; see drift.go.
	drift *DriftDetector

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

	taskTokenMu      sync.RWMutex
	taskTokens       map[string]string // proxy token -> bound task id
	taskTokensByTask map[string]string // task id -> proxy token (reuse per task)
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
		guards:   cfg.SharedGuards,
		drift:    NewDriftDetector(cfg.DriftConfig),
	}
	if g.guards == nil {
		g.guards = newGuardRegistry()
	}
	g.wg.Add(1)
	go g.acceptLoop()
	return g, nil
}

// DriftVerdict returns the current scope-drift assessment for a task without
// recording a new event. It is observational: it never changes scope.
func (g *Gateway) DriftVerdict(taskID string) DriftVerdict {
	if g == nil || g.drift == nil {
		return DriftVerdict{TaskID: taskID}
	}
	return g.drift.Verdict(taskID)
}

// ResetDrift clears accumulated drift state for a task, e.g. after the operator
// re-ratifies the Rules of Engagement.
func (g *Gateway) ResetDrift(taskID string) {
	if g == nil || g.drift == nil {
		return
	}
	g.drift.Reset(taskID)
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
	if g.cfg.AuthToken != "" {
		return g.applyEnv(env, "pwnterm", g.cfg.AuthToken)
	}
	return g.applyEnv(env, "", "")
}

// ApplyEnvForTask injects proxy variables whose credentials bind this listener
// gateway to taskID. The server maps the issued token back to taskID, so the
// request is enforced with that task's ScopePolicy/RoE and attributed to it even
// when another task is active in the UI. Gateways without auth configured (the
// base global gateway) keep the unauthenticated ApplyEnv behaviour.
func (g *Gateway) ApplyEnvForTask(env []string, taskID string) []string {
	if g == nil || g.Addr() == "" {
		return env
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" || g.cfg.AuthToken == "" {
		return g.ApplyEnv(env)
	}
	token := g.IssueTaskToken(taskID)
	return g.applyEnv(env, taskID, token)
}

func (g *Gateway) applyEnv(env []string, proxyUser, token string) []string {
	httpURL := g.HTTPProxyURL()
	socksURL := g.SOCKS5ProxyURL()
	if token != "" {
		cred := url.UserPassword(proxyUser, token).String()
		httpURL = "http://" + cred + "@" + g.Addr()
		socksURL = "socks5h://" + cred + "@" + g.Addr()
	}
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
	g.mu.Lock()
	g.closing = true
	g.mu.Unlock()
	g.callbackWg.Wait()
	return err
}

func (g *Gateway) spawnCallback(fn func()) {
	if g == nil || fn == nil {
		return
	}
	g.mu.Lock()
	if g.closing {
		g.mu.Unlock()
		return
	}
	g.callbackWg.Add(1)
	g.mu.Unlock()
	go func() {
		defer g.callbackWg.Done()
		fn()
	}()
}

func (g *Gateway) now() time.Time {
	if g != nil && g.cfg.NowFunc != nil {
		return g.cfg.NowFunc()
	}
	return time.Now()
}

func (g *Gateway) emitPolicyDecision(taskID string, dec platform.PolicyDecision) {
	if g != nil && g.cfg.OnPolicyDecision != nil {
		g.cfg.OnPolicyDecision(taskID, dec)
	}
}

// DialScoped validates targetURLOrAddr against the active RoE / ScopePolicy, enforces
// time windows, forbidden systems, rate-limiting and WAF circuit breaking, and either
// tunnels through the hard-pinned upstream proxy or resolves DNS locally, validates
// the destination IP against DNS-rebinding/metadata pivots, and dials directly.
func (g *Gateway) DialScoped(ctx context.Context, targetForScope, hostPort string) (net.Conn, string, error) {
	taskID, policy, roeVer, enforce, err := g.resolveEffectivePolicy(ctx)
	if err != nil {
		g.recordBlockMeta(taskID, targetForScope, "policy resolution error: "+err.Error(), "roe.resolve_error", "", 0, false)
		return nil, taskID, fmt.Errorf("%w: %w", ErrScopeDenied, err)
	}

	if ksErr := g.checkKillSwitch(); ksErr != nil {
		g.recordBlockMeta(taskID, targetForScope, ksErr.Error(), "egress.proxy_kill_switch", "", 0, false)
		return nil, taskID, ksErr
	}
	// A profile route inherits the global /proxy fail-closed kill-switch: while
	// the operator's pinned global upstream is locked, every profile override
	// is denied (fail closed, never routed around the global safety stop).
	if g.cfg.GlobalLock != nil {
		if gerr := g.cfg.GlobalLock(); gerr != nil {
			reason := "proxy profile override denied: global proxy kill-switch is locked: " + gerr.Error()
			g.recordBlockMeta(taskID, targetForScope, reason, "egress.proxy_profile_global_lock", "", 0, false)
			return nil, taskID, fmt.Errorf("%w: %w", ErrProfileOverrideDenied, gerr)
		}
	}

	host, port, splitErr := net.SplitHostPort(hostPort)
	if splitErr != nil {
		host = hostPort
		port = "80"
	}
	portNum, _ := strconv.Atoi(port)
	now := g.now()

	if enforce {
		if roeVer != nil {
			var assetTags []string
			if g.cfg.TrafficStore != nil && taskID != "" {
				if assets, aerr := g.cfg.TrafficStore.ListAssets(ctx, taskID, host, 10); aerr == nil {
					for _, a := range assets {
						assetTags = append(assetTags, a.Tags...)
					}
				}
			}
			dec := roeVer.RoE.EvaluateNetworkTarget(targetForScope, nil, portNum, assetTags, now)
			if dec.Outcome == platform.DecisionDeny {
				g.emitPolicyDecision(taskID, dec)
				g.recordBlockMeta(taskID, targetForScope, dec.Reason, dec.RuleID, dec.RoEHash, dec.RoEVersion, false)
				if dec.WaitingWindow {
					return nil, taskID, fmt.Errorf("%w: %w: %s", ErrScopeDenied, ErrOutsideTimeWindow, dec.Reason)
				}
				return nil, taskID, fmt.Errorf("%w [%s]: %s", ErrScopeDenied, dec.RuleID, dec.Reason)
			}
		}
		if ok, reason := platform.EvaluateScope(policy, targetForScope); !ok {
			roeHash, roeV := "", 0
			if roeVer != nil {
				roeHash, roeV = roeVer.Hash, roeVer.Version
			}
			g.recordBlockMeta(taskID, targetForScope, reason, "roe.scope_policy", roeHash, roeV, false)
			return nil, taskID, fmt.Errorf("%w: %s", ErrScopeDenied, reason)
		}
		if err := g.checkHostGuard(ctx, host, policy); err != nil {
			isWAF := errors.Is(err, ErrWAFCircuitOpen)
			g.recordBlockMeta(taskID, targetForScope, err.Error(), "egress.host_guard", "", 0, isWAF)
			return nil, taskID, err
		}
	}

	// P1-B target approval gate: runs AFTER scope/RoE/hostguard and BEFORE any
	// dial (direct or upstream), so a pending/denied host never opens a
	// connection and approving a target can never widen the scope gate above.
	// A host with no target record is not blocked (scope/RoE only): see the
	// documented known limitation in target_gate.go.
	if g.cfg.TrafficStore != nil && taskID != "" {
		gate, gerr := g.cfg.TrafficStore.CheckTargetGate(ctx, taskID, host)
		if gerr != nil {
			reason := "target approval gate evaluation failed: " + gerr.Error()
			g.recordBlockMeta(taskID, targetForScope, reason, "target_gate.error", "", 0, false)
			return nil, taskID, fmt.Errorf("target approval gate: %w", gerr)
		}
		switch gate.State {
		case platform.TargetStatePending:
			reason := gate.Reason
			if reason == "" {
				reason = "target " + gate.Host + " is pending operator approval"
			}
			g.recordBlockMeta(taskID, targetForScope, reason, "target_gate.pending", "", 0, false)
			return nil, taskID, fmt.Errorf("%w: %s", ErrTargetPendingApproval, reason)
		case platform.TargetStateDenied:
			reason := gate.Reason
			if reason == "" {
				reason = "target " + gate.Host + " was denied by the operator"
			}
			g.recordBlockMeta(taskID, targetForScope, reason, "target_gate.denied", "", 0, false)
			return nil, taskID, fmt.Errorf("%w: %s", ErrTargetDenied, reason)
		case platform.TargetGateUnregistered:
			reason := gate.Reason
			if reason == "" {
				reason = "target " + gate.Host + " is not registered or explicitly authorized"
			}
			g.recordBlockMeta(taskID, targetForScope, reason, "target_gate.unregistered", "", 0, false)
			return nil, taskID, fmt.Errorf("%w: %s", ErrTargetUnregistered, reason)
		}
	}

	g.upMu.RLock()
	up := g.upstream
	g.upMu.RUnlock()

	if up != nil {
		if g.cfg.ProfileLocalDNSGuard {
			if gerr := g.guardProfileUpstreamTarget(ctx, taskID, targetForScope, host, portNum, policy, roeVer, enforce, now); gerr != nil {
				return nil, taskID, gerr
			}
		} else if ip := net.ParseIP(host); ip != nil && enforce {
			if ok, reason := platform.ValidateDialIP(policy, host, ip); !ok {
				g.recordBlockMeta(taskID, targetForScope, reason, "roe.ip_guard", "", 0, false)
				return nil, taskID, fmt.Errorf("%w: %s", ErrScopeDenied, reason)
			}
			if roeVer != nil {
				if dec := roeVer.RoE.EvaluateNetworkTarget(targetForScope, ip, portNum, nil, now); dec.Outcome == platform.DecisionDeny {
					g.emitPolicyDecision(taskID, dec)
					g.recordBlockMeta(taskID, targetForScope, dec.Reason, dec.RuleID, dec.RoEHash, dec.RoEVersion, false)
					return nil, taskID, fmt.Errorf("%w [%s]: %s", ErrScopeDenied, dec.RuleID, dec.Reason)
				}
			}
		}
		conn, uerr := g.dialThroughUpstream(ctx, up, net.JoinHostPort(host, port))
		if uerr != nil {
			if errors.Is(uerr, ErrProxyKillSwitch) {
				g.recordBlockMeta(taskID, targetForScope, uerr.Error(), "egress.proxy_kill_switch", "", 0, false)
			}
			return nil, taskID, uerr
		}
		if roeVer != nil {
			g.emitPolicyDecision(taskID, platform.PolicyDecision{
				Outcome:    platform.DecisionAllow,
				RuleID:     "roe.targets.allowed",
				Reason:     "allowed through pinned upstream proxy",
				Target:     targetForScope,
				RoEVersion: roeVer.Version,
				RoEHash:    roeVer.Hash,
			})
		}
		g.allowedCount.Add(1)
		return conn, taskID, nil
	}

	// Re-check kill-switch right before direct DNS/dial so a race never leaks.
	if ksErr := g.checkKillSwitch(); ksErr != nil {
		g.recordBlockMeta(taskID, targetForScope, ksErr.Error(), "egress.proxy_kill_switch", "", 0, false)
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
	var denyReason, denyRule string
	for _, ip := range ips {
		if !enforce {
			validatedIP = ip
			break
		}
		ok, reason := platform.ValidateDialIP(policy, host, ip)
		if !ok {
			denyReason = reason
			denyRule = "roe.ip_guard"
			continue
		}
		if roeVer != nil {
			dec := roeVer.RoE.EvaluateNetworkTarget(targetForScope, ip, portNum, nil, now)
			if dec.Outcome == platform.DecisionDeny {
				denyReason = dec.Reason
				denyRule = dec.RuleID
				continue
			}
		}
		validatedIP = ip
		break
	}
	if validatedIP == nil {
		roeHash, roeV := "", 0
		if roeVer != nil {
			roeHash, roeV = roeVer.Hash, roeVer.Version
			g.emitPolicyDecision(taskID, platform.PolicyDecision{
				Outcome:    platform.DecisionDeny,
				RuleID:     denyRule,
				Reason:     denyReason,
				Target:     targetForScope,
				RoEVersion: roeV,
				RoEHash:    roeHash,
			})
		}
		g.recordBlockMeta(taskID, targetForScope, denyReason, denyRule, roeHash, roeV, false)
		return nil, taskID, fmt.Errorf("%w: %s", ErrScopeDenied, denyReason)
	}

	dialer := &net.Dialer{Timeout: g.cfg.DialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(validatedIP.String(), port))
	if err != nil {
		return nil, taskID, err
	}
	if roeVer != nil {
		g.emitPolicyDecision(taskID, platform.PolicyDecision{
			Outcome:    platform.DecisionAllow,
			RuleID:     "roe.targets.allowed",
			Reason:     "target within authorized RoE scope and time window",
			Target:     targetForScope,
			RoEVersion: roeVer.Version,
			RoEHash:    roeVer.Hash,
		})
	}
	g.allowedCount.Add(1)
	return g.trackConn(conn), taskID, nil
}

func (g *Gateway) resolvePolicy(ctx context.Context) (string, platform.ScopePolicy, bool, error) {
	taskID, policy, _, enforce, err := g.resolveEffectivePolicy(ctx)
	return taskID, policy, enforce, err
}

func (g *Gateway) resolveEffectivePolicy(ctx context.Context) (string, platform.ScopePolicy, *platform.RoEVersion, bool, error) {
	if g.cfg.RoEResolver != nil {
		taskID, roeVer, enforce, err := g.cfg.RoEResolver(ctx)
		if err != nil {
			return taskID, platform.ScopePolicy{}, nil, enforce, err
		}
		if roeVer != nil {
			return taskID, roeVer.RoE.DeriveScopePolicy(), roeVer, enforce, nil
		}
		return taskID, platform.ScopePolicy{}, nil, enforce, nil
	}
	if g.cfg.Resolver != nil {
		taskID, policy, enforce, err := g.cfg.Resolver(ctx)
		if err != nil || !enforce || taskID == "" || g.cfg.TrafficStore == nil {
			return taskID, policy, nil, enforce, err
		}
		if roeVer, rerr := g.cfg.TrafficStore.GetActiveRoE(ctx, taskID); rerr == nil && strings.HasPrefix(roeVer.ID, "roe_") {
			return taskID, roeVer.RoE.DeriveScopePolicy(), &roeVer, enforce, nil
		}
		return taskID, policy, nil, enforce, nil
	}
	return "", platform.ScopePolicy{}, nil, false, nil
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
	if g == nil || g.guards == nil {
		return &hostGuard{}
	}
	return g.guards.guardFor(host)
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
// and automatically records blue-team detection signals (403/429) in 2.0 store.
func (g *Gateway) ObserveStatus(taskID, host string, statusCode int, policy platform.ScopePolicy) {
	if g != nil && g.cfg.TrafficStore != nil && taskID != "" {
		switch statusCode {
		case http.StatusTooManyRequests:
			_, _ = g.cfg.TrafficStore.RecordDetectionSignal(g.ctx, platform.DetectionSignal{
				TaskID:     taskID,
				Source:     "rate_limit",
				Signal:     fmt.Sprintf("HTTP 429 Too Many Requests observed from %s", host),
				Target:     host,
				Confidence: 0.9,
				NoiseLevel: "high",
				ObservedAt: g.now(),
			})
		case http.StatusForbidden:
			_, _ = g.cfg.TrafficStore.RecordDetectionSignal(g.ctx, platform.DetectionSignal{
				TaskID:     taskID,
				Source:     "waf",
				Signal:     fmt.Sprintf("HTTP 403 Forbidden / potential WAF block observed from %s", host),
				Target:     host,
				Confidence: 0.65,
				NoiseLevel: "medium",
				ObservedAt: g.now(),
			})
		}
	}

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
			hg.cooldownTill = g.now().Add(g.cfg.WAFCoolDown)
			hg.recentCodes = nil
			tripped = true
		}
	}
	hg.mu.Unlock()

	if tripped {
		g.recordBlockMeta(taskID, host, "WAF/rate-limit storm detected (403/429 circuit breaker opened)", "egress.waf_circuit", "", 0, true)
	}
}

func (g *Gateway) recordBlockMeta(taskID, target, reason, ruleID, roeHash string, roeVersion int, isWAF bool) {
	g.blockedCount.Add(1)
	if isWAF {
		g.wafCount.Add(1)
	}
	ev := BlockedEvent{
		TaskID:       taskID,
		Target:       target,
		Reason:       reason,
		RuleID:       ruleID,
		ProxyProfile: g.cfg.ProfileID,
		RoEHash:      roeHash,
		RoEVersion:   roeVersion,
		Timestamp:    g.now(),
	}
	g.mu.Lock()
	g.recentBlocked = append(g.recentBlocked, ev)
	if len(g.recentBlocked) > 50 {
		g.recentBlocked = g.recentBlocked[len(g.recentBlocked)-50:]
	}
	g.mu.Unlock()
	if g.drift != nil {
		if verdict := g.drift.Observe(ev); verdict.Suspected && g.cfg.OnDrift != nil {
			onDrift := g.cfg.OnDrift
			g.spawnCallback(func() { onDrift(verdict) })
		}
	}
	if g.cfg.OnBlock != nil {
		onBlock := g.cfg.OnBlock
		g.spawnCallback(func() { onBlock(ev) })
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
	credTaskID, authOK := g.proxyAuthIdentity(req.Header.Get("Proxy-Authorization"))
	if !authOK {
		_, _ = io.WriteString(clientConn, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"pwnterm-proxy-profile\"\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	boundCtx, boundTaskID := g.boundTaskContext(g.ctx, credTaskID)

	if req.Method == http.MethodConnect {
		hostPort := req.Host
		if !strings.Contains(hostPort, ":") {
			hostPort += ":443"
		}
		scopeTarget := "https://" + hostPort
		upstream, _, dialErr := g.DialScoped(boundCtx, scopeTarget, hostPort)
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
	_, policy, _, _ := g.resolvePolicy(boundCtx)
	dialTaskID := boundTaskID
	var dialTaskMu sync.Mutex

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			dctx := dialCtx
			if boundTaskID != "" {
				// `http.Transport` derives dialCtx from the request context;
				// re-attach the listener-bound task so RoE/scope resolves for
				// that task, not the UI-active one.
				dctx = WithBoundTask(dialCtx, boundTaskID)
			}
			c, tid, derr := g.DialScoped(dctx, fullURL, addr)
			if tid != "" {
				dialTaskMu.Lock()
				dialTaskID = tid
				dialTaskMu.Unlock()
			}
			return c, derr
		},
	}
	resp, roundErr := tr.RoundTrip(req)
	if roundErr != nil {
		status := http.StatusBadGateway
		if errors.Is(roundErr, ErrScopeDenied) || errors.Is(roundErr, ErrTargetPendingApproval) || errors.Is(roundErr, ErrTargetDenied) || errors.Is(roundErr, ErrTargetUnregistered) {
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
	dialTaskMu.Lock()
	observedTaskID := dialTaskID
	dialTaskMu.Unlock()
	g.ObserveStatus(observedTaskID, hostOnly, resp.StatusCode, policy)

	// Forward the response body without truncating it. Small/medium responses
	// are buffered (up to maxBufferedResponseBytes) so the traffic record is
	// committed before the client can observe completion; larger or
	// unknown-length responses stream through in full while the capture keeps
	// the bounded prefix and explicit truncation markers.
	recordTraffic := func(respCapture *captureBuffer, elapsed int64) {
		if observedTaskID == "" || (g.cfg.TrafficStore == nil && g.cfg.TrafficSink == nil) {
			return
		}
		tr := platform.Traffic{
			TaskID:          observedTaskID,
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
			ProxyProfile:    g.cfg.ProfileID,
		}
		if g.cfg.TrafficStore != nil {
			// Local behavior: persist directly against the platform store.
			_, _ = g.cfg.TrafficStore.AddTraffic(g.ctx, tr)
			return
		}
		g.cfg.TrafficSink(tr)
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
	var socksTaskID string
	if g.proxyAuthConfigured() {
		// Profile gateways require SOCKS5 username/password auth. The password
		// is the server-issued token mapped back to its bound task; the
		// username is ignored.
		offered := false
		for _, m := range methods {
			if m == 0x02 {
				offered = true
				break
			}
		}
		if !offered {
			_, _ = clientConn.Write([]byte{0x05, 0xff})
			return
		}
		if _, err := clientConn.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		ver, err := br.ReadByte()
		if err != nil || ver != 0x01 {
			return
		}
		ulen, err := br.ReadByte()
		if err != nil {
			return
		}
		if _, err := io.ReadFull(br, make([]byte, int(ulen))); err != nil {
			return
		}
		plen, err := br.ReadByte()
		if err != nil {
			return
		}
		passwd := make([]byte, int(plen))
		if _, err := io.ReadFull(br, passwd); err != nil {
			return
		}
		tid, authenticated := g.socksAuthIdentity(string(passwd))
		if !authenticated {
			_, _ = clientConn.Write([]byte{0x01, 0x01})
			return
		}
		socksTaskID = tid
		if _, err := clientConn.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		// Reply: NO AUTH REQUIRED (0x00)
		if _, err := clientConn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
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

	socksCtx, _ := g.boundTaskContext(g.ctx, socksTaskID)
	upstream, _, err := g.DialScoped(socksCtx, hostPort, hostPort)
	if err != nil {
		rep := byte(0x05) // connection refused
		if errors.Is(err, ErrScopeDenied) || errors.Is(err, ErrTargetPendingApproval) || errors.Is(err, ErrTargetDenied) || errors.Is(err, ErrTargetUnregistered) {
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
