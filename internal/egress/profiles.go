package egress

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// ErrProfileOverrideDenied is returned when a named proxy profile route is
// refused by policy (unknown/disabled profile, locked profile gateway, or the
// global /proxy kill-switch locked). The default/global route is unaffected.
var ErrProfileOverrideDenied = errors.New("proxy profile override denied")

var proxyProfileIDPattern = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// ProfileDefinition is one operator-defined named egress route. The router
// resolves ${ENV} references once at construction; resolved URLs stay in
// memory only and are never exposed through status/errors/traffic.
type ProfileDefinition struct {
	ID           string
	URL          string
	RemoteDNS    bool
	IncludeLLM   bool
	AllowedTasks []string
	Description  string
}

// ProfileStatus is the secret-free view of a configured proxy profile used by
// `/proxy profiles` and audit. Scheme/host only; never the userinfo or URL path.
type ProfileStatus struct {
	ID           string   `json:"id"`
	Scheme       string   `json:"scheme,omitempty"`
	Host         string   `json:"host,omitempty"`
	HasAuth      bool     `json:"hasAuth,omitempty"`
	RemoteDNS    bool     `json:"remoteDns"`
	IncludeLLM   bool     `json:"includeLlm,omitempty"`
	AllowedTasks []string `json:"allowedTasks,omitempty"`
	Description  string   `json:"description,omitempty"`
	// Locked reports the profile's own fail-closed circuit (upstream failure).
	// It is independent from the global /proxy kill-switch.
	Locked     bool   `json:"locked"`
	LockReason string `json:"lockReason,omitempty"`
	// Active reports whether the profile's gateway has been started (upstream
	// probed and health-watched). A configured-but-unused profile is not Active.
	Active      bool      `json:"active"`
	LastHealthy time.Time `json:"lastHealthy,omitempty"`
	// Error is a configuration/runtime error (no credentials) if the profile
	// cannot currently be used.
	Error string `json:"error,omitempty"`
}

type profileEntry struct {
	def       ProfileDefinition
	resolved  string
	scheme    string
	host      string
	hasAuth   bool
	remoteDNS bool
	configErr error
	gw        *Gateway
	// creating is non-nil while the shared gateway probe/creation is in flight;
	// waiters block on it instead of doing network I/O under r.mu.
	creating chan struct{}
	lastUsed time.Time
}

// ProfileRouter owns the per-profile egress gateways and provides the single
// unified dial path for tools. The default route ("") delegates to the base
// /proxy gateway; a named route uses a dedicated loopback gateway with its own
// upstream, independent fail-closed lock, shared hostGuard/WAF state and
// traffic attribution. Profile gateways never wire OnProxyDisconnect, so a
// profile failure cannot trigger the global kill-switch cleanup (scratchpad
// wipe / session kill / task pause).
type ProfileRouter struct {
	ctx  context.Context
	base *Gateway

	mu             sync.Mutex
	defs           map[string]*profileEntry
	order          []string
	extra          map[*Gateway]string // per-session browser gateway -> profile id
	secretEnvNames []string
}

// NewProfileRouter builds a router from operator-provided profile definitions.
// Base must be the already-started default /proxy gateway; its policy
// resolvers, TrafficStore, OnBlock/OnPolicyDecision hooks and host guards are
// reused so every profile enforces the same scope/RoE/audit boundary.
func NewProfileRouter(ctx context.Context, base *Gateway, defs []ProfileDefinition) (*ProfileRouter, error) {
	if base == nil {
		return nil, fmt.Errorf("default egress gateway is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r := &ProfileRouter{
		ctx:   ctx,
		base:  base,
		defs:  make(map[string]*profileEntry, len(defs)),
		extra: make(map[*Gateway]string),
	}
	refsSeen := map[string]bool{}
	for _, def := range defs {
		id := strings.TrimSpace(def.ID)
		entry := &profileEntry{def: def, remoteDNS: def.RemoteDNS}
		entry.def.ID = id
		if !proxyProfileIDPattern.MatchString(id) {
			// Invalid ids are reported through status/use errors instead of
			// aborting application startup on a hand-edited config.
			entry.configErr = fmt.Errorf("proxy profile id %q is invalid: use 1-64 lowercase letters, digits, '-' or '_'", id)
			r.defs[id] = entry
			r.order = append(r.order, id)
			continue
		}
		if _, dup := r.defs[id]; dup {
			entry.configErr = fmt.Errorf("proxy profile id %q is defined more than once", id)
			r.defs[id] = entry
			continue
		}
		for _, rawRef := range proxyEnvRefNames(def.URL) {
			refsSeen[rawRef] = true
		}
		if def.IncludeLLM {
			entry.configErr = fmt.Errorf("proxy profile %q sets includeLlm=true; per-profile LLM routing is not supported in this slice (keep model API routing on the global /proxy setting)", id)
			r.defs[id] = entry
			r.order = append(r.order, id)
			continue
		}
		resolved, err := resolveProfileEnv(def.URL)
		if err != nil {
			entry.configErr = fmt.Errorf("proxy profile %q: %w", id, err)
			r.defs[id] = entry
			r.order = append(r.order, id)
			continue
		}
		parsed, perr := parseUpstreamConfig(UpstreamConfig{URL: resolved})
		if perr != nil {
			entry.configErr = fmt.Errorf("proxy profile %q has an invalid upstream URL (expected socks5|socks5h|http|https://[user:pass@]host[:port])", id)
			r.defs[id] = entry
			r.order = append(r.order, id)
			continue
		}
		entry.resolved = resolved
		entry.scheme = parsed.scheme
		entry.host = parsed.hostPort
		entry.hasAuth = parsed.username != "" || parsed.password != ""
		// socks5h explicitly means remote DNS on the exit node. socks5 also uses
		// domain addressing in this implementation; operators must set
		// remoteDns=true for a socks5:// profile to opt out of the local guard.
		if parsed.scheme == "socks5h" {
			entry.remoteDNS = true
		}
		r.defs[id] = entry
		r.order = append(r.order, id)
	}
	sort.Strings(r.order)
	names := make([]string, 0, len(refsSeen))
	for name := range refsSeen {
		names = append(names, name)
	}
	sort.Strings(names)
	r.secretEnvNames = names
	return r, nil
}

// ProfileEndpoint returns the secret-free scheme and host:port of a configured
// profile for audit/status attribution.
func (r *ProfileRouter) ProfileEndpoint(id string) (scheme, host string, ok bool) {
	if r == nil {
		return "", "", false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e, exists := r.defs[strings.TrimSpace(id)]
	if !exists {
		return "", "", false
	}
	return e.scheme, e.host, true
}

// SecretEnvNames returns the sorted ${ENV} variable names referenced by any
// profile URL. Hosts strip these names from every child-process environment so
// the model cannot read proxy credentials through `env`.
func (r *ProfileRouter) SecretEnvNames() []string {
	if r == nil {
		return nil
	}
	return append([]string(nil), r.secretEnvNames...)
}

// ProfileIDs returns the sorted configured profile ids.
func (r *ProfileRouter) ProfileIDs() []string {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.order...)
}

// HasProfile reports whether id is a configured profile.
func (r *ProfileRouter) HasProfile(id string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.defs[strings.TrimSpace(id)]
	return ok
}

// ProfileDefinition returns the definition (raw URL; never log it) for id.
func (r *ProfileRouter) ProfileDefinition(id string) (ProfileDefinition, bool) {
	if r == nil {
		return ProfileDefinition{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.defs[strings.TrimSpace(id)]
	if !ok {
		return ProfileDefinition{}, false
	}
	return e.def, true
}

func (r *ProfileRouter) globalLock() error {
	if r == nil || r.base == nil {
		return nil
	}
	return r.base.checkKillSwitch()
}

// newProfileGateway creates a dedicated gateway for one profile definition.
// authToken may be empty only for the short-lived per-browser-session gateway
// (Chrome cannot supply proxy credentials); HTTP/Bash routes always use a
// random token. fixedTaskID, when non-empty, pins every listener request to
// that task (per-session browser gateways).
func (r *ProfileRouter) newProfileGateway(e *profileEntry, authToken, fixedTaskID string) (*Gateway, error) {
	bc := r.base.cfg
	cfg := Config{
		Resolver:             bc.Resolver,
		RoEResolver:          bc.RoEResolver,
		TrafficStore:         bc.TrafficStore,
		TrafficSink:          bc.TrafficSink,
		DialTimeout:          bc.DialTimeout,
		WAFCoolDown:          bc.WAFCoolDown,
		NowFunc:              bc.NowFunc,
		LookupIP:             bc.LookupIP,
		OnBlock:              bc.OnBlock,
		OnPolicyDecision:     bc.OnPolicyDecision,
		ProfileID:            e.def.ID,
		ProfileLocalDNSGuard: !e.remoteDNS,
		GlobalLock:           r.globalLock,
		SharedGuards:         r.base.guards,
		AuthToken:            authToken,
		BoundTaskID:          fixedTaskID,
	}
	gw, err := New(r.ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("start egress gateway for proxy profile %q: %w", e.def.ID, err)
	}
	if _, serr := gw.SetUpstream(r.ctx, UpstreamConfig{URL: e.resolved}, true); serr != nil {
		// lockOnFail=true above already pinned the upstream and armed this
		// profile's own fail-closed lock; there is no direct fallback.
		return gw, fmt.Errorf("%w: proxy profile %q is unreachable (fail-closed): %s", ErrProfileOverrideDenied, e.def.ID, sanitizeProfileReason(gw.UpstreamStatus().LockReason))
	}
	return gw, nil
}

func randomProxyToken() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return hex.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano)))
	}
	return hex.EncodeToString(buf)
}

// ensureSharedGateway returns the profile's shared gateway, creating and
// probing it on first use. The network probe runs WITHOUT r.mu held: a single
// creator is elected via e.creating and concurrent callers wait on that
// channel. If the probe fails the (locked) gateway is retained so status keeps
// reporting LOCKED and a later reconnect can unlock it; there is no fallback.
func (r *ProfileRouter) ensureSharedGateway(e *profileEntry) (*Gateway, error) {
	for {
		r.mu.Lock()
		if e.gw != nil {
			gw := e.gw
			e.lastUsed = time.Now()
			r.mu.Unlock()
			return gw, nil
		}
		if e.creating != nil {
			ch := e.creating
			r.mu.Unlock()
			<-ch
			continue
		}
		e.creating = make(chan struct{})
		r.mu.Unlock()

		gw, gerr := r.newProfileGateway(e, randomProxyToken(), "")

		r.mu.Lock()
		if gw != nil {
			e.gw = gw
		}
		e.lastUsed = time.Now()
		close(e.creating)
		e.creating = nil
		r.mu.Unlock()
		if gerr != nil {
			return gw, gerr
		}
		return gw, nil
	}
}

// profileGateway returns the shared gateway for id, creating and probing it on
// first use. A locked gateway is reported as an explicit fail-closed error.
func (r *ProfileRouter) profileGateway(id string) (*Gateway, error) {
	id = strings.TrimSpace(id)
	if r == nil {
		return nil, fmt.Errorf("%w: proxy profiles are not initialized", ErrProfileOverrideDenied)
	}
	r.mu.Lock()
	e, ok := r.defs[id]
	if !ok {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: unknown proxy profile %q", ErrProfileOverrideDenied, id)
	}
	if e.configErr != nil {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: %w", ErrProfileOverrideDenied, e.configErr)
	}
	r.mu.Unlock()

	gw, err := r.ensureSharedGateway(e)
	if err != nil {
		return nil, err
	}
	if st := gw.UpstreamStatus(); st.Locked {
		return nil, fmt.Errorf("%w: proxy profile %q is locked after an upstream failure (%s); operator can run `/proxy profile reconnect %s`", ErrProfileOverrideDenied, id, sanitizeProfileReason(st.LockReason), id)
	}
	return gw, nil
}

// DialScoped is the single unified egress dial path for tools. profileID ""
// delegates to the default /proxy gateway (unchanged behaviour); a named
// profile dials through its own gateway after the same RoE/scope/hostGuard
// checks. No automatic fallback to the default route or direct egress occurs.
func (r *ProfileRouter) DialScoped(ctx context.Context, profileID, targetForScope, addr string) (net.Conn, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		if r == nil || r.base == nil {
			return nil, fmt.Errorf("egress gateway is not initialized")
		}
		conn, _, err := r.base.DialScoped(ctx, targetForScope, addr)
		return conn, err
	}
	gw, err := r.profileGateway(profileID)
	if err != nil {
		return nil, err
	}
	conn, _, derr := gw.DialScoped(ctx, targetForScope, addr)
	if derr != nil {
		return nil, derr
	}
	return conn, nil
}

// DialProfileUpstreamOnly dials targetHostPort through the upstream exit of a
// named proxy profile WITHOUT applying target ScopePolicy/RoE checks. It is the
// profile analogue of Gateway.DialUpstreamOnly and is reserved for control-plane
// traffic (for example update release checks/downloads) that must leave through
// a task's egress profile but is not target traffic. It remains fail-closed:
// the global /proxy kill-switch lock, a missing/unusable profile and a profile
// lock all return errors; there is never a fallback to direct egress. profileID
// "" delegates to the base gateway's upstream-only dialer.
func (r *ProfileRouter) DialProfileUpstreamOnly(ctx context.Context, profileID, network, targetHostPort string) (net.Conn, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		if r == nil || r.base == nil {
			return nil, fmt.Errorf("egress gateway is not initialized")
		}
		return r.base.DialUpstreamOnly(ctx, network, targetHostPort)
	}
	if r == nil {
		return nil, fmt.Errorf("%w: proxy profiles are not initialized", ErrProfileOverrideDenied)
	}
	if err := r.globalLock(); err != nil {
		return nil, fmt.Errorf("%w: global /proxy kill-switch is LOCKED: %w", ErrProfileOverrideDenied, err)
	}
	gw, err := r.profileGateway(profileID)
	if err != nil {
		return nil, err
	}
	return gw.DialUpstreamOnly(ctx, network, targetHostPort)
}

// ApplyProfileEnv returns env with all proxy variables pointed at the profile
// gateway, bound to taskID through a server-issued proxy token. Listener
// requests authenticated with that token are enforced with taskID's
// ScopePolicy/RoE and attributed to taskID (not the UI-active task). profileID
// "" returns env unchanged (the default command env hook already applied the
// base gateway). A profile route always requires a bound task.
func (r *ProfileRouter) ApplyProfileEnv(ctx context.Context, profileID, taskID string, env []string) ([]string, error) {
	profileID = strings.TrimSpace(profileID)
	if profileID == "" {
		return env, nil
	}
	gw, err := r.profileGateway(profileID)
	if err != nil {
		return nil, err
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("%w: proxy profile %q listener env requires a bound task id", ErrProfileOverrideDenied, profileID)
	}
	return gw.ApplyEnvForTask(env, taskID), nil
}

// ProfileProxyURL returns the loopback HTTP proxy URL for a profile (no
// credentials; the dedicated browser-session gateway is created with an empty
// auth token because Chrome cannot answer a proxy auth challenge).
func (r *ProfileRouter) ProfileProxyURL(ctx context.Context, profileID string) (string, error) {
	gw, err := r.profileGateway(profileID)
	if err != nil {
		return "", err
	}
	return gw.HTTPProxyURL(), nil
}

// NewBrowserSessionGateway creates a short-lived per-session gateway for a
// named profile for Chrome (which cannot send Proxy-Authorization). fixedTaskID
// binds every listener request from this gateway to that task so ScopePolicy/
// RoE and traffic attribution are correct even when another task is UI-active or
// no UI task is bound. The caller must close the returned gateway when the
// browser session closes. On probe failure the listener is closed immediately
// (no leaked port) and the error is returned; there is no fallback.
func (r *ProfileRouter) NewBrowserSessionGateway(ctx context.Context, profileID, fixedTaskID string) (*Gateway, error) {
	profileID = strings.TrimSpace(profileID)
	if r == nil {
		return nil, fmt.Errorf("%w: proxy profiles are not initialized", ErrProfileOverrideDenied)
	}
	fixedTaskID = strings.TrimSpace(fixedTaskID)
	if fixedTaskID == "" {
		return nil, fmt.Errorf("%w: browser proxy profile %q requires a bound task id", ErrProfileOverrideDenied, profileID)
	}
	r.mu.Lock()
	e, ok := r.defs[profileID]
	if !ok {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: unknown proxy profile %q", ErrProfileOverrideDenied, profileID)
	}
	if e.configErr != nil {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: %w", ErrProfileOverrideDenied, e.configErr)
	}
	r.mu.Unlock()

	gw, gerr := r.newProfileGateway(e, "", fixedTaskID)
	if gerr != nil {
		if gw != nil {
			locked := gw.UpstreamStatus().Locked
			lockReason := sanitizeProfileReason(gw.UpstreamStatus().LockReason)
			// Probe failed after the listener was already started: close it now
			// so every failed browser open does not leak a loopback port and
			// accept/serve goroutines.
			_ = gw.Close()
			if locked {
				return nil, fmt.Errorf("%w: proxy profile %q is unreachable (fail-closed): %s", ErrProfileOverrideDenied, profileID, lockReason)
			}
		}
		return nil, gerr
	}
	r.mu.Lock()
	r.extra[gw] = profileID
	r.mu.Unlock()
	return gw, nil
}

// CloseBrowserSessionGateway closes a gateway created by
// NewBrowserSessionGateway and forgets it.
func (r *ProfileRouter) CloseBrowserSessionGateway(gw *Gateway) {
	if r == nil || gw == nil {
		return
	}
	r.mu.Lock()
	delete(r.extra, gw)
	r.mu.Unlock()
	_ = gw.Close()
}

// ReconnectProfile re-probes the profile upstream and unlocks its independent
// fail-closed circuit when connectivity is restored. It also reconnects every
// per-session browser gateway bound to this profile, so already-open sessions
// recover after the operator fixes the upstream. It does not affect the global
// /proxy lock or any other profile.
func (r *ProfileRouter) ReconnectProfile(ctx context.Context, profileID string) (ProfileStatus, error) {
	profileID = strings.TrimSpace(profileID)
	if r == nil {
		return ProfileStatus{}, fmt.Errorf("proxy profiles are not initialized")
	}
	r.mu.Lock()
	e, ok := r.defs[profileID]
	if !ok {
		r.mu.Unlock()
		return ProfileStatus{}, fmt.Errorf("unknown proxy profile %q", profileID)
	}
	if e.configErr != nil {
		r.mu.Unlock()
		return ProfileStatus{}, e.configErr
	}
	extras := make([]*Gateway, 0, len(r.extra))
	for gw, pid := range r.extra {
		if pid == profileID {
			extras = append(extras, gw)
		}
	}
	hadShared := e.gw != nil
	r.mu.Unlock()

	var firstErr error
	sharedGW, sharedErr := r.ensureSharedGateway(e)
	if sharedErr != nil {
		firstErr = errors.New(sanitizeProfileReason(sharedErr.Error()))
	} else if hadShared && sharedGW != nil {
		if _, err := sharedGW.ReconnectUpstream(ctx); err != nil {
			firstErr = errors.New(sanitizeProfileReason(err.Error()))
		}
	}
	for _, ex := range extras {
		if ex == sharedGW {
			continue
		}
		if _, err := ex.ReconnectUpstream(ctx); err != nil && firstErr == nil {
			firstErr = errors.New(sanitizeProfileReason(err.Error()))
		}
	}
	return r.statusFor(e), firstErr
}

func (r *ProfileRouter) statusFor(e *profileEntry) ProfileStatus {
	st := ProfileStatus{
		ID:           e.def.ID,
		Scheme:       e.scheme,
		Host:         e.host,
		HasAuth:      e.hasAuth,
		RemoteDNS:    e.remoteDNS,
		IncludeLLM:   e.def.IncludeLLM,
		AllowedTasks: append([]string(nil), e.def.AllowedTasks...),
		Description:  e.def.Description,
	}
	if e.configErr != nil {
		st.Error = e.configErr.Error()
	}
	if e.gw != nil {
		us := e.gw.UpstreamStatus()
		st.Active = true
		st.Locked = us.Locked
		st.LockReason = sanitizeProfileReason(us.LockReason)
		st.LastHealthy = us.LastHealthy
	}
	return st
}

// Statuses returns a secret-free snapshot of every configured profile. It does
// not start gateways or probe upstreams.
func (r *ProfileRouter) Statuses() []ProfileStatus {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]ProfileStatus, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.statusFor(r.defs[id]))
	}
	return out
}

// Close closes every profile gateway (and any per-session browser gateways).
func (r *ProfileRouter) Close() {
	if r == nil {
		return
	}
	r.mu.Lock()
	gateways := make([]*Gateway, 0, len(r.defs)+len(r.extra))
	for _, e := range r.defs {
		if e.gw != nil {
			gateways = append(gateways, e.gw)
			e.gw = nil
		}
	}
	for gw := range r.extra {
		gateways = append(gateways, gw)
	}
	r.extra = map[*Gateway]string{}
	r.mu.Unlock()
	for _, gw := range gateways {
		_ = gw.Close()
	}
}

// guardProfileUpstreamTarget implements the default local DNS + ValidateDialIP
// guard for locally handled profile upstreams (HTTP/HTTPS Burp-style and
// non-remote-DNS SOCKS5). Every resolved address must pass the active
// ScopePolicy IP guard and RoE network target evaluation before any upstream
// proxy connection is attempted; blocked DNS answers fail closed.
func (g *Gateway) guardProfileUpstreamTarget(ctx context.Context, taskID, targetForScope, host string, portNum int, policy platform.ScopePolicy, roeVer *platform.RoEVersion, enforce bool, now time.Time) error {
	roeHash, roeV := "", 0
	if roeVer != nil {
		roeHash, roeV = roeVer.Hash, roeVer.Version
	}
	deny := func(reason, rule string) error {
		if roeVer != nil {
			g.emitPolicyDecision(taskID, platform.PolicyDecision{
				Outcome:    platform.DecisionDeny,
				RuleID:     rule,
				Reason:     reason,
				Target:     targetForScope,
				RoEVersion: roeV,
				RoEHash:    roeHash,
			})
		}
		g.recordBlockMeta(taskID, targetForScope, reason, rule, roeHash, roeV, false)
		return fmt.Errorf("%w: %s", ErrScopeDenied, reason)
	}
	checkIP := func(ip net.IP) error {
		if ok, reason := platform.ValidateDialIP(policy, host, ip); !ok {
			return deny(reason, "roe.ip_guard")
		}
		if roeVer != nil {
			if dec := roeVer.RoE.EvaluateNetworkTarget(targetForScope, ip, portNum, nil, now); dec.Outcome == platform.DecisionDeny {
				return deny(dec.Reason, dec.RuleID)
			}
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return checkIP(ip)
	}
	ips, err := g.lookupIPs(ctx, host)
	if err != nil {
		return deny(fmt.Sprintf("resolve %q for proxy profile guard: %v", host, err), "roe.ip_guard")
	}
	if len(ips) == 0 {
		return deny(fmt.Sprintf("resolve %q returned no addresses", host), "roe.ip_guard")
	}
	for _, ip := range ips {
		if err := checkIP(ip); err != nil {
			return err
		}
	}
	return nil
}

// proxyEnvRefRE matches ${ENV} references in raw profile URLs (mirrors the
// settings package parser without an import cycle).
var proxyEnvRefRE = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func proxyEnvRefNames(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range proxyEnvRefRE.FindAllStringSubmatch(raw, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// resolveProfileEnv expands ${ENV} references; missing/empty variables fail
// explicitly rather than silently changing the endpoint.
func resolveProfileEnv(raw string) (string, error) {
	refs := proxyEnvRefNames(raw)
	var missing []string
	for _, name := range refs {
		if strings.TrimSpace(getenv(name)) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return "", fmt.Errorf("references unset environment variable(s): %s", strings.Join(missing, ", "))
	}
	return proxyEnvRefRE.ReplaceAllStringFunc(raw, func(match string) string {
		return getenv(match[2 : len(match)-1])
	}), nil
}

// getenv is a package variable so tests can inject environment values without
// mutating the process environment.
var getenv = os.Getenv

var profileReasonUserinfoRE = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@`)

// sanitizeProfileReason strips userinfo from any URL embedded in a profile
// failure/lock reason so logs, errors and `/proxy profiles` only ever expose
// scheme and host (never a username or password).
func sanitizeProfileReason(reason string) string {
	if reason == "" {
		return ""
	}
	return profileReasonUserinfoRE.ReplaceAllString(reason, "$1")
}
