package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func p1GateStore(t *testing.T) *platform.Store {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// p1GateGateway starts a target-gate-aware egress gateway bound to task with the
// supplied scope policy (with AllowPrivateIPs forced on so 127.0.0.1 test
// servers are reachable) and a DNS resolver mapping every host to 127.0.0.1.
func p1GateGateway(t *testing.T, store *platform.Store, task platform.Task, policy platform.ScopePolicy) *Gateway {
	t.Helper()
	policy.AllowPrivateIPs = true
	gw, err := New(context.Background(), Config{
		TrafficStore: store,
		WAFCoolDown:  5 * time.Second,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return task.ID, policy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw
}

func p1GateClient(gw *Gateway) *http.Client {
	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
}

func p1GateServer(t *testing.T) (port string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse test server URL: %v", err)
	}
	_, port, err = net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatalf("split test server host: %v", err)
	}
	return port, hits
}

func p1GateBlockedByRule(gw *Gateway, rule string) bool {
	for _, ev := range gw.Stats().RecentBlocked {
		if ev.RuleID == rule {
			return true
		}
	}
	return false
}

// TestTargetGateBlocksNewWildcardHostBeforeEgress is the core P1-B test: a new
// wildcard-scope subdomain discovered as an asset starts pending; the egress
// gateway rejects it after the scope/RoE checks and before any dial, records a
// block audit, writes no traffic, and never touches the upstream server.
func TestTargetGateBlocksNewWildcardHostBeforeEgress(t *testing.T) {
	ctx := context.Background()
	store := p1GateStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "target gate wildcard", Scope: []string{"*.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	port, hits := p1GateServer(t)
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "api.example.test", Source: "sync_recon:httpx"}); err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	gw := p1GateGateway(t, store, task, task.ScopePolicy)

	hostPort := "api.example.test:" + port
	// Direct dial path (used by tools): the new pending sentinel is returned and
	// no connection is attempted.
	conn, _, derr := gw.DialScoped(ctx, "http://"+hostPort+"/probe", hostPort)
	if conn != nil {
		_ = conn.Close()
		t.Fatalf("pending target dial returned a connection")
	}
	if !errors.Is(derr, ErrTargetPendingApproval) {
		t.Fatalf("pending target dial error = %v, want ErrTargetPendingApproval", derr)
	}
	if hits.Load() != 0 {
		t.Fatalf("pending target reached upstream %d time(s), want 0", hits.Load())
	}

	// HTTP proxy path: 403, no upstream hit, no traffic record.
	req, _ := http.NewRequest(http.MethodGet, "http://"+hostPort+"/probe", nil)
	resp, err := p1GateClient(gw).Do(req)
	if err != nil {
		t.Fatalf("proxy request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("pending target proxy status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 0 {
		t.Fatalf("pending target reached upstream %d time(s) via proxy, want 0", hits.Load())
	}
	traffic, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(traffic) != 0 {
		t.Fatalf("pending target wrote %d traffic rows (err %v), want 0", len(traffic), err)
	}
	if !p1GateBlockedByRule(gw, "target_gate.pending") {
		t.Fatalf("missing target_gate.pending block audit: %+v", gw.Stats().RecentBlocked)
	}
	// The gate never mutates the stored decision or widens scope.
	if row, _ := store.GetTargetApproval(ctx, task.ID, "api.example.test"); row.State != platform.TargetStatePending {
		t.Fatalf("target state changed by blocked egress: %+v", row)
	}
	fresh, _ := store.GetTask(ctx, task.ID)
	if strings.Join(fresh.ScopePolicy.Include, ",") != "*.example.test" {
		t.Fatalf("target gate widened scope: %v", fresh.ScopePolicy.Include)
	}
}

// TestExplicitScopeAndKnownHostsNotBlocked proves auto-approval: an exact host
// in ScopePolicy.Include and a legacy/known host are allowed; an unregistered
// wildcard host with no target record is blocked by the fail-closed gate.
func TestExplicitScopeAndKnownHostsNotBlocked(t *testing.T) {
	ctx := context.Background()
	store := p1GateStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "target gate auto approve",
		Scope: []string{"exact.example.test", "*.wild.example.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	port, hits := p1GateServer(t)

	// Exact include host => auto-approved by discovery.
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "exact.example.test", Source: "sync_recon:httpx"}); err != nil {
		t.Fatalf("UpsertAsset exact: %v", err)
	}
	exactRow, err := store.GetTargetApproval(ctx, task.ID, "exact.example.test")
	if err != nil || exactRow.State != platform.TargetStateApproved || exactRow.Source != platform.TargetSourceScopeInclude {
		t.Fatalf("exact include target = %+v (err %v), want approved/scope_include", exactRow, err)
	}

	// Legacy known host: an asset row existed before the target hook ever saw
	// the host (e.g. pre-v16 data). The first target record is auto-approved.
	now := time.Now().UnixMilli()
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO assets (id, task_id, type, value, first_seen_at, last_seen_at) VALUES(?,?,?,?,?,?)`,
		"ast_legacy_known", task.ID, platform.AssetDomain, "legacy.wild.example.test", now, now); err != nil {
		t.Fatalf("seed legacy asset: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetURL, Value: "https://legacy.wild.example.test/", URL: "https://legacy.wild.example.test/"}); err != nil {
		t.Fatalf("UpsertAsset known host: %v", err)
	}
	knownRow, err := store.GetTargetApproval(ctx, task.ID, "legacy.wild.example.test")
	if err != nil || knownRow.State != platform.TargetStateApproved || knownRow.Source != platform.TargetSourceKnownHost {
		t.Fatalf("known host target = %+v (err %v), want approved/known_host", knownRow, err)
	}

	gw := p1GateGateway(t, store, task, task.ScopePolicy)
	client := p1GateClient(gw)

	for i, host := range []string{"exact.example.test", "legacy.wild.example.test"} {
		resp, rerr := client.Get("http://" + host + ":" + port + "/ok")
		if rerr != nil {
			t.Fatalf("request %s failed: %v", host, rerr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %s status = %d, want 200", host, resp.StatusCode)
		}
		if got := hits.Load(); got != int32(i+1) {
			t.Fatalf("upstream hits after %s = %d, want %d", host, got, i+1)
		}
	}

	// Fail-closed: a wildcard-scope host with no target record and no explicit
	// host enumeration is blocked before any dial.
	unregistered := "unregistered.wild.example.test"
	dec, err := store.CheckTargetGate(ctx, task.ID, "https://"+unregistered+"/")
	if err != nil || dec.Allowed || dec.State != platform.TargetGateUnregistered {
		t.Fatalf("unregistered CheckTargetGate = %+v (err %v), want blocked/unregistered", dec, err)
	}
	resp, err := client.Get("http://" + unregistered + ":" + port + "/ok")
	if err != nil {
		t.Fatalf("unregistered request failed before proxy response: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unregistered wildcard host status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 2 {
		t.Fatalf("upstream hits after unregistered host = %d, want 2", hits.Load())
	}
}

// TestTargetGateApproveThenScopeStillFailsClosed: approving a target never
// widens scope. An approved wildcard subdomain is reachable; an approved
// out-of-scope host and an approved excluded host remain denied by the scope
// gate, which runs first and fails closed.
func TestTargetGateApproveThenScopeStillFailsClosed(t *testing.T) {
	ctx := context.Background()
	store := p1GateStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "target gate approve then scope",
		Scope: []string{"*.example.test", "!pay.example.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	port, hits := p1GateServer(t)

	// Discover three hosts and have the operator approve all of them.
	for _, host := range []string{"api.example.test", "evil.other.test", "pay.example.test"} {
		if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: host}); err != nil {
			t.Fatalf("UpsertAsset %s: %v", host, err)
		}
		if row, _ := store.GetTargetApproval(ctx, task.ID, host); row.State != platform.TargetStatePending {
			t.Fatalf("%s initial target state = %q, want pending", host, row.State)
		}
		if row, aerr := store.ApproveTarget(ctx, task.ID, host, "operator:test", "approved"); aerr != nil || row.State != platform.TargetStateApproved {
			t.Fatalf("ApproveTarget %s = %+v (err %v)", host, row, aerr)
		}
	}
	gw := p1GateGateway(t, store, task, task.ScopePolicy)
	client := p1GateClient(gw)

	// In-scope + approved wildcard subdomain succeeds.
	resp, err := client.Get("http://api.example.test:" + port + "/ok")
	if err != nil {
		t.Fatalf("approved in-scope request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("approved in-scope host status=%d hits=%d, want 200/1", resp.StatusCode, hits.Load())
	}

	// Approved but out-of-scope host: the scope gate denies it first, no dial.
	hostPort := "evil.other.test:" + port
	if conn, _, derr := gw.DialScoped(ctx, "http://"+hostPort+"/", hostPort); conn != nil || !errors.Is(derr, ErrScopeDenied) || errors.Is(derr, ErrTargetDenied) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("approved out-of-scope dial error = %v, want ErrScopeDenied (and not a target-gate sentinel)", derr)
	}
	resp, err = client.Get("http://" + hostPort + "/")
	if err != nil {
		t.Fatalf("approved out-of-scope request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approved out-of-scope host status = %d, want 403", resp.StatusCode)
	}

	// Approved but excluded host: exclusion rules always win.
	resp, err = client.Get("http://pay.example.test:" + port + "/")
	if err != nil {
		t.Fatalf("approved excluded request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("approved excluded host status = %d, want 403", resp.StatusCode)
	}
	if hits.Load() != 1 {
		t.Fatalf("out-of-scope/excluded approved hosts reached upstream: hits=%d, want 1", hits.Load())
	}
	// Approval did not mutate the task scope.
	fresh, _ := store.GetTask(ctx, task.ID)
	if strings.Join(fresh.ScopePolicy.Include, ",") != "*.example.test" || strings.Join(fresh.ScopePolicy.Exclude, ",") != "pay.example.test" {
		t.Fatalf("target approval mutated task scope: include=%v exclude=%v", fresh.ScopePolicy.Include, fresh.ScopePolicy.Exclude)
	}
}

// TestTargetGateDeniedHostNeverDials: a denied host is blocked with the denied
// sentinel, audited under target_gate.denied, and stays denied on rediscovery.
func TestTargetGateDeniedHostNeverDials(t *testing.T) {
	ctx := context.Background()
	store := p1GateStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "target gate deny", Scope: []string{"*.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	port, hits := p1GateServer(t)
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "deny.example.test"}); err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	if _, err := store.DenyTarget(ctx, task.ID, "deny.example.test", "operator:test", "off limits"); err != nil {
		t.Fatalf("DenyTarget: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetURL, Value: "https://deny.example.test/x"}); err != nil {
		t.Fatalf("rediscovery: %v", err)
	}
	gw := p1GateGateway(t, store, task, task.ScopePolicy)
	hostPort := "deny.example.test:" + port
	if conn, _, derr := gw.DialScoped(ctx, "http://"+hostPort+"/", hostPort); conn != nil || !errors.Is(derr, ErrTargetDenied) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("denied dial error = %v, want ErrTargetDenied", derr)
	}
	resp, err := p1GateClient(gw).Get("http://" + hostPort + "/")
	if err != nil {
		t.Fatalf("denied proxy request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || hits.Load() != 0 {
		t.Fatalf("denied host status=%d hits=%d, want 403/0", resp.StatusCode, hits.Load())
	}
	if !p1GateBlockedByRule(gw, "target_gate.denied") {
		t.Fatalf("missing target_gate.denied block audit: %+v", gw.Stats().RecentBlocked)
	}
	if row, _ := store.GetTargetApproval(ctx, task.ID, "deny.example.test"); row.State != platform.TargetStateDenied || row.Feedback != "off limits" {
		t.Fatalf("denied host changed after rediscovery: %+v", row)
	}
}
