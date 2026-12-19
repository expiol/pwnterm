package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// mockConnectProxy is a minimal HTTP CONNECT upstream used to prove which
// upstream (A default vs B profile) handled a request. It always tunnels to
// targetAddr, so test target hostnames never need real DNS.
type mockConnectProxy struct {
	ln       net.Listener
	connects atomic.Int64
	mu       sync.Mutex
	targets  []string
}

func startMockConnectProxy(t *testing.T, targetAddr string) *mockConnectProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	m := &mockConnectProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				m.connects.Add(1)
				m.mu.Lock()
				m.targets = append(m.targets, req.Host)
				m.mu.Unlock()
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockConnectProxy) addr() string { return m.ln.Addr().String() }

func (m *mockConnectProxy) count() int64 { return m.connects.Load() }

func startProfileTestTarget(t *testing.T) (*httptest.Server, string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "TARGET_OK")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return srv, u.Host, &hits
}

func newTestBaseGateway(t *testing.T, policy platform.ScopePolicy, lookup func(context.Context, string) ([]net.IP, error)) *Gateway {
	t.Helper()
	if lookup == nil {
		// The mock CONNECT proxies always tunnel to a local target; keep the
		// guard's local resolution hermetic so these tests do not depend on an
		// external resolver (CI has no `/etc/hosts`/DNS entry for `.test`).
		lookup = func(ctx context.Context, host string) ([]net.IP, error) {
			if host == "target.test" {
				return []net.IP{net.ParseIP("127.0.0.1")}, nil
			}
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	gw, err := New(context.Background(), Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "tsk_profile_test", policy, true, nil
		},
		LookupIP: lookup,
	})
	if err != nil {
		t.Fatalf("new base gateway: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })
	return gw
}

func dialThroughAndGet(t *testing.T, router *ProfileRouter, profileID, targetForScope, hostPort string) (string, error) {
	t.Helper()
	conn, err := router.DialScoped(context.Background(), profileID, targetForScope, hostPort)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, werr := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", hostPort); werr != nil {
		return "", werr
	}
	raw, rerr := io.ReadAll(conn)
	return string(raw), rerr
}

func TestProfileRouterRoutesDefaultAndOverrideWithoutFallback(t *testing.T) {
	_, targetAddr, targetHits := startProfileTestTarget(t)
	proxyA := startMockConnectProxy(t, targetAddr)
	proxyB := startMockConnectProxy(t, targetAddr)
	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}
	base := newTestBaseGateway(t, policy, nil)
	if _, err := base.SetUpstream(context.Background(), UpstreamConfig{URL: "http://" + proxyA.addr()}, false); err != nil {
		t.Fatalf("SetUpstream A: %v", err)
	}
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + proxyB.addr()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	targetForScope := fmt.Sprintf("http://target.test:%s/", portOfHostPort(t, targetAddr))
	hostPort := "target.test:" + portOfHostPort(t, targetAddr)

	// No override -> default upstream A.
	if body, err := dialThroughAndGet(t, router, "", targetForScope, hostPort); err != nil || !strings.Contains(body, "TARGET_OK") {
		t.Fatalf("default route failed: err=%v body=%q", err, body)
	}
	if proxyA.count() != 1 || proxyB.count() != 0 {
		t.Fatalf("default route counts A=%d B=%d, want 1/0", proxyA.count(), proxyB.count())
	}

	// Single override -> profile B only.
	if body, err := dialThroughAndGet(t, router, "profile-b", targetForScope, hostPort); err != nil || !strings.Contains(body, "TARGET_OK") {
		t.Fatalf("override route failed: err=%v body=%q", err, body)
	}
	if proxyA.count() != 1 || proxyB.count() != 1 {
		t.Fatalf("override counts A=%d B=%d, want 1/1", proxyA.count(), proxyB.count())
	}

	// Next call without override returns to A (execution-level override only).
	if body, err := dialThroughAndGet(t, router, "", targetForScope, hostPort); err != nil || !strings.Contains(body, "TARGET_OK") {
		t.Fatalf("post-override default route failed: err=%v body=%q", err, body)
	}
	if proxyA.count() != 2 || proxyB.count() != 1 {
		t.Fatalf("post-override counts A=%d B=%d, want 2/1", proxyA.count(), proxyB.count())
	}
	if targetHits.Load() != 3 {
		t.Fatalf("target hits = %d, want 3", targetHits.Load())
	}
}

func TestProfileRouterFailClosedWhenProfileDownNoDirectFallback(t *testing.T) {
	_, targetAddr, targetHits := startProfileTestTarget(t)
	proxyA := startMockConnectProxy(t, targetAddr)
	// Reserve an address with no listener: profile B is unreachable.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}
	base := newTestBaseGateway(t, policy, nil)
	if _, err := base.SetUpstream(context.Background(), UpstreamConfig{URL: "http://" + proxyA.addr()}, false); err != nil {
		t.Fatalf("SetUpstream A: %v", err)
	}
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + deadAddr},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	hostPort := "target.test:" + portOfHostPort(t, targetAddr)
	targetForScope := "http://" + hostPort + "/"

	if _, err := router.DialScoped(context.Background(), "profile-b", targetForScope, hostPort); err == nil {
		t.Fatal("dial through unreachable profile B should fail closed")
	}
	if proxyA.count() != 0 {
		t.Fatalf("profile B failure fell back to default A: A connects=%d", proxyA.count())
	}
	if targetHits.Load() != 0 {
		t.Fatalf("profile B failure leaked a direct target connection: hits=%d", targetHits.Load())
	}
	// The profile's own circuit is locked, and the default route is unaffected.
	locked := false
	for _, st := range router.Statuses() {
		if st.ID == "profile-b" && st.Locked {
			locked = true
		}
	}
	if !locked {
		t.Fatal("profile B should be locked after upstream failure")
	}
	if base.UpstreamStatus().Locked {
		t.Fatal("profile B failure must not lock the global /proxy gateway")
	}
	if body, err := dialThroughAndGet(t, router, "", targetForScope, hostPort); err != nil || !strings.Contains(body, "TARGET_OK") {
		t.Fatalf("default route A should remain healthy after profile B failure: err=%v body=%q", err, body)
	}
	if proxyA.count() != 1 || targetHits.Load() != 1 {
		t.Fatalf("after B failure A=%d target=%d, want 1/1", proxyA.count(), targetHits.Load())
	}
}

func TestProfileRouterGlobalKillSwitchLockDeniesAllOverridesAndUnlockRestores(t *testing.T) {
	_, targetAddr, targetHits := startProfileTestTarget(t)
	proxyB := startMockConnectProxy(t, targetAddr)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}
	base := newTestBaseGateway(t, policy, nil)
	// Startup proxy unreachable with lockOnFail => global kill-switch LOCKED.
	if _, err := base.SetUpstream(context.Background(), UpstreamConfig{URL: "http://" + deadAddr}, true); err == nil {
		t.Fatal("expected startup upstream failure")
	}
	if !base.UpstreamStatus().Locked {
		t.Fatal("base gateway should be locked")
	}
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + proxyB.addr()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	hostPort := "target.test:" + portOfHostPort(t, targetAddr)
	targetForScope := "http://" + hostPort + "/"
	if _, err := router.DialScoped(context.Background(), "profile-b", targetForScope, hostPort); !errors.Is(err, ErrProfileOverrideDenied) {
		t.Fatalf("profile B while global locked err=%v, want ErrProfileOverrideDenied", err)
	}
	if proxyB.count() != 0 || targetHits.Load() != 0 {
		t.Fatalf("global lock did not stop profile B before dial: B=%d target=%d", proxyB.count(), targetHits.Load())
	}

	// Operator restores the global /proxy upstream: override works again.
	proxyA := startMockConnectProxy(t, targetAddr)
	if _, err := base.SetUpstream(context.Background(), UpstreamConfig{URL: "http://" + proxyA.addr()}, false); err != nil {
		t.Fatalf("restore global upstream: %v", err)
	}
	if base.UpstreamStatus().Locked {
		t.Fatal("base gateway should be unlocked after restore")
	}
	if body, err := dialThroughAndGet(t, router, "profile-b", targetForScope, hostPort); err != nil || !strings.Contains(body, "TARGET_OK") {
		t.Fatalf("profile B after global unlock failed: err=%v body=%q", err, body)
	}
	if proxyB.count() != 1 || targetHits.Load() != 1 {
		t.Fatalf("after unlock B=%d target=%d, want 1/1", proxyB.count(), targetHits.Load())
	}
}

func TestProfileRouterLocalDNSGuardBlocksBeforeUpstreamAndRemoteDNSOptsOut(t *testing.T) {
	for _, tc := range []struct {
		name string
		ip   string
	}{
		{name: "loopback", ip: "127.0.0.1"},
		{name: "cloud-metadata", ip: "169.254.169.254"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, targetAddr, targetHits := startProfileTestTarget(t)
			proxyB := startMockConnectProxy(t, targetAddr)
			policy := platform.ScopePolicy{Include: []string{"evil.test"}}
			lookup := func(context.Context, string) ([]net.IP, error) {
				return []net.IP{net.ParseIP(tc.ip)}, nil
			}
			base := newTestBaseGateway(t, policy, lookup)
			router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
				{ID: "local-dns", URL: "http://" + proxyB.addr()},
				{ID: "remote-dns", URL: "http://" + proxyB.addr(), RemoteDNS: true},
			})
			if err != nil {
				t.Fatalf("NewProfileRouter: %v", err)
			}
			t.Cleanup(router.Close)

			hostPort := "evil.test:" + portOfHostPort(t, targetAddr)
			targetForScope := "http://" + hostPort + "/"
			if _, err := router.DialScoped(context.Background(), "local-dns", targetForScope, hostPort); !errors.Is(err, ErrScopeDenied) {
				t.Fatalf("local-dns allowed hostname -> %s: err=%v, want ErrScopeDenied", tc.ip, err)
			}
			if proxyB.count() != 0 || targetHits.Load() != 0 {
				t.Fatalf("IP guard did not block before upstream: B=%d target=%d", proxyB.count(), targetHits.Load())
			}
			// Explicit remote_dns opt-out skips the local resolution guard and the
			// upstream proxy resolves/tunnels on the operator's authority.
			if body, err := dialThroughAndGet(t, router, "remote-dns", targetForScope, hostPort); err != nil || !strings.Contains(body, "TARGET_OK") {
				t.Fatalf("remote_dns profile should work: err=%v body=%q", err, body)
			}
			if proxyB.count() != 1 || targetHits.Load() != 1 {
				t.Fatalf("remote_dns counts B=%d target=%d, want 1/1", proxyB.count(), targetHits.Load())
			}
		})
	}
}

func TestProfileRouterSocks5hImpliesRemoteDNS(t *testing.T) {
	base := newTestBaseGateway(t, platform.ScopePolicy{Include: []string{"x.test"}}, nil)
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "socks-h", URL: "socks5h://127.0.0.1:1"},
		{ID: "socks-plain", URL: "socks5://127.0.0.1:1"},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)
	for _, st := range router.Statuses() {
		switch st.ID {
		case "socks-h":
			if !st.RemoteDNS {
				t.Fatal("socks5h profile should imply remoteDns=true")
			}
		case "socks-plain":
			if st.RemoteDNS {
				t.Fatal("plain socks5 profile should keep the local DNS guard unless remoteDns=true")
			}
		}
	}
}

func TestProfileRouterSharesWAFCooldownAcrossProfiles(t *testing.T) {
	_, targetAddr, targetHits := startProfileTestTarget(t)
	proxyB := startMockConnectProxy(t, targetAddr)
	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true, WAFErrorRatio: 0.5}
	base := newTestBaseGateway(t, policy, nil)
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + proxyB.addr()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	// Trip the host's WAF circuit on the BASE gateway; a profile switch must not
	// bypass the cooldown.
	for i := 0; i < defaultWAFWindowSize; i++ {
		base.ObserveStatus("tsk_profile_test", "target.test", http.StatusForbidden, policy)
	}
	hostPort := "target.test:" + portOfHostPort(t, targetAddr)
	targetForScope := "http://" + hostPort + "/"
	if _, err := router.DialScoped(context.Background(), "profile-b", targetForScope, hostPort); !errors.Is(err, ErrWAFCircuitOpen) {
		t.Fatalf("profile B bypassed shared WAF cooldown: err=%v", err)
	}
	if proxyB.count() != 0 || targetHits.Load() != 0 {
		t.Fatalf("WAF cooldown did not block before upstream: B=%d target=%d", proxyB.count(), targetHits.Load())
	}
}

func TestProfileRouterEnvHasPerGatewayTokenAndGatewayRequiresIt(t *testing.T) {
	_, targetAddr, targetHits := startProfileTestTarget(t)
	proxyB := startMockConnectProxy(t, targetAddr)
	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}
	base := newTestBaseGateway(t, policy, nil)
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + proxyB.addr()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	env, err := router.ApplyProfileEnv(context.Background(), "profile-b", "tsk_profile_test", []string{"KEEP=1"})
	if err != nil {
		t.Fatalf("ApplyProfileEnv: %v", err)
	}
	proxyVal := ""
	for _, entry := range env {
		if strings.HasPrefix(entry, "HTTP_PROXY=") {
			proxyVal = strings.TrimPrefix(entry, "HTTP_PROXY=")
		}
	}
	authURL, err := url.Parse(proxyVal)
	if err != nil {
		t.Fatalf("parse profile proxy env: %v", err)
	}
	if authURL.User == nil {
		t.Fatalf("profile HTTP_PROXY missing task-bound auth token: %q", proxyVal)
	}
	if user := authURL.User.Username(); user != "tsk_profile_test" {
		t.Fatalf("profile HTTP_PROXY username = %q, want bound task id", user)
	}
	if pass, _ := authURL.User.Password(); pass == "" {
		t.Fatalf("profile HTTP_PROXY missing auth token password: %q", proxyVal)
	}
	plainURL := *authURL
	plainURL.User = nil

	hostPort := "target.test:" + portOfHostPort(t, targetAddr)
	targetURL := "http://" + hostPort + "/"

	// Without credentials, the profile gateway must reject the request (407)
	// and never touch the upstream.
	unauth := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&plainURL)}}
	unauthResp, uerr := unauth.Get(targetURL)
	if uerr != nil {
		t.Fatalf("unauthenticated request transport error: %v", uerr)
	}
	_, _ = io.Copy(io.Discard, unauthResp.Body)
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("unauthenticated request status = %d, want 407", unauthResp.StatusCode)
	}
	if proxyB.count() != 0 || targetHits.Load() != 0 {
		t.Fatalf("unauthenticated profile gateway request reached upstream: B=%d target=%d", proxyB.count(), targetHits.Load())
	}
	// With the generated token, the same gateway routes to profile B.
	authed := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(authURL)}}
	resp, err := authed.Get(targetURL)
	if err != nil {
		t.Fatalf("authenticated profile gateway request: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || proxyB.count() != 1 || targetHits.Load() != 1 {
		t.Fatalf("authenticated profile route wrong: status=%d B=%d target=%d", resp.StatusCode, proxyB.count(), targetHits.Load())
	}
}

func TestProfileRouterStatusErrorsNeverLeakSecrets(t *testing.T) {
	base := newTestBaseGateway(t, platform.ScopePolicy{Include: []string{"x.test"}}, nil)
	t.Setenv("PROXY_PROFILE_TEST_PASS", "s3cr3t-pass-value")
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "creds", URL: "http://user:${PROXY_PROFILE_TEST_PASS}@127.0.0.1:1", Description: "burp"},
		{ID: "bad-llm", URL: "http://127.0.0.1:2", IncludeLLM: true},
		{ID: "Bad ID!", URL: "http://127.0.0.1:3"},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	statuses := router.Statuses()
	if len(statuses) != 3 {
		t.Fatalf("statuses = %d, want 3", len(statuses))
	}
	all := fmt.Sprintf("%+v", statuses)
	if strings.Contains(all, "s3cr3t-pass-value") || strings.Contains(all, "user:") || strings.Contains(all, "PROXY_PROFILE_TEST_PASS") {
		t.Fatalf("status leaked profile credentials: %s", all)
	}
	for _, st := range statuses {
		switch st.ID {
		case "creds":
			if st.Scheme != "http" || st.Host != "127.0.0.1:1" || !st.HasAuth {
				t.Fatalf("creds status wrong: %+v", st)
			}
		case "bad-llm":
			if st.Error == "" || !strings.Contains(st.Error, "includeLlm") {
				t.Fatalf("bad-llm should report includeLlm error: %+v", st)
			}
		case "Bad ID!":
			if st.Error == "" {
				t.Fatalf("invalid id should report error: %+v", st)
			}
		}
	}
	if _, err := router.DialScoped(context.Background(), "nope", "http://x.test/", "x.test:80"); err == nil || !strings.Contains(err.Error(), "unknown proxy profile") || strings.Contains(err.Error(), "s3cr3t") {
		t.Fatalf("unknown profile error should name the id and never leak URLs/secrets: %v", err)
	}
	envNames := router.SecretEnvNames()
	if len(envNames) != 1 || envNames[0] != "PROXY_PROFILE_TEST_PASS" {
		t.Fatalf("SecretEnvNames = %v, want [PROXY_PROFILE_TEST_PASS]", envNames)
	}
}

func TestProfileRouterConcurrentRoutesAreIsolated(t *testing.T) {
	_, targetAddr, _ := startProfileTestTarget(t)
	proxyA := startMockConnectProxy(t, targetAddr)
	proxyB := startMockConnectProxy(t, targetAddr)
	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}
	base := newTestBaseGateway(t, policy, nil)
	if _, err := base.SetUpstream(context.Background(), UpstreamConfig{URL: "http://" + proxyA.addr()}, false); err != nil {
		t.Fatalf("SetUpstream A: %v", err)
	}
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + proxyB.addr()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	hostPort := "target.test:" + portOfHostPort(t, targetAddr)
	targetForScope := "http://" + hostPort + "/"
	var wg sync.WaitGroup
	errCh := make(chan error, 40)
	for i := 0; i < 20; i++ {
		for _, id := range []string{"", "profile-b"} {
			wg.Add(1)
			go func(id string) {
				defer wg.Done()
				body, err := dialThroughAndGet(t, router, id, targetForScope, hostPort)
				if err != nil {
					errCh <- err
					return
				}
				if !strings.Contains(body, "TARGET_OK") {
					errCh <- fmt.Errorf("bad body for %q: %q", id, body)
				}
			}(id)
		}
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent route error: %v", err)
	}
	if proxyA.count() != 20 || proxyB.count() != 20 {
		t.Fatalf("concurrent routing mixed counts: A=%d B=%d, want 20/20", proxyA.count(), proxyB.count())
	}
}

func portOfHostPort(t *testing.T, hostPort string) string {
	t.Helper()
	_, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("split %q: %v", hostPort, err)
	}
	return port
}

func TestProfileRouterBrowserGatewayClosedWhenProbeFails(t *testing.T) {
	base := newTestBaseGateway(t, platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}, nil)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()

	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + deadAddr},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	gw, gerr := router.NewBrowserSessionGateway(context.Background(), "profile-b", "tsk_browser_task")
	if gerr == nil || gw != nil {
		t.Fatalf("unreachable browser profile gateway should fail: gw=%v err=%v", gw, gerr)
	}
	// The old implementation registered the failed (still-listening) gateway in
	// r.extra and never closed it, leaking a loopback port per failed open.
	router.mu.Lock()
	extras := len(router.extra)
	router.mu.Unlock()
	if extras != 0 {
		t.Fatalf("failed browser gateway leaked into router.extra: %d entries", extras)
	}
	// Repeated failed opens must not accumulate listener accept-loop goroutines.
	before := runtime.NumGoroutine()
	for i := 0; i < 8; i++ {
		if _, gerr := router.NewBrowserSessionGateway(context.Background(), "profile-b", "tsk_browser_task"); gerr == nil {
			t.Fatal("unreachable browser profile gateway unexpectedly succeeded")
		}
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for runtime.NumGoroutine() > before+5 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+5 {
		t.Fatalf("failed browser gateway opens leaked goroutines: before=%d after=%d", before, after)
	}
}

func TestProfileGatewayProbeDoesNotHoldRouterLock(t *testing.T) {
	policy := platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}
	base, err := New(context.Background(), Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "tsk_lock_test", policy, true, nil
		},
		DialTimeout: 300 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("new base gateway: %v", err)
	}
	t.Cleanup(func() { _ = base.Close() })

	// A TCP listener that accepts but never answers the SOCKS5 greeting: the
	// profile's first-use probe blocks until the 300ms dial timeout.
	slowLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen slow: %v", err)
	}
	t.Cleanup(func() { _ = slowLn.Close() })
	go func() {
		for {
			c, aerr := slowLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				time.Sleep(time.Second)
			}(c)
		}
	}()

	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "slow-socks", URL: "socks5://" + slowLn.Addr().String()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	done := make(chan error, 1)
	go func() {
		_, derr := router.DialScoped(context.Background(), "slow-socks", "http://target.test/", "target.test:80")
		done <- derr
	}()
	// Give the creator a moment to enter the probe.
	time.Sleep(30 * time.Millisecond)
	start := time.Now()
	_ = router.Statuses()
	elapsed := time.Since(start)
	if elapsed > 150*time.Millisecond {
		t.Fatalf("Statuses blocked %s on an in-flight profile probe (probe must not hold the router lock)", elapsed)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("slow profile dial did not finish")
	}
}

func TestProfileRouterReconnectReconnectsBrowserSessionGateways(t *testing.T) {
	_, targetAddr, _ := startProfileTestTarget(t)
	proxyB := startMockConnectProxy(t, targetAddr)
	base := newTestBaseGateway(t, platform.ScopePolicy{Include: []string{"target.test"}, AllowPrivateIPs: true}, nil)
	router, err := NewProfileRouter(context.Background(), base, []ProfileDefinition{
		{ID: "profile-b", URL: "http://" + proxyB.addr()},
	})
	if err != nil {
		t.Fatalf("NewProfileRouter: %v", err)
	}
	t.Cleanup(router.Close)

	gw, gerr := router.NewBrowserSessionGateway(context.Background(), "profile-b", "tsk_browser_task")
	if gerr != nil {
		t.Fatalf("NewBrowserSessionGateway: %v", gerr)
	}
	if gw.UpstreamStatus().Locked {
		t.Fatal("fresh browser gateway should not be locked")
	}
	// Simulate the per-session gateway's watchdog tripping on a transient
	// upstream failure.
	gw.tripKillSwitch("simulated browser upstream disconnect")
	if !gw.UpstreamStatus().Locked {
		t.Fatal("browser gateway should be locked after simulated disconnect")
	}
	// The shared profile gateway was never started; ReconnectProfile must still
	// reconnect the per-session browser gateway(s) bound to this profile.
	if _, rerr := router.ReconnectProfile(context.Background(), "profile-b"); rerr != nil {
		t.Fatalf("ReconnectProfile: %v", rerr)
	}
	if gw.UpstreamStatus().Locked {
		t.Fatal("ReconnectProfile did not reconnect the locked per-session browser gateway")
	}
}

func TestParseUpstreamRedactedURLStripsPathQueryAndPassword(t *testing.T) {
	up, err := parseUpstreamConfig(UpstreamConfig{URL: "http://user:s3cr3t@127.0.0.1:8080/secret-path?token=qs3cr3t#frag"})
	if err != nil {
		t.Fatalf("parseUpstreamConfig: %v", err)
	}
	if up.rawURL != "http://user:s3cr3t@127.0.0.1:8080/secret-path?token=qs3cr3t#frag" {
		t.Fatalf("rawURL must be preserved for dialing, got %q", up.rawURL)
	}
	for _, leak := range []string{"s3cr3t", "qs3cr3t", "secret-path", "token=", "frag"} {
		if strings.Contains(up.redactedURL, leak) {
			t.Fatalf("redactedURL leaked %q: %q", leak, up.redactedURL)
		}
	}
	if up.redactedURL != "http://user@127.0.0.1:8080" {
		t.Fatalf("redactedURL = %q, want scheme://user@host:port only", up.redactedURL)
	}
}
