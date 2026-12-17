package egress

import (
	"context"
	"encoding/binary"
	"io"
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

func TestGatewayHTTPProxyScopeAndTrafficCapture(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	var upstreamStatus atomic.Int32
	upstreamStatus.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		code := int(upstreamStatus.Load())
		w.Header().Set("X-Upstream", "ok")
		w.WriteHeader(code)
		_, _ = w.Write([]byte("hello from " + r.URL.Path))
	}))
	defer srv.Close()

	srvURL, _ := url.Parse(srv.URL)
	_, srvPort, _ := net.SplitHostPort(srvURL.Host)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Test egress scope proxy",
		Scope: []string{"allowed.example.test", "!*/admin/logout*"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	// Custom DNS resolver maps allowed.example.test -> 127.0.0.1 while keeping AllowPrivateIPs=true for local httptest,
	// and maps rebind.example.test -> 169.254.169.254 (cloud metadata) to verify IP guard blocks it!
	policy := task.ScopePolicy
	policy.AllowPrivateIPs = true

	gw, err := New(ctx, Config{
		TrafficStore: store,
		WAFCoolDown:  5 * time.Second,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return task.ID, policy, true, nil
		},
		LookupIP: func(_ context.Context, host string) ([]net.IP, error) {
			if host == "rebind.example.test" {
				return []net.IP{net.ParseIP("169.254.169.254")}, nil
			}
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()

	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	// 1. In-scope HTTP request succeeds and records redacted traffic.
	req, _ := http.NewRequest(http.MethodGet, "http://allowed.example.test:"+srvPort+"/api/ping?token=supersecret", nil)
	req.Header.Set("Authorization", "Bearer topsecret-jwt")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("in-scope request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "/api/ping") {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	recorded, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(recorded) != 1 {
		t.Fatalf("expected 1 captured traffic entry, got %d (err=%v)", len(recorded), err)
	}
	if strings.Contains(recorded[0].RequestHeaders, "topsecret-jwt") || strings.Contains(recorded[0].URL, "supersecret") {
		t.Fatalf("expected credentials redacted in traffic store, got url=%q headers=%q", recorded[0].URL, recorded[0].RequestHeaders)
	}

	// 2. Excluded path (!*/admin/logout*) is blocked with 403.
	respEx, err := client.Get("http://allowed.example.test:" + srvPort + "/admin/logout")
	if err != nil {
		t.Fatalf("excluded path call transport error: %v", err)
	}
	_ = respEx.Body.Close()
	if respEx.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for excluded path, got %d", respEx.StatusCode)
	}

	// 3. Out-of-scope domain is blocked with 403.
	respOut, err := client.Get("http://unauthorized.other.org:" + srvPort + "/")
	if err != nil {
		t.Fatalf("out-of-scope call transport error: %v", err)
	}
	_ = respOut.Body.Close()
	if respOut.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for out-of-scope domain, got %d", respOut.StatusCode)
	}

	// 4. DNS rebinding to cloud metadata (169.254.169.254) is blocked even when domain matches *.example.test!
	policy.Include = []string{"*.example.test"}
	respRebind, err := client.Get("http://rebind.example.test:" + srvPort + "/latest/meta-data/")
	if err != nil {
		t.Fatalf("rebind call transport error: %v", err)
	}
	_ = respRebind.Body.Close()
	if respRebind.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for DNS rebinding to cloud metadata IP, got %d", respRebind.StatusCode)
	}

	// 5a. By default (WAFErrorRatio == 0), repeated 429/403 responses during fuzzing do NOT auto-blackout the host.
	upstreamStatus.Store(http.StatusTooManyRequests)
	for i := 0; i < defaultWAFWindowSize; i++ {
		r, err := client.Get("http://allowed.example.test:" + srvPort + "/fuzz-default")
		if err != nil {
			t.Fatalf("default fuzz probe %d failed: %v", i, err)
		}
		_ = r.Body.Close()
	}
	upstreamStatus.Store(http.StatusOK)
	rUnthrottled, err := client.Get("http://allowed.example.test:" + srvPort + "/after-default-fuzz")
	if err != nil {
		t.Fatalf("post-default-fuzz call failed: %v", err)
	}
	_ = rUnthrottled.Body.Close()
	if rUnthrottled.StatusCode != http.StatusOK {
		t.Fatalf("expected unthrottled 200 when WAFErrorRatio is unset, got %d", rUnthrottled.StatusCode)
	}

	// 5b. When WAFErrorRatio is explicitly configured (>0), WAF circuit breaker opens after burst of 429 responses.
	policy.WAFErrorRatio = 0.65
	upstreamStatus.Store(http.StatusTooManyRequests)
	for i := 0; i < defaultWAFWindowSize; i++ {
		r, err := client.Get("http://allowed.example.test:" + srvPort + "/fuzz")
		if err != nil {
			t.Fatalf("waf probe %d failed: %v", i, err)
		}
		_ = r.Body.Close()
	}
	upstreamStatus.Store(http.StatusOK)
	rBlocked, err := client.Get("http://allowed.example.test:" + srvPort + "/after-storm")
	if err != nil {
		t.Fatalf("post-storm call failed: %v", err)
	}
	bBlocked, _ := io.ReadAll(rBlocked.Body)
	_ = rBlocked.Body.Close()
	if rBlocked.StatusCode != http.StatusTooManyRequests || !strings.Contains(string(bBlocked), "WAF circuit breaker") {
		t.Fatalf("expected WAF circuit breaker 429 cooldown, got status=%d body=%q", rBlocked.StatusCode, string(bBlocked))
	}
}

func TestGatewaySOCKS5MultiplexingAndApplyEnv(t *testing.T) {
	ctx := context.Background()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("PONG"))
			_ = c.Close()
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var portNum int
	for _, ch := range portStr {
		portNum = portNum*10 + int(ch-'0')
	}

	policy := platform.ScopePolicy{
		Include:         []string{"inscope.test"},
		AllowPrivateIPs: true,
	}
	gw, err := New(ctx, Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "tsk_1", policy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()

	// Verify ApplyEnv clears NO_PROXY and sets HTTP_PROXY + ALL_PROXY
	env := gw.ApplyEnv([]string{"PATH=/usr/bin", "NO_PROXY=*"})
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "ALL_PROXY=socks5h://"+gw.Addr()) || !strings.Contains(joined, "NO_PROXY=\n") {
		t.Fatalf("ApplyEnv did not override NO_PROXY and ALL_PROXY properly:\n%s", joined)
	}

	// 1. Out-of-scope SOCKS5 CONNECT returns rep=0x02 (not allowed by ruleset)
	rep, _ := socks5Connect(t, gw.Addr(), "forbidden.org", uint16(portNum))
	if rep != 0x02 {
		t.Fatalf("expected SOCKS5 rep=0x02 for out-of-scope host, got 0x%02x", rep)
	}

	// 2. In-scope SOCKS5 CONNECT succeeds (rep=0x00) and transfers payload
	rep, payload := socks5Connect(t, gw.Addr(), "inscope.test", uint16(portNum))
	if rep != 0x00 || payload != "PONG" {
		t.Fatalf("expected SOCKS5 rep=0x00 payload=PONG, got rep=0x%02x payload=%q", rep, payload)
	}
}

func socks5Connect(t *testing.T, proxyAddr, domain string, port uint16) (byte, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()

	// Greeting
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatalf("read greeting: %v", err)
	}

	// CONNECT domain
	req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(domain))}
	req = append(req, []byte(domain)...)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], port)
	req = append(req, portBytes[:]...)
	_, _ = conn.Write(req)

	resp := make([]byte, 10)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read connect reply: %v", err)
	}
	if resp[1] != 0x00 {
		return resp[1], ""
	}
	data, _ := io.ReadAll(conn)
	return 0x00, string(data)
}
