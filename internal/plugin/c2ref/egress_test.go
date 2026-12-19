package c2ref

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

func TestDialIPAllowedBlocksMetadataLinkLocalAndPrivateRebinding(t *testing.T) {
	ip := func(s string) net.IP { return net.ParseIP(s) }
	cases := []struct {
		name     string
		host     string
		ip       net.IP
		loopback bool
		want     bool
	}{
		{"public", "caldera.example", ip("93.184.216.34"), false, true},
		{"loopback explicit", "127.0.0.1", ip("127.0.0.1"), true, true},
		{"localhost name", "localhost", ip("127.0.0.1"), true, true},
		{"loopback via public hostname (rebind)", "evil.example", ip("127.0.0.1"), false, false},
		{"link-local", "169.254.1.2", ip("169.254.1.2"), false, false},
		{"aws metadata", "169.254.169.254", ip("169.254.169.254"), false, false},
		{"alibaba metadata", "100.100.100.200", ip("100.100.100.200"), false, false},
		{"aws metadata v6", "fd00:ec2::254", ip("fd00:ec2::254"), false, false},
		{"metadata name", "metadata.google.internal", ip("93.184.216.34"), false, false},
		{"private via hostname (rebind)", "caldera.internal", ip("10.0.0.5"), false, false},
		{"private literal", "10.0.0.5", ip("10.0.0.5"), false, true},
		{"private literal rfc1918", "192.168.1.10", ip("192.168.1.10"), false, true},
		{"unspecified", "0.0.0.0", ip("0.0.0.0"), false, false},
		{"multicast", "224.0.0.1", ip("224.0.0.1"), false, false},
	}
	for _, tc := range cases {
		if got := dialIPAllowed(tc.host, tc.ip, tc.loopback); got != tc.want {
			t.Errorf("%s: dialIPAllowed(%q, %s, %v) = %v, want %v", tc.name, tc.host, tc.ip, tc.loopback, got, tc.want)
		}
	}
}

func TestDialAllowListedPinsAllowlistedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := ln.Addr().String()
	host, port, _ := net.SplitHostPort(addr)
	ctx := context.Background()

	// Not in the allowlist → rejected at dial time.
	if _, err := dialAllowListed(ctx, "tcp", addr, map[string]bool{"127.0.0.1:1": true}); err == nil || !errors.Is(err, errDialNotAllowed) {
		t.Fatalf("dial outside allowlist err = %v, want errDialNotAllowed", err)
	}
	// Explicit loopback literal allowed → connects to the vetted IP.
	conn, err := dialAllowListed(ctx, "tcp", addr, map[string]bool{addr: true})
	if err != nil {
		t.Fatalf("allowlisted loopback dial: %v", err)
	}
	_ = conn.Close()
	// Allowlisted loopback hostname is resolved, filtered and dialed by IP.
	if host == "127.0.0.1" {
		laddr := net.JoinHostPort("localhost", port)
		c2, err := dialAllowListed(ctx, "tcp", laddr, map[string]bool{laddr: true})
		if err != nil {
			t.Fatalf("allowlisted localhost dial: %v", err)
		}
		_ = c2.Close()
	}
	// A private literal in the allowlist is dialable (explicit operator choice);
	// an allowlisted *hostname* is not silently allowed to resolve to loopback.
	if _, err := dialAllowListed(ctx, "tcp", "localhost:"+port, map[string]bool{"localhost:" + port: true}); err != nil {
		t.Fatalf("localhost name should be loopback-allowed: %v", err)
	}
}

func TestCalderaRefusesRedirects(t *testing.T) {
	var targetHits int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&targetHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[]"))
	}))
	defer target.Close()
	var redirectorHits int32
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&redirectorHits, 1)
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirector.Close()
	a := calderaAdapterFor(t, redirector)

	_, rpcErr := calderaCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"})
	if rpcErr == nil || rpcErr.Data == nil || rpcErr.Data.ErrorCode != "redirect_refused" {
		t.Fatalf("redirect error = %+v, want redirect_refused", rpcErr)
	}
	if rpcErr.Data.Retryable {
		t.Fatal("redirect error marked retryable")
	}
	if got := atomic.LoadInt32(&targetHits); got != 0 {
		t.Fatalf("redirect target was contacted %d times; redirects must be refused before the follow-up request", got)
	}
	if got := atomic.LoadInt32(&redirectorHits); got == 0 {
		t.Fatal("initial request never reached the configured endpoint")
	}
	// The same refusal applies to the Sliver bridge transport.
	t.Setenv("SLIVER_CONFIG", writeSliverConfig(t, validSliverConfig()))
	a2 := sliverAdapterFor(t, redirector, writeSliverConfig(t, validSliverConfig()))
	_, rpcErr = sliverCall(t, a2, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"})
	if rpcErr == nil || rpcErr.Data == nil || rpcErr.Data.ErrorCode != "redirect_refused" {
		t.Fatalf("sliver redirect error = %+v, want redirect_refused", rpcErr)
	}
	if got := atomic.LoadInt32(&targetHits); got != 0 {
		t.Fatalf("sliver redirect target was contacted %d times", got)
	}
}

func TestCalderaEndpointSchemeAndMetadataPolicy(t *testing.T) {
	reject := []struct {
		name, rawURL, network, wantSub string
	}{
		{"plain http public host", "http://example.com:8888", "example.com:8888", "must use https"},
		{"plain http private literal", "http://192.168.1.10:8888", "192.168.1.10:8888", "must use https"},
		{"plain http metadata literal", "http://169.254.169.254:80", "169.254.169.254:80", "blocked"},
		{"https metadata literal", "https://169.254.169.254:443", "169.254.169.254:443", "blocked"},
		{"https link-local literal", "https://169.254.1.2:443", "169.254.1.2:443", "blocked"},
		{"metadata hostname", "http://metadata.google.internal:80", "metadata.google.internal:80", "blocked"},
		{"metadata hostname https", "https://metadata.google.internal:443", "metadata.google.internal:443", "blocked"},
		{"unspecified host", "https://0.0.0.0:443", "0.0.0.0:443", "blocked"},
		{"fragment refused", "https://example.com:8888/x#frag", "example.com:8888", "fragment"},
		{"credentials refused", "https://user:pass@example.com:8888", "example.com:8888", "credentials"},
	}
	for _, tc := range reject {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PWNTERM_C2_NETWORK", tc.network)
			t.Setenv("CALDERA_API_KEY", "k")
			t.Setenv("CALDERA_URL", tc.rawURL)
			if _, err := newCalderaAdapter("c2-caldera"); err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("newCalderaAdapter err = %v, want substring %q", err, tc.wantSub)
			}
		})
	}

	// Non-loopback default derivation is https (never plain http).
	t.Setenv("PWNTERM_C2_NETWORK", "caldera.example:8888")
	t.Setenv("CALDERA_API_KEY", "k")
	t.Setenv("CALDERA_URL", "")
	a, err := newCalderaAdapter("c2-caldera")
	if err != nil {
		t.Fatalf("https non-loopback endpoint rejected: %v", err)
	}
	if a.target.base.Scheme != "https" || a.target.base.Host != "caldera.example:8888" {
		t.Fatalf("derived non-loopback endpoint = %s, want https://caldera.example:8888", a.target.base)
	}
	// Explicit https on a non-loopback host is accepted at construction.
	t.Setenv("CALDERA_URL", "https://caldera.example:8888")
	if _, err := newCalderaAdapter("c2-caldera"); err != nil {
		t.Fatalf("explicit https rejected: %v", err)
	}
	// Loopback http remains allowed (httptest servers).
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr == nil {
		addr := ln.Addr().String()
		_ = ln.Close()
		t.Setenv("PWNTERM_C2_NETWORK", addr)
		t.Setenv("CALDERA_URL", "http://"+addr)
		if _, err := newCalderaAdapter("c2-caldera"); err != nil {
			t.Fatalf("loopback http rejected: %v", err)
		}
	}
}

func TestCalderaIgnoresProxyEnvironment(t *testing.T) {
	var proxyHits int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&proxyHits, 1)
		http.Error(w, "proxy must not be used", http.StatusBadGateway)
	}))
	defer proxy.Close()
	fake := newFakeCaldera("caldera-test-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("NO_PROXY", "")
	a := calderaAdapterFor(t, srv)
	env, rpcErr := calderaCall(t, a, c2protocol.MethodListSessions, c2protocol.ListParams{PwntermTaskID: "t"})
	if rpcErr != nil || env.Status != c2protocol.StatusOK {
		t.Fatalf("request with proxy env set = env %+v err %+v", env, rpcErr)
	}
	if got := atomic.LoadInt32(&proxyHits); got != 0 {
		t.Fatalf("proxy env was honoured: proxy contacted %d times (C2 transport must ignore proxy env; host egress policy is enforced by the broker guard)", got)
	}
}

func TestCalderaAbilityModeDoesNotReuseMultiAbilityAdversary(t *testing.T) {
	// A multi-ability adversary that merely *contains* the requested ability
	// must not be reused: that would execute the whole chain.
	fake := newFakeCaldera("caldera-test-key")
	fake.adversaries = append(fake.adversaries, map[string]any{
		"adversary_id": "multi-adv", "name": "multi ability chain",
		"atomic_ordering": []any{"T1082", "T1059"},
	})
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)

	exec := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-multi", SessionID: "paw-1",
		CommandKind: "ability", Command: "T1059",
	}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	env, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, exec)
	if rpcErr != nil {
		t.Fatalf("execute ability: %v", rpcErr)
	}
	var ex c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex)
	if ex.ProviderTaskID == "" {
		t.Fatalf("no provider task: %+v", ex)
	}
	fake.mu.Lock()
	op := fake.findOperation(ex.ProviderTaskID)
	adversaries := append([]map[string]any(nil), fake.adversaries...)
	fake.mu.Unlock()
	if op == nil {
		t.Fatalf("operation %q not found", ex.ProviderTaskID)
	}
	advRef, _ := op["adversary"].(map[string]any)
	advID, _ := advRef["adversary_id"].(string)
	if advID == "multi-adv" {
		t.Fatalf("multi-ability adversary was reused: %v", advRef)
	}
	// A NEW single-ability adversary must have been created for T1059.
	var created map[string]any
	for _, adv := range adversaries {
		if adv["adversary_id"] == advID {
			created = adv
		}
	}
	if created == nil {
		t.Fatalf("operation adversary %q not found among %v", advID, adversaries)
	}
	ordering, _ := created["atomic_ordering"].([]any)
	if len(ordering) != 1 || ordering[0] != "T1059" {
		t.Fatalf("created adversary ordering = %v, want exactly [T1059]", created["atomic_ordering"])
	}
	// The original multi-ability adversary must be untouched.
	for _, adv := range adversaries {
		if adv["adversary_id"] == "multi-adv" {
			if got := adv["atomic_ordering"].([]any); len(got) != 2 {
				t.Fatalf("multi-adv adversary was mutated: %v", got)
			}
		}
	}
}

func TestCalderaAbilityModeReusesExactSingleAbilityAdversary(t *testing.T) {
	fake := newFakeCaldera("caldera-test-key")
	fake.adversaries = append(fake.adversaries, map[string]any{
		"adversary_id": "single-adv", "name": "single ability",
		"atomic_ordering": []any{"T1059"},
	})
	srv := httptest.NewServer(fake)
	defer srv.Close()
	a := calderaAdapterFor(t, srv)
	exec := c2protocol.TaskExecuteParams{
		PwntermTaskID: "task-1", ActionID: "act-single", SessionID: "paw-1",
		CommandKind: "ability", Command: "T1059",
	}
	exec.CommandHash = c2protocol.CanonicalCommandHash(exec.CommandKind, exec.OperationID, exec.Command, exec.Args, exec.TimeoutSec)
	env, rpcErr := calderaCall(t, a, c2protocol.MethodTaskExecute, exec)
	if rpcErr != nil {
		t.Fatalf("execute ability: %v", rpcErr)
	}
	var ex c2protocol.TaskExecuteData
	decodeEnv(t, env, &ex)
	fake.mu.Lock()
	op := fake.findOperation(ex.ProviderTaskID)
	advCount := len(fake.adversaries)
	fake.mu.Unlock()
	advRef, _ := op["adversary"].(map[string]any)
	if advRef["adversary_id"] != "single-adv" {
		t.Fatalf("exact single-ability adversary was not reused: %v", advRef)
	}
	if advCount != 1 {
		t.Fatalf("adversaries = %d, want only the pre-existing single-ability one", advCount)
	}
}

func TestSliverEndpointPolicyHTTPSAndMetadata(t *testing.T) {
	cfgPath := writeSliverConfig(t, validSliverConfig())
	t.Setenv("SLIVER_CONFIG", cfgPath)
	t.Setenv("SLIVER_BRIDGE_TOKEN", "tok")
	t.Setenv("PWNTERM_C2_NETWORK", "bridge.example:8443")
	t.Setenv("SLIVER_BRIDGE_URL", "http://bridge.example:8443")
	if _, err := newSliverAdapter("c2-sliver"); err == nil || !strings.Contains(err.Error(), "must use https") {
		t.Fatalf("sliver http non-loopback err = %v, want must use https", err)
	}
	t.Setenv("PWNTERM_C2_NETWORK", "169.254.169.254:443")
	t.Setenv("SLIVER_BRIDGE_URL", "https://169.254.169.254:443")
	if _, err := newSliverAdapter("c2-sliver"); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("sliver metadata err = %v, want blocked", err)
	}
}

func TestLoopbackURLPolicyUnit(t *testing.T) {
	mk := func(raw string) *url.URL { u, _ := url.Parse(raw); return u }
	if err := validateC2EndpointURL("p", "U", mk("http://127.0.0.1:8888")); err != nil {
		t.Fatalf("loopback http rejected: %v", err)
	}
	if err := validateC2EndpointURL("p", "U", mk("http://localhost:8888")); err != nil {
		t.Fatalf("localhost http rejected: %v", err)
	}
	if err := validateC2EndpointURL("p", "U", mk("http://example.com:8888")); err == nil {
		t.Fatal("non-loopback http accepted")
	}
	if err := validateC2EndpointURL("p", "U", mk("https://example.com:8888")); err != nil {
		t.Fatalf("public https rejected: %v", err)
	}
}
