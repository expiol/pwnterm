package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// defaultRouteTestResolver mimics the live CLI host: a resolver is installed
// and ResolveProxyRoute returns the default/global route (ProfileID="") with
// ok=true. The duplicate preflight must still run in this common case.
type defaultRouteTestResolver struct{}

func (defaultRouteTestResolver) ResolveProxyRoute(ctx context.Context, req ProxyRouteRequest) (ProxyRoute, error) {
	return ProxyRoute{Source: "global", TaskID: req.TaskID}, nil
}

func (defaultRouteTestResolver) DialProxyRoute(ctx context.Context, route ProxyRoute, targetForScope, addr string) (net.Conn, error) {
	// The live host's resolver handles the default/global route by dialing the
	// target directly; mirror that behavior for this test.
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}

func (defaultRouteTestResolver) ProxyRouteEnv(ctx context.Context, route ProxyRoute, env []string) ([]string, error) {
	return env, nil
}

func (defaultRouteTestResolver) BrowserProxyRoute(ctx context.Context, route ProxyRoute) (string, func(), error) {
	return "", nil, nil
}

func callHTTPTool(t *testing.T, tool types.Tool, payload map[string]any) (string, error) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu-dup"}, nil, nil, nil)
	if err != nil {
		return "", err
	}
	return fmt.Sprint(res.Output), nil
}

func newDuplicateTestServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("X-Lab", "yes")
		_, _ = io.WriteString(w, "duplicate-probe-body")
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func newDuplicateTestTask(t *testing.T, service *platform.Service, sessionID string) platform.Task {
	t.Helper()
	ctx := context.Background()
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "duplicate probe preflight", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, sessionID); err != nil {
		t.Fatal(err)
	}
	return task
}

func TestHTTPRequestDuplicateGETPreflightReusesRecentTraffic(t *testing.T) {
	ctx := context.Background()
	srv, hits := newDuplicateTestServer(t)
	service := newPlatformTestStore(t)
	task := newDuplicateTestTask(t, service, "session-dup-http")
	httpTool := findPlatformTool(t, service, "session-dup-http", toolHTTPRequest)
	payload := map[string]any{"url": srv.URL + "/probe?ok=1"}

	first, err := callHTTPTool(t, httpTool, payload)
	if err != nil {
		t.Fatalf("first http_request: %v", err)
	}
	if !strings.Contains(first, "duplicate-probe-body") || atomic.LoadInt32(hits) != 1 {
		t.Fatalf("first request did not execute: hits=%d output=%s", atomic.LoadInt32(hits), first)
	}
	traffic, err := service.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(traffic) != 1 {
		t.Fatalf("after first request traffic=%d err=%v", len(traffic), err)
	}
	recentID := traffic[0].ID

	second, err := callHTTPTool(t, httpTool, payload)
	if err != nil {
		t.Fatalf("duplicate http_request: %v", err)
	}
	if atomic.LoadInt32(hits) != 1 {
		t.Fatalf("duplicate GET was re-sent: hits=%d", atomic.LoadInt32(hits))
	}
	for _, want := range []string{"duplicate preflight", "no new request sent", "force_retest=true", recentID, "duplicate-probe-body"} {
		if !strings.Contains(second, want) {
			t.Fatalf("duplicate output missing %q: %s", want, second)
		}
	}
	traffic, _ = service.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if len(traffic) != 1 {
		t.Fatalf("duplicate preflight added traffic rows: %d", len(traffic))
	}
	if traffic[0].ResponseBody == "" {
		t.Fatalf("recorded response body should be restorable for reuse: %+v", traffic[0])
	}

	// force_retest must bypass the preflight and produce a fresh exchange.
	forced, err := callHTTPTool(t, httpTool, map[string]any{"url": srv.URL + "/probe?ok=1", "force_retest": true})
	if err != nil {
		t.Fatalf("forced http_request: %v", err)
	}
	if atomic.LoadInt32(hits) != 2 || !strings.Contains(forced, "duplicate-probe-body") {
		t.Fatalf("force_retest did not resend: hits=%d output=%s", atomic.LoadInt32(hits), forced)
	}
	traffic, _ = service.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if len(traffic) != 2 {
		t.Fatalf("forced retest traffic=%d, want 2", len(traffic))
	}

	// Explicit headers change semantics: never dedupe those calls.
	headerPayload := map[string]any{"url": srv.URL + "/probe?ok=1", "headers": map[string]string{"X-Test": "1"}}
	if _, err := callHTTPTool(t, httpTool, headerPayload); err != nil {
		t.Fatal(err)
	}
	if _, err := callHTTPTool(t, httpTool, headerPayload); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(hits) != 4 {
		t.Fatalf("explicit-header GETs were deduped: hits=%d", atomic.LoadInt32(hits))
	}

	// A URL whose values are redacted must not collapse different secrets.
	sensitive := map[string]any{"url": srv.URL + "/probe?token=secret-one"}
	if _, err := callHTTPTool(t, httpTool, sensitive); err != nil {
		t.Fatal(err)
	}
	sensitive["url"] = srv.URL + "/probe?token=secret-two"
	if _, err := callHTTPTool(t, httpTool, sensitive); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(hits) != 6 {
		t.Fatalf("redacted URLs were deduped: hits=%d", atomic.LoadInt32(hits))
	}
}

func TestHTTPDuplicatePreflightRunsWithDefaultProxyResolver(t *testing.T) {
	old := currentProxyRouteResolver()
	SetProxyRouteResolver(defaultRouteTestResolver{})
	t.Cleanup(func() { SetProxyRouteResolver(old) })

	srv, hits := newDuplicateTestServer(t)
	service := newPlatformTestStore(t)
	newDuplicateTestTask(t, service, "session-dup-proxy-default")
	httpTool := findPlatformTool(t, service, "session-dup-proxy-default", toolHTTPRequest)
	payload := map[string]any{"method": "GET", "url": srv.URL + "/default-route?ok=1"}

	first, err := callHTTPTool(t, httpTool, payload)
	if err != nil {
		t.Fatalf("first http_request with default proxy resolver: %v", err)
	}
	if !strings.Contains(first, "duplicate-probe-body") || atomic.LoadInt32(hits) != 1 {
		t.Fatalf("first request failed: hits=%d output=%s", atomic.LoadInt32(hits), first)
	}
	second, err := callHTTPTool(t, httpTool, payload)
	if err != nil {
		t.Fatalf("second http_request with default proxy resolver: %v", err)
	}
	if atomic.LoadInt32(hits) != 1 || !strings.Contains(second, "duplicate preflight") {
		t.Fatalf("preflight was skipped with a default proxy resolver: hits=%d output=%s", atomic.LoadInt32(hits), second)
	}
	if _, err := callHTTPTool(t, httpTool, map[string]any{"method": "GET", "url": srv.URL + "/default-route?ok=1", "force_retest": true}); err != nil {
		t.Fatalf("forced request with default proxy resolver: %v", err)
	}
	if atomic.LoadInt32(hits) != 2 {
		t.Fatalf("force_retest with default resolver did not resend: hits=%d", atomic.LoadInt32(hits))
	}
}

func TestRawHTTPRequestDuplicateGETPreflightReusesRecentTraffic(t *testing.T) {
	ctx := context.Background()
	srv, hits := newDuplicateTestServer(t)
	service := newPlatformTestStore(t)
	task := newDuplicateTestTask(t, service, "session-dup-raw")
	set := &platformToolset{service: service, sessionID: "session-dup-raw", boundTaskID: task.ID}
	rawTool := newRawHTTPRequestTool(set)
	payload := map[string]any{"method": "GET", "url": srv.URL + "/raw?ok=1"}

	first, err := callHTTPTool(t, rawTool, payload)
	if err != nil {
		t.Fatalf("first raw request: %v", err)
	}
	if !strings.Contains(first, "duplicate-probe-body") || atomic.LoadInt32(hits) != 1 {
		t.Fatalf("first raw request did not execute: hits=%d output=%s", atomic.LoadInt32(hits), first)
	}
	second, err := callHTTPTool(t, rawTool, payload)
	if err != nil {
		t.Fatalf("duplicate raw request: %v", err)
	}
	if atomic.LoadInt32(hits) != 1 {
		t.Fatalf("duplicate raw GET was re-sent: hits=%d", atomic.LoadInt32(hits))
	}
	for _, want := range []string{"duplicate_suppressed", "force_retest=true", "duplicate-probe-body"} {
		if !strings.Contains(second, want) {
			t.Fatalf("duplicate raw output missing %q: %s", want, second)
		}
	}
	traffic, _ := service.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if len(traffic) != 1 {
		t.Fatalf("duplicate raw preflight added traffic: %d", len(traffic))
	}
	forced, err := callHTTPTool(t, rawTool, map[string]any{"method": "GET", "url": srv.URL + "/raw?ok=1", "force_retest": true})
	if err != nil {
		t.Fatalf("forced raw request: %v", err)
	}
	if atomic.LoadInt32(hits) != 2 || !strings.Contains(forced, "duplicate-probe-body") {
		t.Fatalf("raw force_retest did not resend: hits=%d output=%s", atomic.LoadInt32(hits), forced)
	}
}
