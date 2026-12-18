package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/types"
)

func TestIsBlockedFetchIP(t *testing.T) {
	blocked := []string{"127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "10.0.0.5", "172.16.0.1", "192.168.1.20"}
	for _, s := range blocked {
		if !isBlockedFetchIP(net.ParseIP(s)) {
			t.Errorf("isBlockedFetchIP(%s) = false, want true", s)
		}
	}
	allowed := []string{"8.8.8.8", "1.1.1.1", "93.184.216.34"}
	for _, s := range allowed {
		if isBlockedFetchIP(net.ParseIP(s)) {
			t.Errorf("isBlockedFetchIP(%s) = true, want false", s)
		}
	}
}

func fetchOutput(t *testing.T, url string) string {
	t.Helper()
	tool := NewWebFetchTool()
	args, _ := json.Marshal(map[string]any{"urls": []string{url}})
	result, err := tool.Call(context.Background(), args, &types.ToolContext{}, nil, nil, func(any) {})
	if err != nil {
		t.Fatalf("WebFetch.Call error = %v", err)
	}
	return fmt.Sprintf("%v", result.Output)
}

func TestWebFetchBlocksLoopbackByDefault(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("secret-internal-body"))
	}))
	defer server.Close()

	out := fetchOutput(t, server.URL)
	if !strings.Contains(out, "non-routable") && !strings.Contains(out, "blocked") {
		t.Fatalf("loopback fetch not blocked; output = %q", out)
	}
	if strings.Contains(out, "secret-internal-body") {
		t.Fatalf("loopback body leaked despite SSRF policy; output = %q", out)
	}
}

func TestWebFetchAllowsLoopbackWithEnv(t *testing.T) {
	t.Setenv("PWNTERM_WEBFETCH_ALLOW_LOCAL", "1")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("allowed-internal-body"))
	}))
	defer server.Close()

	out := fetchOutput(t, server.URL)
	if !strings.Contains(out, "allowed-internal-body") {
		t.Fatalf("loopback fetch with env override failed; output = %q", out)
	}
}

func TestWebFetchScopeHookBlocksBeforeRequest(t *testing.T) {
	t.Setenv("PWNTERM_WEBFETCH_ALLOW_LOCAL", "1")
	hits := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("should-not-be-fetched"))
	}))
	defer server.Close()
	SetWebFetchScopeHook(func(ctx context.Context, rawURL string) error {
		return fmt.Errorf("target %s is outside the authorized scope", rawURL)
	})
	t.Cleanup(func() { SetWebFetchScopeHook(nil) })

	out := fetchOutput(t, server.URL)
	if !strings.Contains(out, "outside the authorized scope") {
		t.Fatalf("scope denial missing from output: %q", out)
	}
	if strings.Contains(out, "should-not-be-fetched") || hits != 0 {
		t.Fatalf("request reached server despite scope hook: hits=%d out=%q", hits, out)
	}
}

func TestWebFetchScopeHookAppliesToRedirects(t *testing.T) {
	t.Setenv("PWNTERM_WEBFETCH_ALLOW_LOCAL", "1")
	var targetHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		_, _ = w.Write([]byte("redirect-target-secret"))
	}))
	defer target.Close()
	start := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/blocked", http.StatusFound)
	}))
	defer start.Close()
	SetWebFetchScopeHook(func(ctx context.Context, rawURL string) error {
		if strings.Contains(rawURL, "/blocked") {
			return fmt.Errorf("redirect target is outside the authorized scope")
		}
		return nil
	})
	t.Cleanup(func() { SetWebFetchScopeHook(nil) })

	out := fetchOutput(t, start.URL)
	if !strings.Contains(out, "outside the authorized scope") {
		t.Fatalf("redirect scope denial missing from output: %q", out)
	}
	if strings.Contains(out, "redirect-target-secret") || targetHits != 0 {
		t.Fatalf("redirect reached out-of-scope server: hits=%d out=%q", targetHits, out)
	}
}
