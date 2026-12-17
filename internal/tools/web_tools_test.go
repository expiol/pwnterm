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
	blocked := []string{"127.0.0.1", "::1", "169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1"}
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
