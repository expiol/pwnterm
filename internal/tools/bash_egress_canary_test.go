package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestBashEgressCanaryOutOfScopeNeverReachesUpstream(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal: "bash egress canary",
		ScopePolicy: &platform.ScopePolicy{
			Include:         []string{"allowed.example.test"},
			AllowPrivateIPs: true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("canary reached"))
	}))
	defer upstream.Close()
	parsed, _ := url.Parse(upstream.URL)
	_, port, _ := net.SplitHostPort(parsed.Host)
	gw, err := egress.New(ctx, egress.Config{
		TrafficStore: store,
		WAFCoolDown:  5 * time.Second,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return task.ID, task.ScopePolicy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	proxyURL := gw.HTTPProxyURL()
	t.Setenv("HTTP_PROXY", proxyURL)
	t.Setenv("http_proxy", proxyURL)
	t.Setenv("HTTPS_PROXY", proxyURL)
	t.Setenv("https_proxy", proxyURL)
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")

	tool := NewBashTool()
	res, err := tool.Call(ctx, json.RawMessage(fmt.Sprintf(`{"command":"curl -sS --max-time 5 http://out-of-scope.example.test:%s/canary","timeout":10000}`, port)), &types.ToolContext{Options: types.ToolOptions{Cwd: t.TempDir()}}, nil, nil, nil)
	if err != nil {
		t.Fatalf("Bash canary Call: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("Bash canary error: %v", res.Error)
	}
	if hits.Load() != 0 {
		t.Fatalf("out-of-scope Bash/curl reached upstream %d time(s)", hits.Load())
	}
	if out := fmt.Sprint(res.Output); !strings.Contains(strings.ToLower(out), "scope") && !strings.Contains(strings.ToLower(out), "blocked") {
		t.Fatalf("Bash canary output did not show a policy block: %q", out)
	}
}
