package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestGatewayEnforcesRoETimeWindowForbiddenSystemAndRecords429Signals(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "egress-roe.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Test egress RoE enforcement",
		Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	var targetHits atomic.Int64
	var returnCode atomic.Int32
	returnCode.Store(http.StatusOK)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		code := int(returnCode.Load())
		w.WriteHeader(code)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	_, portStr, _ := net.SplitHostPort(u.Host)

	roe := platform.DefaultConservativeRoE(task.IssueKey, []string{"127.0.0.1"}, nil)
	roe.Targets.AllowPrivateIPs = true
	roe.Targets.ForbiddenSystems = []string{"/forbidden-billing"}
	roe.TimeWindows = []platform.RoETimeWindow{
		{Days: []string{"Mon"}, Start: "09:00", End: "17:00", TZ: "UTC"},
	}
	activeRoE, err := store.SaveActiveRoE(ctx, task.ID, roe, "operator", "operator")
	if err != nil {
		t.Fatalf("SaveActiveRoE: %v", err)
	}

	currentClock := time.Date(2026, 12, 14, 20, 0, 0, 0, time.UTC) // Monday 20:00 UTC -> OUTSIDE 09:00..17:00!
	var decMu atomic.Int64

	gw, err := New(ctx, Config{
		TrafficStore: store,
		NowFunc:      func() time.Time { return currentClock },
		RoEResolver: func(context.Context) (string, *platform.RoEVersion, bool, error) {
			v := activeRoE
			return task.ID, &v, true, nil
		},
		OnPolicyDecision: func(_ string, _ platform.PolicyDecision) {
			decMu.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("New gateway: %v", err)
	}
	defer gw.Close()

	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	// 1. Outside time window -> 403 from proxy AND 0 packets hit target server!
	resp1, err := client.Get("http://127.0.0.1:" + portStr + "/api/ping")
	if err != nil {
		t.Fatalf("proxy request outside window: %v", err)
	}
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusForbidden || targetHits.Load() != 0 {
		t.Fatalf("outside window status=%d targetHits=%d; want 403 and 0 hits", resp1.StatusCode, targetHits.Load())
	}

	// 2. Move clock INSIDE window (Monday 12:00 UTC), but hit forbidden path -> 0 packets hit target!
	currentClock = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	resp2, err := client.Get("http://127.0.0.1:" + portStr + "/forbidden-billing/charge")
	if err != nil {
		t.Fatalf("proxy request forbidden system: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden || targetHits.Load() != 0 {
		t.Fatalf("forbidden path status=%d targetHits=%d; want 403 and 0 hits", resp2.StatusCode, targetHits.Load())
	}

	// 3. Allowed in-window request returning 429 automatically records a blue-team detection_signal!
	returnCode.Store(http.StatusTooManyRequests)
	resp3, err := client.Get("http://127.0.0.1:" + portStr + "/api/ping")
	if err != nil {
		t.Fatalf("proxy request allowed: %v", err)
	}
	_ = resp3.Body.Close()
	if targetHits.Load() != 1 {
		t.Fatalf("targetHits = %d, want 1", targetHits.Load())
	}
	signals, err := store.ListDetectionSignals(ctx, task.ID, 10)
	if err != nil || len(signals) == 0 || signals[0].Source != "rate_limit" {
		t.Fatalf("expected automatic rate_limit detection signal, got %+v (err %v)", signals, err)
	}
	if decMu.Load() < 3 {
		t.Fatalf("expected >=3 policy decisions emitted, got %d", decMu.Load())
	}

	// Direct DialScoped outside window wraps ErrOutsideTimeWindow.
	currentClock = time.Date(2026, 12, 14, 23, 0, 0, 0, time.UTC)
	if _, _, derr := gw.DialScoped(ctx, "http://127.0.0.1:"+portStr, "127.0.0.1:"+portStr); !errors.Is(derr, ErrOutsideTimeWindow) {
		t.Fatalf("expected ErrOutsideTimeWindow, got %v", derr)
	}
}
