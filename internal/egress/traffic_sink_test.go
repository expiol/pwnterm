package egress

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// TestGatewayTrafficSinkCapturesAllowedOnly verifies that TrafficSink (used by
// drone browser gateways that have no platform DB) receives exactly the
// allowed proxy exchanges recorded by the gateway, with the same bounded
// capture fields as the TrafficStore path. Denied requests never reach the
// sink, and the sink does not change allow/deny decisions.
func TestGatewayTrafficSinkCapturesAllowedOnly(t *testing.T) {
	ctx := context.Background()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream", "sink-ok")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("echo:" + string(body)))
	}))
	defer target.Close()
	parsedTarget, err := url.Parse(target.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}

	policy := platform.ScopePolicy{
		Include:         []string{parsedTarget.Host},
		Exclude:         []string{"*/admin/*"},
		AllowPrivateIPs: true,
	}
	var mu sync.Mutex
	var gotten []platform.Traffic
	gw, err := New(ctx, Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "task-sink", policy, true, nil
		},
		TrafficSink: func(tr platform.Traffic) {
			mu.Lock()
			gotten = append(gotten, tr)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()
	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	snapshot := func() []platform.Traffic {
		mu.Lock()
		defer mu.Unlock()
		return append([]platform.Traffic(nil), gotten...)
	}

	req, _ := http.NewRequest(http.MethodPost, target.URL+"/api/ping?token=supersecret", strings.NewReader("sink-request-body"))
	req.Header.Set("Authorization", "Bearer topsecret-jwt")
	req.Header.Set("X-Probe", "probe-value")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("allowed request through sink gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "echo:sink-request-body" {
		t.Fatalf("allowed response = %d %q", resp.StatusCode, string(body))
	}

	records := snapshot()
	if len(records) != 1 {
		t.Fatalf("sink got %d records, want 1: %+v", len(records), records)
	}
	tr := records[0]
	if tr.TaskID != "task-sink" || tr.Method != http.MethodPost || tr.StatusCode != http.StatusOK {
		t.Fatalf("sink record identity/status wrong: %+v", tr)
	}
	if tr.URL != target.URL+"/api/ping?token=supersecret" || tr.Host != parsedTarget.Host || tr.Path != "/api/ping" {
		t.Fatalf("sink record URL/host/path wrong: %+v", tr)
	}
	// The gateway redacts sensitive header values before they reach the
	// sink/store; non-sensitive headers stay intact.
	if !strings.Contains(tr.RequestHeaders, "Authorization: Bearer <redacted>") ||
		!strings.Contains(tr.RequestHeaders, "X-Probe: probe-value") {
		t.Fatalf("sink record request headers = %q", tr.RequestHeaders)
	}
	if strings.Contains(tr.RequestHeaders, "topsecret-jwt") {
		t.Fatalf("sink record request headers leaked credential: %q", tr.RequestHeaders)
	}
	if tr.RequestBody != "sink-request-body" || tr.ResponseBody != "echo:sink-request-body" {
		t.Fatalf("sink record bodies = req %q resp %q", tr.RequestBody, tr.ResponseBody)
	}
	if !strings.Contains(tr.ResponseHeaders, "X-Upstream: sink-ok") {
		t.Fatalf("sink record response headers = %q", tr.ResponseHeaders)
	}
	if tr.Source != "egress_proxy" {
		t.Fatalf("sink record source = %q, want egress_proxy", tr.Source)
	}

	// Out-of-scope host: denied, and nothing is sent to the sink.
	respOut, err := client.Get(strings.Replace(target.URL, "127.0.0.1", "localhost", 1) + "/blocked")
	if err != nil {
		t.Fatalf("out-of-scope request through sink gateway: %v", err)
	}
	_, _ = io.ReadAll(respOut.Body)
	_ = respOut.Body.Close()
	if respOut.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope response = %d, want 403", respOut.StatusCode)
	}
	// Excluded path on the in-scope host: denied, and nothing is sent to the sink.
	respExcl, err := client.Get(target.URL + "/admin/secret")
	if err != nil {
		t.Fatalf("excluded-path request through sink gateway: %v", err)
	}
	_, _ = io.ReadAll(respExcl.Body)
	_ = respExcl.Body.Close()
	if respExcl.StatusCode != http.StatusForbidden {
		t.Fatalf("excluded-path response = %d, want 403", respExcl.StatusCode)
	}
	if got := snapshot(); len(got) != 1 {
		t.Fatalf("denied requests reached the sink: %d records", len(got))
	}

	// The gateway still allows a subsequent in-scope exchange after denials.
	resp2, err := client.Get(target.URL + "/api/after-denial")
	if err != nil {
		t.Fatalf("follow-up allowed request: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("follow-up allowed response = %d", resp2.StatusCode)
	}
	if got := snapshot(); len(got) != 2 || got[1].Path != "/api/after-denial" {
		t.Fatalf("follow-up sink records = %+v", got)
	}
}

// TestGatewayTrafficStoreWinsOverSink verifies that when TrafficStore is set the
// sink is never called (no duplicate persistence if both are configured) and
// the local store path is unchanged.
func TestGatewayTrafficStoreWinsOverSink(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("store-wins"))
	}))
	defer target.Close()
	parsedTarget, _ := url.Parse(target.URL)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:        "traffic store wins over sink",
		ScopePolicy: &platform.ScopePolicy{Include: []string{parsedTarget.Host}, AllowPrivateIPs: true},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	policy := task.ScopePolicy
	var sinkCalls int
	gw, err := New(ctx, Config{
		TrafficStore: store,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return task.ID, policy, true, nil
		},
		TrafficSink: func(platform.Traffic) { sinkCalls++ },
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()
	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get(target.URL + "/local")
	if err != nil {
		t.Fatalf("request through store gateway: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("response = %d", resp.StatusCode)
	}
	if sinkCalls != 0 {
		t.Fatalf("TrafficSink called %d times while TrafficStore was set", sinkCalls)
	}
	records, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(records) != 1 || records[0].Path != "/local" {
		t.Fatalf("store traffic = %+v err=%v", records, err)
	}
}

func TestTrafficBufferBoundsDropOldestAndDrainAtomically(t *testing.T) {
	b := NewTrafficBuffer(3)
	if b.Len() != 0 {
		t.Fatalf("new buffer len = %d", b.Len())
	}
	for i := 1; i <= 5; i++ {
		b.Add(platform.Traffic{TaskID: "task-buf", URL: fmt.Sprintf("http://example.test/%d", i), Path: fmt.Sprintf("/%d", i)})
	}
	if b.Len() != 3 {
		t.Fatalf("buffer len after overflow = %d, want 3", b.Len())
	}
	records, dropped := b.Drain()
	if len(records) != 3 || dropped != 2 {
		t.Fatalf("drain = %d records, dropped=%d; want 3 records, dropped=2", len(records), dropped)
	}
	// Oldest two (1, 2) were dropped; the retained records are in capture order.
	for i, want := range []string{"/3", "/4", "/5"} {
		if records[i].Path != want {
			t.Fatalf("drained[%d].Path = %q, want %q", i, records[i].Path, want)
		}
	}
	if b.Len() != 0 {
		t.Fatalf("buffer len after drain = %d", b.Len())
	}
	again, againDropped := b.Drain()
	if len(again) != 0 || againDropped != 0 {
		t.Fatalf("second drain = %v dropped=%d, want empty/0", again, againDropped)
	}
	// The dropped counter resets on drain and accumulates again independently.
	b.Add(platform.Traffic{Path: "/6"})
	b.Add(platform.Traffic{Path: "/7"})
	b.Add(platform.Traffic{Path: "/8"})
	b.Add(platform.Traffic{Path: "/9"})
	recs2, dropped2 := b.Drain()
	if len(recs2) != 3 || dropped2 != 1 || recs2[0].Path != "/7" || recs2[2].Path != "/9" {
		t.Fatalf("second cycle drain = %+v dropped=%d", recs2, dropped2)
	}

	// Default capacity is applied for a non-positive value.
	if got := NewTrafficBuffer(0); got.capacity != DefaultTrafficBufferCapacity {
		t.Fatalf("NewTrafficBuffer(0).capacity = %d, want %d", got.capacity, DefaultTrafficBufferCapacity)
	}
}

func TestTrafficBufferConcurrentAddAndDrain(t *testing.T) {
	const writers = 8
	const perWriter = 50
	b := NewTrafficBuffer(25)
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				b.Add(platform.Traffic{TaskID: "task-conc", URL: fmt.Sprintf("http://example.test/%d/%d", w, i)})
			}
		}(w)
	}
	wg.Wait()
	// Every Add is either retained or counted as a drop: nothing vanishes in a
	// race between Add and Drain.
	got, dropped := b.Drain()
	if len(got)+dropped != writers*perWriter {
		t.Fatalf("len(drained)+dropped = %d+%d = %d, want %d", len(got), dropped, len(got)+dropped, writers*perWriter)
	}
	if len(got) > 25 {
		t.Fatalf("buffer exceeded capacity: %d", len(got))
	}
	if dropped != writers*perWriter-25 {
		t.Fatalf("dropped = %d, want %d", dropped, writers*perWriter-25)
	}
}

func TestTrafficBufferNilSafety(t *testing.T) {
	var b *TrafficBuffer
	b.Add(platform.Traffic{Path: "/nil"})
	if b.Len() != 0 {
		t.Fatalf("nil buffer len = %d", b.Len())
	}
	if recs, dropped := b.Drain(); recs != nil || dropped != 0 {
		t.Fatalf("nil buffer drain = %v/%d", recs, dropped)
	}
}
