package drone

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

// TestDroneBrowserScopeGatewayBuffersAllowedTrafficOnly proves the drone-side
// per-session buffer receives exactly the allowed proxy exchanges from the
// browser scope gateway (stamped with task/runtime identity and capture time)
// and that out-of-scope or excluded requests are never buffered.
func TestDroneBrowserScopeGatewayBuffersAllowedTrafficOnly(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream", "buffered")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok:" + string(body)))
	}))
	defer target.Close()
	parsedTarget, err := url.Parse(target.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}

	d, err := New(Config{ID: "rt_browser_traffic", Name: "browser-traffic", Role: "worker", BrowserChromePath: filepath.Join(t.TempDir(), "no-chrome")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()

	d.roeMu.Lock()
	d.roe["task-traffic"] = fleet.RoESyncPayload{
		TaskID:  "task-traffic",
		RoEHash: "hash-traffic",
		ScopePolicy: platform.ScopePolicy{
			Include:         []string{parsedTarget.Host},
			Exclude:         []string{"*/admin/*"},
			AllowPrivateIPs: true,
		},
	}
	d.roeMu.Unlock()

	s := &droneBrowserSession{taskID: "task-traffic", traffic: egress.NewTrafficBuffer(droneBrowserTrafficBufferCap)}
	gw, err := d.newBrowserScopeGateway("task-traffic", d.browserTrafficSink(s))
	if err != nil {
		t.Fatalf("newBrowserScopeGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()
	pu, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}

	resp, err := client.Post(target.URL+"/api/allow?token=wire-secret", "text/plain", strings.NewReader("buffered-request"))
	if err != nil {
		t.Fatalf("allowed request through browser gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:buffered-request" {
		t.Fatalf("allowed response = %d %q", resp.StatusCode, string(body))
	}

	// Out-of-scope hostname and excluded path are denied and must not appear in
	// the session traffic buffer.
	blockedURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1) + "/blocked"
	respBlocked, err := client.Get(blockedURL)
	if err != nil {
		t.Fatalf("out-of-scope request: %v", err)
	}
	_, _ = io.ReadAll(respBlocked.Body)
	_ = respBlocked.Body.Close()
	if respBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope response = %d, want 403", respBlocked.StatusCode)
	}
	respExcluded, err := client.Get(target.URL + "/admin/panel")
	if err != nil {
		t.Fatalf("excluded-path request: %v", err)
	}
	_, _ = io.ReadAll(respExcluded.Body)
	_ = respExcluded.Body.Close()
	if respExcluded.StatusCode != http.StatusForbidden {
		t.Fatalf("excluded-path response = %d, want 403", respExcluded.StatusCode)
	}

	records, dropped := s.traffic.Drain()
	if len(records) != 1 || dropped != 0 {
		t.Fatalf("session traffic buffer = %d records dropped=%d, want 1/0", len(records), dropped)
	}
	tr := records[0]
	if tr.TaskID != "task-traffic" || tr.RuntimeID != "rt_browser_traffic" || tr.ViaRuntimeID != "" {
		t.Fatalf("buffered record identity = task %q runtime %q via %q", tr.TaskID, tr.RuntimeID, tr.ViaRuntimeID)
	}
	if tr.Method != http.MethodPost || tr.StatusCode != http.StatusOK || tr.Path != "/api/allow" || tr.Host != parsedTarget.Host {
		t.Fatalf("buffered record request/status = %+v", tr)
	}
	if tr.RequestBody != "buffered-request" || tr.ResponseBody != "ok:buffered-request" {
		t.Fatalf("buffered record bodies = req %q resp %q", tr.RequestBody, tr.ResponseBody)
	}
	if !strings.Contains(tr.ResponseHeaders, "X-Upstream: buffered") {
		t.Fatalf("buffered record response headers = %q", tr.ResponseHeaders)
	}
	if tr.Source != "egress_proxy" || tr.CreatedAt.IsZero() {
		t.Fatalf("buffered record source/createdAt = %q/%v", tr.Source, tr.CreatedAt)
	}
	if strings.Contains(tr.URL, "localhost") {
		t.Fatalf("denied request was buffered: %+v", tr)
	}
}

// TestDroneBrowserCloseDrainsTrafficBuffer verifies browser_close returns the
// final captured batch (after teardown) with runtime/via identity and the
// dropped marker, and that the buffer is drained exactly once.
func TestDroneBrowserCloseDrainsTrafficBuffer(t *testing.T) {
	d, err := New(Config{ID: "rt_browser_close", Name: "browser-close", Role: "worker", BrowserChromePath: filepath.Join(t.TempDir(), "no-chrome")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()

	buf := egress.NewTrafficBuffer(2)
	s := &droneBrowserSession{id: "br_close_traffic", taskID: "task-close", viaID: "rt_relay", traffic: buf}
	buf.Add(platform.Traffic{Method: "GET", URL: "http://example.test/a", Host: "example.test", Path: "/a", StatusCode: 200, ResponseBody: "alpha"})
	buf.Add(platform.Traffic{Method: "GET", URL: "http://example.test/b", Host: "example.test", Path: "/b", StatusCode: 200, ResponseBody: "beta"})
	buf.Add(platform.Traffic{Method: "GET", URL: "http://example.test/c", Host: "example.test", Path: "/c", StatusCode: 200, ResponseBody: "gamma"})
	d.browserMu.Lock()
	d.browserSessions[s.id] = s
	d.browserMu.Unlock()

	res, err := d.browserClose(context.Background(), droneBrowserTestPayload(t, fleet.RemoteBrowserCloseRequest{TaskID: "task-close", SessionID: s.id}))
	if err != nil {
		t.Fatalf("browserClose: %v", err)
	}
	if res.RuntimeID != "rt_browser_close" || res.ViaRuntimeID != "rt_relay" || res.SessionID != s.id {
		t.Fatalf("close result identity = %+v", res)
	}
	if len(res.Traffic) != 2 || res.TrafficDropped != 1 {
		t.Fatalf("close traffic = %d records dropped=%d, want 2/1", len(res.Traffic), res.TrafficDropped)
	}
	for i, wantPath := range []string{"/b", "/c"} {
		tr := res.Traffic[i]
		if tr.Path != wantPath {
			t.Fatalf("close traffic[%d].Path = %q, want %q", i, tr.Path, wantPath)
		}
		if tr.TaskID != "task-close" || tr.RuntimeID != "rt_browser_close" || tr.ViaRuntimeID != "rt_relay" {
			t.Fatalf("close traffic[%d] identity = task %q runtime %q via %q", i, tr.TaskID, tr.RuntimeID, tr.ViaRuntimeID)
		}
	}
	if buf.Len() != 0 {
		t.Fatalf("buffer not drained after close: len=%d", buf.Len())
	}
	// A second drain (e.g. a duplicate close reply) must not replay the batch.
	if recs, dropped := buf.Drain(); len(recs) != 0 || dropped != 0 {
		t.Fatalf("second drain replayed traffic: %d records dropped=%d", len(recs), dropped)
	}
}

func TestBoundBrowserTrafficBatchCaps(t *testing.T) {
	if recs, dropped := boundBrowserTrafficBatch(nil); recs != nil || dropped != 0 {
		t.Fatalf("bound(nil) = %v/%d", recs, dropped)
	}

	// Record-count cap: oldest-first prefix is kept, the rest reported dropped.
	many := make([]platform.Traffic, fleet.MaxRemoteBrowserTrafficRecords+11)
	for i := range many {
		many[i] = platform.Traffic{Method: "GET", URL: "http://example.test/", Host: "example.test", StatusCode: 200}
	}
	kept, dropped := boundBrowserTrafficBatch(many)
	if len(kept) != fleet.MaxRemoteBrowserTrafficRecords || dropped != 11 {
		t.Fatalf("record cap bound = %d kept, %d dropped; want %d/11", len(kept), dropped, fleet.MaxRemoteBrowserTrafficRecords)
	}

	// Byte cap: three ~700 KiB records cannot fit into the 2 MiB wire budget.
	bigBody := strings.Repeat("x", 700<<10)
	big := make([]platform.Traffic, 0, 3)
	for i := 0; i < 3; i++ {
		big = append(big, platform.Traffic{Method: "GET", URL: "http://example.test/big", Host: "example.test", StatusCode: 200, ResponseBody: bigBody})
	}
	keptBig, droppedBig := boundBrowserTrafficBatch(big)
	if len(keptBig) != 2 || droppedBig != 1 {
		t.Fatalf("byte cap bound = %d kept, %d dropped; want 2/1", len(keptBig), droppedBig)
	}
	if len(keptBig) > 0 && keptBig[0].ResponseBody != bigBody {
		t.Fatalf("byte cap altered the kept record body")
	}

	// A single record over the byte cap is dropped rather than truncated.
	oversized := []platform.Traffic{{Method: "GET", URL: "http://example.test/huge", Host: "example.test", ResponseBody: strings.Repeat("y", fleet.MaxRemoteBrowserTrafficBytes+1)}}
	if keptOver, droppedOver := boundBrowserTrafficBatch(oversized); len(keptOver) != 0 || droppedOver != 1 {
		t.Fatalf("oversized bound = %d kept, %d dropped; want 0/1", len(keptOver), droppedOver)
	}
}
