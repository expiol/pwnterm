package egress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestHTTPProxyStreamsLargeBodiesAndMarksTruncatedCapture(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	bigResp := bytes.Repeat([]byte("0123456789abcdef"), 25600) // 400 KiB
	bigReq := bytes.Repeat([]byte("ABCDEFGHIJKLMNOP"), 25600)  // 400 KiB
	var mu sync.Mutex
	var receivedLen int
	var receivedHash string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(bigResp)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bigResp)
		case "/upload":
			body, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(body)
			mu.Lock()
			receivedLen = len(body)
			receivedHash = hex.EncodeToString(sum[:])
			mu.Unlock()
			_, _ = w.Write([]byte("received=" + strconv.Itoa(len(body))))
		case "/small":
			_, _ = w.Write([]byte("small-body"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	_, srvPort, _ := net.SplitHostPort(srvURL.Host)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "large proxy streaming",
		Scope: []string{"allowed.example.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	policy := task.ScopePolicy
	policy.AllowPrivateIPs = true
	gw, err := New(ctx, Config{
		TrafficStore: store,
		WAFCoolDown:  5 * time.Second,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return task.ID, policy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	defer gw.Close()
	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	// 1. A 400 KiB response must arrive complete, not truncated to 256 KiB.
	resp, err := client.Get("http://allowed.example.test:" + srvPort + "/big")
	if err != nil {
		t.Fatalf("GET /big: %v", err)
	}
	gotResp, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /big response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /big status = %d, want 200", resp.StatusCode)
	}
	if len(gotResp) != len(bigResp) {
		t.Fatalf("GET /big body = %d bytes, want %d (proxy truncated large response)", len(gotResp), len(bigResp))
	}
	if !bytes.Equal(gotResp, bigResp) {
		t.Fatal("GET /big body content differs from upstream")
	}

	// 2. A 400 KiB POST body must reach the upstream complete.
	req, _ := http.NewRequest(http.MethodPost, "http://allowed.example.test:"+srvPort+"/upload", bytes.NewReader(bigReq))
	req.Header.Set("Content-Type", "application/octet-stream")
	resp2, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /upload: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || string(body2) != "received=409600" {
		t.Fatalf("POST /upload response = status %d body %q", resp2.StatusCode, string(body2))
	}
	sum := sha256.Sum256(bigReq)
	mu.Lock()
	gotLen, gotHash := receivedLen, receivedHash
	mu.Unlock()
	if gotLen != len(bigReq) {
		t.Fatalf("upstream received %d bytes, want %d (proxy truncated large request)", gotLen, len(bigReq))
	}
	if gotHash != hex.EncodeToString(sum[:]) {
		t.Fatal("upstream request body hash differs (large POST was corrupted)")
	}

	// 3. A small exchange is captured in full without truncation markers.
	resp3, err := client.Get("http://allowed.example.test:" + srvPort + "/small")
	if err != nil {
		t.Fatalf("GET /small: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if string(body3) != "small-body" {
		t.Fatalf("GET /small body = %q", string(body3))
	}

	entries, err := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil {
		t.Fatalf("ListTraffic: %v", err)
	}
	byPath := map[string]platform.Traffic{}
	for _, entry := range entries {
		byPath[entry.Path] = entry
	}
	big := byPath["/big"]
	if big.ID == "" {
		t.Fatalf("no traffic entry for /big: %+v", byPath)
	}
	if len(big.ResponseBody) != maxCapturedBodyBytes {
		t.Fatalf("captured /big response = %d bytes, want %d limit", len(big.ResponseBody), maxCapturedBodyBytes)
	}
	if !strings.Contains(big.ResponseHeaders, "X-Pwnterm-Capture-Truncated: true") ||
		!strings.Contains(big.ResponseHeaders, "X-Pwnterm-Original-Bytes: 409600") {
		t.Fatalf("captured /big response missing truncation markers: %q", big.ResponseHeaders)
	}
	if strings.Contains(big.RequestHeaders, "X-Pwnterm-Capture-Truncated") {
		t.Fatalf("GET /big request unexpectedly marked truncated: %q", big.RequestHeaders)
	}
	if !bytes.HasPrefix([]byte(big.ResponseBody), bigResp[:maxCapturedBodyBytes]) {
		t.Fatal("captured /big response prefix does not match upstream content")
	}

	upload := byPath["/upload"]
	if upload.ID == "" {
		t.Fatalf("no traffic entry for /upload: %+v", byPath)
	}
	if len(upload.RequestBody) != maxCapturedBodyBytes {
		t.Fatalf("captured /upload request = %d bytes, want %d limit", len(upload.RequestBody), maxCapturedBodyBytes)
	}
	if !strings.Contains(upload.RequestHeaders, "X-Pwnterm-Capture-Truncated: true") ||
		!strings.Contains(upload.RequestHeaders, "X-Pwnterm-Original-Bytes: 409600") {
		t.Fatalf("captured /upload request missing truncation markers: %q", upload.RequestHeaders)
	}
	if strings.Contains(upload.ResponseHeaders, "X-Pwnterm-Capture-Truncated") {
		t.Fatalf("small /upload response unexpectedly marked truncated: %q", upload.ResponseHeaders)
	}

	small := byPath["/small"]
	if small.ResponseBody != "small-body" {
		t.Fatalf("captured /small body = %q", small.ResponseBody)
	}
	if strings.Contains(small.ResponseHeaders, "X-Pwnterm-Capture-Truncated") || strings.Contains(small.RequestHeaders, "X-Pwnterm-Capture-Truncated") {
		t.Fatalf("small exchange marked truncated: req=%q resp=%q", small.RequestHeaders, small.ResponseHeaders)
	}
}

func TestHTTPProxyStreamsBodiesAboveBufferingThreshold(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	huge := bytes.Repeat([]byte("0123456789abcdef"), 384*1024) // 6 MiB > 4 MiB buffer threshold
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(huge)))
		_, _ = w.Write(huge)
	}))
	defer srv.Close()
	srvURL, _ := url.Parse(srv.URL)
	_, srvPort, _ := net.SplitHostPort(srvURL.Host)

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "huge streaming", Scope: []string{"allowed.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	policy := task.ScopePolicy
	policy.AllowPrivateIPs = true
	gw, err := New(ctx, Config{
		TrafficStore: store,
		WAFCoolDown:  5 * time.Second,
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return task.ID, policy, true, nil
		},
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	proxyURL, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	resp, err := client.Get("http://allowed.example.test:" + srvPort + "/huge")
	if err != nil {
		t.Fatalf("GET /huge: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /huge: %v", err)
	}
	if len(got) != len(huge) || !bytes.Equal(got, huge) {
		t.Fatalf("streamed body = %d bytes (equal=%v), want %d", len(got), bytes.Equal(got, huge), len(huge))
	}
	// Traffic is recorded after the final streamed byte; poll briefly.
	var entry platform.Traffic
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		entries, _ := store.ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
		if len(entries) == 1 {
			entry = entries[0]
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if entry.ID == "" {
		t.Fatal("traffic was not recorded for streamed response")
	}
	if len(entry.ResponseBody) != maxCapturedBodyBytes {
		t.Fatalf("captured response = %d bytes, want %d", len(entry.ResponseBody), maxCapturedBodyBytes)
	}
	if !strings.Contains(entry.ResponseHeaders, "X-Pwnterm-Capture-Truncated: true") ||
		!strings.Contains(entry.ResponseHeaders, "X-Pwnterm-Original-Bytes: 6291456") {
		t.Fatalf("missing truncation metadata: %q", entry.ResponseHeaders)
	}
}
