package capture

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"autopentest-go/internal/platform"
)

func newTestStore(t *testing.T) *platform.Store {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func freeAddr(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	return addr
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("condition not met before timeout")
}

func TestProxyRecordsHTTPTraffic(t *testing.T) {
	store := newTestStore(t)
	task, err := store.CreateTask(context.Background(), platform.CreateTaskInput{Goal: "capture"})
	if err != nil {
		t.Fatal(err)
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		_, _ = io.WriteString(w, "hello from target")
	}))
	defer target.Close()

	recorder := New(store, t.TempDir())
	status, err := recorder.Start(freeAddr(t), task.ID)
	if err != nil {
		t.Fatalf("start recorder: %v", err)
	}
	defer func() { _ = recorder.Stop() }()
	if !status.Running || status.CACertPath == "" {
		t.Fatalf("unexpected status: %+v", status)
	}
	if _, err := os.Stat(status.CACertPath); err != nil {
		t.Fatalf("CA cert not written: %v", err)
	}

	proxyURL, _ := url.Parse("http://" + status.Addr)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	response, err := client.Get(target.URL + "/api/health")
	if err != nil {
		t.Fatalf("request through proxy: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if string(body) != "hello from target" {
		t.Fatalf("body not proxied: %q", body)
	}

	var items []platform.Traffic
	waitFor(t, func() bool {
		items, _ = store.ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID})
		return len(items) == 1
	})
	item := items[0]
	if item.Method != http.MethodGet || item.StatusCode != 200 || !strings.HasSuffix(item.Path, "/api/health") {
		t.Fatalf("recorded exchange wrong: %+v", item)
	}
	if item.RequestHeaders == "" || item.ResponseBody != "hello from target" {
		t.Fatalf("headers/body missing: %+v", item)
	}
	if item.Host == "" || item.DurationMS < 0 {
		t.Fatalf("host/duration missing: %+v", item)
	}
	if status := recorder.Status(); status.Recorded != 1 {
		t.Fatalf("recorded counter = %d", status.Recorded)
	}
}

func TestProxyInterceptsHTTPSWithGeneratedCA(t *testing.T) {
	store := newTestStore(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "secure ok")
	}))
	defer target.Close()

	recorder := New(store, t.TempDir())
	status, err := recorder.Start(freeAddr(t), "")
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() { _ = recorder.Stop() }()

	caPEM, err := os.ReadFile(status.CACertPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("CA cert did not parse")
	}
	proxyURL, _ := url.Parse("http://" + status.Addr)
	client := &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(proxyURL),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
	// go-mitmproxy derives the leaf certificate from SNI; use a hostname so the
	// generated certificate carries a DNS SAN (IP-only targets need -k).
	targetURL := strings.Replace(target.URL, "127.0.0.1", "localhost", 1)
	response, err := client.Get(targetURL + "/secure")
	if err != nil {
		t.Fatalf("https through proxy: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if string(body) != "secure ok" {
		t.Fatalf("https body: %q", body)
	}
	waitFor(t, func() bool {
		items, _ := store.ListTraffic(context.Background(), platform.TrafficFilter{})
		return len(items) == 1 && items[0].StatusCode == 200
	})
}

func TestApplyEnvOnlyWhileRunning(t *testing.T) {
	store := newTestStore(t)
	recorder := New(store, t.TempDir())
	if got := recorder.ApplyEnv([]string{"PATH=/bin"}); strings.Join(got, ";") != "PATH=/bin" {
		t.Fatalf("env changed while stopped: %v", got)
	}
	status, err := recorder.Start(freeAddr(t), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = recorder.Stop() }()
	env := recorder.ApplyEnv([]string{"PATH=/bin", "HTTPS_PROXY=http://old:1"})
	joined := strings.Join(env, ";")
	if !strings.Contains(joined, "HTTPS_PROXY=http://"+status.Addr) {
		t.Fatalf("HTTPS_PROXY not injected: %v", env)
	}
	if strings.Contains(joined, "old:1") {
		t.Fatalf("old proxy should be replaced: %v", env)
	}
}

func TestReplayRecordsNewExchange(t *testing.T) {
	store := newTestStore(t)
	task, _ := store.CreateTask(context.Background(), platform.CreateTaskInput{Goal: "replay"})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != "id=1" {
			t.Errorf("body = %q", body)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer target.Close()

	original, err := store.AddTraffic(context.Background(), platform.Traffic{
		TaskID: task.ID, Method: "POST", URL: target.URL + "/login", Host: "ignored",
		RequestHeaders: "Content-Type: application/x-www-form-urlencoded\nX-Trace: 1",
		RequestBody:    "id=1", Source: "proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := Replay(context.Background(), store, ReplayInput{TrafficID: original.ID})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if record.Source != "replay" || record.StatusCode != 200 || record.TaskID != task.ID {
		t.Fatalf("unexpected replay record: %+v", record)
	}
	if record.ResponseBody != `{"ok":true}` || record.DurationMS < 0 {
		t.Fatalf("response not captured: %+v", record)
	}
	if record.Host == "ignored" {
		t.Fatal("host should be derived from the replay URL")
	}
}

func TestProxyHostRules(t *testing.T) {
	store := newTestStore(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	recorder := New(store, t.TempDir())
	status, err := recorder.Start(freeAddr(t), "")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = recorder.Stop() }()

	proxyURL, _ := url.Parse("http://" + status.Addr)
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}
	doGet := func() {
		response, err := client.Get(target.URL + "/rule")
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
	}

	// Blocked host: nothing recorded.
	recorder.SetRules([]platform.CaptureRule{{Pattern: "127.0.0.1", Action: platform.CaptureBlock}})
	doGet()
	time.Sleep(150 * time.Millisecond)
	if items, _ := store.ListTraffic(context.Background(), platform.TrafficFilter{}); len(items) != 0 {
		t.Fatalf("blocked host was recorded: %+v", items)
	}

	// Allow list that does not cover the host: dropped.
	recorder.SetRules([]platform.CaptureRule{{Pattern: "example.com", Action: platform.CaptureAllow}})
	doGet()
	time.Sleep(150 * time.Millisecond)
	if items, _ := store.ListTraffic(context.Background(), platform.TrafficFilter{}); len(items) != 0 {
		t.Fatalf("non-allowlisted host was recorded: %+v", items)
	}

	// Matching allow rule records again.
	recorder.SetRules([]platform.CaptureRule{{Pattern: "127.0.0.1", Action: platform.CaptureAllow}})
	doGet()
	waitFor(t, func() bool {
		items, _ := store.ListTraffic(context.Background(), platform.TrafficFilter{})
		return len(items) == 1
	})
}
