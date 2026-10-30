// Package capture runs the local recording proxy: an HTTP/HTTPS MITM listener
// that persists every exchange into the workspace traffic table.
//
// It is deliberately independent from the agent runtime. The desktop service
// starts/stops it and injects its address into tool subprocess environments;
// the proxy itself only knows about platform.Store.
package capture

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"autopentest-go/internal/platform"

	"github.com/lqqyt2423/go-mitmproxy/proxy"
)

// DefaultAddr is the loopback address the recorder listens on.
const DefaultAddr = "127.0.0.1:8899"

const (
	maxBodyBytes  = 256 * 1024
	maxReplayBody = 512 * 1024
)

// Status is the UI-facing recorder state.
type Status struct {
	Running    bool       `json:"running"`
	Addr       string     `json:"addr"`
	TaskID     string     `json:"taskId,omitempty"`
	CACertPath string     `json:"caCertPath,omitempty"`
	Recorded   int64      `json:"recorded"`
	StartedAt  *time.Time `json:"startedAt,omitempty"`
	Error      string     `json:"error,omitempty"`
}

// Service owns the proxy lifecycle.
type Service struct {
	store *platform.Store
	dir   string

	mu       sync.Mutex
	proxy    *proxy.Proxy
	status   Status
	recorded atomic.Int64
	onRecord func(platform.Traffic)
	rules    []platform.CaptureRule
}

// New creates a recorder whose CA and certificates live under dir.
func New(store *platform.Store, dir string) *Service {
	return &Service{store: store, dir: dir}
}

// SetRecordSink registers a callback fired after each recorded exchange.
func (s *Service) SetRecordSink(sink func(platform.Traffic)) {
	s.mu.Lock()
	s.onRecord = sink
	s.mu.Unlock()
}

// SetRules replaces the allow/block host filters.
func (s *Service) SetRules(rules []platform.CaptureRule) {
	s.mu.Lock()
	s.rules = append([]platform.CaptureRule(nil), rules...)
	s.mu.Unlock()
}

// Rules returns the current filters.
func (s *Service) Rules() []platform.CaptureRule {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]platform.CaptureRule(nil), s.rules...)
}

func (s *Service) shouldRecord(host string) bool {
	s.mu.Lock()
	rules := append([]platform.CaptureRule(nil), s.rules...)
	s.mu.Unlock()
	return platform.MatchCaptureHost(rules, host)
}

// Status returns a snapshot of the recorder state.
func (s *Service) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := s.status
	status.Recorded = s.recorded.Load()
	return status
}

// SetTask switches which task new exchanges are attached to. Empty means the
// exchanges are recorded globally and only appear under the "all tasks" view.
func (s *Service) SetTask(taskID string) {
	s.mu.Lock()
	s.status.TaskID = strings.TrimSpace(taskID)
	s.mu.Unlock()
}

// Start launches the proxy. It is a no-op (returning the current status) when
// the recorder is already running.
func (s *Service) Start(addr, taskID string) (Status, error) {
	s.mu.Lock()
	if s.status.Running && s.proxy != nil {
		status := s.status
		status.Recorded = s.recorded.Load()
		s.mu.Unlock()
		return status, nil
	}
	addr = strings.TrimSpace(addr)
	if addr == "" {
		addr = DefaultAddr
	}
	if !hasPort(addr) {
		addr = net.JoinHostPort(addr, "8899")
	}
	s.mu.Unlock()

	// Pre-flight the address so bind errors surface synchronously in the UI
	// instead of inside the serving goroutine.
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return Status{}, fmt.Errorf("监听 %s 失败：%w", addr, err)
	}
	_ = listener.Close()

	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return Status{}, fmt.Errorf("创建证书目录失败：%w", err)
	}

	p, err := proxy.NewProxy(&proxy.Options{
		Addr:              addr,
		CaRootPath:        s.dir,
		SslInsecure:       true,
		StreamLargeBodies: 5 * 1024 * 1024,
	})
	if err != nil {
		return Status{}, fmt.Errorf("初始化代理失败：%w", err)
	}
	p.AddAddon(&recordAddon{svc: s})

	caPath := filepath.Join(s.dir, "autopentest-ca-cert.pem")
	if err := writeCACert(p.GetCertificate(), caPath); err != nil {
		return Status{}, fmt.Errorf("导出 CA 证书失败：%w", err)
	}

	now := time.Now()
	s.mu.Lock()
	s.proxy = p
	s.recorded.Store(0)
	s.status = Status{
		Running:    true,
		Addr:       addr,
		TaskID:     strings.TrimSpace(taskID),
		CACertPath: caPath,
		StartedAt:  &now,
	}
	s.mu.Unlock()

	go func() {
		if err := p.Start(); err != nil {
			s.mu.Lock()
			s.status.Error = err.Error()
			s.status.Running = false
			s.proxy = nil
			s.mu.Unlock()
		}
	}()
	// Start returns before Serve has bound the socket. Wait until the port
	// accepts connections so callers can immediately route traffic through it.
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, dialErr := net.DialTimeout("tcp", addr, 150*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = p.Close()
			s.mu.Lock()
			s.status.Error = "proxy did not become ready"
			s.status.Running = false
			s.proxy = nil
			s.mu.Unlock()
			return Status{}, fmt.Errorf("代理未能在 %s 上就绪", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	return s.Status(), nil
}

// Stop closes the listener.
func (s *Service) Stop() error {
	s.mu.Lock()
	p := s.proxy
	s.proxy = nil
	s.status.Running = false
	s.status.Error = ""
	s.mu.Unlock()
	if p == nil {
		return nil
	}
	return p.Close()
}

// ApplyEnv injects proxy variables into a tool subprocess environment.
// Only HTTP(S) traffic from child commands is affected; in-process clients
// (model API calls) never read this.
func (s *Service) ApplyEnv(env []string) []string {
	status := s.Status()
	if !status.Running {
		return env
	}
	proxyURL := "http://" + status.Addr
	env = setEnv(env, "HTTP_PROXY", proxyURL)
	env = setEnv(env, "HTTPS_PROXY", proxyURL)
	env = setEnv(env, "ALL_PROXY", proxyURL)
	env = setEnv(env, "NO_PROXY", "localhost,127.0.0.1,::1")
	return env
}

func (s *Service) record(flow *proxy.Flow) {
	if flow == nil || flow.Request == nil || flow.Request.URL == nil || s.store == nil {
		return
	}
	url := flow.Request.URL
	if !s.shouldRecord(url.Hostname()) {
		return
	}
	s.mu.Lock()
	taskID := s.status.TaskID
	sink := s.onRecord
	s.mu.Unlock()

	traffic := platform.Traffic{
		TaskID:         taskID,
		Method:         flow.Request.Method,
		URL:            url.String(),
		Host:           url.Host,
		Path:           url.Path,
		RequestHeaders: headersText(flow.Request.Header),
		RequestBody:    bodyText(flow.Request.Header, flow.Request.Body),
		Source:         "proxy",
	}
	if flow.Response != nil {
		traffic.StatusCode = flow.Response.StatusCode
		traffic.ResponseHeaders = headersText(flow.Response.Header)
		traffic.ResponseBody = bodyText(flow.Response.Header, flow.Response.Body)
	}
	if !flow.StartTime.IsZero() {
		traffic.DurationMS = time.Since(flow.StartTime).Milliseconds()
	}
	saved, err := s.store.AddTraffic(context.Background(), traffic)
	if err != nil {
		return
	}
	s.recorded.Add(1)
	if sink != nil {
		sink(saved)
	}
}

func (s *Service) recordError(flow *proxy.Flow, err error) {
	if flow == nil || flow.Request == nil || flow.Request.URL == nil || s.store == nil {
		return
	}
	if !s.shouldRecord(flow.Request.URL.Hostname()) {
		return
	}
	s.mu.Lock()
	taskID := s.status.TaskID
	sink := s.onRecord
	s.mu.Unlock()
	traffic := platform.Traffic{
		TaskID:         taskID,
		Method:         flow.Request.Method,
		URL:            flow.Request.URL.String(),
		Host:           flow.Request.URL.Host,
		Path:           flow.Request.URL.Path,
		RequestHeaders: headersText(flow.Request.Header),
		RequestBody:    bodyText(flow.Request.Header, flow.Request.Body),
		ResponseBody:   "proxy error: " + err.Error(),
		Source:         "proxy-error",
	}
	saved, aerr := s.store.AddTraffic(context.Background(), traffic)
	if aerr != nil {
		return
	}
	s.recorded.Add(1)
	if sink != nil {
		sink(saved)
	}
}

// ---------------------------------------------------------------------------
// Addon

type recordAddon struct {
	proxy.BaseAddon
	svc *Service
}

func (a *recordAddon) Response(flow *proxy.Flow) { a.svc.record(flow) }

func (a *recordAddon) RequestError(flow *proxy.Flow, err error) { a.svc.recordError(flow, err) }

func (a *recordAddon) WebSocketStart(flow *proxy.Flow) {
	if flow == nil || flow.Request == nil || flow.Request.URL == nil {
		return
	}
	if !a.svc.shouldRecord(flow.Request.URL.Hostname()) {
		return
	}
	a.svc.mu.Lock()
	taskID := a.svc.status.TaskID
	sink := a.svc.onRecord
	a.svc.mu.Unlock()
	traffic := platform.Traffic{
		TaskID: taskID, Method: flow.Request.Method, URL: flow.Request.URL.String(),
		Host: flow.Request.URL.Host, Path: flow.Request.URL.Path, StatusCode: http.StatusSwitchingProtocols,
		RequestHeaders: headersText(flow.Request.Header), ResponseBody: "[websocket connection]",
		Source: "proxy",
	}
	saved, err := a.svc.store.AddTraffic(context.Background(), traffic)
	if err != nil {
		return
	}
	a.svc.recorded.Add(1)
	if sink != nil {
		sink(saved)
	}
}

// ---------------------------------------------------------------------------
// Helpers

func writeCACert(cert x509.Certificate, path string) error {
	block := &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}
	return os.WriteFile(path, pem.EncodeToMemory(block), 0o644)
}

func headersText(header http.Header) string {
	if len(header) == 0 {
		return ""
	}
	keys := make([]string, 0, len(header))
	for key := range header {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		for _, value := range header[key] {
			b.WriteString(key)
			b.WriteString(": ")
			b.WriteString(value)
			b.WriteString("\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func bodyText(header http.Header, body []byte) string {
	body = decodeBody(header, body)
	if len(body) == 0 {
		return ""
	}
	if len(body) > maxBodyBytes {
		body = body[:maxBodyBytes]
		body = append(body, []byte("\n...[truncated]")...)
	}
	if !utf8.Valid(body) {
		return "[base64] " + base64.StdEncoding.EncodeToString(body)
	}
	return string(body)
}

func decodeBody(header http.Header, body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	encoding := strings.ToLower(strings.TrimSpace(header.Get("Content-Encoding")))
	switch {
	case strings.Contains(encoding, "gzip"):
		if reader, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			if decoded, rerr := io.ReadAll(io.LimitReader(reader, maxBodyBytes*2)); rerr == nil {
				return decoded
			}
		}
	case strings.Contains(encoding, "deflate"):
		if reader, err := zlib.NewReader(bytes.NewReader(body)); err == nil {
			if decoded, rerr := io.ReadAll(io.LimitReader(reader, maxBodyBytes*2)); rerr == nil {
				return decoded
			}
		}
	}
	return body
}

func setEnv(env []string, name, value string) []string {
	prefix := name + "="
	for index, entry := range env {
		if strings.EqualFold(strings.SplitN(entry, "=", 2)[0], name) {
			env[index] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func hasPort(addr string) bool {
	_, _, err := net.SplitHostPort(addr)
	return err == nil
}
