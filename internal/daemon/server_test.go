package daemon

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/notify"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

func TestDaemonPublicBindingEnforcesTLSAndToken(t *testing.T) {
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: t.TempDir(), Platform: svc})

	// 1. Non-loopback without token is rejected
	if _, err := New(Config{ListenAddr: "0.0.0.0:0", Platform: svc, Scheduler: sched, TLSAuto: true}); err == nil {
		t.Fatal("expected non-loopback binding without AuthToken to be refused")
	}

	// 2. Non-loopback with token but without TLS is rejected unless InsecureAllowHTTP is explicit
	if _, err := New(Config{ListenAddr: "0.0.0.0:0", AuthToken: "ap_secret1234567890", Platform: svc, Scheduler: sched}); err == nil {
		t.Fatal("expected non-loopback plain HTTP binding without TLS to be refused")
	}
}

func TestDaemonTLS13SessionCookieBruteForceLockoutAndNotify(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	t.Setenv("PWNTERM_HOME", tmp)
	store, err := platform.Open(filepath.Join(tmp, "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)

	var webhookHits atomic.Int32
	var tgMessages atomic.Int32
	remoteMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/hook":
			if strings.HasPrefix(r.Header.Get("X-PwnTerm-Signature"), "sha256=") {
				webhookHits.Add(1)
			}
			w.WriteHeader(http.StatusOK)
		case strings.Contains(r.URL.Path, "/sendMessage"):
			tgMessages.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case strings.Contains(r.URL.Path, "/getUpdates"):
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true,"result":[]}`))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer remoteMock.Close()

	_, err = store.SaveNotifyChannel(ctx, platform.NotifyChannel{
		Name:    "secops-hook",
		Kind:    "webhook",
		URL:     remoteMock.URL + "/hook",
		Secret:  "hmac-secret",
		Events:  []string{"all"},
		Enabled: true,
	})
	if err != nil {
		t.Fatalf("save notify channel: %v", err)
	}

	sched := orchestrator.New(orchestrator.Config{Cwd: tmp, Platform: svc})
	bridge := notify.NewBridge(notify.Config{
		Platform:       svc,
		Controller:     sched,
		TelegramToken:  "123:TEST",
		TelegramChatID: "999888",
		TelegramAPIURL: remoteMock.URL,
	})
	svc.SetNotifyHook(func(ev platform.NotifyEvent) {
		bridge.DispatchNotifyEvent(ctx, ev)
	})

	tok, err := GenerateRandomToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}

	srv, err := New(Config{
		ListenAddr:     "127.0.0.1:0",
		AuthToken:      tok,
		TLSAuto:        true,
		TLSAutoDir:     filepath.Join(tmp, "tls"),
		AllowedCIDRs:   []string{"127.0.0.1/32"},
		AllowedOrigins: []string{"https://panel.example.com"},
		Platform:       svc,
		Scheduler:      sched,
		NotifyBridge:   bridge,
	})
	if err != nil {
		t.Fatalf("new TLS daemon: %v", err)
	}
	if len(srv.CertFingerprintSHA256()) != 64 || !strings.HasPrefix(srv.URL(), "https://") {
		t.Fatalf("expected TLS 1.3 server URL and 64-hex SHA256 fingerprint, got url=%q fp=%q", srv.URL(), srv.CertFingerprintSHA256())
	}
	go func() { _ = srv.Serve(ctx) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	jar, _ := cookiejar.New(nil)
	tlsClient := &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS13,
			},
		},
	}

	base := srv.URL()

	// 1. Embedded UI loads over HTTPS with HSTS + X-Frame-Options headers
	uiResp, err := tlsClient.Get(base + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	uiHTML, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiHTML), "Remote Companion") {
		t.Fatalf("expected embedded companion HTML, got status=%d", uiResp.StatusCode)
	}
	if uiResp.Header.Get("Strict-Transport-Security") == "" || uiResp.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing HSTS / X-Frame-Options security headers: %+v", uiResp.Header)
	}

	// 2. Query-string ?token= is NO LONGER accepted (prevents URL log leakage!)
	qResp, err := tlsClient.Get(base + "/api/v1/overview?token=" + tok)
	if err != nil {
		t.Fatalf("GET overview with query token: %v", err)
	}
	_ = qResp.Body.Close()
	if qResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected query-string token rejected with 401, got %d", qResp.StatusCode)
	}

	// 3. Exchange token via POST /api/v1/auth/login -> HttpOnly Secure Session Cookie works!
	loginBody, _ := json.Marshal(map[string]string{"token": tok})
	loginResp, err := tlsClient.Post(base+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	_ = loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 login, got %d", loginResp.StatusCode)
	}

	// Authenticated via HttpOnly cookie without sending Authorization header
	ovResp, err := tlsClient.Get(base + "/api/v1/overview")
	if err != nil {
		t.Fatalf("GET overview with cookie: %v", err)
	}
	_ = ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with session cookie, got %d", ovResp.StatusCode)
	}

	// 4. Create task + freeze branch + resolve via inbound webhook + steer
	taskReq, _ := json.Marshal(map[string]any{
		"name":  "TLS Companion Test",
		"goal":  "Verify encrypted remote control",
		"scope": []string{"*.acme.test", "!pay.acme.test"},
	})
	tResp, err := tlsClient.Post(base+"/api/v1/tasks", "application/json", bytes.NewReader(taskReq))
	if err != nil {
		t.Fatalf("POST tasks: %v", err)
	}
	rawTask, _ := io.ReadAll(tResp.Body)
	_ = tResp.Body.Close()
	var created platform.Task
	_ = json.Unmarshal(rawTask, &created)

	hyp, _ := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:    created.ID,
		Domain:    "web",
		Title:     "High-impact webhook probe",
		RiskLevel: platform.RiskL3HighImpact,
	})
	frozen, apv, _ := store.FreezeHypothesisForApproval(ctx, hyp.ID, nil, platform.Approval{
		ToolName:   "http_request",
		ToolInput:  `{"url":"https://api.acme.test/hook"}`,
		RiskLevel:  platform.RiskL3HighImpact,
		RiskReason: "L3 action",
	})
	svc.NotifyApprovalRequested(apv, frozen)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (webhookHits.Load() == 0 || tgMessages.Load() == 0) {
		time.Sleep(20 * time.Millisecond)
	}
	if webhookHits.Load() == 0 || tgMessages.Load() == 0 {
		t.Fatalf("expected webhook (%d) and Telegram (%d) notifications", webhookHits.Load(), tgMessages.Load())
	}

	// 5. Brute-force lockout: 5 bad login attempts lock out the IP with 429!
	attackerClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	badBody, _ := json.Marshal(map[string]string{"token": "wrong-token"})
	for i := 0; i < maxFailedAuthPerIP; i++ {
		r, err := attackerClient.Post(base+"/api/v1/auth/login", "application/json", bytes.NewReader(badBody))
		if err != nil {
			t.Fatalf("bad login %d: %v", i, err)
		}
		_ = r.Body.Close()
	}
	lockedResp, err := attackerClient.Post(base+"/api/v1/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("locked login check: %v", err)
	}
	_ = lockedResp.Body.Close()
	if lockedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 brute-force lockout even with valid token during cooldown, got %d", lockedResp.StatusCode)
	}
}
