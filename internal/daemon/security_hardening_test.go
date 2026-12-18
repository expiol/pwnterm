package daemon

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

func newHardeningServer(t *testing.T, configure func(*Config)) (*Server, *platform.Store, *http.Client, string) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: t.TempDir(), Platform: svc})
	tok, err := GenerateRandomToken()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	cfg := Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  tok,
		Platform:   svc,
		Scheduler:  sched,
	}
	if configure != nil {
		configure(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Shutdown(context.Background())
		_ = store.Close()
	})
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
	}
	return srv, store, client, tok
}

func doJSON(t *testing.T, client *http.Client, method, url, body string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(raw)
}

func TestDaemonStateChangingRequestsRequireJSONAndTrustedOrigin(t *testing.T) {
	srv, store, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.TLSAuto = true
		cfg.TLSAutoDir = filepath.Join(t.TempDir(), "tls")
		cfg.AllowedOrigins = []string{"https://panel.example.com"}
	})
	base := srv.URL()

	loginResp, _ := doJSON(t, client, http.MethodPost, base+"/api/v1/auth/login", `{"token":"`+tok+`"}`, map[string]string{"Content-Type": "application/json"})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", loginResp.StatusCode)
	}
	sameSite := http.SameSiteDefaultMode
	for _, c := range loginResp.Cookies() {
		if c.Name == sessionCookieName {
			sameSite = c.SameSite
		}
	}
	if sameSite != http.SameSiteNoneMode {
		t.Fatalf("split-frontend TLS session cookie SameSite = %v, want None (Origin/JSON/CSRF guards enforced)", sameSite)
	}

	taskBody := `{"name":"hardening","goal":"verify origin checks","scope":["api.example.test"]}`
	jsonHeaders := func(extra map[string]string) map[string]string {
		h := map[string]string{"Content-Type": "application/json"}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}

	// Malicious cross-site Origin with a valid session cookie is rejected.
	resp, _ := doJSON(t, client, http.MethodPost, base+"/api/v1/tasks", taskBody, jsonHeaders(map[string]string{"Origin": "https://evil.example"}))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("evil Origin POST tasks = %d, want 403", resp.StatusCode)
	}
	// Opaque null origin and browser cross-site fetch metadata are rejected.
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/tasks", taskBody, jsonHeaders(map[string]string{"Origin": "null"}))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("null Origin POST tasks = %d, want 403", resp.StatusCode)
	}
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/tasks", taskBody, jsonHeaders(map[string]string{"Sec-Fetch-Site": "cross-site"}))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-site Sec-Fetch-Site POST tasks = %d, want 403", resp.StatusCode)
	}
	// text/plain form-style CSRF is rejected by the Content-Type guard.
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/tasks", taskBody, map[string]string{"Content-Type": "text/plain"})
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("text/plain POST tasks = %d, want 415", resp.StatusCode)
	}
	tasks, _ := store.ListTasks(context.Background(), platform.TaskFilter{Limit: 10})
	if len(tasks) != 0 {
		t.Fatalf("rejected requests created %d tasks", len(tasks))
	}

	// An explicitly allowlisted split-frontend Origin with JSON succeeds and
	// receives CORS headers.
	resp, raw := doJSON(t, client, http.MethodPost, base+"/api/v1/tasks", taskBody, jsonHeaders(map[string]string{"Origin": "https://panel.example.com"}))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("allowlisted Origin POST tasks = %d (%s), want 201", resp.StatusCode, raw)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://panel.example.com" {
		t.Fatalf("CORS allow-origin = %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}
	// Same-origin browser POST also succeeds.
	resp, raw = doJSON(t, client, http.MethodPost, base+"/api/v1/tasks", `{"name":"same-origin","goal":"ok","scope":["api.example.test"]}`, jsonHeaders(map[string]string{"Origin": base}))
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("same-origin POST tasks = %d (%s), want 201", resp.StatusCode, raw)
	}
	// Logout without JSON Content-Type is rejected.
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/auth/logout", "", nil)
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("logout without JSON = %d, want 415", resp.StatusCode)
	}
	resp, _ = doJSON(t, client, http.MethodPost, base+"/api/v1/auth/logout", "{}", map[string]string{"Content-Type": "application/json"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout with JSON = %d, want 200", resp.StatusCode)
	}
}

func TestDaemonApprovalRequiresPendingPromptOwnership(t *testing.T) {
	live := newMockLiveCLI()
	live.buf.SetPendingApproval(&PendingApprovalPrompt{ID: "apv_pending_1", ToolName: "Bash", Detail: "ls", Reason: "test"})
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = live
	})
	base := srv.URL()
	if resp := loginForTest(t, client, base, tok); resp != http.StatusOK {
		t.Fatalf("login = %d", resp)
	}

	postApprove := func(promptID, choice string) (int, string) {
		body, _ := json.Marshal(map[string]string{"promptId": promptID, "choice": choice})
		resp, raw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/approve", string(body), map[string]string{"Content-Type": "application/json"})
		return resp.StatusCode, raw
	}
	if code, _ := postApprove("", "a"); code != http.StatusBadRequest {
		t.Fatalf("empty promptId = %d, want 400", code)
	}
	if code, _ := postApprove("apv_pending_1", "maybe"); code != http.StatusBadRequest {
		t.Fatalf("invalid choice = %d, want 400", code)
	}
	if code, _ := postApprove("apv_wrong", "a"); code != http.StatusConflict {
		t.Fatalf("wrong promptId = %d, want 409", code)
	}
	live.mu.Lock()
	approved := live.approved
	live.mu.Unlock()
	if approved != "" {
		t.Fatalf("wrong promptId resolved approval: %q", approved)
	}
	if code, raw := postApprove("apv_pending_1", "a"); code != http.StatusOK {
		t.Fatalf("pending prompt approve = %d (%s), want 200", code, raw)
	}
	live.mu.Lock()
	approved = live.approved
	live.mu.Unlock()
	if approved != "a" {
		t.Fatalf("approved = %q, want a", approved)
	}
	// Replaying the same promptId after resolution must fail.
	if code, _ := postApprove("apv_pending_1", "a"); code != http.StatusConflict {
		t.Fatalf("replayed promptId = %d, want 409", code)
	}
}

func loginForTest(t *testing.T, client *http.Client, base, token string) int {
	t.Helper()
	body := `{"token":"` + token + `"}`
	resp, _ := doJSON(t, client, http.MethodPost, base+"/api/v1/auth/login", body, map[string]string{"Content-Type": "application/json"})
	return resp.StatusCode
}

func TestDaemonLoopbackDefaultsToGeneratedToken(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: t.TempDir(), Platform: svc})
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", Platform: svc, Scheduler: sched})
	if err != nil {
		t.Fatalf("New loopback without token: %v", err)
	}
	if srv.AuthToken() == "" {
		t.Fatal("loopback daemon did not generate an access token")
	}
	go func() { _ = srv.Serve(ctx) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()
	client := &http.Client{Timeout: 3 * time.Second}

	resp, _ := doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/overview", "", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated loopback overview = %d, want 401", resp.StatusCode)
	}
	// Health remains public for liveness checks and exposes the web bundle hash.
	resp, raw := doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/health", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("health = %d %s", resp.StatusCode, raw)
	}
	// Bearer-authenticated JSON POST works for CLI/API clients without Origin.
	resp, raw = doJSON(t, client, http.MethodPost, srv.URL()+"/api/v1/tasks", `{"name":"cli","goal":"api client","scope":["api.example.test"]}`, map[string]string{
		"Content-Type":  "application/json",
		"Authorization": "Bearer " + srv.AuthToken(),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bearer API POST = %d (%s), want 201", resp.StatusCode, raw)
	}
}

func TestFallbackUIShipsStrictCSPAndNoInlineHandlers(t *testing.T) {
	srv, _, client, _ := newHardeningServer(t, nil)
	resp, raw := doJSON(t, client, http.MethodGet, srv.URL()+"/", "", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fallback UI GET / = %d", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if csp == "" || !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") || strings.Contains(csp, "connect-src *") {
		t.Fatalf("fallback CSP is not hardened: %q", csp)
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "default-src 'none'") {
		t.Fatalf("fallback CSP missing restrictive directives: %q", csp)
	}
	for _, forbidden := range []string{"onclick=", "onkeydown=", "onerror=", "onload="} {
		if strings.Contains(strings.ToLower(raw), forbidden) {
			t.Fatalf("fallback HTML still contains inline handler %q", forbidden)
		}
	}
	if strings.Contains(raw, "onclick=") {
		t.Fatal("fallback HTML still contains inline onclick")
	}
	nonceStart := strings.Index(csp, "'nonce-")
	if nonceStart < 0 {
		t.Fatalf("CSP missing nonce: %q", csp)
	}
	rest := csp[nonceStart+len("'nonce-"):]
	nonce := rest[:strings.Index(rest, "'")]
	if !strings.Contains(raw, `<script nonce="`+nonce+`">`) {
		t.Fatalf("fallback script tag does not carry the CSP nonce %q", nonce)
	}
	if !strings.Contains(raw, "Remote Companion") || !strings.Contains(raw, "data-task-id") {
		t.Fatal("fallback UI missing expected content/markup")
	}
}

func TestBundleCSPAndVersionHashMetadata(t *testing.T) {
	dir := t.TempDir()
	if err := writeWebBundleMetadata(dir, WebBundleMetadata{Version: "1.2.0", Asset: webBundleAssetName, SHA256: strings.Repeat("ab", 32), InstalledAt: time.Now().UTC()}); err != nil {
		t.Fatalf("write metadata: %v", err)
	}
	if err := writeTestFile(filepath.Join(dir, "index.html"), "<!doctype html><html><body><script type=\"module\" src=\"/assets/app.js\"></script></body></html>"); err != nil {
		t.Fatalf("write index: %v", err)
	}
	srv, _, client, _ := newHardeningServer(t, func(cfg *Config) {
		cfg.WebBundleDir = dir
		cfg.Version = "1.2.0"
		cfg.AllowedOrigins = []string{"https://panel.example.com"}
	})
	resp, raw := doJSON(t, client, http.MethodGet, srv.URL()+"/", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(raw, "assets/app.js") {
		t.Fatalf("bundle GET / = %d %s", resp.StatusCode, raw)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "'unsafe-inline';") && strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("bundle CSP should use external scripts only: %q", csp)
	}
	if !strings.Contains(csp, "https://panel.example.com") || strings.Contains(csp, "connect-src *") {
		t.Fatalf("bundle connect-src not restricted: %q", csp)
	}
	resp, health := doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/health", "", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(health, `"webBundleVersion":"1.2.0"`) || !strings.Contains(health, strings.Repeat("ab", 32)) {
		t.Fatalf("health missing bundle version/hash: %s", health)
	}
}

func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}

func TestLocalLiveControllerRoutesBySnapshotRuntimeID(t *testing.T) {
	live := newMockLiveCLI()
	live.buf.SetPendingApproval(&PendingApprovalPrompt{ID: "apv_local_rt", ToolName: "Bash", Detail: "id", Reason: "test"})
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) {
		cfg.LiveController = live
	})
	base := srv.URL()
	if resp := loginForTest(t, client, base, tok); resp != http.StatusOK {
		t.Fatalf("login = %d", resp)
	}
	rtID := live.Snapshot().RuntimeID // e.g. "rt_test_box"

	// 1. Prompt routed to embedded LiveController using its advertised Snapshot().RuntimeID
	pBody, _ := json.Marshal(map[string]string{"runtimeId": rtID, "taskId": "", "prompt": "你好"})
	pResp, pRaw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/prompt", string(pBody), map[string]string{"Content-Type": "application/json"})
	if pResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/cli/prompt (%s) = %d %s, want 200", rtID, pResp.StatusCode, pRaw)
	}

	// 2. Interrupt routed to embedded LiveController using its advertised Snapshot().RuntimeID
	iBody, _ := json.Marshal(map[string]string{"runtimeId": rtID})
	iResp, iRaw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/interrupt", string(iBody), map[string]string{"Content-Type": "application/json"})
	if iResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/cli/interrupt (%s) = %d %s, want 200", rtID, iResp.StatusCode, iRaw)
	}

	// 3. Approval routed to embedded LiveController using its advertised Snapshot().RuntimeID
	aBody, _ := json.Marshal(map[string]string{"runtimeId": rtID, "promptId": "apv_local_rt", "choice": "y"})
	aResp, aRaw := doJSON(t, client, http.MethodPost, base+"/api/v1/cli/approve", string(aBody), map[string]string{"Content-Type": "application/json"})
	if aResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/cli/approve (%s) = %d %s, want 200", rtID, aResp.StatusCode, aRaw)
	}
}
