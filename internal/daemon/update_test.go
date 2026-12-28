package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/update"
)

func getUpdateStatus(t *testing.T, baseURL, token string) updateCheckResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/api/v1/update", nil)
	if err != nil {
		t.Fatalf("build update request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/update: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}
	var out updateCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode update response: %v", err)
	}
	return out
}

func clearUpdateEnv(t *testing.T) {
	t.Helper()
	t.Setenv("PWNTERM_HOME", t.TempDir())
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "")
	t.Setenv("PWNTERM_UPDATE_CHECK", "")
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", "")
}

func TestUpdateEndpointReportsCachedRelease(t *testing.T) {
	clearUpdateEnv(t)
	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.9.9",
			"html_url": "https://example.test/releases/v9.9.9",
		})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	first := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if first.CurrentVersion != constants.Version || first.LatestVersion != "9.9.9" || !first.UpdateAvailable {
		t.Fatalf("first update status = %+v", first)
	}
	if first.URL != "https://example.test/releases/v9.9.9" || first.Error != "" || first.Disabled {
		t.Fatalf("first update status details = %+v", first)
	}
	if first.FromCache {
		t.Fatalf("first update status should not come from cache: %+v", first)
	}
	second := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if !second.UpdateAvailable || !second.FromCache {
		t.Fatalf("second update status = %+v", second)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("release API calls = %d, want 1 (server memory cache)", got)
	}
}

func TestUpdateEndpointForceRefreshBypassesMemoryAndDiskCache(t *testing.T) {
	clearUpdateEnv(t)
	prevCooldown := updateForceCooldown
	updateForceCooldown = 0
	t.Cleanup(func() { updateForceCooldown = prevCooldown })

	var calls int32
	var tag atomic.Value
	tag.Store("v3.9.0")
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		cur, _ := tag.Load().(string)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": cur,
			"html_url": "https://example.test/releases/" + cur,
		})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	first := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if first.LatestVersion != "3.9.0" || first.FromCache {
		t.Fatalf("first update status = %+v", first)
	}

	// Publish a newer tag upstream; normal GET serves memory cache, while ?force=1 refreshes live.
	tag.Store("v9.9.9")
	cached := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if cached.LatestVersion != "3.9.0" || !cached.FromCache {
		t.Fatalf("cached update status = %+v, want cached 3.9.0", cached)
	}

	req, err := http.NewRequest(http.MethodGet, srv.URL()+"/api/v1/update?force=1", nil)
	if err != nil {
		t.Fatalf("build force request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/update?force=1: %v", err)
	}
	defer resp.Body.Close()
	var forced updateCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&forced); err != nil {
		t.Fatalf("decode forced update response: %v", err)
	}
	if forced.LatestVersion != "9.9.9" || !forced.UpdateAvailable || forced.FromCache {
		t.Fatalf("forced update status = %+v, want live 9.9.9", forced)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("release API calls = %d, want 2", got)
	}
}

func TestUpdateEndpointForceRefreshSerializesBurstsAndHonorsCooldown(t *testing.T) {
	clearUpdateEnv(t)
	prevCooldown := updateForceCooldown
	updateForceCooldown = 400 * time.Millisecond
	t.Cleanup(func() { updateForceCooldown = prevCooldown })

	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		// Simulate a slow upstream longer than half the cooldown to confirm
		// cooldown starts after completion and concurrent callers coalesce.
		time.Sleep(80 * time.Millisecond)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.9.9",
			"html_url": "https://example.test/releases/v9.9.9",
		})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)

	// Fire 8 concurrent ?force=1 requests on a cold cache: must coalesce into 1 upstream call.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodGet, srv.URL()+"/api/v1/update?force=1", nil)
			if err != nil {
				t.Errorf("NewRequest: %v", err)
				return
			}
			req.Header.Set("Authorization", "Bearer "+srv.AuthToken())
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Errorf("GET ?force=1: %v", err)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("concurrent ?force=1 upstream calls = %d, want 1", got)
	}

	// Sequential ?force=1 inside the 400ms post-completion cooldown must hit cache.
	req, _ := http.NewRequest(http.MethodGet, srv.URL()+"/api/v1/update?force=1", nil)
	req.Header.Set("Authorization", "Bearer "+srv.AuthToken())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("cooldown GET ?force=1: %v", err)
	}
	var throttled updateCheckResponse
	_ = json.NewDecoder(resp.Body).Decode(&throttled)
	_ = resp.Body.Close()
	if !throttled.FromCache || atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("expected cooldown hit from cache (calls=%d, resp=%+v)", atomic.LoadInt32(&calls), throttled)
	}
}

func TestUpdateEndpointCanBeDisabled(t *testing.T) {
	clearUpdateEnv(t)
	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v9.9.9"})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	status := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if !status.Disabled || status.UpdateAvailable {
		t.Fatalf("disabled update status = %+v", status)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("disabled update check made %d requests", got)
	}
}

func TestUpdateEndpointReportsErrorWithoutFailing(t *testing.T) {
	clearUpdateEnv(t)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	status := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if status.UpdateAvailable || status.Error == "" {
		t.Fatalf("error update status = %+v", status)
	}
	if status.CurrentVersion != constants.Version {
		t.Fatalf("error status current version = %q", status.CurrentVersion)
	}
}

// --- apply / poller / egress guard tests -----------------------------------

func doUpdateJSON(t *testing.T, method, url, token, body string) (*http.Response, string) {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("{}")
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, string(raw)
}

func stubUpdateApply(t *testing.T, version string) {
	t.Helper()
	old := daemonUpdateApplyFn
	daemonUpdateApplyFn = func(_ context.Context, _ update.ApplyOptions) (update.ApplyResult, error) {
		return update.ApplyResult{Version: version}, nil
	}
	t.Cleanup(func() { daemonUpdateApplyFn = old })
}

func stubEnsureWebBundle(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html></html>"), 0o644); err != nil {
		t.Fatalf("write stub bundle: %v", err)
	}
	old := daemonEnsureWebBundleFn
	daemonEnsureWebBundleFn = func(_ context.Context, _ string, _ func(string)) (string, error) {
		return dir, nil
	}
	t.Cleanup(func() { daemonEnsureWebBundleFn = old })
	return dir
}

func TestUpdateStatusIncludesEnabledAndMode(t *testing.T) {
	clearUpdateEnv(t)
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	srv, _, _ := newRuntimeWSTestServer(t)
	srv.cfg.WebUpdateEnabled = true
	srv.cfg.UpdateMode = "restart"

	status := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if !status.UpdateEnabled || status.UpdateMode != "restart" {
		t.Fatalf("update status meta = %+v, want enabled restart", status)
	}
}

func TestUpdateApplyRequiresPostAndEnabled(t *testing.T) {
	clearUpdateEnv(t)
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	srv, _, _ := newRuntimeWSTestServer(t)
	tok := srv.AuthToken()
	applyURL := srv.URL() + "/api/v1/update/apply"

	resp, _ := doUpdateJSON(t, http.MethodGet, applyURL, tok, "")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET apply status = %d, want 405", resp.StatusCode)
	}

	srv.cfg.WebUpdateEnabled = false
	srv.cfg.UpdateMode = "restart"
	resp, body := doUpdateJSON(t, http.MethodPost, applyURL, tok, `{}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("disabled apply status = %d body=%s, want 403", resp.StatusCode, body)
	}
}

func TestUpdateApplyBlockedByEgressEnv(t *testing.T) {
	clearUpdateEnv(t)
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	t.Setenv("PWNTERM_EGRESS_PROXY", "socks5://127.0.0.1:1080")
	srv, _, _ := newRuntimeWSTestServer(t)
	srv.cfg.WebUpdateEnabled = true
	srv.cfg.UpdateMode = "restart"

	resp, body := doUpdateJSON(t, http.MethodPost, srv.URL()+"/api/v1/update/apply", srv.AuthToken(), `{}`)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("egress-blocked apply status = %d body=%s, want 403", resp.StatusCode, body)
	}
	if !strings.Contains(body, "proxy") {
		t.Fatalf("egress-blocked apply body = %s, want proxy message", body)
	}
}

func TestUpdateApplySingleFlightConflict(t *testing.T) {
	clearUpdateEnv(t)
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	srv, _, _ := newRuntimeWSTestServer(t)
	srv.cfg.WebUpdateEnabled = true
	srv.cfg.UpdateMode = "restart"

	srv.updateApplyMu.Lock()
	srv.updateApplying = true
	srv.updateApplyMu.Unlock()
	t.Cleanup(func() {
		srv.updateApplyMu.Lock()
		srv.updateApplying = false
		srv.updateApplyMu.Unlock()
	})

	resp, _ := doUpdateJSON(t, http.MethodPost, srv.URL()+"/api/v1/update/apply", srv.AuthToken(), `{}`)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("single-flight apply status = %d, want 409", resp.StatusCode)
	}
}

func TestUpdateApplyStageOnlyHotSwaps(t *testing.T) {
	clearUpdateEnv(t)
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	srv, _, _ := newRuntimeWSTestServer(t)
	srv.cfg.WebUpdateEnabled = true
	srv.cfg.UpdateMode = "stage-only"

	stubUpdateApply(t, "9.9.9")
	bundleDir := stubEnsureWebBundle(t)

	resp, body := doUpdateJSON(t, http.MethodPost, srv.URL()+"/api/v1/update/apply", srv.AuthToken(), `{}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stage-only apply status = %d body=%s, want 200", resp.StatusCode, body)
	}
	var out struct {
		OK              bool   `json:"ok"`
		Installed       bool   `json:"installed"`
		Version         string `json:"version"`
		Mode            string `json:"mode"`
		RestartRequired bool   `json:"restartRequired"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode stage-only response: %v", err)
	}
	if !out.OK || !out.Installed || out.Version != "9.9.9" || out.Mode != "stage-only" || !out.RestartRequired {
		t.Fatalf("stage-only response = %+v", out)
	}
	if got := srv.CurrentVersion(); got != "9.9.9" {
		t.Fatalf("CurrentVersion after stage-only = %q, want 9.9.9", got)
	}
	if got := srv.bundleDir; got != bundleDir {
		t.Fatalf("bundleDir after stage-only = %q, want %q", got, bundleDir)
	}
	if snap := srv.updateStatusSnapshot(); snap.CurrentVersion != "9.9.9" || snap.UpdateAvailable {
		t.Fatalf("update status snapshot after stage-only = %+v", snap)
	}
}

func TestUpdateApplyRestartBranchCallsRestartFunc(t *testing.T) {
	clearUpdateEnv(t)
	t.Setenv("PWNTERM_NO_UPDATE_CHECK", "1")
	srv, _, _ := newRuntimeWSTestServer(t)
	srv.cfg.WebUpdateEnabled = true
	srv.cfg.UpdateMode = "restart"

	stubUpdateApply(t, "9.9.9")
	_ = stubEnsureWebBundle(t)

	type restartCall struct {
		execPath string
		extraEnv []string
	}
	restartCh := make(chan restartCall, 1)
	oldRestart := daemonRestartFn
	daemonRestartFn = func(execPath string, _ []string, extraEnv []string) error {
		restartCh <- restartCall{execPath: execPath, extraEnv: extraEnv}
		return nil
	}
	t.Cleanup(func() { daemonRestartFn = oldRestart })

	resp, body := doUpdateJSON(t, http.MethodPost, srv.URL()+"/api/v1/update/apply", srv.AuthToken(), `{}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restart apply status = %d body=%s, want 200", resp.StatusCode, body)
	}
	var out struct {
		OK                 bool   `json:"ok"`
		Installed          bool   `json:"installed"`
		Version            string `json:"version"`
		Mode               string `json:"mode"`
		Restarting         bool   `json:"restarting"`
		PreviousInstanceID string `json:"previousInstanceId"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode restart response: %v", err)
	}
	if !out.OK || !out.Installed || out.Version != "9.9.9" || out.Mode != "restart" || !out.Restarting {
		t.Fatalf("restart response = %+v", out)
	}
	if out.PreviousInstanceID != srv.InstanceID() {
		t.Fatalf("previousInstanceId = %q, want %q", out.PreviousInstanceID, srv.InstanceID())
	}

	select {
	case call := <-restartCh:
		if call.execPath == "" {
			t.Fatal("restart execPath empty")
		}
		foundSecret := false
		for _, kv := range call.extraEnv {
			if strings.HasPrefix(kv, "PWNTERM_COOKIE_SECRET_HEX=") {
				foundSecret = true
			}
		}
		if !foundSecret {
			t.Fatalf("restart extraEnv = %v, want PWNTERM_COOKIE_SECRET_HEX", call.extraEnv)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("restart func was not invoked")
	}
}

func TestPollUpdateOncePopulatesMemoryCache(t *testing.T) {
	clearUpdateEnv(t)
	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v9.9.9",
			"html_url": "https://example.test/releases/v9.9.9",
		})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	srv.pollUpdateOnce(context.Background())

	srv.updateMu.Lock()
	result := srv.updateResult
	srv.updateMu.Unlock()
	if !result.Available || result.LatestVersion != "9.9.9" {
		t.Fatalf("poll result = %+v", result)
	}
	if atomic.LoadInt32(&calls) != 1 {
		t.Fatalf("poll release API calls = %d, want 1", calls)
	}
}

func TestUpdateBlockedByEgress(t *testing.T) {
	srv, _, _ := newRuntimeWSTestServer(t)

	t.Setenv("PWNTERM_EGRESS_PROXY", "socks5://127.0.0.1:1080")
	if !srv.updateBlockedByEgress() {
		t.Fatal("PWNTERM_EGRESS_PROXY should block update")
	}
	t.Setenv("PWNTERM_EGRESS_PROXY", "")
	if srv.updateBlockedByEgress() {
		t.Fatal("no proxy and nil gateway should not block update")
	}
}

// TestUpdateEndpointRespectsEgressGuard pins that GET /api/v1/update uses the
// same fail-closed egress guard as the poller and POST /api/v1/update/apply: a
// pinned environment or a locked/pinned gateway must not cause a direct GitHub
// dial, and must not surface a stale cached result as an available update.
func TestUpdateEndpointRespectsEgressGuard(t *testing.T) {
	clearUpdateEnv(t)
	var calls int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": "v9.9.9"})
	}))
	defer api.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", api.URL)

	srv, _, _ := newRuntimeWSTestServer(t)
	// Seed a fresh in-memory result: the guard must run before the cache path.
	srv.updateMu.Lock()
	srv.updateChecked = time.Now()
	srv.updateResult = update.Result{CurrentVersion: constants.Version, LatestVersion: "9.9.9", Available: true}
	srv.updateMu.Unlock()

	t.Setenv("PWNTERM_EGRESS_PROXY", "socks5://127.0.0.1:1080")
	status := getUpdateStatus(t, srv.URL(), srv.AuthToken())
	if status.UpdateAvailable || !strings.Contains(status.Error, "blocked") {
		t.Fatalf("pinned-env update status = %+v, want blocked error without an available update", status)
	}
	if status.CurrentVersion != constants.Version {
		t.Fatalf("blocked status CurrentVersion = %q, want %q", status.CurrentVersion, constants.Version)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("pinned-env GET /api/v1/update made %d release API calls, want 0", got)
	}

	// A pinned/locked egress gateway (not just the env marker) blocks too.
	t.Setenv("PWNTERM_EGRESS_PROXY", "")
	gw, err := egress.New(context.Background(), egress.Config{
		Resolver: func(context.Context) (string, platform.ScopePolicy, bool, error) {
			return "", platform.ScopePolicy{}, false, nil
		},
	})
	if err != nil {
		t.Fatalf("egress.New: %v", err)
	}
	defer gw.Close()
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	if _, err := gw.SetUpstream(context.Background(), egress.UpstreamConfig{URL: "http://" + deadAddr}, true); err != nil {
		// expected: probe failure arms the fail-closed lock
		_ = err
	}
	if !gw.UpstreamStatus().Locked {
		t.Fatal("test setup: gateway should be locked after a failed upstream probe")
	}

	// Build the server with the gateway already in its Config: Serve starts the
	// update poller concurrently, so mutating cfg.Egress afterwards would race.
	ctx, cancel := context.WithCancel(context.Background())
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: t.TempDir(), Platform: svc})
	locked, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		Version:    constants.Version,
		Platform:   svc,
		Scheduler:  sched,
		Egress:     gw,
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	go func() { _ = locked.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = locked.Shutdown(context.Background())
		_ = store.Close()
	})
	status = getUpdateStatus(t, locked.URL(), locked.AuthToken())
	if status.UpdateAvailable || !strings.Contains(status.Error, "blocked") {
		t.Fatalf("locked-gateway update status = %+v, want blocked error", status)
	}
	if got := atomic.LoadInt32(&calls); got != 0 {
		t.Fatalf("locked-gateway GET /api/v1/update made %d release API calls, want 0", got)
	}
}
