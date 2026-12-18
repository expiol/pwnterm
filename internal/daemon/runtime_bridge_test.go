package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

// newHubTokenAPITestServer starts a loopback Hub-mode server with optional
// server-side master token and PBKDF2 admin user so the runtime-token mint API
// can be exercised over real HTTP.
func newHubTokenAPITestServer(t *testing.T, masterToken, adminUser, adminPass string) (*Server, *platform.Store) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dir := t.TempDir()
	store, err := platform.Open(filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatalf("open hub store: %v", err)
	}
	svc := platform.NewService(store)
	if adminUser != "" {
		if _, err := store.UpsertHubUser(context.Background(), adminUser, adminPass, "admin"); err != nil {
			_ = store.Close()
			t.Fatalf("upsert hub admin: %v", err)
		}
	}
	sched := orchestrator.New(orchestrator.Config{Cwd: dir, Platform: svc})
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  masterToken,
		HubMode:    true,
		Platform:   svc,
		Scheduler:  sched,
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("start hub server: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Shutdown(context.Background())
		_ = store.Close()
	})

	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, herr := http.Get(srv.URL() + "/api/v1/health")
		if herr == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("test hub never became healthy: %v", herr)
		}
		time.Sleep(15 * time.Millisecond)
	}
	return srv, store
}

func doJSONRequest(t *testing.T, client *http.Client, method, url, body, bearer string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, buf.Bytes()
}

func TestRuntimeTokenMintAPIRequiresAdminAuth(t *testing.T) {
	masterToken := "ap_" + strings.Repeat("cd", 32)
	srv, store := newHubTokenAPITestServer(t, masterToken, "admin", "RedTeamPass!2026")
	client := &http.Client{Timeout: 5 * time.Second}
	mintURL := srv.URL() + "/api/v1/runtimes/tokens"

	// Missing and invalid admin credentials must be rejected before minting.
	for _, tc := range []struct {
		name   string
		bearer string
	}{
		{name: "missing auth"},
		{name: "wrong bearer", bearer: "ap_" + strings.Repeat("ef", 32)},
		{name: "garbage bearer", bearer: "not-a-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, body := doJSONRequest(t, client, http.MethodPost, mintURL, `{"name":"unauth"}`, tc.bearer)
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("POST mint with %s = HTTP %d (%s); want 401", tc.name, resp.StatusCode, body)
			}
		})
	}
	resp, _ := doJSONRequest(t, client, http.MethodGet, mintURL, "", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET tokens without auth = HTTP %d; want 401", resp.StatusCode)
	}

	// Server-side master auth mints a pre-bound, revocable pwn_rt_ token.
	resp, body := doJSONRequest(t, client, http.MethodPost, mintURL, `{"name":"deploy-cli"}`, masterToken)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST mint with master auth = HTTP %d (%s); want 201", resp.StatusCode, body)
	}
	var minted struct {
		Token          string                   `json:"token"`
		RuntimeID      string                   `json:"runtimeId"`
		ConnectCommand string                   `json:"connectCommand"`
		Meta           platform.HubRuntimeToken `json:"meta"`
	}
	if err := json.Unmarshal(body, &minted); err != nil {
		t.Fatalf("decode mint response: %v (%s)", err, body)
	}
	if !strings.HasPrefix(minted.Token, "pwn_rt_") {
		t.Fatalf("minted token is not a pwn_rt_ runtime token: %q", minted.Token)
	}
	if minted.RuntimeID == "" || minted.Meta.RuntimeID != minted.RuntimeID {
		t.Fatalf("minted token was not pre-bound to a runtime id: %+v", minted)
	}
	if !strings.Contains(minted.ConnectCommand, "--runtime-id "+minted.RuntimeID) {
		t.Fatalf("connect command missing bound runtime id: %s", minted.ConnectCommand)
	}
	if strings.Contains(string(body), masterToken) {
		t.Fatal("mint response leaked the master token back to the caller")
	}

	// The plaintext runtime token is returned once and never listed again.
	resp, listBody := doJSONRequest(t, client, http.MethodGet, mintURL, "", masterToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET tokens with master auth = HTTP %d; want 200", resp.StatusCode)
	}
	if strings.Contains(string(listBody), minted.Token) {
		t.Fatal("token list leaked the plaintext runtime token")
	}
	tokens, err := store.ListHubRuntimeTokens(context.Background())
	if err != nil {
		t.Fatalf("list stored tokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].RuntimeID != minted.RuntimeID || tokens[0].TokenPrefix == "" || tokens[0].Revoked {
		t.Fatalf("unexpected stored runtime token metadata: %+v", tokens)
	}

	// Password login is the admin auth path used by the deployed Hub UI and by
	// the deploy script when no bearer is configured; invalid passwords fail.
	loginURL := srv.URL() + "/api/v1/auth/login"
	resp, _ = doJSONRequest(t, client, http.MethodPost, loginURL, `{"username":"admin","password":"wrong-password"}`, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login with wrong password = HTTP %d; want 401", resp.StatusCode)
	}
	jar, _ := cookiejar.New(nil)
	webClient := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, loginBody := doJSONRequest(t, webClient, http.MethodPost, loginURL, `{"username":"admin","password":"RedTeamPass!2026"}`, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login with admin password = HTTP %d (%s); want 200", resp.StatusCode, loginBody)
	}
	resp, mintBody := doJSONRequest(t, webClient, http.MethodPost, mintURL, `{"name":"ui-minted"}`, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST mint with admin session cookie = HTTP %d (%s); want 201", resp.StatusCode, mintBody)
	}

	// Runtime IDs are validated before minting.
	resp, invalidBody := doJSONRequest(t, client, http.MethodPost, mintURL, `{"name":"bad-id","runtimeId":"rt_bad;id"}`, masterToken)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("POST mint with invalid runtime id = HTTP %d (%s); want 400", resp.StatusCode, invalidBody)
	}
}

func TestRuntimeTokenMintAPIRequiresPasswordLoginWithoutMasterToken(t *testing.T) {
	srv, _ := newHubTokenAPITestServer(t, "", "admin", "RedTeamPass!2026")
	client := &http.Client{Timeout: 5 * time.Second}
	mintURL := srv.URL() + "/api/v1/runtimes/tokens"

	resp, body := doJSONRequest(t, client, http.MethodPost, mintURL, `{"name":"no-auth"}`, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST mint without auth = HTTP %d (%s); want 401", resp.StatusCode, body)
	}
	resp, body = doJSONRequest(t, client, http.MethodPost, mintURL, `{"name":"bad-bearer"}`, "ap_"+strings.Repeat("12", 32))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST mint with arbitrary bearer = HTTP %d (%s); want 401", resp.StatusCode, body)
	}

	loginURL := srv.URL() + "/api/v1/auth/login"
	resp, _ = doJSONRequest(t, client, http.MethodPost, loginURL, `{"username":"admin","password":"wrong-password"}`, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("login with wrong password = HTTP %d; want 401", resp.StatusCode)
	}
	jar, _ := cookiejar.New(nil)
	webClient := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, loginBody := doJSONRequest(t, webClient, http.MethodPost, loginURL, `{"username":"admin","password":"RedTeamPass!2026"}`, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login with admin password = HTTP %d (%s); want 200", resp.StatusCode, loginBody)
	}
	resp, mintBody := doJSONRequest(t, webClient, http.MethodPost, mintURL, `{"name":"password-minted"}`, "")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST mint with admin session = HTTP %d (%s); want 201", resp.StatusCode, mintBody)
	}
	var minted struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(mintBody, &minted); err != nil || !strings.HasPrefix(minted.Token, "pwn_rt_") {
		t.Fatalf("password-authenticated mint did not return a pwn_rt_ token: %s (err=%v)", mintBody, err)
	}
}
