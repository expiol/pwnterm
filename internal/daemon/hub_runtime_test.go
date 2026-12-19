package daemon

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

type mockLiveCLI struct {
	mu       sync.Mutex
	buf      *LiveTranscriptBuffer
	prompts  []string
	approved string
}

func newMockLiveCLI() *mockLiveCLI {
	return &mockLiveCLI{
		buf: NewLiveTranscriptBuffer("rt_test_box", 50),
	}
}

func (m *mockLiveCLI) Snapshot() CLISnapshot {
	entries, pending, busy, queued := m.buf.State()
	return CLISnapshot{
		RuntimeID:     "rt_test_box",
		RuntimeName:   "kali-jumpbox",
		Hostname:      "kali.internal",
		OSArch:        "linux/amd64",
		Version:       "1.1.0",
		Cwd:           "/opt/pentest",
		Model:         "deepseek-chat",
		Busy:          busy,
		QueuedCount:   queued,
		PendingPrompt: pending,
		Transcript:    entries,
		UpdatedAt:     time.Now(),
	}
}

func (m *mockLiveCLI) SubmitPrompt(_ context.Context, taskRef, prompt string) (bool, error) {
	m.mu.Lock()
	m.prompts = append(m.prompts, taskRef+":"+prompt)
	m.mu.Unlock()
	m.buf.UpsertEntry(LiveTurnEntry{
		ID:       platform.NewID("usr"),
		Kind:     "user",
		Text:     prompt,
		TaskID:   taskRef,
		IssueKey: "PWN-1",
	})
	return false, nil
}

func (m *mockLiveCLI) Interrupt() bool { return true }

func (m *mockLiveCLI) ResolveApprovalPrompt(_, choice string) bool {
	m.mu.Lock()
	m.approved = choice
	m.mu.Unlock()
	m.buf.SetPendingApproval(nil)
	return true
}

func (m *mockLiveCLI) SubscribeLive(fn func(LiveCLIEvent)) func() {
	return m.buf.Subscribe(fn)
}

func TestHubPasswordAuthKanbanAssetsEvidenceAndReverseRuntimeSync(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// 1. Setup Cloud Hub store with PBKDF2-SHA256 admin user and a minted pwn_rt_... token.
	hubDir := t.TempDir()
	hubStore, err := platform.Open(filepath.Join(hubDir, "hub.db"))
	if err != nil {
		t.Fatalf("open hub store: %v", err)
	}
	defer hubStore.Close()
	hubSvc := platform.NewService(hubStore)
	hubSched := orchestrator.New(orchestrator.Config{Cwd: hubDir, Platform: hubSvc})

	if _, err := hubStore.UpsertHubUser(ctx, "admin", "RedTeamPass!2026", "admin"); err != nil {
		t.Fatalf("upsert hub user: %v", err)
	}
	_, rtToken, err := hubStore.CreateHubRuntimeToken(ctx, "kali-jumpbox", "rt_test_box")
	if err != nil {
		t.Fatalf("create runtime token: %v", err)
	}

	hubSrv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		HubMode:    true,
		TLSAuto:    true,
		TLSAutoDir: filepath.Join(hubDir, "tls"),
		Platform:   hubSvc,
		Scheduler:  hubSched,
	})
	if err != nil {
		t.Fatalf("start hub server: %v", err)
	}
	go func() { _ = hubSrv.Serve(ctx) }()
	defer func() { _ = hubSrv.Shutdown(context.Background()) }()

	// 2. Setup remote CLI local store with PWN-1 issue, discovered assets, confirmed finding + evidence, and milestone comment.
	cliDir := t.TempDir()
	cliStore, err := platform.Open(filepath.Join(cliDir, "cli.db"))
	if err != nil {
		t.Fatalf("open cli store: %v", err)
	}
	defer cliStore.Close()
	cliSvc := platform.NewService(cliStore)

	task1, err := cliStore.CreateTask(ctx, platform.CreateTaskInput{
		Name:        "Acme API BOLA Assessment",
		Goal:        "Verify multi-tenant authorization boundaries on api.acme.test",
		Scope:       []string{"api.acme.test", "!*/logout*"},
		BoardStatus: platform.BoardInProgress,
	})
	if err != nil {
		t.Fatalf("create task1: %v", err)
	}
	if task1.IssueKey != "PWN-1" {
		t.Fatalf("expected sequential issue key PWN-1, got %q", task1.IssueKey)
	}
	subTask, err := cliStore.CreateTask(ctx, platform.CreateTaskInput{
		Name:     "Tenant Key Endpoint Replay",
		Goal:     "Replay /v1/tenants/42/keys across user_b and unauth",
		ParentID: "PWN-1",
	})
	if err != nil || subTask.IssueKey != "PWN-2" || subTask.ParentID != task1.ID {
		t.Fatalf("expected child sub-issue PWN-2 linked to PWN-1, got %+v (err=%v)", subTask, err)
	}

	_, _ = cliStore.UpsertAsset(ctx, platform.Asset{
		TaskID:     task1.ID,
		Type:       platform.AssetEndpoint,
		Value:      "https://api.acme.test/v1/tenants/42/keys",
		URL:        "https://api.acme.test/v1/tenants/42/keys",
		StatusCode: 200,
		Tech:       []string{"Go", "JWT"},
		Source:     "httpx",
	})
	ev, _ := cliStore.AddEvidence(ctx, platform.Evidence{
		TaskID:  task1.ID,
		Kind:    platform.EvidenceHTTP,
		Title:   "Cross-tenant 200 OK JSON leak",
		Content: "HTTP/1.1 200 OK\n{\"api_keys\":[\"sk_live_redacted\"]}",
		SHA256:  "deadbeefcafebabe",
	})
	// The finding is a genuinely verified one: operator confirms the evidence,
	// so the notification milestone is finding_confirmed (not finding_candidate).
	if _, err := cliStore.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task1.ID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	fnd, _ := cliStore.CreateFinding(ctx, platform.Finding{
		TaskID:       task1.ID,
		Title:        "Cross-Tenant BOLA on /v1/tenants/{id}/keys",
		Severity:     platform.SeverityCritical,
		Confidence:   0.98,
		Status:       platform.FindingConfirmed,
		Target:       "api.acme.test",
		URL:          "https://api.acme.test/v1/tenants/42/keys",
		Impact:       "Any authenticated tenant can read other tenants' API keys.",
		Reproduction: "curl -H 'Authorization: Bearer <user_b>' https://api.acme.test/v1/tenants/42/keys",
		Request:      "GET /v1/tenants/42/keys HTTP/1.1\nHost: api.acme.test",
		Response:     "HTTP/1.1 200 OK\n{\"api_keys\":[\"...\"]}",
		EvidenceIDs:  []string{ev.ID},
	})
	cliSvc.NotifyFinding(ctx, fnd)

	// 3. Connect CLI RuntimeClient outbound to Hub over TLS 1.3 with SHA-256 certificate pinning!
	liveMock := newMockLiveCLI()
	liveMock.buf.SetPendingApproval(&PendingApprovalPrompt{
		ID:               "apv_live_1",
		ToolName:         "Bash",
		Detail:           "nuclei -u https://api.acme.test",
		Reason:           "Active scanner execution",
		AllowSessionTool: true,
		TaskID:           task1.ID,
		IssueKey:         "PWN-1",
	})

	rtClient, err := StartRuntimeClient(ctx, RuntimeClientConfig{
		HubURL:           hubSrv.URL(),
		RuntimeToken:     rtToken,
		RuntimeID:        "rt_test_box",
		RuntimeName:      "kali-jumpbox",
		Hostname:         "kali.internal",
		OSArch:           "linux/amd64",
		Version:          "1.1.0",
		PinnedCertSHA256: hubSrv.CertFingerprintSHA256(),
		Platform:         cliSvc,
		Controller:       liveMock,
	})
	if err != nil {
		t.Fatalf("start runtime client: %v", err)
	}
	defer rtClient.Close()

	// Wait for RuntimeClient handshake & bundle sync
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if ok, _ := rtClient.Status(); ok {
			if _, gerr := hubStore.GetTask(ctx, "PWN-1"); gerr == nil {
				break
			}
		}
		time.Sleep(30 * time.Millisecond)
	}

	// 4. Operator logs into Cloud Hub via username + password and inspects /api/v1/board & /api/v1/tasks/PWN-1!
	jar, _ := cookiejar.New(nil)
	webClient := &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		},
	}
	loginRaw, _ := json.Marshal(map[string]string{"username": "admin", "password": "RedTeamPass!2026"})
	lResp, err := webClient.Post(hubSrv.URL()+"/api/v1/auth/login", "application/json", bytes.NewReader(loginRaw))
	if err != nil || lResp.StatusCode != http.StatusOK {
		t.Fatalf("hub admin password login failed: status=%v err=%v", lResp, err)
	}
	_ = lResp.Body.Close()

	// The operator token API must pre-bind each minted pwn_rt_ token to a
	// runtime ID and include that ID in the generated connect command.
	tokenResp, err := webClient.Post(hubSrv.URL()+"/api/v1/runtimes/tokens", "application/json", strings.NewReader(`{"name":"new-cli"}`))
	if err != nil || tokenResp.StatusCode != http.StatusCreated {
		t.Fatalf("mint runtime token failed: status=%v err=%v", tokenResp, err)
	}
	var tokenResult struct {
		RuntimeID      string                   `json:"runtimeId"`
		ConnectCommand string                   `json:"connectCommand"`
		Meta           platform.HubRuntimeToken `json:"meta"`
	}
	if err := json.NewDecoder(tokenResp.Body).Decode(&tokenResult); err != nil {
		t.Fatalf("decode runtime token response: %v", err)
	}
	_ = tokenResp.Body.Close()
	if tokenResult.RuntimeID == "" || tokenResult.Meta.RuntimeID != tokenResult.RuntimeID {
		t.Fatalf("minted runtime token was not pre-bound: %+v", tokenResult)
	}
	if !strings.Contains(tokenResult.ConnectCommand, "--runtime-id "+tokenResult.RuntimeID) {
		t.Fatalf("connect command missing runtime id: %s", tokenResult.ConnectCommand)
	}

	detailResp, err := webClient.Get(hubSrv.URL() + "/api/v1/tasks/PWN-1")
	if err != nil || detailResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/tasks/PWN-1 failed: %v", err)
	}
	detailBytes, _ := io.ReadAll(detailResp.Body)
	_ = detailResp.Body.Close()
	if !strings.Contains(string(detailBytes), "Cross-Tenant BOLA") || !strings.Contains(string(detailBytes), "deadbeefcafebabe") || !strings.Contains(string(detailBytes), "finding_confirmed") {
		t.Fatalf("expected synced finding, SHA-256 evidence, and milestone comment on Cloud Hub PWN-1, got: %s", string(detailBytes))
	}

	// 5. Operator remotely approves pending CLI [y/N/a] prompt and sends an interactive CLI prompt over Reverse WebSocket!
	apvRaw, _ := json.Marshal(map[string]string{"runtimeId": "rt_test_box", "promptId": "apv_live_1", "choice": "a"})
	apvResp, err := webClient.Post(hubSrv.URL()+"/api/v1/cli/approve", "application/json", bytes.NewReader(apvRaw))
	if err != nil || apvResp.StatusCode != http.StatusOK {
		t.Fatalf("remote CLI approve failed: %v", err)
	}
	_ = apvResp.Body.Close()

	promptRaw, _ := json.Marshal(map[string]string{"runtimeId": "rt_test_box", "taskId": "PWN-1", "prompt": "Export HTML report for PWN-1"})
	pResp, err := webClient.Post(hubSrv.URL()+"/api/v1/cli/prompt", "application/json", bytes.NewReader(promptRaw))
	if err != nil || pResp.StatusCode != http.StatusOK {
		t.Fatalf("remote CLI prompt failed: %v", err)
	}
	_ = pResp.Body.Close()

	liveMock.mu.Lock()
	gotApproved := liveMock.approved
	gotPrompts := append([]string(nil), liveMock.prompts...)
	liveMock.mu.Unlock()
	if gotApproved != "a" || len(gotPrompts) != 1 || !strings.Contains(gotPrompts[0], "Export HTML report") {
		t.Fatalf("unexpected remote CLI control state: approved=%q prompts=%v", gotApproved, gotPrompts)
	}
}

func TestEnsureWebBundleLazyDownloadAndSHA256Verify(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	t.Setenv("PWNTERM_WEB_DIR", "")

	// Build a miniature tar.gz web bundle in memory.
	var archiveBuf bytes.Buffer
	gz := gzip.NewWriter(&archiveBuf)
	tw := tar.NewWriter(gz)
	indexHTML := []byte(`<!DOCTYPE html><html><head><title>PwnTerm — Remote Companion SPA</title></head><body>ok</body></html>`)
	_ = tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Size: int64(len(indexHTML))})
	_, _ = tw.Write(indexHTML)
	_ = tw.Close()
	_ = gz.Close()

	bundleBytes := archiveBuf.Bytes()
	sum := sha256.Sum256(bundleBytes)
	checksums := hex.EncodeToString(sum[:]) + "  " + webBundleAssetName + "\n"

	releaseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
			_, _ = w.Write([]byte(checksums))
		case strings.HasSuffix(r.URL.Path, "/"+webBundleAssetName):
			_, _ = w.Write(bundleBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer releaseSrv.Close()

	t.Setenv("PWNTERM_WEB_BUNDLE_BASE_URL", releaseSrv.URL)

	dir, err := EnsureWebBundle(context.Background(), "1.1.0", nil)
	if err != nil {
		t.Fatalf("EnsureWebBundle failed: %v", err)
	}
	if cachedDir, ok := HasCachedWebBundle("1.1.0"); !ok || cachedDir != dir {
		t.Fatalf("expected cached bundle at %s, got ok=%v dir=%s", dir, ok, cachedDir)
	}
	meta, ok := ReadWebBundleMetadata(dir)
	if !ok || meta.Version != "1.1.0" || meta.SHA256 != hex.EncodeToString(sum[:]) || meta.Asset != webBundleAssetName {
		t.Fatalf("bundle metadata = %+v ok=%v, want version 1.1.0 and matching sha", meta, ok)
	}
	_, activeMeta, active := ActiveWebBundle("1.1.0")
	if !active || activeMeta.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("ActiveWebBundle = %+v ok=%v", activeMeta, active)
	}
}

func TestEnsureWebBundleFailsClosedOnChecksumProblems(t *testing.T) {
	bundleBytes := buildMiniWebBundle(t)
	sum := sha256.Sum256(bundleBytes)

	cases := []struct {
		name      string
		checksums func(w http.ResponseWriter)
	}{
		{
			name: "checksums-404",
			checksums: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusNotFound)
			},
		},
		{
			name: "checksums-missing-asset",
			checksums: func(w http.ResponseWriter) {
				_, _ = w.Write([]byte(strings.Repeat("a", 64) + "  pwnterm-linux-amd64\n"))
			},
		},
		{
			name: "checksums-malformed-digest",
			checksums: func(w http.ResponseWriter) {
				_, _ = w.Write([]byte("not-a-sha  " + webBundleAssetName + "\n"))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PWNTERM_HOME", t.TempDir())
			t.Setenv("PWNTERM_WEB_DIR", "")
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
					tc.checksums(w)
				case strings.HasSuffix(r.URL.Path, "/"+webBundleAssetName):
					_, _ = w.Write(bundleBytes)
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()
			t.Setenv("PWNTERM_WEB_BUNDLE_BASE_URL", srv.URL)
			if _, err := EnsureWebBundle(context.Background(), "1.1.0", nil); err == nil {
				t.Fatal("EnsureWebBundle succeeded despite invalid checksums; want fail-closed error")
			}
			if _, ok := HasCachedWebBundle("1.1.0"); ok {
				t.Fatal("invalid bundle was installed")
			}
		})
	}

	t.Run("checksum-mismatch", func(t *testing.T) {
		t.Setenv("PWNTERM_HOME", t.TempDir())
		t.Setenv("PWNTERM_WEB_DIR", "")
		wrong := strings.Repeat("0", 64)
		_ = sum
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/checksums.txt"):
				_, _ = w.Write([]byte(wrong + "  " + webBundleAssetName + "\n"))
			case strings.HasSuffix(r.URL.Path, "/"+webBundleAssetName):
				_, _ = w.Write(bundleBytes)
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()
		t.Setenv("PWNTERM_WEB_BUNDLE_BASE_URL", srv.URL)
		if _, err := EnsureWebBundle(context.Background(), "1.1.0", nil); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
			t.Fatalf("EnsureWebBundle mismatch error = %v, want SHA-256 mismatch", err)
		}
		if _, ok := HasCachedWebBundle("1.1.0"); ok {
			t.Fatal("mismatched bundle was installed")
		}
	})
}

func buildMiniWebBundle(t *testing.T) []byte {
	t.Helper()
	var archiveBuf bytes.Buffer
	gz := gzip.NewWriter(&archiveBuf)
	tw := tar.NewWriter(gz)
	indexHTML := []byte(`<!DOCTYPE html><html><head><title>PwnTerm — Remote Companion SPA</title></head><body>ok</body></html>`)
	_ = tw.WriteHeader(&tar.Header{Name: "index.html", Mode: 0o644, Size: int64(len(indexHTML))})
	_, _ = tw.Write(indexHTML)
	_ = tw.Close()
	_ = gz.Close()
	return archiveBuf.Bytes()
}
