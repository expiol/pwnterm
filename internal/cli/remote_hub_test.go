package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
)

func testRuntimeToken() string {
	return "pwn_rt_" + strings.Repeat("a1", 24)
}

func testTLSFingerprint() string {
	return strings.Repeat("0123456789abcdef", 4)
}

func TestCloudDeployScriptMintsRuntimeTokenAndHardensState(t *testing.T) {
	script := buildCloudHubDeployScript("1.2.3", "admin", "Pwn_0123456789abc", "https://203.0.113.10:8787", "My Laptop!", 8787)
	for _, want := range []string{
		"releases/download/v1.2.3",
		"checksums.txt",
		"sha256sum",
		"--proto '=https'",
		"UMask=0077",
		"PWNTERM_HUB_HEALTH",
		"bundle-meta.json",
		"WEBSHA=",
		// Hardening: private state dir + DB/WAL/SHM permissions.
		"install -d -m 700 /var/lib/pwnterm /etc/pwnterm",
		"install -d -m 700 /var/lib/pwnterm/web",
		"chmod 700 /var/lib/pwnterm /etc/pwnterm",
		"chmod 600",
		"install -m 600 /dev/null /etc/pwnterm/hub.env",
		"platform.db",
		"platform.db-wal",
		"platform.db-shm",
		"usage.db",
		// Readiness wait and explicit failure handling.
		`while [ "$attempt" -lt 30 ]`,
		"https://127.0.0.1:8787/api/v1/health",
		"systemctl status pwnterm-hub.service",
		"journalctl -u pwnterm-hub.service",
		// Mint call and returned markers.
		"POST",
		"https://127.0.0.1:8787/api/v1/runtimes/tokens",
		`{"name":"mylaptop"}`,
		"PWNTERM_RUNTIME_ID=",
		"PWNTERM_RUNTIME_TOKEN=",
		`"token":"\(pwn_rt_[0-9a-f]*\)"`,
		"/etc/pwnterm/hub.env",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("deploy script missing %q", want)
		}
	}
	if !strings.Contains(script, "PWNTERM_DAEMON_TOKEN=") {
		t.Fatal("deploy script does not persist the server-side master token")
	}
	if strings.Contains(script, "releases/latest") {
		t.Fatal("deploy script still downloads the mutable latest release")
	}
	if strings.Contains(script, "PWNTERM_MASTER_TOKEN") || strings.Contains(script, "#t=") {
		t.Fatal("deploy script exposes a master token marker or token URL fragment")
	}
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, "echo") && strings.Contains(line, "MASTER_TOKEN") {
			t.Fatalf("deploy script echoes the master token: %s", line)
		}
		if strings.Contains(line, "One-Click URL") {
			t.Fatalf("deploy script still prints a one-click token URL: %s", line)
		}
	}
	healthIdx := strings.Index(script, "PWNTERM_HUB_HEALTH")
	mintIdx := strings.Index(script, "/api/v1/runtimes/tokens")
	idIdx := strings.Index(script, "PWNTERM_RUNTIME_ID=")
	if healthIdx < 0 || mintIdx <= healthIdx || idIdx <= mintIdx {
		t.Fatalf("mint step is not ordered after health wait and before token markers (health=%d mint=%d id=%d)", healthIdx, mintIdx, idIdx)
	}
	if !strings.Contains(script, "refusing to fall back to the master token") {
		t.Fatal("deploy script lacks an explicit no-fallback mint error")
	}
	if bash, err := exec.LookPath("bash"); err == nil {
		if out, err := exec.Command(bash, "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("deploy script failed bash syntax check: %v\n%s", err, out)
		}
	}
}

func TestParseCloudDeployOutputRequiresMintedRuntimeToken(t *testing.T) {
	fp := testTLSFingerprint()
	tok := testRuntimeToken()
	health := fmt.Sprintf(`{"ok":true,"mode":"hub","tls":true,"fingerprint":"%s"}`, fp)
	valid := fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=rt_bound123\nPWNTERM_RUNTIME_TOKEN=%s\n", health, tok)

	out, err := parseCloudDeployOutput(valid)
	if err != nil {
		t.Fatalf("parseCloudDeployOutput(valid) error: %v", err)
	}
	if out.Fingerprint != fp || out.RuntimeID != "rt_bound123" || out.RuntimeToken != tok {
		t.Fatalf("unexpected deploy outcome: %+v", out)
	}

	cases := []struct {
		name   string
		output string
		want   string
	}{
		{
			name:   "missing runtime token",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=rt_bound123\n", health),
			want:   "refusing to fall back",
		},
		{
			name:   "missing health report",
			output: fmt.Sprintf("PWNTERM_RUNTIME_ID=rt_bound123\nPWNTERM_RUNTIME_TOKEN=%s\n", tok),
			want:   "healthy hub",
		},
		{
			name:   "missing runtime id",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_TOKEN=%s\n", health, tok),
			want:   "refusing to fall back",
		},
		{
			name:   "master token must not be accepted",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=rt_bound123\nPWNTERM_RUNTIME_TOKEN=ap_%s\n", health, strings.Repeat("ab", 32)),
			want:   "invalid runtime token",
		},
		{
			name:   "malformed runtime token",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=rt_bound123\nPWNTERM_RUNTIME_TOKEN=pwn_rt_not-hex\n", health),
			want:   "invalid runtime token",
		},
		{
			name:   "invalid runtime id",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=rt_bad;id\nPWNTERM_RUNTIME_TOKEN=%s\n", health, tok),
			want:   "invalid runtime id",
		},
		{
			name:   "missing fingerprint",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH={\"ok\":true}\nPWNTERM_RUNTIME_ID=rt_bound123\nPWNTERM_RUNTIME_TOKEN=%s\n", tok),
			want:   "fingerprint",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCloudDeployOutput(tc.output)
			if err == nil {
				t.Fatalf("parseCloudDeployOutput unexpectedly succeeded: %+v", got)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("parseCloudDeployOutput error = %q; want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestConnectRemoteHubWithRuntimeTokenRejectsMasterToken(t *testing.T) {
	app := &App{}
	_, err := app.connectRemoteHubWithRuntimeToken(
		"https://hub.example.com:8787",
		"ap_"+strings.Repeat("ab", 32),
		testTLSFingerprint(),
		"rt_bound123",
	)
	if err == nil || !strings.Contains(err.Error(), "pwn_rt_") {
		t.Fatalf("auto-connect accepted a master token: %v", err)
	}
	_, err = app.connectRemoteHubWithRuntimeToken(
		"https://hub.example.com:8787",
		testRuntimeToken(),
		testTLSFingerprint(),
		"",
	)
	if err == nil || !strings.Contains(err.Error(), "runtime id") {
		t.Fatalf("auto-connect accepted a token without its bound runtime id: %v", err)
	}
	if app.hubClient != nil {
		t.Fatal("rejected auto-connect still created a hub client")
	}
}

func startTestCloudHub(t *testing.T) (*daemon.Server, *platform.Store, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	dir := t.TempDir()
	store, err := platform.Open(filepath.Join(dir, "hub.db"))
	if err != nil {
		t.Fatalf("open hub store: %v", err)
	}
	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: dir, Platform: svc})
	masterToken, err := daemon.GenerateRandomToken()
	if err != nil {
		t.Fatalf("generate master token: %v", err)
	}
	srv, err := daemon.New(daemon.Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  masterToken,
		HubMode:    true,
		TLSAuto:    true,
		TLSAutoDir: filepath.Join(dir, "tls"),
		Platform:   svc,
		Scheduler:  sched,
	})
	if err != nil {
		_ = store.Close()
		t.Fatalf("start test hub: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Shutdown(context.Background())
		_ = store.Close()
	})
	return srv, store, masterToken
}

func waitForHubHealth(t *testing.T, client *http.Client, baseURL string) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := client.Get(baseURL + "/api/v1/health")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
			lastErr = fmt.Errorf("health status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("test hub never became healthy: %v", lastErr)
}

func TestDeployCloudHubMintsRuntimeTokenAndAutoConnects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	hubSrv, hubStore, masterToken := startTestCloudHub(t)
	hubClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}, //nolint:gosec // loopback test server with self-signed cert.
	}}
	waitForHubHealth(t, hubClient, hubSrv.URL())

	_, portStr, err := net.SplitHostPort(hubSrv.Addr())
	if err != nil {
		t.Fatalf("split hub addr: %v", err)
	}
	hubPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("parse hub port: %v", err)
	}

	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)

	app := NewApp(&Config{AutoApprove: true, Cwd: t.TempDir()}, "v1.2.3")
	t.Cleanup(func() {
		app.disconnectRemoteHub()
		app.cancel()
	})

	origSSH := runCloudDeploySSH
	t.Cleanup(func() { runCloudDeploySSH = origSSH })
	var (
		capturedScript  string
		capturedArgs    []string
		mintedToken     string
		mintedRuntimeID string
	)
	runCloudDeploySSH = func(ctx context.Context, sshArgs []string, script string) (string, error) {
		capturedScript = script
		capturedArgs = append([]string(nil), sshArgs...)
		// Simulate the remote mint step by calling the real hub admin API with
		// the server-side master token (the local CLI never has this token).
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, hubSrv.URL()+"/api/v1/runtimes/tokens", strings.NewReader(`{"name":"hub-token-test"}`))
		if err != nil {
			return "", err
		}
		req.Header.Set("Authorization", "Bearer "+masterToken)
		req.Header.Set("Content-Type", "application/json")
		resp, err := hubClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			body, _ := io.ReadAll(resp.Body)
			return "", fmt.Errorf("mint HTTP %d: %s", resp.StatusCode, body)
		}
		var minted struct {
			Token     string `json:"token"`
			RuntimeID string `json:"runtimeId"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&minted); err != nil {
			return "", err
		}
		mintedToken = minted.Token
		mintedRuntimeID = minted.RuntimeID
		health := fmt.Sprintf(`{"ok":true,"mode":"hub","tls":true,"fingerprint":"%s"}`, hubSrv.CertFingerprintSHA256())
		return fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=%s\nPWNTERM_RUNTIME_TOKEN=%s\n", health, minted.RuntimeID, minted.Token), nil
	}

	out, err := app.deployCloudHub(ctx, CloudDeploySpec{
		SSHTarget:  "root@127.0.0.1",
		Domain:     "127.0.0.1",
		ListenPort: hubPort,
		AdminUser:  "admin",
	})
	if err != nil {
		t.Fatalf("deployCloudHub: %v", err)
	}

	if !strings.HasPrefix(mintedToken, "pwn_rt_") {
		t.Fatalf("hub did not mint a pwn_rt_ runtime token: %q", mintedToken)
	}
	if mintedRuntimeID == "" {
		t.Fatal("hub minted runtime token without a runtime id")
	}
	if !strings.Contains(capturedScript, "/api/v1/runtimes/tokens") || !strings.Contains(capturedScript, "PWNTERM_RUNTIME_TOKEN=") {
		t.Fatal("deploy script does not mint and report a runtime token")
	}
	if strings.Contains(capturedScript, masterToken) {
		t.Fatal("master token leaked into the deploy script sent to the remote host")
	}
	for _, arg := range capturedArgs {
		if strings.Contains(arg, masterToken) || strings.Contains(arg, mintedToken) {
			t.Fatalf("sensitive token leaked into SSH argv: %q", arg)
		}
	}

	// Output and recorded links must never carry the master token, the runtime
	// token, or a token-bearing one-click URL.
	for _, forbidden := range []string{masterToken, mintedToken, "#t="} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("deploy output leaked %q: %s", forbidden, out)
		}
	}
	for _, want := range []string{"Admin Login", "Workspace URL", "Runtime Token", "Master Token", mintedRuntimeID, "https://127.0.0.1:" + portStr + "/"} {
		if !strings.Contains(out, want) {
			t.Fatalf("deploy output missing %q:\n%s", want, out)
		}
	}
	links := app.recentLinksSnapshot()
	foundWorkspace := false
	for _, l := range links {
		if strings.Contains(l.URL, masterToken) || strings.Contains(l.URL, mintedToken) || strings.Contains(l.URL, "#t=") {
			t.Fatalf("unsafe link recorded: %+v", l)
		}
		if l.URL == "https://127.0.0.1:"+portStr+"/" {
			foundWorkspace = true
		}
	}
	if !foundWorkspace {
		t.Fatalf("clean workspace URL was not recorded: %+v", links)
	}

	// The bridge must be connected using the minted runtime token: the Hub only
	// stamps last_used_at after verifying a pwn_rt_ bearer on /runtime/ws.
	deadline := time.Now().Add(5 * time.Second)
	var tokenUsed, runtimeSeen bool
	for time.Now().Before(deadline) {
		tokens, _ := hubStore.ListHubRuntimeTokens(ctx)
		if len(tokens) == 1 && tokens[0].Name == "hub-token-test" && tokens[0].RuntimeID == mintedRuntimeID && tokens[0].LastUsedAt != nil {
			tokenUsed = true
		}
		if rt, rerr := hubStore.GetRuntime(ctx, mintedRuntimeID); rerr == nil && rt.ID == mintedRuntimeID {
			runtimeSeen = true
		}
		if tokenUsed && runtimeSeen {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !tokenUsed {
		t.Fatal("hub never observed the minted pwn_rt_ token authenticating the runtime bridge")
	}
	if !runtimeSeen {
		t.Fatalf("runtime %s was not registered on the hub", mintedRuntimeID)
	}
	app.webMu.Lock()
	hc := app.hubClient
	app.webMu.Unlock()
	if hc == nil {
		t.Fatal("deploy did not keep an active hub bridge client")
	}
	deadline = time.Now().Add(3 * time.Second)
	for {
		ok, lastErr := hc.Status()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("runtime bridge did not connect: %s", lastErr)
		}
		time.Sleep(25 * time.Millisecond)
	}

	// No master or runtime token may be persisted under the CLI home/profile.
	err = filepath.WalkDir(home, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(data), masterToken) || strings.Contains(string(data), mintedToken) {
			t.Fatalf("token persisted into CLI home file %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan CLI home: %v", err)
	}
}

func TestDeployCloudHubRefusesSilentFallbackWithoutMintedToken(t *testing.T) {
	fp := testTLSFingerprint()
	health := fmt.Sprintf(`{"ok":true,"mode":"hub","tls":true,"fingerprint":"%s"}`, fp)
	cases := []struct {
		name   string
		output string
		want   string
	}{
		{
			name:   "no token markers",
			output: "PWNTERM_HUB_HEALTH=" + health + "\n",
			want:   "refusing to fall back",
		},
		{
			name:   "master token emitted instead of runtime token",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_ID=rt_bound123\nPWNTERM_RUNTIME_TOKEN=ap_%s\n", health, strings.Repeat("ab", 32)),
			want:   "invalid runtime token",
		},
		{
			name:   "missing runtime id",
			output: fmt.Sprintf("PWNTERM_HUB_HEALTH=%s\nPWNTERM_RUNTIME_TOKEN=%s\n", health, testRuntimeToken()),
			want:   "refusing to fall back",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			app := NewApp(&Config{AutoApprove: true, Cwd: t.TempDir()}, "v1.2.3")
			t.Cleanup(func() {
				app.disconnectRemoteHub()
				app.cancel()
			})
			origSSH := runCloudDeploySSH
			t.Cleanup(func() { runCloudDeploySSH = origSSH })
			runCloudDeploySSH = func(context.Context, []string, string) (string, error) {
				return tc.output, nil
			}
			_, err := app.deployCloudHub(context.Background(), CloudDeploySpec{
				SSHTarget:  "root@203.0.113.10",
				Domain:     "203.0.113.10",
				ListenPort: 8787,
			})
			if err == nil {
				t.Fatal("deployCloudHub silently succeeded without a minted runtime token")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("deployCloudHub error = %q; want substring %q", err.Error(), tc.want)
			}
			app.webMu.Lock()
			hc := app.hubClient
			app.webMu.Unlock()
			if hc != nil {
				t.Fatal("deployCloudHub auto-connected without a minted runtime token")
			}
			if links := app.recentLinksSnapshot(); len(links) != 0 {
				t.Fatalf("failed deploy recorded links: %+v", links)
			}
		})
	}
}

func TestMirrorEngineEventToLiveStreamsRealSDKStreamEvents(t *testing.T) {
	app := &App{
		task: &platform.Task{ID: "task_1", IssueKey: "PWN-2"},
	}
	buf := app.ensureLiveBuffer()
	var events []daemon.LiveCLIEvent
	unsub := buf.Subscribe(func(ev daemon.LiveCLIEvent) {
		events = append(events, ev)
	})
	defer unsub()

	streamID := "ast_1"
	thinkID := "thk_1"
	streamed := false

	// QueryEngine emits Type="stream_event" (not "stream").
	app.mirrorEngineEventToLive(query.SDKMessage{
		Type:    "stream_event",
		Message: map[string]string{"subtype": "thinking_delta", "text": "analyzing headers "},
	}, &streamID, &thinkID, &streamed)
	app.mirrorEngineEventToLive(query.SDKMessage{
		Type:    "stream_event",
		Message: map[string]string{"subtype": "text_delta", "text": "## Findings\n- **TLS**: `ok`"},
	}, &streamID, &thinkID, &streamed)
	app.mirrorEngineEventToLive(query.SDKMessage{
		Type:    "stream_event",
		Message: map[string]string{"subtype": "tool_running", "id": "tu_1", "name": "http_request", "input": `{"url":"https://pat.bot"}`},
	}, &streamID, &thinkID, &streamed)
	app.mirrorEngineEventToLive(query.SDKMessage{
		Type: "tool_result",
		Message: map[string]any{
			"tool_use_id": "tu_1",
			"tool_name":   "http_request",
			"tool_input":  `{"url":"https://pat.bot"}`,
			"content":     "HTTP/2 200 OK",
			"duration_ms": 142,
		},
	}, &streamID, &thinkID, &streamed)
	app.mirrorEngineEventToLive(query.ResultMessage{Subtype: "success"}, &streamID, &thinkID, &streamed)

	entries, _, _, _ := buf.State()
	if len(entries) != 3 {
		t.Fatalf("entries = %+v, want 3 (thinking, assistant, tool)", entries)
	}
	if entries[0].Kind != "thinking" || entries[0].Text != "analyzing headers " || entries[0].Streaming {
		t.Fatalf("thinking entry = %+v", entries[0])
	}
	if entries[1].Kind != "assistant" || !strings.Contains(entries[1].Text, "## Findings") || entries[1].IssueKey != "PWN-2" || entries[1].Streaming {
		t.Fatalf("assistant entry = %+v", entries[1])
	}
	if entries[2].Kind != "tool" || entries[2].DurationMs != 142 || entries[2].Streaming || entries[2].ToolOutput != "HTTP/2 200 OK" {
		t.Fatalf("tool entry = %+v", entries[2])
	}
	hasDelta := false
	for _, ev := range events {
		if ev.Kind == "cli_delta" && ev.IssueKey == "PWN-2" {
			hasDelta = true
			break
		}
	}
	if !hasDelta {
		t.Fatalf("expected cli_delta carrying IssueKey=PWN-2, got %+v", events)
	}
}
