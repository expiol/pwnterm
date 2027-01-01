package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	browserpkg "github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

// cliMockProxy is a minimal HTTP CONNECT upstream used to prove which egress
// route (global A vs named profile B) a tool call actually used.
type cliMockProxy struct {
	ln       net.Listener
	connects atomic.Int64
	mu       sync.Mutex
	targets  []string
}

func startCLIMockProxy(t *testing.T, targetAddr string) *cliMockProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	m := &cliMockProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				m.connects.Add(1)
				m.mu.Lock()
				m.targets = append(m.targets, req.Host)
				m.mu.Unlock()
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *cliMockProxy) addr() string { return m.ln.Addr().String() }
func (m *cliMockProxy) count() int64 { return m.connects.Load() }

type cliProxyTarget struct {
	srv  *httptest.Server
	host string
	hits *atomic.Int64
	// deniedHits counts requests to the path the browser task-scope test uses
	// as its forbidden navigation. Index-page favicon requests may arrive after
	// the snapshot and must not be mistaken for a scope bypass.
	deniedHits *atomic.Int64
}

func startCLIProxyTarget(t *testing.T) *cliProxyTarget {
	t.Helper()
	var hits, deniedHits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/browser-denied" {
			deniedHits.Add(1)
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "TARGET_OK")
	}))
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	return &cliProxyTarget{srv: srv, host: u.Host, hits: &hits, deniedHits: &deniedHits}
}

// newProxyCLIApp initializes a real App with the given operator-defined proxy
// profiles in its 0600 config.json. The caller installs the global /proxy
// upstream A explicitly (or leaves the default route direct).
func newProxyCLIApp(t *testing.T, profiles map[string]settings.ProxyProfile) *App {
	t.Helper()
	home := t.TempDir()
	cwd := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	t.Setenv("PWNTERM_BROWSER_RECORDING", "0")
	if profiles != nil {
		cfg := settings.Default()
		cfg.ProxyProfiles = profiles
		if err := settings.Save(cfg); err != nil {
			t.Fatalf("save config: %v", err)
		}
	}
	app := NewApp(&Config{
		Cwd:             cwd,
		RetryMax:        -1,
		RetryBaseMs:     -1,
		RetryMaxDelayMs: -1,
		ProviderRetries: -1,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

// bindProxyTestTask creates+binds a task scoped to 127.0.0.1 with optional
// proxy default/allowed bindings (direct operator path; no prompt).
func bindProxyTestTask(t *testing.T, app *App, defaultProfile string, allowed []string) platform.Task {
	t.Helper()
	req := tools.EngagementConfigRequest{
		Goal:         "proxy profile test engagement",
		IncludeScope: []string{"127.0.0.1"},
	}
	if defaultProfile != "" || allowed != nil {
		if defaultProfile != "" {
			d := defaultProfile
			req.DefaultProxyProfile = &d
		}
		if allowed != nil {
			a := append([]string(nil), allowed...)
			req.AllowedProxyProfiles = &a
		}
	}
	out, err := app.ConfigureEngagement(context.Background(), req, nil)
	if err != nil {
		t.Fatalf("ConfigureEngagement: %v", err)
	}
	_ = out
	app.taskMu.RLock()
	task := app.task
	app.taskMu.RUnlock()
	if task == nil {
		t.Fatal("task was not bound")
	}
	return *task
}

func setCLIGlobalProxyA(t *testing.T, app *App, proxyA *cliMockProxy) {
	t.Helper()
	if _, err := app.egressGateway.SetUpstream(context.Background(), egress.UpstreamConfig{URL: "http://" + proxyA.addr()}, false); err != nil {
		t.Fatalf("SetUpstream A: %v", err)
	}
}

func appTool(t *testing.T, app *App, name string) types.Tool {
	t.Helper()
	tool, ok := app.toolRegistry.Get(name)
	if !ok || tool == nil {
		t.Fatalf("tool %q not registered", name)
	}
	return tool
}

func callToolJSON(t *testing.T, tool types.Tool, ctx context.Context, args any) (*types.ToolResult, error) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal args: %v", err)
	}
	return tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_proxy"}, nil, nil, func(any) {})
}

func decisionDenied(t *testing.T, app *App, toolName string, args any) string {
	t.Helper()
	raw, _ := json.Marshal(args)
	dec, err := app.canUseTool(context.Background(), toolName, raw)
	if err != nil {
		return err.Error()
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		return dec.Message
	}
	return ""
}

func mustAllow(t *testing.T, app *App, toolName string, args any) {
	t.Helper()
	raw, _ := json.Marshal(args)
	dec, err := app.canUseTool(context.Background(), toolName, raw)
	if err != nil {
		t.Fatalf("canUseTool(%s): %v", toolName, err)
	}
	if dec != nil && dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("canUseTool(%s) denied: %s", toolName, dec.Message)
	}
}

func lastActivityFor(t *testing.T, app *App, taskID, profile, toolName string) (platform.Activity, bool) {
	t.Helper()
	acts, err := app.platform.Store().ListActivity(context.Background(), taskID, 0, 500)
	if err != nil {
		t.Fatalf("ListActivity: %v", err)
	}
	for _, a := range acts {
		if a.Payload == nil {
			continue
		}
		if p, _ := a.Payload["proxyProfile"].(string); p != profile {
			continue
		}
		if tool, _ := a.Payload["tool"].(string); toolName != "" && tool != toolName {
			continue
		}
		return a, true
	}
	return platform.Activity{}, false
}

func TestProxyProfileHTTPToolsRouteAttributionAllowlistAndLock(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	proxyC := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
		"profile-c": {URL: "http://" + proxyC.addr()},
		"profile-d": {URL: "http://" + proxyA.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	task := bindProxyTestTask(t, app, "profile-b", []string{"profile-b", "profile-c"})
	httpTool := appTool(t, app, "http_request")
	targetURL := target.srv.URL + "/probe"

	// Task default profile B is used when no override is supplied. The
	// permission gate validates the route and writes the audit activity.
	mustAllow(t, app, "http_request", map[string]any{"url": targetURL})
	res, err := callToolJSON(t, httpTool, context.Background(), map[string]any{"url": targetURL})
	if err != nil {
		t.Fatalf("default-route http_request: %v", err)
	}
	if !strings.Contains(fmt.Sprint(res.Output), "TARGET_OK") {
		t.Fatalf("default-route http_request output: %v", res.Output)
	}
	if proxyB.count() != 1 || proxyA.count() != 0 || proxyC.count() != 0 {
		t.Fatalf("task default routing counts A=%d B=%d C=%d, want 0/1/0", proxyA.count(), proxyB.count(), proxyC.count())
	}
	// Traffic attribution carries the profile id.
	tr, terr := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID})
	if terr != nil || len(tr) == 0 {
		t.Fatalf("ListTraffic: %v (%d rows)", terr, len(tr))
	}
	if tr[0].ProxyProfile != "profile-b" {
		t.Fatalf("traffic proxyProfile = %q, want profile-b", tr[0].ProxyProfile)
	}
	if _, ok := lastActivityFor(t, app, task.ID, "profile-b", "http_request"); !ok {
		t.Fatal("missing audited task-default proxy route activity")
	}

	// Explicit single-execution override C -> only C; next call returns to default B.
	res, err = callToolJSON(t, httpTool, context.Background(), map[string]any{"url": targetURL, "proxy_profile": "profile-c"})
	if err != nil {
		t.Fatalf("override http_request: %v", err)
	}
	if !strings.Contains(fmt.Sprint(res.Output), "TARGET_OK") {
		t.Fatalf("override http_request output: %v", res.Output)
	}
	if proxyC.count() != 1 || proxyB.count() != 1 || proxyA.count() != 0 {
		t.Fatalf("override routing counts A=%d B=%d C=%d, want 0/1/1", proxyA.count(), proxyB.count(), proxyC.count())
	}
	if _, err := callToolJSON(t, httpTool, context.Background(), map[string]any{"url": targetURL}); err != nil {
		t.Fatalf("post-override default http_request: %v", err)
	}
	if proxyB.count() != 2 || proxyC.count() != 1 || proxyA.count() != 0 {
		t.Fatalf("post-override counts A=%d B=%d C=%d, want 0/2/1", proxyA.count(), proxyB.count(), proxyC.count())
	}

	// Unlisted profile (configured but not in task allowlist) is denied before
	// any network activity, even with AutoApprove + bypassPermissions active.
	app.config.AutoApprove = true
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	msg := decisionDenied(t, app, "http_request", map[string]any{"url": targetURL, "proxy_profile": "profile-d"})
	if !strings.Contains(msg, "not authorized for task") {
		t.Fatalf("configured-but-unlisted profile denial = %q", msg)
	}
	if proxyA.count() != 0 {
		t.Fatalf("denied override reached upstream A: %d", proxyA.count())
	}

	// Unknown profile error lists available profile ids only (no URLs/secrets).
	msg = decisionDenied(t, app, "http_request", map[string]any{"url": targetURL, "proxy_profile": "nope"})
	if !strings.Contains(msg, "unknown proxy profile") || !strings.Contains(msg, "profile-b") || strings.Contains(msg, "127.0.0.1:") {
		t.Fatalf("unknown profile denial = %q", msg)
	}

	// Unsupported tools reject proxy_profile explicitly (never ignore it).
	msg = decisionDenied(t, app, "Read", map[string]any{"target_file": "some-normal-file.txt", "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "not supported by tool") {
		t.Fatalf("unsupported-tool proxy_profile denial = %q", msg)
	}
	msg = decisionDenied(t, app, "browser", map[string]any{"action": "navigate", "url": targetURL, "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "action=open") {
		t.Fatalf("browser non-open proxy_profile denial = %q", msg)
	}
	msg = decisionDenied(t, app, "Bash", map[string]any{"command": "true", "proxy_profile": "profile-b", "via": "relay-1"})
	if !strings.Contains(msg, "cannot be combined with node/via") {
		t.Fatalf("node/via conflict denial = %q", msg)
	}

	// Global /proxy kill-switch locked -> ALL profile routes (explicit and task
	// default) fail closed; unlock restores.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	if _, err := app.egressGateway.SetUpstream(context.Background(), egress.UpstreamConfig{URL: "http://" + deadAddr}, true); err != nil {
		// expected: startup-style lock
		_ = err
	}
	if !app.egressGateway.UpstreamStatus().Locked {
		t.Fatal("global gateway should be locked")
	}
	msg = decisionDenied(t, app, "http_request", map[string]any{"url": targetURL, "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "global /proxy kill-switch is LOCKED") {
		t.Fatalf("locked explicit override denial = %q", msg)
	}
	msg = decisionDenied(t, app, "http_request", map[string]any{"url": targetURL})
	if !strings.Contains(msg, "global /proxy kill-switch is LOCKED") {
		t.Fatalf("locked task-default denial = %q", msg)
	}
	// Restore global A and re-init clean router state; override works again.
	setCLIGlobalProxyA(t, app, proxyA)
	if app.egressGateway.UpstreamStatus().Locked {
		t.Fatal("global gateway should be unlocked after restore")
	}
	msg = decisionDenied(t, app, "http_request", map[string]any{"url": targetURL, "proxy_profile": "profile-b"})
	if msg != "" {
		t.Fatalf("allowed override after unlock was denied: %q", msg)
	}
}

func TestProxyProfileNoTaskDeniesOverride(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{"profile-b": {URL: "http://" + proxyB.addr()}})
	msg := decisionDenied(t, app, "http_request", map[string]any{"url": target.srv.URL + "/probe", "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "requires a bound task") {
		t.Fatalf("no-task override denial = %q", msg)
	}
	if proxyB.count() != 0 || target.hits.Load() != 0 {
		t.Fatalf("no-task override reached network: B=%d target=%d", proxyB.count(), target.hits.Load())
	}
}

func TestProxyProfileBashEnvSecretStrippingAndActualRoute(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	t.Setenv("PROXY_PROFILE_SECRET_PW", "super-secret-proxy-pw")
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-b": {URL: "http://user:${PROXY_PROFILE_SECRET_PW}@" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	task := bindProxyTestTask(t, app, "", []string{"profile-b"})
	bash := appTool(t, app, "Bash")
	// Pre-allow default-mode prompts for this test; the proxy allowlist gate
	// still runs before any --yes bypass.
	app.config.AutoApprove = true

	// The secret env var is stripped from the child baseline (config is
	// resolved in memory; the child only receives its route's proxy token).
	out := tools.CommandEnvironment([]string{"PROXY_PROFILE_SECRET_PW=super-secret-proxy-pw", "KEEP_ME=1"})
	joined := strings.Join(out, "\n")
	if strings.Contains(joined, "PROXY_PROFILE_SECRET_PW") || strings.Contains(joined, "super-secret-proxy-pw") {
		t.Fatalf("proxy secret env leaked into CommandEnvironment: %s", joined)
	}
	if !strings.Contains(joined, "KEEP_ME=1") {
		t.Fatal("CommandEnvironment lost unrelated env var")
	}

	mustAllow(t, app, "Bash", map[string]any{"command": "env; printf '\\n--marker--\\n'", "proxy_profile": "profile-b"})
	envRes, err := callToolJSON(t, bash, context.Background(), map[string]any{"command": "env; printf '\\n--marker--\\n'", "proxy_profile": "profile-b"})
	if err != nil {
		t.Fatalf("Bash env: %v", err)
	}
	envOut := fmt.Sprint(envRes.Output)
	if strings.Contains(envOut, "super-secret-proxy-pw") || strings.Contains(envOut, "PROXY_PROFILE_SECRET_PW=") {
		t.Fatalf("Bash child env leaked proxy secret: %s", envOut)
	}
	if !strings.Contains(envOut, "HTTP_PROXY=http://tsk_") || !strings.Contains(envOut, "@127.0.0.1:") {
		t.Fatalf("Bash child env missing task-bound authenticated profile gateway URL: %s", envOut)
	}
	if proxyA.count() != 0 || proxyB.count() != 0 {
		t.Fatalf("env command unexpectedly dialed upstreams A=%d B=%d", proxyA.count(), proxyB.count())
	}

	// A real request made by the Bash child goes through profile B (the
	// authenticated local gateway), not the global A and not direct.
	curlRes, err := callToolJSON(t, bash, context.Background(), map[string]any{
		"command":       fmt.Sprintf("curl -sS -m 8 -o /dev/null -w '%%{http_code}' %s", target.srv.URL+"/probe"),
		"proxy_profile": "profile-b",
	})
	if err != nil {
		t.Fatalf("Bash curl: %v", err)
	}
	curlOut := fmt.Sprint(curlRes.Output)
	if curlRes.Error != nil {
		t.Fatalf("Bash curl tool error: %v output=%q", curlRes.Error, curlOut)
	}
	if !strings.Contains(curlOut, "200") {
		t.Fatalf("Bash curl through profile B did not return 200: %q", curlOut)
	}
	if proxyB.count() == 0 || proxyA.count() != 0 || target.hits.Load() == 0 {
		t.Fatalf("Bash profile routing counts A=%d B=%d target=%d, want A=0 B>0 target>0", proxyA.count(), proxyB.count(), target.hits.Load())
	}
	if _, ok := lastActivityFor(t, app, task.ID, "profile-b", "Bash"); !ok {
		t.Fatal("missing audited Bash proxy route activity")
	}
	// The gateway's plain-HTTP capture from the Bash child is attributed to B.
	bashTraffic, terr := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID})
	if terr != nil {
		t.Fatalf("ListTraffic after Bash: %v", terr)
	}
	foundGatewayTraffic := false
	for _, row := range bashTraffic {
		if row.Source == "egress_proxy" && row.ProxyProfile == "profile-b" {
			foundGatewayTraffic = true
		}
	}
	if !foundGatewayTraffic {
		t.Fatalf("Bash gateway traffic not attributed to profile-b: %+v", bashTraffic)
	}
	// /proxy profiles must never print the resolved secret or raw URL userinfo.
	text := app.proxyProfilesText()
	if strings.Contains(text, "super-secret-proxy-pw") || strings.Contains(text, "user:") {
		t.Fatalf("/proxy profiles leaked proxy credentials: %s", text)
	}
}

func TestProxyProfileWebFetchAndReplayMatrixUseProfile(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{"profile-b": {URL: "http://" + proxyB.addr()}})
	setCLIGlobalProxyA(t, app, proxyA)
	task := bindProxyTestTask(t, app, "", []string{"profile-b"})
	targetURL := target.srv.URL + "/probe"

	// WebFetch: accept both `url` and legacy `urls`, and route the override
	// through profile B (never the host env proxy / global A).
	for _, args := range []map[string]any{
		{"url": targetURL, "proxy_profile": "profile-b"},
		{"urls": []string{targetURL}, "proxy_profile": "profile-b"},
	} {
		wf := appTool(t, app, "WebFetch")
		res, err := callToolJSON(t, wf, context.Background(), args)
		if err != nil {
			t.Fatalf("WebFetch %v: %v", args, err)
		}
		if out := fmt.Sprint(res.Output); !strings.Contains(out, "TARGET_OK") {
			t.Fatalf("WebFetch output via profile B: %q", out)
		}
	}
	if proxyB.count() != 2 || proxyA.count() != 0 {
		t.Fatalf("WebFetch routing counts A=%d B=%d, want 0/2", proxyA.count(), proxyB.count())
	}

	// traffic_replay_matrix: the whole matrix uses profile B and attributes
	// every traffic row to it.
	replay := appTool(t, app, "traffic_replay_matrix")
	res, err := callToolJSON(t, replay, context.Background(), map[string]any{
		"method": "GET", "url": targetURL, "roles": []string{"unauth"}, "proxy_profile": "profile-b",
	})
	if err != nil {
		t.Fatalf("traffic_replay_matrix: %v", err)
	}
	if res.Error != nil {
		t.Fatalf("traffic_replay_matrix error: %v", res.Error)
	}
	if proxyB.count() != 3 || proxyA.count() != 0 {
		t.Fatalf("replay routing counts A=%d B=%d, want 0/3", proxyA.count(), proxyB.count())
	}
	rows, terr := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID})
	if terr != nil {
		t.Fatalf("ListTraffic: %v", terr)
	}
	foundReplay := false
	for _, row := range rows {
		if strings.HasPrefix(row.Source, "replay:") {
			foundReplay = true
			if row.ProxyProfile != "profile-b" {
				t.Fatalf("replay traffic profile = %q, want profile-b", row.ProxyProfile)
			}
		}
	}
	if !foundReplay {
		t.Fatal("no replay traffic rows recorded")
	}
}

func TestProxyProfileAgentInheritanceChildOverrideAndConflicts(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	proxyC := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
		"profile-c": {URL: "http://" + proxyC.addr()},
		"profile-d": {URL: "http://" + proxyA.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	task := bindProxyTestTask(t, app, "", []string{"profile-b", "profile-c"})
	targetURL := target.srv.URL + "/probe"
	httpTool := appTool(t, app, "http_request")

	// Simulate the run context set by runSubAgent for Agent(proxy_profile=B):
	// child calls without an override inherit B.
	inheritCtx := tools.WithProxyRunScope(context.Background(), tools.ProxyRunScope{TaskID: task.ID, InheritedProfile: "profile-b"})
	res, err := callToolJSON(t, httpTool, inheritCtx, map[string]any{"url": targetURL})
	if err != nil || res.Error != nil {
		t.Fatalf("inherited http_request: err=%v result=%v", err, res)
	}
	if proxyB.count() != 1 || proxyA.count() != 0 {
		t.Fatalf("inherited route counts A=%d B=%d, want 0/1", proxyA.count(), proxyB.count())
	}
	// A child may override with another task-allowed profile (execution >
	// inherited), but cannot select an unlisted/unknown profile.
	res, err = callToolJSON(t, httpTool, inheritCtx, map[string]any{"url": targetURL, "proxy_profile": "profile-c"})
	if err != nil || res.Error != nil {
		t.Fatalf("child override http_request: err=%v result=%v", err, res)
	}
	if proxyC.count() != 1 || proxyB.count() != 1 || proxyA.count() != 0 {
		t.Fatalf("child override counts A=%d B=%d C=%d, want 0/1/1", proxyA.count(), proxyB.count(), proxyC.count())
	}
	if _, err := callToolJSON(t, httpTool, inheritCtx, map[string]any{"url": targetURL, "proxy_profile": "profile-d"}); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("child unlisted override should be denied: %v", err)
	}
	if proxyA.count() != 0 {
		t.Fatalf("unlisted child override reached A: %d", proxyA.count())
	}

	// Agent tool: explicit proxy_profile is passed into the run request and
	// validated against the task allowlist. A fake runner captures the request.
	var got tools.AgentRunRequest
	agent := tools.NewAgentTool(nil, func(ctx context.Context, req tools.AgentRunRequest, prompt string) (string, error) {
		got = req
		return "AGENT_OK", nil
	})
	res, err = callToolJSON(t, agent, context.Background(), map[string]any{
		"description": "proxy agent", "prompt": "do work", "proxy_profile": "profile-b",
	})
	if err != nil || res.Error != nil {
		t.Fatalf("Agent proxy_profile: err=%v result=%v", err, res)
	}
	if got.ProxyProfile != "profile-b" {
		t.Fatalf("AgentRunRequest.ProxyProfile = %q, want profile-b", got.ProxyProfile)
	}
	// Agent + node/via conflict is an explicit error, never a silent ignore.
	badCtx := tools.WithProxyRunScope(context.Background(), tools.ProxyRunScope{TaskID: task.ID})
	res, err = callToolJSON(t, agent, badCtx, map[string]any{
		"description": "proxy agent", "prompt": "do work", "proxy_profile": "profile-b", "node": "worker-1",
	})
	if err == nil && (res == nil || res.Error == nil || !strings.Contains(res.Error.Error(), "node/via")) {
		t.Fatalf("Agent node+proxy_profile conflict not explicit: err=%v result=%+v", err, res)
	}
	// Unlisted profile via Agent is denied before the runner can start.
	got = tools.AgentRunRequest{}
	res, err = callToolJSON(t, agent, badCtx, map[string]any{
		"description": "proxy agent", "prompt": "do work", "proxy_profile": "profile-d",
	})
	if err == nil && (res == nil || res.Error == nil || !strings.Contains(res.Error.Error(), "not authorized")) {
		t.Fatalf("Agent unlisted proxy_profile not denied: err=%v result=%+v", err, res)
	}
	// browser_agent forwards proxy_profile to the same Agent request path.
	var gotBA tools.AgentRunRequest
	ba := tools.NewBrowserAgentTool(nil, func(ctx context.Context, req tools.AgentRunRequest, prompt string) (string, error) {
		gotBA = req
		return "BROWSER_AGENT_OK", nil
	})
	res, err = callToolJSON(t, ba, context.Background(), map[string]any{
		"task": "open page", "proxy_profile": "profile-c",
	})
	if err != nil || res.Error != nil {
		t.Fatalf("browser_agent proxy_profile: err=%v result=%v", err, res)
	}
	if gotBA.ProxyProfile != "profile-c" {
		t.Fatalf("browser_agent AgentRunRequest.ProxyProfile = %q, want profile-c", gotBA.ProxyProfile)
	}
}

func TestProxyProfileTaskPolicyRequiresInteractiveConfirmation(t *testing.T) {
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-b": {URL: "http://127.0.0.1:1"},
		"profile-c": {URL: "http://127.0.0.1:2"},
	})
	bindProxyTestTask(t, app, "", []string{"profile-b"})
	engTool := appTool(t, app, "configure_engagement")
	reqArgs := map[string]any{
		"action":                 "start_or_update",
		"default_proxy_profile":  "profile-c",
		"allowed_proxy_profiles": []string{"profile-c"},
	}
	// Non-interactive (print mode) --yes run: mutating the task proxy policy is
	// denied; --yes cannot widen egress authorization.
	app.config.PrintMode = true
	app.config.AutoApprove = true
	msg := decisionDenied(t, app, "configure_engagement", reqArgs)
	if !strings.Contains(msg, "operator declined task proxy policy change") {
		t.Fatalf("non-interactive task policy change = %q, want deny", msg)
	}
	// Even with bypassPermissions mode, the interactive-only gate still applies.
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	msg = decisionDenied(t, app, "configure_engagement", reqArgs)
	if !strings.Contains(msg, "operator declined task proxy policy change") {
		t.Fatalf("bypassPermissions task policy change = %q, want deny", msg)
	}
	// An explicit interactive yes permits it (even when AutoApprove is on).
	app.config.PrintMode = false
	app.asyncPromptHook = func(ctx context.Context, message, label string, secret bool) (string, error) {
		return "y", nil
	}
	raw, _ := json.Marshal(reqArgs)
	dec, err := app.canUseTool(context.Background(), "configure_engagement", raw)
	if err != nil || dec == nil || dec.Behavior == types.PermissionBehaviorDeny {
		t.Fatalf("interactive-confirmed task policy change not allowed: dec=%+v err=%v", dec, err)
	}
	// Apply via the tool Call (the engine would invoke it after canUseTool).
	res, err := callToolJSON(t, engTool, context.Background(), reqArgs)
	if err != nil || res.Error != nil {
		t.Fatalf("configure_engagement apply: err=%v result=%v", err, res)
	}
	app.taskMu.RLock()
	task := *app.task
	app.taskMu.RUnlock()
	if task.DefaultProxyProfile != "profile-c" || !proxyListContains(task.AllowedProxyProfiles, "profile-c") {
		t.Fatalf("task proxy binding not applied: default=%q allowed=%v", task.DefaultProxyProfile, task.AllowedProxyProfiles)
	}
	// Unknown profile in a task policy request is rejected before confirmation.
	bad := map[string]any{"action": "start_or_update", "default_proxy_profile": "does-not-exist"}
	if msg := decisionDenied(t, app, "configure_engagement", bad); !strings.Contains(msg, "unknown default_proxy_profile") {
		t.Fatalf("unknown task default denial = %q", msg)
	}
}

func TestProxyProfileOperatorCommandsAndReadGuard(t *testing.T) {
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-b": {URL: "http://127.0.0.1:1", Description: "lab B"},
		"profile-c": {URL: "http://127.0.0.1:2"},
	})
	task := bindProxyTestTask(t, app, "", []string{"profile-b"})

	// /proxy profiles lists ids/endpoints/state without secrets and shows the task binding.
	list := app.proxyProfilesCommand(nil)
	for _, want := range []string{"profile-b", "http://127.0.0.1:1", "Task " + task.IssueKey, "profile-b"} {
		if !strings.Contains(list, want) {
			t.Fatalf("/proxy profiles missing %q:\n%s", want, list)
		}
	}
	// Operator /proxy task set binds default + allowlist (default auto-included).
	out := app.proxyTaskCommand([]string{"set", "default", "profile-c"})
	if !strings.Contains(out, "default=profile-c") || !strings.Contains(out, "profile-c") {
		t.Fatalf("/proxy task set default output: %s", out)
	}
	out = app.proxyTaskCommand([]string{"set", "allowlist", "profile-b,profile-c"})
	if !strings.Contains(out, "allowed=[profile-b, profile-c]") {
		t.Fatalf("/proxy task set allowlist output: %s", out)
	}
	app.taskMu.RLock()
	cur := *app.task
	app.taskMu.RUnlock()
	if cur.DefaultProxyProfile != "profile-c" || !proxyListContains(cur.AllowedProxyProfiles, "profile-b") || !proxyListContains(cur.AllowedProxyProfiles, "profile-c") {
		t.Fatalf("operator task binding wrong: default=%q allowed=%v", cur.DefaultProxyProfile, cur.AllowedProxyProfiles)
	}
	if out := app.proxyTaskCommand([]string{"set", "default", "nope"}); !strings.Contains(out, "unknown default_proxy_profile") {
		t.Fatalf("operator unknown default output: %s", out)
	}
	if out := app.proxyTaskCommand([]string{"clear"}); !strings.Contains(out, "none") {
		t.Fatalf("operator clear output: %s", out)
	}

	// Agent Read access to the whole PwnTerm home directory is hard-blocked
	// (not just config.json and not only after session taint).
	home := os.Getenv("PWNTERM_HOME")
	if home == "" {
		t.Fatal("PWNTERM_HOME not set by test helper")
	}
	for _, p := range []string{home + "/config.json", home + "/nested/state.json", "~/.pwnterm/anything.json"} {
		msg := decisionDenied(t, app, "Read", map[string]any{"target_file": p})
		if !strings.Contains(msg, "PwnTerm home directory") {
			t.Fatalf("Read %q not blocked: %q", p, msg)
		}
	}
	// A normal workspace file is not caught by the guard.
	normal := app.config.Cwd + "/notes.txt"
	if msg := decisionDenied(t, app, "Read", map[string]any{"target_file": normal}); strings.Contains(msg, "PwnTerm home") {
		t.Fatalf("normal workspace file was blocked: %q", msg)
	}
	// A workspace symlink pointing into the PwnTerm home is also blocked.
	linkPath := app.config.Cwd + "/innocent-looking.txt"
	if err := os.Symlink(home+"/config.json", linkPath); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if msg := decisionDenied(t, app, "Read", map[string]any{"target_file": linkPath}); !strings.Contains(msg, "PwnTerm home directory") {
		resolved, _ := filepath.EvalSymlinks(linkPath)
		t.Logf("home=%q cwd=%q link=%q resolved=%q", home, app.config.Cwd, linkPath, resolved)
		t.Fatalf("symlink into PwnTerm home was not blocked: %q", msg)
	}
	// Defense in depth: the Read tool itself refuses even when called directly.
	readTool := appTool(t, app, "Read")
	res, err := callToolJSON(t, readTool, context.Background(), map[string]any{"target_file": home + "/config.json"})
	if err == nil && (res == nil || res.Error == nil || !strings.Contains(res.Error.Error(), "PwnTerm home")) {
		t.Fatalf("direct Read of pwnterm home not blocked: err=%v result=%+v", err, res)
	}
}

func TestProxyProfileNoOverrideKeepsGlobalRoute(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{"profile-b": {URL: "http://" + proxyB.addr()}})
	setCLIGlobalProxyA(t, app, proxyA)
	bindProxyTestTask(t, app, "", []string{"profile-b"})
	httpTool := appTool(t, app, "http_request")
	targetURL := target.srv.URL + "/probe"

	// No task default / no override: the existing global /proxy route is used
	// unchanged (A), never the configured-but-unselected profile.
	res, err := callToolJSON(t, httpTool, context.Background(), map[string]any{"url": targetURL})
	if err != nil || res.Error != nil {
		t.Fatalf("baseline http_request: err=%v result=%v", err, res)
	}
	if !strings.Contains(fmt.Sprint(res.Output), "TARGET_OK") {
		t.Fatalf("baseline output: %v", res.Output)
	}
	if proxyA.count() != 1 || proxyB.count() != 0 {
		t.Fatalf("baseline routing counts A=%d B=%d, want 1/0", proxyA.count(), proxyB.count())
	}
	// Explicit override to B, then back to A.
	if _, err := callToolJSON(t, httpTool, context.Background(), map[string]any{"url": targetURL, "proxy_profile": "profile-b"}); err != nil {
		t.Fatalf("override http_request: %v", err)
	}
	if proxyA.count() != 1 || proxyB.count() != 1 {
		t.Fatalf("override counts A=%d B=%d, want 1/1", proxyA.count(), proxyB.count())
	}
	// The baseline GET is identical to the first exchange; force_retest makes
	// this an explicit fresh routing check instead of a duplicate-preflight
	// reuse (the duplicate preflight now runs with a default/global proxy route).
	if _, err := callToolJSON(t, httpTool, context.Background(), map[string]any{"url": targetURL, "force_retest": true}); err != nil {
		t.Fatalf("post-override baseline http_request: %v", err)
	}
	if proxyA.count() != 2 || proxyB.count() != 1 {
		t.Fatalf("post-override counts A=%d B=%d, want 2/1", proxyA.count(), proxyB.count())
	}
}

func TestProxyProfileBrowserSessionRealChrome(t *testing.T) {
	if browserpkg.FindChromeExecutable() == "" {
		t.Skip("no Chrome/Chromium executable available")
	}
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	task := bindProxyTestTask(t, app, "", []string{"profile-a", "profile-b"})
	browser := appTool(t, app, "browser")

	openRes, err := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "open", "url": target.srv.URL + "/", "proxy_profile": "profile-b",
	})
	if err != nil {
		t.Fatalf("browser open: %v", err)
	}
	if openRes.Error != nil {
		t.Fatalf("browser open error: %v (output=%v)", openRes.Error, openRes.Output)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(fmt.Sprint(openRes.Output)), &payload); err != nil {
		t.Fatalf("decode browser open payload: %v output=%v", err, openRes.Output)
	}
	sessionID, _ := payload["session_id"].(string)
	if sessionID == "" || payload["status"] != "opened" {
		t.Fatalf("browser open payload: %v", payload)
	}
	if payload["proxy_profile"] != "profile-b" {
		t.Fatalf("browser open proxy_profile = %v, want profile-b", payload["proxy_profile"])
	}
	if target.hits.Load() == 0 {
		t.Fatal("real Chrome navigation did not reach target")
	}
	if proxyB.count() == 0 {
		t.Fatalf("real Chrome browser session did not use profile B gateway (B=%d)", proxyB.count())
	}
	if proxyA.count() != 0 {
		t.Fatalf("browser profile session leaked to global A: %d", proxyA.count())
	}
	browserTraffic, bterr := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: task.ID})
	if bterr != nil {
		t.Fatalf("ListTraffic after browser open: %v", bterr)
	}
	foundBrowserTraffic := false
	for _, row := range browserTraffic {
		if row.Source == "egress_proxy" && row.ProxyProfile == "profile-b" {
			foundBrowserTraffic = true
		}
	}
	if !foundBrowserTraffic {
		t.Fatalf("browser gateway traffic not attributed to profile-b: %+v", browserTraffic)
	}
	t.Cleanup(func() {
		_, _ = callToolJSON(t, browser, context.Background(), map[string]any{"action": "close", "session_id": sessionID})
	})
	if _, ok := lastActivityFor(t, app, task.ID, "profile-b", "browser"); !ok {
		// Browser open is audited by the permission gate normally; direct tool
		// calls bypass canUseTool, so only the open payload is asserted here.
		_ = ok
	}

	// Re-opening the same session with a different proxy profile is refused
	// (session-level binding is immutable): close + open a new session instead.
	switchRes, err := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "open", "session_id": sessionID, "proxy_profile": "profile-a",
	})
	if err == nil && (switchRes == nil || switchRes.Error == nil || !strings.Contains(switchRes.Error.Error(), "switch proxy profiles")) {
		t.Fatalf("switching proxy profile on an existing session was not refused: err=%v result=%+v", err, switchRes)
	}
	if proxyA.count() != 0 {
		t.Fatalf("refused profile switch still dialed A: %d", proxyA.count())
	}
	// Re-opening with the same profile is idempotent (no relaunch).
	sameRes, err := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "open", "session_id": sessionID, "proxy_profile": "profile-b",
	})
	if err != nil || sameRes == nil || sameRes.Error != nil {
		t.Fatalf("idempotent reopen with same profile failed: err=%v result=%+v", err, sameRes)
	}
	var samePayload map[string]any
	_ = json.Unmarshal([]byte(fmt.Sprint(sameRes.Output)), &samePayload)
	if samePayload["session_id"] != sessionID || samePayload["proxy_profile"] != "profile-b" {
		t.Fatalf("idempotent reopen payload: %v", samePayload)
	}
	// Browser follow-up action works on the bound session.
	snapRes, err := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "snapshot", "session_id": sessionID,
	})
	if err != nil || snapRes == nil || snapRes.Error != nil {
		t.Fatalf("browser snapshot on profile session: err=%v result=%+v", err, snapRes)
	}
	// Revoking the profile from the task allowlist takes effect for follow-up
	// actions on the already-open session (session binding is immutable, the
	// authorization is not): snapshot is denied, close still works.
	if out := app.proxyTaskCommand([]string{"set", "allowlist", "none"}); !strings.Contains(out, "proxy binding: none") {
		t.Fatalf("clear allowlist output: %s", out)
	}
	// Reusing the existing session via action=open WITHOUT proxy_profile must
	// also be rejected after revocation (previously the default openRoute
	// skipped the allowlist check and kept using the revoked profile).
	reopenRes, reopenErr := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "open", "session_id": sessionID, "url": target.srv.URL + "/revoked",
	})
	if reopenErr == nil && (reopenRes == nil || reopenRes.Error == nil || !strings.Contains(reopenRes.Error.Error(), "no longer authorized")) {
		t.Fatalf("revoked browser profile was reused via action=open: err=%v result=%+v", reopenErr, reopenRes)
	}
	snapRes, err = callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "snapshot", "session_id": sessionID,
	})
	if err == nil && (snapRes == nil || snapRes.Error == nil || !strings.Contains(snapRes.Error.Error(), "not authorized")) {
		t.Fatalf("browser follow-up after allowlist revocation was not denied: err=%v result=%+v", err, snapRes)
	}
	if closeRes, cerr := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "close", "session_id": sessionID,
	}); cerr != nil || closeRes == nil || closeRes.Error != nil {
		t.Fatalf("browser close after allowlist revocation should still work: err=%v result=%+v", cerr, closeRes)
	}
}

func TestProxyProfileSessionOpenInheritsRoute(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	t.Setenv("PROXY_SESSION_SECRET", "session-secret-pw")
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-b": {URL: "http://user:${PROXY_SESSION_SECRET}@" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	bindProxyTestTask(t, app, "", []string{"profile-b"})

	openRes, err := callToolJSON(t, appTool(t, app, "session_open"), context.Background(), map[string]any{
		"command": "env; echo SESSION_PROFILE_MARKER; while IFS= read -r line; do echo \"GOT:$line\"; done", "backend": "pipe", "proxy_profile": "profile-b",
	})
	if err != nil || openRes.Error != nil {
		t.Fatalf("session_open proxy_profile: err=%v result=%+v", err, openRes)
	}
	out := fmt.Sprint(openRes.Output)
	idx := strings.Index(out, "session_id=")
	if idx < 0 {
		t.Fatalf("session_open output missing session_id: %q", out)
	}
	rest := out[idx+len("session_id="):]
	sessionID := strings.Fields(rest)[0]
	t.Cleanup(func() {
		_, _ = callToolJSON(t, appTool(t, app, "session_close"), context.Background(), map[string]any{"session_id": sessionID})
	})

	// Under -race the pipe session can take longer than the nominal 800ms wait
	// to emit its first output. Poll (and accumulate) within a bounded window
	// instead of failing on one early empty read.
	deadline := time.Now().Add(5 * time.Second)
	readOut := ""
	for {
		readRes, rerr := callToolJSON(t, appTool(t, app, "session_read"), context.Background(), map[string]any{
			"session_id": sessionID, "wait_ms": 800,
		})
		if rerr != nil || readRes.Error != nil {
			t.Fatalf("session_read: err=%v result=%+v", rerr, readRes)
		}
		readOut += fmt.Sprint(readRes.Output)
		if strings.Contains(readOut, "SESSION_PROFILE_MARKER") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("session output missing marker after polling: %q", readOut)
		}
	}
	if !strings.Contains(readOut, "HTTP_PROXY=http://tsk_") || !strings.Contains(readOut, "@127.0.0.1:") {
		t.Fatalf("session child env missing task-bound authenticated profile gateway: %q", readOut)
	}
	if strings.Contains(readOut, "session-secret-pw") || strings.Contains(readOut, "PROXY_SESSION_SECRET=") {
		t.Fatalf("session child env leaked proxy secret: %q", readOut)
	}
	if proxyA.count() != 0 || proxyB.count() != 0 {
		t.Fatalf("session env command unexpectedly dialed upstreams A=%d B=%d", proxyA.count(), proxyB.count())
	}

	// session_send cannot switch proxy profile (bound at open; explicit error).
	msg := decisionDenied(t, app, "session_send", map[string]any{"session_id": sessionID, "input": "echo hi", "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "not supported by tool") {
		t.Fatalf("session_send proxy_profile denial = %q", msg)
	}
	// Revoking the profile from the task allowlist must stop session_send from
	// feeding commands into the already-open session.
	if out := app.proxyTaskCommand([]string{"set", "allowlist", "none"}); !strings.Contains(out, "proxy binding: none") {
		t.Fatalf("clear allowlist output: %s", out)
	}
	if _, serr := callToolJSON(t, appTool(t, app, "session_send"), context.Background(), map[string]any{
		"session_id": sessionID, "input": "echo REVOKED_SEND",
	}); serr == nil || !strings.Contains(serr.Error(), "no longer authorized") {
		t.Fatalf("session_send after allowlist revocation = %v, want no-longer-authorized error", serr)
	}
	// Re-authorizing the profile lets the same session send again.
	if out := app.proxyTaskCommand([]string{"set", "allowlist", "profile-b"}); !strings.Contains(out, "profile-b") {
		t.Fatalf("re-allow output: %s", out)
	}
	sendRes, serr := callToolJSON(t, appTool(t, app, "session_send"), context.Background(), map[string]any{
		"session_id": sessionID, "input": "echo AFTER_REAUTH", "wait_ms": 600,
	})
	if serr != nil || sendRes == nil || sendRes.Error != nil {
		t.Fatalf("session_send after re-authorization failed: err=%v result=%+v", serr, sendRes)
	}
	if out := fmt.Sprint(sendRes.Output); !strings.Contains(out, "GOT:echo AFTER_REAUTH") {
		t.Fatalf("session_send after re-authorization missing marker: %q", out)
	}
}

func TestProxyProfileFailureIsolatedFromGlobalKillSwitchState(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dead: %v", err)
	}
	deadAddr := dead.Addr().String()
	_ = dead.Close()
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{"profile-b": {URL: "http://" + deadAddr}})
	setCLIGlobalProxyA(t, app, proxyA)
	task := bindProxyTestTask(t, app, "", []string{"profile-b"})

	// Global kill-switch callback must never fire for a profile failure.
	var disconnects atomic.Int64
	app.proxyDisconnectHook = func(egress.UpstreamStatus, int) { disconnects.Add(1) }

	// Put a scratchpad file and a running task in place: the global handler would
	// wipe the scratchpad and pause the task if it were wrongly triggered.
	scratch := storage.Current().ScratchpadDir
	if scratch == "" {
		t.Fatal("scratchpad dir not configured")
	}
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		t.Fatalf("mkdir scratchpad: %v", err)
	}
	scratchFile := scratch + "/profile-isolation-marker.txt"
	if err := os.WriteFile(scratchFile, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write scratchpad file: %v", err)
	}
	app.platform.Store().SetTaskStatus(context.Background(), task.ID, platform.TaskRunning)

	mustAllow(t, app, "http_request", map[string]any{"url": target.srv.URL + "/probe", "proxy_profile": "profile-b"})
	_, callErr := callToolJSON(t, appTool(t, app, "http_request"), context.Background(), map[string]any{
		"url": target.srv.URL + "/probe", "proxy_profile": "profile-b",
	})
	if callErr == nil {
		t.Fatal("request through unreachable profile B should fail closed")
	}
	if proxyA.count() != 0 || target.hits.Load() != 0 {
		t.Fatalf("profile B failure leaked: A=%d target=%d", proxyA.count(), target.hits.Load())
	}
	if _, statErr := os.Stat(scratchFile); statErr != nil {
		t.Fatalf("profile failure wiped scratchpad (global kill-switch handler fired): %v", statErr)
	}
	if disconnects.Load() != 0 {
		t.Fatalf("profile failure invoked global OnProxyDisconnect %d times", disconnects.Load())
	}
	updated, gerr := app.platform.Store().GetTask(context.Background(), task.ID)
	if gerr != nil || updated.Status == platform.TaskPaused {
		t.Fatalf("profile failure paused the task: task=%+v err=%v", updated, gerr)
	}
	if app.egressGateway.UpstreamStatus().Locked {
		t.Fatal("profile failure locked the global /proxy gateway")
	}

	// The profile itself is now locked and fails fast; the global default route
	// (A) still works.
	msg := decisionDenied(t, app, "http_request", map[string]any{"url": target.srv.URL + "/probe", "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "locked after an upstream failure") {
		t.Fatalf("locked profile B denial = %q", msg)
	}
	if _, err := callToolJSON(t, appTool(t, app, "http_request"), context.Background(), map[string]any{"url": target.srv.URL + "/probe"}); err != nil {
		t.Fatalf("default route after profile failure: %v", err)
	}
	if proxyA.count() != 1 || target.hits.Load() != 1 {
		t.Fatalf("default route after B failure counts A=%d target=%d, want 1/1", proxyA.count(), target.hits.Load())
	}
}

// createProxyTaskWithScope creates and binds a new task (action=new) with the
// given scope and optional proxy-profile binding, returning the stored task.
func createProxyTaskWithScope(t *testing.T, app *App, scope []string, defaultProfile string, allowed []string) platform.Task {
	t.Helper()
	req := tools.EngagementConfigRequest{Action: "new", Goal: "proxy listener scope task", IncludeScope: scope}
	if defaultProfile != "" {
		d := defaultProfile
		req.DefaultProxyProfile = &d
	}
	if allowed != nil {
		a := append([]string(nil), allowed...)
		req.AllowedProxyProfiles = &a
	}
	if _, err := app.ConfigureEngagement(context.Background(), req, nil); err != nil {
		t.Fatalf("create task with scope %v: %v", scope, err)
	}
	app.taskMu.RLock()
	task := *app.task
	app.taskMu.RUnlock()
	if task.ID == "" {
		t.Fatal("task not bound after create")
	}
	return task
}

func proxyTargetPort(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil || u.Port() == "" {
		t.Fatalf("parse target URL %q: %v", rawURL, err)
	}
	return u.Port()
}

// TestProxyProfileListenerEnforcesSubagentTaskScopeAndNilUITask covers
// MUST-FIX (1): a Bash/session/browser listener gateway used with an explicit
// non-active run task must enforce THAT task's narrow RoE/ScopePolicy (not the
// broader UI-active task's), must not become an open proxy when no UI task is
// bound, and must attribute gateway traffic to the bound task.
func TestProxyProfileListenerEnforcesSubagentTaskScopeAndNilUITask(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)

	// Task A is the active, broader task. Task B is the explicit sub-agent task
	// with a narrower scope.
	taskA := createProxyTaskWithScope(t, app, []string{"localhost", "127.0.0.1"}, "", []string{"profile-b"})
	taskB := createProxyTaskWithScope(t, app, []string{"localhost"}, "", []string{"profile-b"})
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bind task A: %v", err)
	}
	port := proxyTargetPort(t, target.srv.URL)
	allowedURL := "http://localhost:" + port + "/allowed"
	deniedURL := "http://127.0.0.1:" + port + "/denied" // in A's scope, NOT in B's

	// Simulate a sub-agent run for explicit task B: HostTools.ActiveTaskID is
	// pinned to B (runSubAgent overrides it) while the UI-active task remains A.
	bashB := tools.NewBashTool()
	bashB.SetFleet(nil, func() string { return taskB.ID }, "", "")
	runCtx := tools.WithProxyRunScope(context.Background(), tools.ProxyRunScope{TaskID: taskB.ID, InheritedProfile: "profile-b"})
	runCurl := func(ctx context.Context, targetURL string) (string, string) {
		res, err := callToolJSON(t, bashB, ctx, map[string]any{
			"command":       fmt.Sprintf("curl -sS -m 8 -o /dev/null -w '%%{http_code}' %s", targetURL),
			"proxy_profile": "profile-b",
		})
		if err != nil {
			return "", err.Error()
		}
		if res != nil && res.Error != nil {
			return fmt.Sprint(res.Output), res.Error.Error()
		}
		return fmt.Sprint(res.Output), ""
	}

	// Positive: B's own scoped target succeeds through profile B.
	out, errStr := runCurl(runCtx, allowedURL)
	if errStr != "" || !strings.Contains(out, "200") {
		t.Fatalf("sub-agent task B allowed target failed: err=%q out=%q", errStr, out)
	}
	hitsAfterAllowed := target.hits.Load()
	if hitsAfterAllowed == 0 || proxyB.count() == 0 || proxyA.count() != 0 {
		t.Fatalf("B listener routing wrong: target=%d B=%d A=%d", hitsAfterAllowed, proxyB.count(), proxyA.count())
	}
	// Gateway traffic must be attributed to task B (not active task A).
	rowsB, err := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: taskB.ID})
	if err != nil {
		t.Fatalf("ListTraffic B: %v", err)
	}
	bAttributed := false
	for _, row := range rowsB {
		if row.Source == "egress_proxy" && row.ProxyProfile == "profile-b" {
			bAttributed = true
		}
	}
	if !bAttributed {
		t.Fatalf("gateway traffic for sub-agent task B not attributed to B/profile-b: %+v", rowsB)
	}
	rowsA, err := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: taskA.ID})
	if err != nil {
		t.Fatalf("ListTraffic A: %v", err)
	}
	if len(rowsA) != 0 {
		t.Fatalf("sub-agent task B traffic was wrongly attributed to active task A: %+v", rowsA)
	}

	// Negative: a target allowed only by the active broader task A must be
	// denied for the B-bound listener (if A's policy leaked in, target is hit).
	out, errStr = runCurl(runCtx, deniedURL)
	if target.hits.Load() != hitsAfterAllowed {
		t.Fatalf("sub-agent task B listener applied active task A's broader scope: target hit (%d -> %d)", hitsAfterAllowed, target.hits.Load())
	}
	if strings.Contains(out, "200") || strings.Contains(errStr, "200") {
		t.Fatalf("out-of-B-scope request unexpectedly succeeded: out=%q err=%q", out, errStr)
	}

	// No UI task bound at all: the B-bound listener must still enforce B's scope
	// (no open-proxy fallback) and still attribute traffic to B.
	app.taskMu.Lock()
	app.task = nil
	app.taskMu.Unlock()
	out, errStr = runCurl(runCtx, "http://localhost:"+port+"/allowed-second")
	if errStr != "" || !strings.Contains(out, "200") {
		t.Fatalf("nil-UI-task sub-agent B allowed target failed: err=%q out=%q", errStr, out)
	}
	hitsAfterNilAllowed := target.hits.Load()
	if hitsAfterNilAllowed != hitsAfterAllowed+1 {
		t.Fatalf("nil-UI-task allowed request hits = %d, want %d", hitsAfterNilAllowed, hitsAfterAllowed+1)
	}
	out, _ = runCurl(runCtx, "http://127.0.0.1:"+port+"/denied-second")
	if target.hits.Load() != hitsAfterNilAllowed {
		t.Fatalf("nil UI task turned the profile listener into an open proxy: out-of-scope target hit (%d -> %d)", hitsAfterNilAllowed, target.hits.Load())
	}
	if strings.Contains(out, "200") {
		t.Fatalf("nil-UI-task out-of-scope request unexpectedly succeeded: %q", out)
	}
	rowsB, err = app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: taskB.ID})
	if err != nil {
		t.Fatalf("ListTraffic B after nil UI task: %v", err)
	}
	bAttributed = false
	for _, row := range rowsB {
		if row.Source == "egress_proxy" && row.ProxyProfile == "profile-b" && strings.Contains(row.URL, "localhost") {
			bAttributed = true
		}
	}
	if !bAttributed {
		t.Fatalf("nil-UI-task gateway traffic not attributed to task B: %+v", rowsB)
	}
}

// TestProxyProfileSessionOpenListenerBindsSubagentTask covers MUST-FIX (1) for
// session_open: the per-task proxy token must bind the listener gateway to the
// explicit run task so the child shell enforces that task's scope, not the
// active UI task's broader one.
func TestProxyProfileSessionOpenListenerBindsSubagentTask(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	taskA := createProxyTaskWithScope(t, app, []string{"localhost", "127.0.0.1"}, "", []string{"profile-b"})
	taskB := createProxyTaskWithScope(t, app, []string{"localhost"}, "", []string{"profile-b"})
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bind task A: %v", err)
	}
	port := proxyTargetPort(t, target.srv.URL)

	// Session tools pinned to explicit task B (as runSubAgent's HostTools does).
	sessionTools := map[string]types.Tool{}
	for _, tool := range tools.NewSessionV2ToolsWithFleet(app.sessionManager, func() string { return taskB.ID }, nil, "", "") {
		sessionTools[tool.Name()] = tool
	}
	cmd := fmt.Sprintf("printf 'A='; curl -sS -m 8 -o /dev/null -w '%%{http_code}' http://localhost:%s/session-ok; printf ' B='; curl -sS -m 8 -o /dev/null -w '%%{http_code}' http://127.0.0.1:%s/session-denied; echo ' END'", port, port)
	openRes, err := callToolJSON(t, sessionTools["session_open"], context.Background(), map[string]any{
		"command": cmd, "backend": "pipe", "proxy_profile": "profile-b",
	})
	if err != nil || openRes.Error != nil {
		t.Fatalf("session_open proxy_profile: err=%v result=%+v", err, openRes)
	}
	out := fmt.Sprint(openRes.Output)
	idx := strings.Index(out, "session_id=")
	if idx < 0 {
		t.Fatalf("session_open output missing session_id: %q", out)
	}
	sessionID := strings.Fields(out[idx+len("session_id="):])[0]
	t.Cleanup(func() {
		_, _ = callToolJSON(t, sessionTools["session_close"], context.Background(), map[string]any{"session_id": sessionID})
	})
	readRes, err := callToolJSON(t, sessionTools["session_read"], context.Background(), map[string]any{
		"session_id": sessionID, "wait_ms": 1500,
	})
	if err != nil || readRes.Error != nil {
		t.Fatalf("session_read: err=%v result=%+v", err, readRes)
	}
	readOut := fmt.Sprint(readRes.Output)
	if !strings.Contains(readOut, "A=200") {
		t.Fatalf("session child first (B-scoped) curl did not succeed: %q", readOut)
	}
	if strings.Contains(readOut, "B=200") {
		t.Fatalf("session child out-of-B-scope curl unexpectedly succeeded (active task A scope leaked): %q", readOut)
	}
	if target.hits.Load() != 1 {
		t.Fatalf("session child target hits = %d, want 1 (denied target must not be reached)", target.hits.Load())
	}
	if proxyB.count() == 0 || proxyA.count() != 0 {
		t.Fatalf("session profile listener routing A=%d B=%d, want A=0 B>0", proxyA.count(), proxyB.count())
	}
	rows, lerr := app.platform.Store().ListTraffic(context.Background(), platform.TrafficFilter{TaskID: taskB.ID})
	if lerr != nil {
		t.Fatalf("ListTraffic B: %v", lerr)
	}
	attributed := false
	for _, row := range rows {
		if row.Source == "egress_proxy" && row.ProxyProfile == "profile-b" {
			attributed = true
		}
	}
	if !attributed {
		t.Fatalf("session gateway traffic not attributed to task B: %+v", rows)
	}
}

// TestProxyProfileBrowserSessionUsesRunTaskScope covers MUST-FIX (1) for real
// Chrome: the per-session browser gateway is fixed to the explicit run task, so
// page requests enforce that task's narrow scope even while a broader task is
// active.
func TestProxyProfileBrowserSessionUsesRunTaskScope(t *testing.T) {
	if browserpkg.FindChromeExecutable() == "" {
		t.Skip("no Chrome/Chromium executable available")
	}
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	taskA := createProxyTaskWithScope(t, app, []string{"localhost", "127.0.0.1"}, "", []string{"profile-b"})
	taskB := createProxyTaskWithScope(t, app, []string{"localhost"}, "", []string{"profile-b"})
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bind task A: %v", err)
	}
	port := proxyTargetPort(t, target.srv.URL)

	// Browser tool pinned to explicit task B while task A stays UI-active.
	browser := tools.NewBrowserTool(app.browserManager(), app.platform, func() string { return taskB.ID }, "session-proxy-browser")
	openRes, err := callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "open", "url": "http://localhost:" + port + "/browser-ok", "proxy_profile": "profile-b",
	})
	if err != nil || openRes.Error != nil {
		t.Fatalf("browser open pinned to task B: err=%v result=%+v", err, openRes)
	}
	var payload map[string]any
	if jerr := json.Unmarshal([]byte(fmt.Sprint(openRes.Output)), &payload); jerr != nil {
		t.Fatalf("decode browser open payload: %v out=%v", jerr, openRes.Output)
	}
	sessionID, _ := payload["session_id"].(string)
	if sessionID == "" {
		t.Fatalf("browser open payload missing session_id: %v", payload)
	}
	t.Cleanup(func() {
		_, _ = callToolJSON(t, browser, context.Background(), map[string]any{"action": "close", "session_id": sessionID})
	})
	if target.hits.Load() == 0 || proxyB.count() == 0 || proxyA.count() != 0 {
		t.Fatalf("browser task B routing wrong: target=%d B=%d A=%d", target.hits.Load(), proxyB.count(), proxyA.count())
	}
	// A target in the active task A's broader scope but NOT in B's scope must be
	// blocked by the per-session B-bound gateway. Navigation may "succeed" with
	// the proxy's 403 error page; the forbidden path must never be reached.
	// (Do not compare total hits: an index favicon request may arrive late.)
	_, _ = callToolJSON(t, browser, context.Background(), map[string]any{
		"action": "navigate", "session_id": sessionID, "url": "http://127.0.0.1:" + port + "/browser-denied",
	})
	if n := target.deniedHits.Load(); n != 0 {
		t.Fatalf("browser session B-bound gateway applied active task A's broader scope: forbidden path hit %d times", n)
	}
}

// TestUntaintedBashAndWritesCannotTouchPwntermHome covers MUST-FIX (2): the
// ~/.pwnterm hard block is independent of session taint and covers shell/session
// commands and file writes, not just Read.
func TestUntaintedBashAndWritesCannotTouchPwntermHome(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	home := os.Getenv("PWNTERM_HOME")
	if home == "" {
		t.Fatal("PWNTERM_HOME not set by test helper")
	}
	if tainted, _, _ := app.isSessionTainted(); tainted {
		t.Fatal("fresh session should be untainted for this test")
	}
	// 1) Untainted Bash commands touching the PwnTerm home are hard-blocked.
	for _, cmd := range []string{
		"cat ~/.pwnterm/config.json",
		"cat " + home + "/config.json",
		"cat $PWNTERM_HOME/config.json",
		"ls -la ~/.pwnterm",
		"python3 -c \"print(open('" + home + "/config.json').read())\"",
		"cd $PWNTERM_HOME && cat config.json",
	} {
		msg := decisionDenied(t, app, "Bash", map[string]any{"command": cmd})
		if !strings.Contains(msg, "PwnTerm home directory") {
			t.Fatalf("untainted Bash %q was not hard-blocked: %q", cmd, msg)
		}
	}
	// 2) session_open / session_send commands and session cwd are blocked.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"session_open", map[string]any{"command": "cat ~/.pwnterm/config.json"}},
		{"session_open", map[string]any{"command": "cat config.json", "cwd": home}},
		{"session_send", map[string]any{"session_id": "ses_x", "input": "cat $PWNTERM_HOME/config.json"}},
	} {
		msg := decisionDenied(t, app, tc.tool, tc.args)
		if !strings.Contains(msg, "PwnTerm home directory") {
			t.Fatalf("untainted %s %v was not hard-blocked: %q", tc.tool, tc.args, msg)
		}
	}
	// 3) Write / Edit / MultiEdit to the PwnTerm home are hard-blocked.
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"Write", map[string]any{"file_path": home + "/config.json", "contents": "{}"}},
		{"Edit", map[string]any{"file_path": home + "/config.json", "old_string": "a", "new_string": "b"}},
		{"MultiEdit", map[string]any{"file_path": "~/.pwnterm/config.json", "edits": []any{}}},
	} {
		msg := decisionDenied(t, app, tc.tool, tc.args)
		if !strings.Contains(msg, "PwnTerm home directory") {
			t.Fatalf("untainted %s to PwnTerm home was not hard-blocked: %q", tc.tool, msg)
		}
	}
	// 4) Benign tools/commands are not caught by the home guard.
	if msg := decisionDenied(t, app, "Bash", map[string]any{"command": "echo hello"}); msg != "" {
		t.Fatalf("benign Bash was denied by the home guard: %q", msg)
	}
	normal := app.config.Cwd + "/notes.txt"
	if msg := decisionDenied(t, app, "Write", map[string]any{"file_path": normal, "contents": "hello"}); strings.Contains(msg, "PwnTerm home directory") {
		t.Fatalf("normal workspace Write was blocked by the home guard: %q", msg)
	}
}

// TestProxyProfileTaskDefaultDoesNotBreakFleetNodeVia covers MUST-FIX (5): a
// task default profile must not turn node/via calls into proxy/node conflicts.
func TestProxyProfileTaskDefaultDoesNotBreakFleetNodeVia(t *testing.T) {
	target := startCLIProxyTarget(t)
	proxyA := startCLIMockProxy(t, target.host)
	proxyB := startCLIMockProxy(t, target.host)
	app := newProxyCLIApp(t, map[string]settings.ProxyProfile{
		"profile-a": {URL: "http://" + proxyA.addr()},
		"profile-b": {URL: "http://" + proxyB.addr()},
	})
	setCLIGlobalProxyA(t, app, proxyA)
	bindProxyTestTask(t, app, "profile-b", []string{"profile-b"})
	targetURL := target.srv.URL + "/probe"

	// canUseTool must not deny a node-targeted call because of the local task default.
	mustAllow(t, app, "http_request", map[string]any{"url": targetURL, "node": "worker-1"})
	// The call proceeds to the Fleet path (no coordinator => fleet error), NOT a
	// proxy_profile/node-via conflict.
	_, err := callToolJSON(t, appTool(t, app, "http_request"), context.Background(), map[string]any{"url": targetURL, "node": "worker-1"})
	if err == nil || !strings.Contains(err.Error(), "fleet coordinator") || strings.Contains(err.Error(), "cannot be combined with node/via") {
		t.Fatalf("http_request(node=...) with task default = %v, want fleet path (no proxy/node conflict)", err)
	}
	if proxyB.count() != 0 || proxyA.count() != 0 || target.hits.Load() != 0 {
		t.Fatalf("node-targeted request used local proxies A=%d B=%d target=%d", proxyA.count(), proxyB.count(), target.hits.Load())
	}
	// An explicit proxy_profile still conflicts with node/via (never ignored).
	msg := decisionDenied(t, app, "http_request", map[string]any{"url": targetURL, "node": "worker-1", "proxy_profile": "profile-b"})
	if !strings.Contains(msg, "cannot be combined with node/via") {
		t.Fatalf("explicit proxy_profile + node denial = %q", msg)
	}
	// Agent(node=...) with task default runs with no inherited profile.
	var got tools.AgentRunRequest
	agent := tools.NewAgentTool(nil, func(ctx context.Context, req tools.AgentRunRequest, prompt string) (string, error) {
		got = req
		return "AGENT_OK", nil
	})
	mustAllow(t, app, "Agent", map[string]any{"description": "d", "prompt": "p", "node": "worker-1"})
	res, err := callToolJSON(t, agent, context.Background(), map[string]any{"description": "d", "prompt": "p", "node": "worker-1"})
	if err != nil || res.Error != nil {
		t.Fatalf("Agent(node=...) with task default failed: err=%v result=%+v", err, res)
	}
	if got.ProxyProfile != "" {
		t.Fatalf("task-default profile leaked into node-pinned Agent run: ProxyProfile=%q", got.ProxyProfile)
	}
	// Bash(via=...) with task default must use the legacy relay path, never a
	// proxy_profile/node-via conflict and never the local task-default profile.
	bashRes, _ := callToolJSON(t, appTool(t, app, "Bash"), context.Background(), map[string]any{"command": "echo hi", "via": "relay-1"})
	if bashRes != nil && bashRes.Error != nil && strings.Contains(bashRes.Error.Error(), "cannot be combined with node/via") {
		t.Fatalf("Bash(via=...) with task default wrongly reported a proxy/node-via conflict: %v", bashRes.Error)
	}
	if proxyB.count() != 0 {
		t.Fatalf("Bash(via=...) with task default used the local profile B: %d", proxyB.count())
	}
}

// TestProxyProfileWebFetchUsesRunTaskScope covers MUST-FIX (5): WebFetch scope
// validation must read the explicit run task from ctx, not the UI-active task.
func TestProxyProfileWebFetchUsesRunTaskScope(t *testing.T) {
	target := startCLIProxyTarget(t)
	app := newProxyCLIApp(t, nil)
	taskA := createProxyTaskWithScope(t, app, []string{"localhost"}, "", nil)
	taskB := createProxyTaskWithScope(t, app, []string{"127.0.0.1"}, "", nil)
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bind task A: %v", err)
	}
	runCtx := tools.WithProxyRunScope(context.Background(), tools.ProxyRunScope{TaskID: taskB.ID})
	targetURL := target.srv.URL + "/probe"

	// Active task A scope is localhost; explicit run task B scope is 127.0.0.1.
	if err := app.webFetchScopeCheck(context.Background(), targetURL); err == nil {
		t.Fatal("active task A scope should not allow 127.0.0.1")
	}
	if err := app.webFetchScopeCheck(runCtx, targetURL); err != nil {
		t.Fatalf("run task B scope should allow 127.0.0.1: %v", err)
	}
	wf := appTool(t, app, "WebFetch")
	res, err := callToolJSON(t, wf, runCtx, map[string]any{"url": targetURL})
	if err != nil || res.Error != nil {
		t.Fatalf("WebFetch with run task B: err=%v result=%+v", err, res)
	}
	if out := fmt.Sprint(res.Output); !strings.Contains(out, "TARGET_OK") {
		t.Fatalf("WebFetch with run task B did not reach B-scoped target: %q", out)
	}
}
