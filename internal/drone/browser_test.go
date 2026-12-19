package drone

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/fleet"
	"github.com/expiol/pwnterm/internal/platform"
)

func droneBrowserTestPayload(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	return raw
}

func TestDroneBrowserCommandValidation(t *testing.T) {
	noChrome := filepath.Join(t.TempDir(), "no-such-chrome")
	d, coord, _ := testDrone(t, Config{ID: "rt_browser", Name: "browser-test", Role: "worker", BrowserChromePath: noChrome})
	d.roeMu.Lock()
	d.roe["task-url"] = fleet.RoESyncPayload{
		TaskID: "task-url", RoEHash: "hash-url",
		ScopePolicy: platform.ScopePolicy{Include: []string{"*"}, AllowPrivateIPs: true},
	}
	d.roeMu.Unlock()

	send := func(reqID, action string, payload any) frame {
		t.Helper()
		coordWrite(t, coord, frame{Type: "command", ReqID: reqID, Command: &command{Action: action, Payload: droneBrowserTestPayload(t, payload)}})
		return coordReadAck(t, coord)
	}

	ack := send("b-open-notask", "browser_open", map[string]any{})
	if ack.AckOK || !strings.Contains(ack.AckErr, "requires taskId") {
		t.Fatalf("browser_open without taskId = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	ack = send("b-open-noroe", "browser_open", fleet.RemoteBrowserOpenRequest{TaskID: "task-unsynced"})
	if ack.AckOK || !strings.Contains(ack.AckErr, "no RoE synced") {
		t.Fatalf("browser_open without synced RoE = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	ack = send("b-open-badurl", "browser_open", fleet.RemoteBrowserOpenRequest{TaskID: "task-url", RoEHash: "hash-url", URL: "file:///etc/passwd"})
	if ack.AckOK || !strings.Contains(ack.AckErr, "unsupported URL scheme") {
		t.Fatalf("browser_open non-http URL = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	// With a synced RoE and a valid URL the drone still fails cleanly when no
	// Chrome executable is available (this test config points at a missing one).
	ack = send("b-open-nochrome", "browser_open", fleet.RemoteBrowserOpenRequest{TaskID: "task-url", RoEHash: "hash-url", URL: "http://target.test/"})
	if ack.AckOK || !strings.Contains(ack.AckErr, "chrome executable") {
		t.Fatalf("browser_open without Chrome = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	ack = send("b-action-nosession", "browser_action", fleet.RemoteBrowserActionRequest{
		TaskID: "task-x", SessionID: "br_missing", Action: "snapshot",
	})
	if ack.AckOK || !strings.Contains(ack.AckErr, "not found") {
		t.Fatalf("browser_action unknown session = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	ack = send("b-action-nosessionid", "browser_action", fleet.RemoteBrowserActionRequest{TaskID: "task-x", Action: "snapshot"})
	if ack.AckOK || !strings.Contains(ack.AckErr, "requires sessionId") {
		t.Fatalf("browser_action without sessionId = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	ack = send("b-close-missing", "browser_close", fleet.RemoteBrowserCloseRequest{TaskID: "task-x", SessionID: "br_missing"})
	if ack.AckOK || !strings.Contains(ack.AckErr, "not found") {
		t.Fatalf("browser_close unknown session = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}

	// Unknown browser action is rejected by the action dispatcher.
	ack = send("b-close-nosessionid", "browser_close", fleet.RemoteBrowserCloseRequest{TaskID: "task-x"})
	if ack.AckOK || !strings.Contains(ack.AckErr, "requires sessionId") {
		t.Fatalf("browser_close without sessionId = ok=%v err=%q", ack.AckOK, ack.AckErr)
	}
}

func TestDroneBrowserSessionTaskOwnership(t *testing.T) {
	d, err := New(Config{ID: "rt_browser_own", Name: "browser-own", Role: "worker", BrowserChromePath: filepath.Join(t.TempDir(), "no-chrome")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()

	// Seed a session handle with no live Chrome process so ownership and
	// closed-session checks can be exercised without launching a browser.
	mgr := browser.NewManager(browser.Config{ChromePath: filepath.Join(t.TempDir(), "no-chrome")})
	d.browserMu.Lock()
	d.browserSessions["br_owned"] = &droneBrowserSession{id: "br_owned", taskID: "task-a", manager: mgr}
	d.browserMu.Unlock()

	raw, _ := json.Marshal(fleet.RemoteBrowserActionRequest{TaskID: "task-b", SessionID: "br_owned", Action: "snapshot"})
	if _, err := d.browserAction(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "different task") {
		t.Fatalf("cross-task browser_action error = %v, want different task", err)
	}
	raw, _ = json.Marshal(fleet.RemoteBrowserActionRequest{TaskID: "task-a", SessionID: "br_owned", Action: "snapshot"})
	if _, err := d.browserAction(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("closed browser_action error = %v, want closed", err)
	}
	raw, _ = json.Marshal(fleet.RemoteBrowserCloseRequest{TaskID: "task-b", SessionID: "br_owned"})
	if _, err := d.browserClose(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "different task") {
		t.Fatalf("cross-task browser_close error = %v, want different task", err)
	}
	if _, _, err := d.lookupBrowserSession("br_owned", ""); err == nil || !strings.Contains(err.Error(), "requires taskId") {
		t.Fatalf("empty-task lookup error = %v, want requires taskId", err)
	}
	raw, _ = json.Marshal(fleet.RemoteBrowserActionRequest{TaskID: "task-a", SessionID: "br_missing", Action: "bogus"})
	if _, err := d.browserAction(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "unknown remote browser action") {
		t.Fatalf("unknown browser action was not rejected: %v", err)
	}
}

// TestDroneBrowserScopeGatewayEnforcesSyncedTaskScope verifies the per-session
// egress gateway used by node-only remote browser sessions: traffic is allowed
// within the synced ScopePolicy, denied outside it, and denied when no RoE is
// synced for the task.
func TestDroneBrowserScopeGatewayEnforcesSyncedTaskScope(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SCOPE-OK")
	}))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SHOULD-NOT-BE-REACHED")
	}))
	defer other.Close()
	parsedTarget, err := url.Parse(target.URL)
	if err != nil {
		t.Fatalf("parse target: %v", err)
	}

	d, err := New(Config{ID: "rt_browser_scope", Name: "browser-scope", Role: "worker", BrowserChromePath: filepath.Join(t.TempDir(), "no-chrome")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()

	d.roeMu.Lock()
	d.roe["task-ok"] = fleet.RoESyncPayload{
		TaskID:  "task-ok",
		RoEHash: "roe-hash-1",
		ScopePolicy: platform.ScopePolicy{
			Include:         []string{parsedTarget.Host},
			AllowPrivateIPs: true,
		},
	}
	d.roeMu.Unlock()

	proxyClient := func(gwHTTPURL string) *http.Client {
		pu, perr := url.Parse(gwHTTPURL)
		if perr != nil {
			t.Fatalf("parse proxy URL %q: %v", gwHTTPURL, perr)
		}
		return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	}

	gw, err := d.newBrowserScopeGateway("task-ok", nil)
	if err != nil {
		t.Fatalf("newBrowserScopeGateway: %v", err)
	}
	defer func() { _ = gw.Close() }()
	client := proxyClient(gw.HTTPProxyURL())

	resp, err := client.Get(target.URL + "/allowed")
	if err != nil {
		t.Fatalf("in-scope request through browser gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "SCOPE-OK" {
		t.Fatalf("in-scope response = %d %q", resp.StatusCode, string(body))
	}

	// Use a different hostname (localhost) for the out-of-scope target: the
	// policy includes only the 127.0.0.1 host.
	blockedURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1) + "/blocked"
	resp, err = client.Get(blockedURL)
	if err != nil {
		t.Fatalf("out-of-scope request through browser gateway: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "outside authorized include scope") {
		t.Fatalf("out-of-scope response = %d %q, want 403 scope denial", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), "SHOULD-NOT-BE-REACHED") {
		t.Fatalf("out-of-scope request reached the target")
	}

	missing, err := d.newBrowserScopeGateway("task-missing", nil)
	if err != nil {
		t.Fatalf("newBrowserScopeGateway(missing): %v", err)
	}
	defer func() { _ = missing.Close() }()
	resp, err = proxyClient(missing.HTTPProxyURL()).Get(target.URL + "/allowed")
	if err != nil {
		t.Fatalf("no-RoE request through browser gateway: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "no synced RoE") {
		t.Fatalf("no-RoE response = %d %q, want 403 no synced RoE", resp.StatusCode, string(body))
	}
}

func TestDroneBrowserGatewayHonorsFullRoEKillSwitch(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ROE-OK")
	}))
	defer target.Close()

	d, err := New(Config{ID: "rt_browser_roe", Name: "browser-roe", Role: "worker", BrowserChromePath: filepath.Join(t.TempDir(), "no-chrome")})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer d.closeBrowserSessions()
	defer func() { _ = d.egress.Close() }()

	roe := platform.DefaultConservativeRoE("task-kill", []string{"127.0.0.1"}, nil)
	roe.Targets.AllowPrivateIPs = true
	roe.Authorization.KillSwitch = true
	ver := platform.RoEVersion{ID: "roe_kill", TaskID: "task-kill", Version: 1, Status: "active", Hash: "hash-kill", RoE: roe}
	d.roeMu.Lock()
	d.roe["task-kill"] = fleet.RoESyncPayload{
		TaskID: "task-kill", RoEHash: ver.Hash, ScopePolicy: roe.DeriveScopePolicy(), RoE: &ver,
	}
	d.roeMu.Unlock()

	gw, err := d.newBrowserScopeGateway("task-kill", nil)
	if err != nil {
		t.Fatalf("newBrowserScopeGateway: %v", err)
	}
	pu, _ := url.Parse(gw.HTTPProxyURL())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}}
	resp, err := client.Get(target.URL + "/allowed")
	if err != nil {
		t.Fatalf("GET through kill-switch gateway: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = gw.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("kill-switch gateway response = %d %q, want 403", resp.StatusCode, string(body))
	}
	if !strings.Contains(strings.ToLower(string(body)), "kill") {
		t.Fatalf("kill-switch denial body = %q, want kill-switch reason", string(body))
	}
}
