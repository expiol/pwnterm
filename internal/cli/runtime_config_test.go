package cli

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/settings"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func startMinimalSOCKS5(t *testing.T, targetAddr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				methods := make([]byte, int(hdr[1]))
				_, _ = io.ReadFull(conn, methods)
				_, _ = conn.Write([]byte{0x05, 0x00})

				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(conn, reqHdr); err != nil {
					return
				}
				switch reqHdr[3] {
				case 0x01:
					_, _ = io.ReadFull(conn, make([]byte, 6))
				case 0x03:
					lb := make([]byte, 1)
					_, _ = io.ReadFull(conn, lb)
					_, _ = io.ReadFull(conn, make([]byte, int(lb[0])+2))
				}
				up, err := net.Dial("tcp", targetAddr)
				if err != nil {
					var zeroPort [2]byte
					binary.BigEndian.PutUint16(zeroPort[:], 0)
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(up, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, up); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln
}

func TestAgentConfigureEngagementAndRuntimeSettings(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)

	app := NewApp(&Config{
		Cwd:             cwd,
		RetryMax:        -1,
		RetryBaseMs:     -1,
		RetryMaxDelayMs: -1,
		ProviderRetries: -1,
	}, "1.0.6")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	rps := 4.5
	allowPriv := true
	wafRatio := 0.5
	maxTurns := 80
	maxCost := 3.5
	out, err := app.ConfigureEngagement(context.Background(), tools.EngagementConfigRequest{
		Goal:            "Internal API authorization audit",
		Name:            "corp-api",
		Category:        "api",
		IncludeScope:    []string{"api.corp.internal"},
		ExcludeScope:    []string{"api.corp.internal/admin/reset"},
		AllowedPorts:    []int{80, 443, 8443},
		AllowPrivateIPs: &allowPriv,
		MaxRPS:          &rps,
		WAFErrorRatio:   &wafRatio,
		MaxTotalTurns:   &maxTurns,
		MaxCostUSD:      &maxCost,
		AutonomousGoal:  "Verify all BOLA endpoints",
		Workflow:        "recon",
	}, app.canUseTool)
	if err != nil {
		t.Fatalf("ConfigureEngagement: %v", err)
	}
	if !strings.Contains(out, "max_rps=4.5") || !strings.Contains(out, "allow_private_ips=true") {
		t.Fatalf("missing network policy summary in output:\n%s", out)
	}
	tk, err := app.Platform().Store().GetTask(context.Background(), app.Task().ID)
	if err != nil {
		t.Fatalf("GetTask: %v", err)
	}
	if tk.ScopePolicy.MaxRPS != 4.5 || !tk.ScopePolicy.AllowPrivateIPs || len(tk.ScopePolicy.AllowedPorts) != 3 || tk.Budget.MaxTotalTurns != 80 {
		t.Fatalf("persisted policy/budget mismatch: policy=%+v budget=%+v", tk.ScopePolicy, tk.Budget)
	}
	if goal, ok := app.goalManager.Current(); !ok || !strings.Contains(goal.Text, "Verify all BOLA endpoints") {
		t.Fatalf("autonomous goal not set: %+v ok=%v", goal, ok)
	}

	// Export ZIP bundle via configure_engagement(action="report", report_format="bundle").
	bundleMsg, err := app.ConfigureEngagement(context.Background(), tools.EngagementConfigRequest{
		Action:       "report",
		ReportFormat: "bundle",
	}, app.canUseTool)
	if err != nil || !strings.Contains(bundleMsg, ".zip") {
		t.Fatalf("bundle export failed: msg=%q err=%v", bundleMsg, err)
	}

	// Update runtime settings via ConfigureRuntime.
	newTurns := 150
	newWindow := 240000
	newReserve := 8000
	newKeep := 10000
	newRetry := 5
	lang := "Chinese"
	mouseOff := false
	rtOut, err := app.ConfigureRuntime(context.Background(), tools.RuntimeConfigRequest{
		Action:               "update",
		PromptStyle:          "relaxed",
		Workflow:             "attack",
		MaxTurns:             &newTurns,
		ContextWindow:        &newWindow,
		ContextReserveTokens: &newReserve,
		KeepRecentTokens:     &newKeep,
		RetryMax:             &newRetry,
		Language:             &lang,
		MouseSelect:          &mouseOff,
	}, app.canUseTool)
	if err != nil {
		t.Fatalf("ConfigureRuntime update: %v", err)
	}
	if !strings.Contains(rtOut, "prompt_style -> relaxed") || !strings.Contains(rtOut, "max_turns -> 150") ||
		!strings.Contains(rtOut, "context_window -> 240,000 tokens") {
		t.Fatalf("unexpected ConfigureRuntime output:\n%s", rtOut)
	}
	if app.effective.ContextWindow != 240000 || app.effective.ContextReserveTokens != 8000 || app.effective.KeepRecentTokens != 10000 {
		t.Fatalf("effective token context = window %d reserve %d keep %d", app.effective.ContextWindow, app.effective.ContextReserveTokens, app.effective.KeepRecentTokens)
	}
	if app.mouseSelectMode {
		t.Fatal("mouseSelectMode should be false after update")
	}

	// Security check: escalating permission_mode to bypassPermissions without
	// operator approval in non-auto-approve print mode must be denied!
	app.config.PrintMode = true
	app.config.AutoApprove = false
	if _, err := app.ConfigureRuntime(context.Background(), tools.RuntimeConfigRequest{
		Action:         "update",
		PermissionMode: "bypassPermissions",
	}, app.canUseTool); err == nil {
		t.Fatal("escalating permission_mode without operator approval should have been declined")
	}
}

func TestPinnedProxySessionMemoryAndDisconnectWipe(t *testing.T) {
	home := t.TempDir()
	cwd := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "TARGET_THROUGH_PROXY_ONLY")
	}))
	defer target.Close()
	targetHostPort := strings.TrimPrefix(target.URL, "http://")

	socksLn := startMinimalSOCKS5(t, targetHostPort)

	app := NewApp(&Config{
		Cwd:             cwd,
		AutoApprove:     true,
		RetryMax:        -1,
		RetryBaseMs:     -1,
		RetryMaxDelayMs: -1,
		ProviderRetries: -1,
	}, "1.0.6")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	// Bind scope for virtual target.
	if _, err := app.ConfigureEngagement(context.Background(), tools.EngagementConfigRequest{
		Goal:         "Proxy lockdown test",
		IncludeScope: []string{"pinned-target.example"},
	}, app.canUseTool); err != nil {
		t.Fatalf("ConfigureEngagement: %v", err)
	}

	// Pin proxy via ConfigureRuntime (default ProxySave=false -> session-only memory!).
	proxyURL := "socks5://" + socksLn.Addr().String()
	incLLM := true
	if _, err := app.ConfigureRuntime(context.Background(), tools.RuntimeConfigRequest{
		Action:          "proxy",
		ProxyAction:     "set",
		ProxyURL:        proxyURL,
		ProxyIncludeLLM: &incLLM,
		ProxySave:       false,
	}, app.canUseTool); err != nil {
		t.Fatalf("ConfigureRuntime proxy set: %v", err)
	}

	// Verify config.json on disk did NOT persist the session-only proxy URL!
	loadedCfg, err := settings.Load()
	if err != nil {
		t.Fatalf("settings.Load: %v", err)
	}
	if loadedCfg.Proxy.URL != "" {
		t.Fatalf("session-only proxy leaked to disk config.json: %q", loadedCfg.Proxy.URL)
	}

	// Verify native http_request tool routes through the pinned proxy (virtual domain works without DNS!).
	var httpTool types.Tool
	for _, tl := range app.activeSessionTools() {
		if tl.Name() == "http_request" {
			httpTool = tl
			break
		}
	}
	if httpTool == nil {
		t.Fatal("http_request tool not mounted")
	}
	res, err := httpTool.Call(context.Background(), json.RawMessage(`{"url":"http://pinned-target.example/ping"}`), &types.ToolContext{ToolUseId: "h1"}, app.canUseTool, nil, nil)
	if err != nil || res == nil || !strings.Contains(fmt.Sprint(res.Output), "TARGET_THROUGH_PROXY_ONLY") {
		t.Fatalf("http_request through pinned proxy failed: res=%+v err=%v", res, err)
	}

	// Create a scratchpad file and open a persistent interactive session to verify disconnect wipe.
	scratchFile := filepath.Join(storage.Current().ScratchpadDir, "sensitive-scan.txt")
	if err := os.WriteFile(scratchFile, []byte("ephemeral"), 0o600); err != nil {
		t.Fatalf("write scratchFile: %v", err)
	}
	if _, err := app.SessionManager().Open(context.Background(), app.Task().ID, "shell", "sleep 30", cwd); err != nil {
		t.Fatalf("open persistent session: %v", err)
	}

	woke := make(chan int, 1)
	app.proxyAlertMu.Lock()
	app.proxyDisconnectHook = func(_ egress.UpstreamStatus, cleared int) {
		select {
		case woke <- cleared:
		default:
		}
	}
	app.proxyAlertMu.Unlock()

	// Drop the upstream proxy and trigger a dial via http_request -> instant kill-switch + wipe!
	_ = socksLn.Close()
	_, dialErr := httpTool.Call(context.Background(), json.RawMessage(`{"url":"http://pinned-target.example/after-drop"}`), &types.ToolContext{ToolUseId: "h2"}, app.canUseTool, nil, nil)
	if dialErr == nil || !strings.Contains(dialErr.Error(), "kill-switch locked") {
		t.Fatalf("http_request after proxy drop = %v, want kill-switch locked error", dialErr)
	}

	select {
	case <-woke:
	case <-time.After(2 * time.Second):
		t.Fatal("proxyDisconnectHook did not fire on proxy drop")
	}

	// Scratchpad must be wiped empty.
	if _, err := os.Stat(scratchFile); !os.IsNotExist(err) {
		t.Fatalf("scratchpad file %s was not cleared on proxy disconnect", scratchFile)
	}
	// Persistent session must be terminated.
	for _, s := range app.SessionManager().List("") {
		if s.Running {
			t.Fatalf("persistent session %s still running after proxy disconnect", s.ID)
		}
	}
	// Task must be paused and gateway locked.
	if !app.EgressGateway().UpstreamStatus().Locked {
		t.Fatal("gateway should remain fail-closed LOCKED after disconnect")
	}
	freshTask, _ := app.Platform().Store().GetTask(context.Background(), app.Task().ID)
	if freshTask.Status != platform.TaskPaused {
		t.Fatalf("task status = %q, want paused after proxy disconnect", freshTask.Status)
	}
}

func TestAgentDrivenProxyProbeAndCleanModelPicker(t *testing.T) {
	if hasExternalScopeTarget([]string{"localhost:8080", "127.0.0.1:9000", "192.168.1.10", "10.0.0.0/8", "api.acme.test", "app.local"}) {
		t.Fatal("local/private/test scope targets should not be classified as external")
	}
	if !hasExternalScopeTarget([]string{"localhost:8080", "api.acme.com"}) {
		t.Fatal("public domain api.acme.com should be classified as external")
	}
	if !hasExternalScopeTarget([]string{"203.0.113.10:8443"}) {
		t.Fatal("public IP should be classified as external")
	}

	t.Setenv("PWNTERM_HOME", t.TempDir())
	app := NewApp(&Config{
		Cwd:             t.TempDir(),
		RetryMax:        -1,
		RetryBaseMs:     -1,
		RetryMaxDelayMs: -1,
		ProviderRetries: -1,
	}, "2.0.2")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	// /model onboarding picker stays minimal (no manual /proxy clutter row), while keeping model context badges.
	spec := app.onboardingPickerSpec()
	foundCtxBadge := false
	for _, item := range spec.Items {
		if item.Execute == "/proxy" {
			t.Fatalf("onboarding picker should not expose manual /proxy row; proxy is agent-driven via pwnterm-settings")
		}
		if item.Value == "deepseek/deepseek-flash" && strings.Contains(item.Detail, "1M ctx") {
			foundCtxBadge = true
		}
	}
	if !foundCtxBadge {
		t.Fatalf("onboarding picker missing 1M ctx badge on deepseek-flash")
	}

	// Agent pre-flight probe auto-detects bare host:port SOCKS5 listener without mutating pinned state.
	socksLn := startMinimalSOCKS5(t, "127.0.0.1:9")
	defer socksLn.Close()
	probeReq := tools.RuntimeConfigRequest{
		Action:      "proxy",
		ProxyAction: "probe",
		ProxyURL:    socksLn.Addr().String(),
	}
	if runtimeRequestMutates(probeReq) {
		t.Fatal("loopback proxy probe should be classified as non-mutating")
	}
	if !runtimeRequestMutates(tools.RuntimeConfigRequest{Action: "proxy", ProxyAction: "probe", ProxyURL: "socks5://203.0.113.9:1080"}) {
		t.Fatal("external proxy probe should require confirmation")
	}
	probeOut, err := app.ConfigureRuntime(context.Background(), probeReq, app.canUseTool)
	if err != nil {
		t.Fatalf("ConfigureRuntime probe: %v", err)
	}
	if !strings.Contains(probeOut, "Proxy probe OK:") || !strings.Contains(probeOut, "socks5h") {
		t.Fatalf("unexpected probe output:\n%s", probeOut)
	}
	if app.EgressGateway().UpstreamStatus().Enabled {
		t.Fatal("probe must not pin or mutate active upstream proxy")
	}

	// Setting bare host:port auto-resolves protocol and pins cleanly.
	setOut, err := app.ConfigureRuntime(context.Background(), tools.RuntimeConfigRequest{
		Action:      "proxy",
		ProxyAction: "set",
		ProxyURL:    socksLn.Addr().String(),
	}, app.canUseTool)
	if err != nil {
		t.Fatalf("ConfigureRuntime set bare host:port: %v", err)
	}
	if !strings.Contains(setOut, "Hard-pinned outbound egress proxy active") || !app.EgressGateway().UpstreamStatus().Enabled {
		t.Fatalf("expected pinned proxy active, got:\n%s", setOut)
	}
}
