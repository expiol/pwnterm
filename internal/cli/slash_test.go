package cli

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/tools"
)

func newSlashTestApp(t *testing.T) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, key := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PWNTERM_MODEL", "OPENAI_MODEL", "PWNTERM_PROMPT_STYLE"} {
		t.Setenv(key, "")
	}
	app := NewApp(&Config{Cwd: t.TempDir(), PrintMode: true}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

func TestSlashToolsListAndInstall(t *testing.T) {
	app := newSlashTestApp(t)
	out, handled, exit := app.handleSlash("/tools list vuln")
	if !handled || exit || !strings.Contains(out, "nuclei") {
		t.Fatalf("tools list = %q handled=%v exit=%v", out, handled, exit)
	}
	out, handled, _ = app.handleSlash("/tools install nuclei")
	if !handled || !strings.Contains(out, "adapter installed") {
		t.Fatalf("tools install = %q handled=%v", out, handled)
	}
	if !app.CatalogManager().Installed("nuclei") {
		t.Fatal("nuclei not reported installed")
	}
}

func TestSlashPromptAndTaskFlow(t *testing.T) {
	app := newSlashTestApp(t)
	out, _, _ := app.handleSlash("/prompt guarded")
	if !strings.Contains(out, "guarded") {
		t.Fatalf("prompt guarded = %q", out)
	}
	out, _, _ = app.handleSlash(`/task create "assess example.com" scope=example.com`)
	if !strings.Contains(out, "created and bound task") {
		t.Fatalf("task create = %q", out)
	}
	if app.Task() == nil {
		t.Fatal("task not bound")
	}
	out, _, _ = app.handleSlash("/report markdown")
	if !strings.Contains(out, "report written") {
		t.Fatalf("report = %q", out)
	}
	out, _, _ = app.handleSlash("/report zip")
	if !strings.Contains(out, "Evidence bundle written") || !strings.Contains(out, "SHA-256 manifest") {
		t.Fatalf("/report zip = %q", out)
	}
	out, _, _ = app.handleSlash("/status")
	if !strings.Contains(out, "guarded") || !strings.Contains(out, "task:") {
		t.Fatalf("status = %q", out)
	}
}

func TestSlashContextAndCompact(t *testing.T) {
	app := newSlashTestApp(t)
	out, handled, exit := app.handleSlash("/context")
	if !handled || exit {
		t.Fatalf("context not handled correctly: handled=%v exit=%v", handled, exit)
	}
	if !strings.Contains(out, "context:") || !strings.Contains(out, "tokens") || !strings.Contains(out, "window") {
		t.Fatalf("unexpected /context output: %q", out)
	}
	out, handled, exit = app.handleSlash("/compact")
	if !handled || exit {
		t.Fatalf("compact not handled correctly: handled=%v exit=%v", handled, exit)
	}
	if !strings.Contains(out, "nothing to compact") && !strings.Contains(out, "context compacted") {
		t.Fatalf("unexpected /compact output: %q", out)
	}
}

func TestSlashContextSetPersistsBudget(t *testing.T) {
	app := newSlashTestApp(t)
	out, handled, exit := app.handleSlash("/context set 123456")
	if !handled || exit || !strings.Contains(out, "123,456") {
		t.Fatalf("/context set = %q handled=%v exit=%v", out, handled, exit)
	}
	if app.Settings().ContextWindow != 123456 {
		t.Fatalf("persisted context window = %d, want 123456", app.Settings().ContextWindow)
	}
	status := app.QueryEngine().ContextStatus()
	if status.WindowTokens != 123456 {
		t.Fatalf("engine window = %d, want 123456", status.WindowTokens)
	}
	out, _, _ = app.handleSlash("/context set 100")
	if !strings.Contains(out, "minimum 2048") {
		t.Fatalf("small window validation = %q", out)
	}
	out, _, _ = app.handleSlash("/context set 300k")
	if !handled || !strings.Contains(out, "300,000") {
		t.Fatalf("/context set 300k = %q", out)
	}
	if app.Settings().ContextWindow != 300000 {
		t.Fatalf("300k window not persisted: %d", app.Settings().ContextWindow)
	}
	out, _, _ = app.handleSlash("/context set 1m")
	if !strings.Contains(out, "1,000,000") {
		t.Fatalf("/context set 1m = %q", out)
	}
	if app.Settings().ContextWindow != 1000000 {
		t.Fatalf("1m window not persisted: %d", app.Settings().ContextWindow)
	}
	out, _, _ = app.handleSlash("/context auto")
	if !strings.Contains(out, "auto") {
		t.Fatalf("/context auto = %q", out)
	}
	if app.Settings().ContextWindow != 0 {
		t.Fatalf("/context auto did not clear override: %d", app.Settings().ContextWindow)
	}
}

func TestSlashBoardAndOptInWebCompanion(t *testing.T) {
	app := newSlashTestApp(t)

	// Default CLI starts with Web companion OFF (pure CLI mode)
	st, handled, _ := app.handleSlash("/web status")
	if !handled || !strings.Contains(st, "off (pure CLI mode") {
		t.Fatalf("expected web off by default, got %q", st)
	}

	_, _, _ = app.handleSlash(`/task create "assess acme.test" scope=*.acme.test,!pay.acme.test`)
	boardOut, handled, _ := app.handleSlash("/board")
	if !handled || !strings.Contains(boardOut, "Live Situation Board") || !strings.Contains(boardOut, "pay.acme.test") {
		t.Fatalf("unexpected /board output: %q", boardOut)
	}

	// Attach encrypted TLS 1.3 Web companion on-demand inside the CLI
	startOut, _, _ := app.handleSlash("/web start 127.0.0.1:0 --tls")
	if !strings.Contains(startOut, "web companion attached: https://") || !strings.Contains(startOut, "tls 1.3 cert sha256:") {
		t.Fatalf("unexpected /web start output: %q", startOut)
	}

	// Detach cleanly without exiting CLI
	stopOut, _, exit := app.handleSlash("/web stop")
	if exit || !strings.Contains(stopOut, "web companion stopped") {
		t.Fatalf("unexpected /web stop output: %q exit=%v", stopOut, exit)
	}

	// Test /remote qr zero-flag flow (renders scannable terminal QR + one-click #t= link)
	qrOut, handled, _ := app.handleSlash("/remote qr")
	if !handled || !strings.Contains(qrOut, "Encrypted Mobile / Remote Companion Active") || !strings.Contains(qrOut, "/#t=") || !strings.Contains(qrOut, "█") {
		t.Fatalf("unexpected /remote qr output:\n%s", qrOut)
	}
	_, _, _ = app.handleSlash("/remote stop")
}

func TestDynamicToolSurfacePruningAndClipboardShortcuts(t *testing.T) {
	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_NO_BROWSER", "1")
	app := newSlashTestApp(t)

	// 1. Unbound session mounts compact core toolset (24 tools including task controls, browser,
	// configure_*, plugin_search/plugin_install, and deferred tool_install).
	if got := len(app.activeSessionTools()); got != 24 {
		t.Fatalf("unbound active tools = %d, want 24", got)
	}
	if total := len(app.AgentTools()); total != 84 {
		t.Fatalf("full registered tool count = %d, want 84 (includes run_oracle, search_worker_traces, oast/secops v1+v2+offline-triage primitives, the 6 v3.3 c2_* broker tools, the 2 v3.5.1 agent plugin tools and tool_install)", total)
	}

	// 2. Natural-language configure_engagement binds task + scope/exclusions and mounts all 61 workbench tools!
	cfgOut, err := app.ConfigureEngagement(app.ctx, tools.EngagementConfigRequest{
		Goal:         "对 api.acme.test 做认证与越权测试",
		IncludeScope: []string{"api.acme.test"},
		ExcludeScope: []string{"api.acme.test/admin", "*/logout*"},
	}, nil)
	if err != nil {
		t.Fatalf("ConfigureEngagement error: %v", err)
	}
	if !strings.Contains(cfgOut, "api.acme.test") || !strings.Contains(cfgOut, "!api.acme.test/admin") || !strings.Contains(cfgOut, "!*/logout*") {
		t.Fatalf("unexpected ConfigureEngagement summary:\n%s", cfgOut)
	}
	if got := len(app.activeSessionTools()); got != 78 {
		t.Fatalf("bound attack active tools = %d, want 78", got)
	}
	_, _, _ = app.handleSlash("/mode audit")
	if got := len(app.activeSessionTools()); got != 50 {
		t.Fatalf("bound audit active tools = %d, want 50", got)
	}
	_, _, _ = app.handleSlash("/mode report")
	if got := len(app.activeSessionTools()); got != 23 {
		t.Fatalf("bound report active tools = %d, want 23", got)
	}

	// 3. Extract code blocks & URLs from assistant markdown -> test /copy (OSC 52) & /open
	app.recordArtifactsFromAssistant("See https://portal.acme.test/login\n```bash\ncurl -i https://portal.acme.test/api\n```")
	links := app.recentLinksSnapshot()
	if len(links) == 0 || links[0].URL != "https://portal.acme.test/api" {
		t.Fatalf("recorded links = %+v", links)
	}
	openOut, _, _ := app.handleSlash("/open")
	if !strings.Contains(openOut, "opened https://portal.acme.test/api") {
		t.Fatalf("/open output = %q", openOut)
	}
	var oscBuf strings.Builder
	copyMsg := app.copyCommand(nil, &oscBuf)
	if !strings.Contains(copyMsg, "Copied code block") || !strings.Contains(oscBuf.String(), "\x1b]52;c;") {
		t.Fatalf("copyCommand = %q osc=%q", copyMsg, oscBuf.String())
	}

	// 4. Screen mirror + SGR mouse drag selection extraction
	mirror := newScreenMirror(nil, 60, 10)
	_, _ = mirror.Write([]byte("line one target-token-12345\r\nsecond line"))
	if sel := mirror.extractSelection(10, 1, 27, 1); sel != "target-token-12345" {
		t.Fatalf("extractSelection = %q, want target-token-12345", sel)
	}
}
