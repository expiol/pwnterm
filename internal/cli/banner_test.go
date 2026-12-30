package cli

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/constants"
)

var testANSIPattern = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func stripTestANSI(s string) string { return testANSIPattern.ReplaceAllString(s, "") }

func newBannerTestApp(t *testing.T, baseURL string) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, key := range []string{
		"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PWNTERM_MODEL", "OPENAI_MODEL",
		"PWNTERM_PROMPT_STYLE", "PWNTERM_COLOR", "NO_COLOR", "PWNTERM_PLAIN", "PWNTERM_NO_ANIMATION",
	} {
		t.Setenv(key, "")
	}
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     baseURL,
		APIKey:      "sk-banner-test",
		Model:       "gpt-4o",
		PromptStyle: "guarded",
		Workflow:    "recon",
		PrintMode:   true,
	}, constants.Version)
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

func renderPlainBanner(t *testing.T, app *App) string {
	t.Helper()
	var buf bytes.Buffer
	u := app.newUI(false)
	u.out = &buf
	u.err = &buf
	u.color = false
	u.banner(app)
	return buf.String()
}

func TestBannerIsCompactAndMovesNoiseToStatus(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	app := newBannerTestApp(t, "https://api.openai.com/v1")
	out := renderPlainBanner(t, app)

	for _, want := range []string{"PwnTerm v" + constants.Version, "gpt-4o · openai · guarded · recon", "context", "tokens", "▰", "engagement", "unscoped, no RoE", "session", "run", "/ commands · /help"} {
		if !strings.Contains(out, want) {
			t.Fatalf("compact banner missing %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"retry", "adapters none", "resident", "tools", "endpoint", "provider", "native scroll", "Type / for commands"} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("compact banner should not show %q:\n%s", unwanted, out)
		}
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if n := len([]rune(line)); n > 80 {
			t.Fatalf("banner line exceeds 80 columns (%d): %q", n, line)
		}
	}
}

func TestBannerShowsCustomEndpointAndTask(t *testing.T) {
	t.Setenv("COLUMNS", "100")
	app := newBannerTestApp(t, "http://127.0.0.1:18080/v1")
	if _, _, _ = app.handleSlash(`/task create "assess internal panel" scope=panel.internal`); app.task == nil {
		t.Fatal("task not bound")
	}
	out := renderPlainBanner(t, app)
	for _, want := range []string{"endpoint", "http://127.0.0.1:18080/v1", "engagement", "PWN-1", "panel.internal", "session", "run"} {
		if !strings.Contains(out, want) {
			t.Fatalf("banner missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "unscoped, no RoE") {
		t.Fatalf("bound engagement should replace the unscoped row:\n%s", out)
	}
}

func TestBannerFitsNarrowTerminal(t *testing.T) {
	t.Setenv("COLUMNS", "40")
	app := newBannerTestApp(t, "http://127.0.0.1:18080/v1")
	out := renderPlainBanner(t, app)
	if !strings.Contains(out, "PwnTerm v"+constants.Version) || !strings.Contains(out, "gpt-4o") {
		t.Fatalf("narrow banner lost key identity:\n%s", out)
	}
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if n := len([]rune(line)); n > 40 {
			t.Fatalf("narrow banner line exceeds 40 columns (%d): %q", n, line)
		}
	}
}

func TestStartupAnimationFramesAndDisableGates(t *testing.T) {
	var buf bytes.Buffer
	playStartupAnimation(&buf, constants.Version, 80, true, func(time.Duration) {})
	out := buf.String()
	if !strings.Contains(stripTestANSI(out), "PWNTERM") || !strings.Contains(stripTestANSI(out), "v"+constants.Version) || !strings.Contains(out, "\x1b[38;5;51m") {
		t.Fatalf("startup animation missing wordmark/gradient: %q", out)
	}
	if !strings.HasSuffix(out, "\r\x1b[2K") {
		t.Fatalf("startup animation did not clear its transient line: %q", out)
	}
	if strings.Count(out, "\r\x1b[2K") < 3 {
		t.Fatalf("startup animation did not render multiple reveal frames: %q", out)
	}

	var plain bytes.Buffer
	playStartupAnimation(&plain, constants.Version, 80, false, func(time.Duration) {})
	if plain.Len() != 0 {
		t.Fatalf("no-color animation should be skipped, got %q", plain.String())
	}

	// Captured/pipe output never enables the animation; an explicit env kill
	// switch also disables it.
	t.Setenv("COLUMNS", "80")
	app := newBannerTestApp(t, "https://api.openai.com/v1")
	var b bytes.Buffer
	u := app.newUI(false)
	u.out = &b
	u.err = &b
	u.color = true
	u.bannerAnimated(app)
	if strings.Contains(b.String(), "\r\x1b[2K") {
		t.Fatalf("non-TTY bannerAnimated should skip animation: %q", b.String())
	}
	t.Setenv("PWNTERM_NO_ANIMATION", "1")
	if startupAnimationEnabled() {
		t.Fatal("PWNTERM_NO_ANIMATION=1 should disable startup animation")
	}
}

func TestHelpListsCoreSlashCommands(t *testing.T) {
	app := newSlashTestApp(t)
	help := app.helpText()
	for _, cmd := range []string{
		"/model", "/permissions", "/compact", "/task", "/finding", "/board", "/report",
		"/copy", "/open", "/tools", "/remote", "/status", "/roe", "/resume",
		"/clear", "/help", "/exit",
	} {
		if !strings.Contains(help, cmd) {
			t.Fatalf("/help missing %s:\n%s", cmd, help)
		}
	}
	for _, hidden := range []string{"/prompt", "/mode", "/proxy", "/context", "/goal", "/stats"} {
		if strings.Contains(help, "  "+hidden+" ") {
			t.Fatalf("advanced %s should not clutter /help:\n%s", hidden, help)
		}
	}
	if !strings.Contains(help, "cache <hit-rate>%") {
		t.Fatalf("/help should document the footer cache metric:\n%s", help)
	}
}
