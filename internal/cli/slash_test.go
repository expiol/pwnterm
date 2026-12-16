package cli

import (
	"strings"
	"testing"
)

func newSlashTestApp(t *testing.T) *App {
	t.Helper()
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	for _, key := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "AUTOPENTEST_MODEL", "OPENAI_MODEL", "AUTOPENTEST_PROMPT_STYLE"} {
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
	if !strings.Contains(out, "context:") || !strings.Contains(out, "budget") {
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
	if !handled || exit || !strings.Contains(out, "123456") {
		t.Fatalf("/context set = %q handled=%v exit=%v", out, handled, exit)
	}
	if app.Settings().ContextChars != 123456 {
		t.Fatalf("persisted context chars = %d, want 123456", app.Settings().ContextChars)
	}
	status := app.QueryEngine().ContextStatus()
	if status.BudgetChars != 123456 {
		t.Fatalf("engine budget = %d, want 123456", status.BudgetChars)
	}
	out, _, _ = app.handleSlash("/context set 100")
	if !strings.Contains(out, "minimum 2000") {
		t.Fatalf("small budget validation = %q", out)
	}
}
