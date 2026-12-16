package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSlashPaletteTopLevelAndArgumentOptions(t *testing.T) {
	app := newSlashTestApp(t)
	top := app.slashMenu("/")
	if len(top) < 10 {
		t.Fatalf("top-level palette too small: %d", len(top))
	}
	foundProvider := false
	for _, item := range top {
		if item.Label == "/provider" {
			foundProvider = true
			if item.Insert != "/provider " || item.Submit {
				t.Fatalf("/provider top item = %+v, want insert with trailing space and no immediate submit", item)
			}
		}
		if item.Label == "/help" && (!item.Submit || item.Insert != "/help") {
			t.Fatalf("/help top item = %+v, want immediate submit", item)
		}
	}
	if !foundProvider {
		t.Fatal("top-level palette missing /provider")
	}
	filtered := app.slashMenu("/pro")
	for _, item := range filtered {
		if strings.HasPrefix(item.Value, "he") {
			t.Fatalf("prefix filter leaked %+v", item)
		}
	}
	prompts := app.slashMenu("/prompt ")
	styles := map[string]bool{}
	for _, item := range prompts {
		styles[item.Value] = item.Submit && item.Insert == "/prompt "+item.Value
	}
	for _, want := range []string{"auto", "aggressive", "relaxed", "guarded"} {
		if !styles[want] {
			t.Fatalf("/prompt palette missing %s: %+v", want, prompts)
		}
	}
	providers := app.slashMenu("/provider ")
	providerIDs := map[string]bool{}
	for _, item := range providers {
		providerIDs[item.Value] = true
		if item.Value == "deepseek" && (!item.Submit || item.Insert != "/provider deepseek") {
			t.Fatalf("deepseek option = %+v", item)
		}
	}
	for _, want := range []string{"ollama", "deepseek", "anthropic", "openrouter", "custom"} {
		if !providerIDs[want] {
			t.Fatalf("/provider palette missing %s", want)
		}
	}
	models := app.slashMenu("/model ")
	if len(models) == 0 || !models[0].Submit || !strings.HasPrefix(models[0].Insert, "/model ") {
		t.Fatalf("/model palette = %+v", models)
	}
	perms := app.slashMenu("/permissions ")
	modes := map[string]bool{}
	for _, item := range perms {
		modes[item.Value] = true
	}
	for _, want := range []string{"default", "acceptEdits", "bypassPermissions", "plan"} {
		if !modes[want] {
			t.Fatalf("/permissions palette missing %s", want)
		}
	}
	tasks := app.slashMenu("/task ")
	if len(tasks) < 4 || tasks[0].Insert != "/task list" {
		t.Fatalf("/task palette = %+v", tasks)
	}
}

func TestSlashProviderCommandConfiguresAndSwitchesInsideCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ANTHROPIC_API_KEY", "")
	app := NewApp(&Config{Cwd: t.TempDir()}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)

	out, handled, exit := app.handleSlash("/provider")
	if !handled || exit || !strings.Contains(out, "Provider catalog") || !strings.Contains(out, "deepseek") {
		t.Fatalf("/provider catalog = %q handled=%v exit=%v", out, handled, exit)
	}
	out, handled, exit = app.handleSlash("/provider deepseek --api-key sk-in-cli --yes")
	if !handled || exit || !strings.Contains(out, "Provider configured") || !strings.Contains(out, "deepseek") {
		t.Fatalf("/provider deepseek = %q handled=%v exit=%v", out, handled, exit)
	}
	if app.Settings().ActiveProfile != "deepseek" || app.Effective().ProviderID != "deepseek" || app.Effective().Model != "deepseek-flash" {
		t.Fatalf("effective after provider setup = %+v active=%q", app.Effective(), app.Settings().ActiveProfile)
	}
	if string(app.style) != "relaxed" {
		t.Fatalf("prompt style = %s, want relaxed", app.style)
	}
	info, err := os.Stat(filepath.Join(home, "config.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config file mode = %v err=%v", info, err)
	}
	out, _, _ = app.handleSlash("/model deepseek-v4-pro")
	if !strings.Contains(out, "model set to deepseek-v4-pro") || app.Effective().Model != "deepseek-v4-pro" {
		t.Fatalf("/model switch = %q effective=%+v", out, app.Effective())
	}
	out, _, _ = app.handleSlash("/provider ollama --profile local --yes")
	if !strings.Contains(out, "Provider configured") || app.Settings().ActiveProfile != "local" || app.Effective().ProviderID != "ollama" {
		t.Fatalf("/provider ollama = %q effective=%+v", out, app.Effective())
	}
	if string(app.style) != "aggressive" {
		t.Fatalf("local prompt style = %s, want aggressive", app.style)
	}
	out, _, _ = app.handleSlash("/provider nope-not-real")
	if !strings.Contains(out, "unknown provider") {
		t.Fatalf("/provider unknown = %q", out)
	}
}

func TestKeyReaderDecodesArrowsAndUnicode(t *testing.T) {
	input := []byte("a\x1b[A\x1b[B\x1b[C\x1b[D\x1b[3~\xc3\xa9\r")
	kr := &keyReader{r: bytes.NewReader(input)}
	want := []keyKind{keyRune, keyUp, keyDown, keyRight, keyLeft, keyDelete, keyRune, keyEnter}
	for i, kind := range want {
		ev, err := kr.read()
		if err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
		if ev.kind != kind {
			t.Fatalf("key %d kind = %v, want %v", i, ev.kind, kind)
		}
		if kind == keyRune && i == 0 && ev.r != 'a' {
			t.Fatalf("first rune = %q", ev.r)
		}
		if kind == keyRune && i == 6 && ev.r != 'é' {
			t.Fatalf("unicode rune = %q", ev.r)
		}
	}
}

func TestLineEditorRendersInlineSlashPalette(t *testing.T) {
	app := newSlashTestApp(t)
	var buf bytes.Buffer
	ed := &lineEditor{
		app:    app,
		out:    &buf,
		prompt: "› ",
		width:  80,
		height: 24,
		color:  false,
		buf:    []rune("/"),
		cursor: 1,
		menu:   app.slashMenu("/"),
	}
	ed.render()
	out := buf.String()
	for _, want := range []string{"/provider", "configure provider", "❯ ", "↑↓ select", "Tab complete", "1/19"} {
		if !strings.Contains(out, want) {
			t.Fatalf("palette render missing %q:\n%q", want, out)
		}
	}
	if strings.Contains(out, ansiCyan) {
		t.Fatalf("plain render unexpectedly contains color: %q", out)
	}
}

func TestLineEditorRedrawClearsMultilinePromptWithoutStacking(t *testing.T) {
	app := newSlashTestApp(t)
	var buf bytes.Buffer
	ed := &lineEditor{
		app:    app,
		out:    &buf,
		prompt: "model · style\n› ",
		width:  80,
		height: 24,
		color:  false,
		buf:    []rune("/"),
		cursor: 1,
	}
	ed.render()
	first := buf.String()
	if strings.Contains(first, "\x1b[1A") {
		t.Fatalf("first render should not move above prompt: %q", first)
	}
	buf.Reset()
	ed.sel = 1
	ed.render()
	second := buf.String()
	if !strings.HasPrefix(second, "\x1b[1A\r\x1b[J") {
		t.Fatalf("second render must move to first prompt line and clear it, got %q", second[:min(len(second), 40)])
	}
	if strings.Count(second, "model · style") != 1 {
		t.Fatalf("second render must draw prompt exactly once: %q", second)
	}
	buf.Reset()
	ed.finish(true)
	if !strings.HasPrefix(buf.String(), "\x1b[1A\r\x1b[J") {
		t.Fatalf("finish must clear from prompt start: %q", buf.String())
	}
}
