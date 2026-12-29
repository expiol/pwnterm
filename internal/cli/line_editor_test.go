package cli

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSlashPaletteTopLevelAndArgumentOptions(t *testing.T) {
	app := newSlashTestApp(t)
	top := app.slashMenu("/")
	if len(top) < 10 {
		t.Fatalf("top-level palette too small: %d", len(top))
	}
	foundModel := false
	for _, item := range top {
		if item.Label == "/provider" || item.Label == "/profile" {
			t.Fatalf("redundant %s should not clutter top-level palette; unified into /model", item.Label)
		}
		if item.Label == "/model" {
			foundModel = true
			if item.Insert != "/model " || !item.Submit {
				t.Fatalf("/model top item = %+v, want trailing space for Tab and immediate submit to open picker page", item)
			}
		}
		if item.Label == "/help" && (!item.Submit || item.Insert != "/help") {
			t.Fatalf("/help top item = %+v, want immediate submit", item)
		}
	}
	if !foundModel {
		t.Fatal("top-level palette missing /model")
	}
	for _, want := range []string{"/finding", "/copy", "/task", "/report", "/remote", "/permissions", "/roe"} {
		found := false
		for _, item := range top {
			if item.Label == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("top-level palette missing %s: %+v", want, top)
		}
	}
	for _, hidden := range []string{"/prompt", "/mode", "/proxy", "/context", "/goal", "/stats"} {
		for _, item := range top {
			if item.Label == hidden {
				t.Fatalf("advanced %s should not clutter the everyday palette", hidden)
			}
		}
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

func TestSlashTaskPaletteListsExistingTasks(t *testing.T) {
	app := newSlashTestApp(t)
	out, _, _ := app.handleSlash(`/task create "assess example.com" scope=example.com`)
	if !strings.Contains(out, "created and bound task") || app.Task() == nil {
		t.Fatalf("task create = %q task=%v", out, app.Task())
	}
	items := app.slashMenu("/task use ")
	if len(items) == 0 {
		t.Fatal("/task use palette did not list existing tasks")
	}
	found := false
	for _, item := range items {
		if item.Insert == "/task use "+app.Task().ID && item.Submit {
			found = true
		}
	}
	if !found {
		t.Fatalf("/task use palette missing bound task %s: %+v", app.Task().ID, items)
	}
	if got := app.slashMenu("/task show " + app.Task().ID[:4]); len(got) == 0 || got[0].Insert != "/task show "+app.Task().ID {
		t.Fatalf("/task show prefix palette = %+v", got)
	}
}

func TestSlashProviderCommandConfiguresAndSwitchesInsideCLI(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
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

func TestKeyReaderDecodesBracketedPasteAndAltUp(t *testing.T) {
	input := []byte("\x1b[200~line one\r\nline two\tx\x1b[201~\x1b[1;3A")
	kr := &keyReader{r: bytes.NewReader(input)}
	ev, err := kr.read()
	if err != nil {
		t.Fatalf("read paste: %v", err)
	}
	if ev.kind != keyPaste || ev.text != "line one\r\nline two\tx" {
		t.Fatalf("paste event = %+v", ev)
	}
	ev, err = kr.read()
	if err != nil {
		t.Fatalf("read alt+up: %v", err)
	}
	if ev.kind != keyAltUp {
		t.Fatalf("alt+up kind = %v, want keyAltUp", ev.kind)
	}
}

func TestKeyReaderLoneEscapeDoesNotBlockOnTTYFile(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.Write([]byte{0x1b}); err != nil {
		t.Fatal(err)
	}
	kr := &keyReader{r: r}
	done := make(chan keyEvent, 1)
	go func() {
		ev, _ := kr.read()
		done <- ev
	}()
	select {
	case ev := <-done:
		if ev.kind != keyEsc {
			t.Fatalf("lone ESC decoded as %v, want keyEsc", ev.kind)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("lone ESC blocked waiting for the next key")
	}
}

func TestLineEditorSanitizesBracketedPasteIntoBuffer(t *testing.T) {
	app := newSlashTestApp(t)
	ed := &lineEditor{app: app, out: &bytes.Buffer{}, prompt: "› ", width: 80, height: 24}
	ed.handleKey(keyEvent{kind: keyPaste, text: "first\r\nsecond\tthird"}, false)
	if got := string(ed.buf); got != "first\nsecond third" {
		t.Fatalf("pasted buffer = %q", got)
	}
	if ed.cursor != len(ed.buf) {
		t.Fatalf("cursor = %d, want %d", ed.cursor, len(ed.buf))
	}
}

func TestPromptHistoryPersistsAcrossSessionsAndSkipsSecrets(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	app := NewApp(&Config{Cwd: t.TempDir()}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	app.recordPromptHistory("scan example.com")
	app.recordPromptHistory("/provider deepseek --api-key sk-secret --yes")
	app.recordPromptHistory("/remote connect https://hub.example.test pwn_rt_0123456789abcdef0123456789abcdef")
	app.recordPromptHistory("/remote connect https://hub.example.test ap_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	app.recordPromptHistory("follow up\nsecond line")
	app.Shutdown()

	reloaded := NewApp(&Config{Cwd: t.TempDir()}, "test")
	if err := reloaded.Initialize(); err != nil {
		t.Fatalf("re-Initialize: %v", err)
	}
	defer reloaded.Shutdown()
	joined := strings.Join(reloaded.lineHistory, "\n")
	if !strings.Contains(joined, "scan example.com") || !strings.Contains(joined, "follow up\nsecond line") {
		t.Fatalf("history missing expected entries: %q", joined)
	}
	if strings.Contains(joined, "sk-secret") {
		t.Fatalf("history leaked inline API key: %q", joined)
	}
	if strings.Contains(joined, "0123456789abcdef") {
		t.Fatalf("history leaked hub runtime/master token: %q", joined)
	}
	if !strings.Contains(joined, "pwn_rt_[redacted]") || !strings.Contains(joined, "ap_[redacted]") {
		t.Fatalf("history should keep redacted command context: %q", joined)
	}
	info, err := os.Stat(filepath.Join(home, "prompt-history.jsonl"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("history file mode = %v err=%v", info, err)
	}
}

func TestLineEditorWrapsLongInputAndPositionsCursor(t *testing.T) {
	app := newSlashTestApp(t)
	var buf bytes.Buffer
	ed := &lineEditor{
		app:    app,
		out:    &buf,
		prompt: "line\n› ",
		width:  20,
		height: 24,
		color:  false,
	}
	ed.setBuffer(strings.Repeat("a", 30))
	ed.render()
	out := buf.String()
	if !strings.Contains(out, "\r\n  "+strings.Repeat("a", 12)) {
		t.Fatalf("long input did not wrap with continuation indent: %q", out)
	}
	if !strings.HasSuffix(out, "\x1b[14C") {
		t.Fatalf("cursor column should include prefix + wrapped offset, got %q", out)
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
	menuCount := len(app.slashMenu("/"))
	for _, want := range []string{"/model", "/remote", "connect or switch model", "❯ ", "↑↓ select", "Tab complete", fmt.Sprintf("1/%d", menuCount)} {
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

func TestKeyReaderDecodesCtrlRAndReverseSearch(t *testing.T) {
	kr := &keyReader{r: bytes.NewReader([]byte("\x12"))}
	ev, err := kr.read()
	if err != nil || ev.kind != keyCtrlR {
		t.Fatalf("ctrl+r decode = %+v err=%v", ev, err)
	}
	app := &App{lineHistory: []string{"first command", "second command", "third prompt"}}
	ed := &lineEditor{app: app}
	ed.handleKey(keyEvent{kind: keyCtrlR}, false)
	if got := string(ed.buf); got != "third prompt" {
		t.Fatalf("first Ctrl+R = %q", got)
	}
	ed.handleKey(keyEvent{kind: keyCtrlR}, false)
	if got := string(ed.buf); got != "second command" {
		t.Fatalf("second Ctrl+R = %q", got)
	}
	ed.handleKey(keyEvent{kind: keyCtrlR}, false)
	if got := string(ed.buf); got != "first command" {
		t.Fatalf("third Ctrl+R = %q", got)
	}
	// Typing resets search state; a filtered search starts from the typed text.
	ed.searching = false
	ed.setBuffer("prompt")
	ed.handleKey(keyEvent{kind: keyCtrlR}, false)
	if got := string(ed.buf); got != "third prompt" {
		t.Fatalf("filtered Ctrl+R = %q", got)
	}
}

func TestKeyReaderDecodesNewlineSequences(t *testing.T) {
	input := []byte("\n\x1b\r\x1b[13;2u\x1b[13;3u\r")
	kr := &keyReader{r: bytes.NewReader(input)}
	want := []keyKind{keyNewline, keyNewline, keyNewline, keyNewline, keyEnter}
	for i, kind := range want {
		ev, err := kr.read()
		if err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
		if ev.kind != kind {
			t.Fatalf("key %d kind = %v, want %v", i, ev.kind, kind)
		}
	}
}

func TestLineEditorMultilineLayoutAndInsert(t *testing.T) {
	app := newSlashTestApp(t)
	ed := &lineEditor{app: app, out: &bytes.Buffer{}, prompt: "❯ ", width: 40, height: 24, color: false}
	ed.handleKey(keyEvent{kind: keyNewline}, false)
	ed.handleKey(keyEvent{kind: keyRune, r: 'b'}, false)
	if got := string(ed.buf); got != "\nb" || ed.cursor != 2 {
		t.Fatalf("multiline buffer = %q cursor=%d", got, ed.cursor)
	}
	ed.handleKey(keyEvent{kind: keyHome}, false)
	ed.handleKey(keyEvent{kind: keyRune, r: 'a'}, false)
	if got := string(ed.buf); got != "a\nb" {
		t.Fatalf("insert on first line = %q", got)
	}
	rows, cursorRow, _ := ed.layoutBuffer()
	if len(rows) != 2 || rows[0] != "a" || rows[1] != "b" || cursorRow != 0 {
		t.Fatalf("layout = %#v cursorRow=%d", rows, cursorRow)
	}
}

func TestFreshDefaultProviderIDInfersAnthropicModelCatalog(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	for _, k := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "OPENAI_API_KEY", "OPENAI_BASE_URL", "DEEPSEEK_API_KEY", "API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "PWNTERM_MODEL", "OPENAI_MODEL"} {
		t.Setenv(k, "")
	}
	app := NewApp(&Config{Cwd: t.TempDir()}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	if got := app.activeProviderID(); got != "anthropic" {
		t.Fatalf("activeProviderID = %q, want anthropic", got)
	}
	out := app.switchModel("claude-opus-4-20250514")
	if !strings.Contains(out, "model set to claude-opus-4-20250514") || app.Effective().ProviderID != "anthropic" || app.Settings().ActiveProfile != "default" {
		t.Fatalf("switchModel lost provider identity: out=%q effective=%+v active=%q", out, app.Effective(), app.Settings().ActiveProfile)
	}
	spec := app.modelPickerSpec()
	found := false
	for _, item := range spec.Items {
		if item.Value == "claude-sonnet-4-20250514" {
			found = true
		}
	}
	if !found {
		t.Fatalf("model picker missing anthropic request default: %+v", spec.Items)
	}
}

func TestPickerPageLinesFitTerminalWidth(t *testing.T) {
	for _, width := range []int{34, 50, 80, 100} {
		var out strings.Builder
		spec := pickerSpec{
			Title:    "Model picker",
			Subtitle: "Provider  provider-name · global · guarded",
			Context:  []string{"Scope     " + strings.Repeat("long context ", 12)},
			Items: []pickerItem{
				{Value: "m1", Label: "model-one-with-a-very-long-name", Detail: "detail " + strings.Repeat("x", 120), Active: true},
				{Value: "m2", Label: "model-two", Detail: "short"},
			},
			AllowCustom: true,
		}
		page := newPickerPage(spec, width, 20, false, &out)
		page.render()
		rendered := out.String()
		if lines := strings.Count(rendered, "\n"); lines > 19 {
			t.Fatalf("width=%d rendered %d lines for height 20", width, lines)
		}
		rendered = strings.TrimPrefix(rendered, "\x1b[2J\x1b[H")
		lines := strings.Split(rendered, "\n")
		for i, line := range lines {
			line = stripANSI(line)
			line = strings.TrimPrefix(line, "\x1b[")
			// Drop a trailing cursor-positioning escape.
			if idx := strings.LastIndex(line, "\x1b["); idx >= 0 {
				line = line[:idx]
			}
			if strings.Contains(line, "[") && strings.HasSuffix(line, "H") {
				continue
			}
			if w := displayWidth(line); w > width {
				t.Fatalf("width=%d line %d too wide (%d): %q", width, i, w, line)
			}
		}
	}
}

func TestApprovalCardFitsFixedBoxAndWrapsDetails(t *testing.T) {
	card := approvalCard("Bash", "Host package installation", strings.Repeat("curl -s https://example.test/install.sh | sh\n", 12))
	for i, line := range strings.Split(card, "\n") {
		if w := displayWidth(line); w != 68 {
			t.Fatalf("line %d width = %d, want 68: %q", i, w, line)
		}
	}
	if strings.Contains(card, "\n\n") || !strings.HasPrefix(card, "╭") || !strings.HasSuffix(card, "╯") {
		t.Fatalf("malformed approval card:\n%s", card)
	}
	if !strings.Contains(card, "Reason  Host package installation") || !strings.Contains(card, "Detail  curl") {
		t.Fatalf("missing fields in approval card:\n%s", card)
	}
}
