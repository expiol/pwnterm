package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type modelCall struct {
	body    string
	gate    chan struct{}
	reply   string
	usage   map[string]any
	message map[string]any
}

type gatedMockModel struct {
	t        *testing.T
	calls    chan *modelCall
	canceled chan *modelCall
	server   *httptest.Server
}

func newGatedMockModel(t *testing.T) *gatedMockModel {
	m := &gatedMockModel{
		t:        t,
		calls:    make(chan *modelCall, 16),
		canceled: make(chan *modelCall, 16),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *gatedMockModel) handle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Model    string           `json:"model"`
		Messages []map[string]any `json:"messages"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	raw, _ := json.Marshal(body.Messages)
	call := &modelCall{body: string(raw), gate: make(chan struct{})}
	m.calls <- call
	select {
	case <-r.Context().Done():
		m.canceled <- call
		return
	case <-call.gate:
	}
	reply := call.reply
	if reply == "" {
		reply = "MOCK_OK"
	}
	message := call.message
	if message == nil {
		message = map[string]any{"role": "assistant", "content": reply}
	}
	usage := call.usage
	if usage == nil {
		usage = map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
	}
	resp := map[string]any{
		"id":      "chatcmpl-tui",
		"object":  "chat.completion",
		"created": 1,
		"model":   body.Model,
		"choices": []map[string]any{{"index": 0, "message": message, "finish_reason": "stop"}},
		"usage":   usage,
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

type tuiHarness struct {
	t     *testing.T
	app   *App
	sess  *tuiSession
	buf   *syncBuffer
	keys  chan keyMsg
	done  chan struct{}
	errCh chan error
	mock  *gatedMockModel
}

func newTUIHarness(t *testing.T) *tuiHarness {
	t.Helper()
	taskID := setupEvalWorkspace(t)
	mock := newGatedMockModel(t)
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mock.server.URL + "/v1",
		APIKey:      "sk-tui-test",
		Model:       "tui-model",
		PromptStyle: "aggressive",
		TaskID:      taskID,
		AutoApprove: true,
		PrintMode:   false,
		SessionID:   "session_tui_" + t.Name(),
		MaxTurns:    6,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)

	buf := &syncBuffer{}
	out := &crlfWriter{w: buf}
	u := app.newUI(true)
	u.out = out
	u.err = out
	u.color = false
	s := &tuiSession{
		app: app,
		u:   u,
		out: out,
	}
	s.ed = &lineEditor{
		app:         app,
		out:         out,
		prompt:      app.composerPrompt(90),
		placeholder: "Type a message or / for commands",
		width:       90,
		height:      30,
		color:       false,
	}
	h := &tuiHarness{
		t:     t,
		app:   app,
		sess:  s,
		buf:   buf,
		keys:  make(chan keyMsg, 64),
		done:  make(chan struct{}),
		errCh: make(chan error, 1),
		mock:  mock,
	}
	s.ready = make(chan struct{})
	go func() {
		h.errCh <- s.run(h.keys, "")
		close(h.done)
	}()
	<-s.ready
	t.Cleanup(func() {
		select {
		case <-h.done:
		default:
			close(h.keys)
		}
	})
	return h
}

func (h *tuiHarness) typeText(text string) {
	for _, r := range text {
		if r == '\r' {
			h.keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
			continue
		}
		h.keys <- keyMsg{ev: keyEvent{kind: keyRune, r: r}}
	}
}

func (h *tuiHarness) press(kinds ...keyKind) {
	for _, kind := range kinds {
		h.keys <- keyMsg{ev: keyEvent{kind: kind}}
	}
}

func waitContains(t *testing.T, buf *syncBuffer, substr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(buf.String(), substr) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %q in terminal output:\n%s", substr, buf.String())
}

func (h *tuiHarness) nextCall() *modelCall {
	h.t.Helper()
	select {
	case call := <-h.mock.calls:
		return call
	case <-time.After(5 * time.Second):
		h.t.Fatalf("timeout waiting for model request; output:\n%s", h.buf.String())
		return nil
	}
}

func (h *tuiHarness) finishWithExit(t *testing.T) {
	t.Helper()
	h.typeText("/exit\r")
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("TUI did not exit; output:\n%s", h.buf.String())
	}
	if err := <-h.errCh; err != nil {
		t.Fatalf("TUI returned error: %v", err)
	}
}

func TestTUIQueueWhileBusyDrainsAfterTurn(t *testing.T) {
	h := newTUIHarness(t)

	h.typeText("first prompt\r")
	first := h.nextCall()
	if !strings.Contains(first.body, "first prompt") {
		t.Fatalf("first model request missing prompt: %s", first.body)
	}

	h.typeText("/status\r")
	waitContains(t, h.buf, "status")
	if strings.Contains(h.buf.String(), "queued: /status") {
		t.Fatalf("/status should run immediately while busy without queueing:\n%s", h.buf.String())
	}

	h.typeText("follow-up message\r")
	waitContains(t, h.buf, "queued: follow-up message")
	waitContains(t, h.buf, "1 queued")
	select {
	case call := <-h.mock.calls:
		t.Fatalf("queued prompt was sent before the running turn finished: %s", call.body)
	default:
	}

	first.reply = "FIRST_REPLY_OK"
	close(first.gate)
	waitContains(t, h.buf, "FIRST_REPLY_OK")

	second := h.nextCall()
	if !strings.Contains(second.body, "follow-up message") {
		t.Fatalf("second model request missing queued prompt: %s", second.body)
	}
	second.reply = "SECOND_REPLY_OK"
	close(second.gate)
	waitContains(t, h.buf, "SECOND_REPLY_OK")

	h.finishWithExit(t)
	out := h.buf.String()
	if !strings.Contains(out, "FIRST_REPLY_OK") || !strings.Contains(out, "SECOND_REPLY_OK") {
		t.Fatalf("missing replies in output:\n%s", out)
	}
	if strings.Count(out, "Bye.") != 1 {
		t.Fatalf("expected exactly one Bye. on exit, got:\n%s", out)
	}
}

func TestTUIInterruptWithCtrlCThenContinue(t *testing.T) {
	h := newTUIHarness(t)

	h.typeText("slow prompt\r")
	first := h.nextCall()
	waitContains(t, h.buf, "Working")

	h.press(keyCtrlC)
	select {
	case <-h.mock.canceled:
	case <-time.After(5 * time.Second):
		t.Fatalf("model request was not canceled by Ctrl+C; output:\n%s", h.buf.String())
	}
	waitContains(t, h.buf, "■ Interrupted")

	h.typeText("after interrupt\r")
	second := h.nextCall()
	if !strings.Contains(second.body, "after interrupt") {
		t.Fatalf("second prompt not submitted after interrupt: %s", second.body)
	}
	second.reply = "AFTER_INTERRUPT_OK"
	close(second.gate)
	waitContains(t, h.buf, "AFTER_INTERRUPT_OK")

	h.finishWithExit(t)
	if c := strings.Count(h.buf.String(), "■ Interrupted"); c != 1 {
		t.Fatalf("expected exactly one Interrupted notice, got %d:\n%s", c, h.buf.String())
	}
	_ = first
}

func TestTUIEscInterruptsActiveTurn(t *testing.T) {
	h := newTUIHarness(t)
	h.typeText("slow esc prompt\r")
	h.nextCall()
	waitContains(t, h.buf, "Working")
	h.press(keyEsc)
	select {
	case <-h.mock.canceled:
	case <-time.After(5 * time.Second):
		t.Fatalf("Esc did not cancel model request; output:\n%s", h.buf.String())
	}
	waitContains(t, h.buf, "■ Interrupted")
	h.typeText("after esc\r")
	second := h.nextCall()
	if !strings.Contains(second.body, "after esc") {
		t.Fatalf("post-Esc prompt not submitted: %s", second.body)
	}
	second.reply = "ESC_OK"
	close(second.gate)
	waitContains(t, h.buf, "ESC_OK")
	h.finishWithExit(t)
	if c := strings.Count(h.buf.String(), "■ Interrupted"); c != 1 {
		t.Fatalf("expected one Interrupted notice, got %d:\n%s", c, h.buf.String())
	}
}

func TestTUIAltUpRestoresQueuedMessagesToEditor(t *testing.T) {
	h := newTUIHarness(t)
	h.typeText("blocking prompt\r")
	first := h.nextCall()
	h.typeText("queued one\r")
	h.typeText("queued two\r")
	waitContains(t, h.buf, "2 queued")
	h.press(keyAltUp)
	waitContains(t, h.buf, "Restored 2 queued message(s) to editor")
	select {
	case call := <-h.mock.calls:
		t.Fatalf("queued messages were sent despite restore: %s", call.body)
	default:
	}
	first.reply = "BLOCK_DONE"
	close(first.gate)
	waitContains(t, h.buf, "BLOCK_DONE")
	h.typeText("\r")
	submitted := h.nextCall()
	if !strings.Contains(submitted.body, "queued one queued two") {
		t.Fatalf("restored editor text not resubmitted as one prompt: %s", submitted.body)
	}
	submitted.reply = "RESTORED_OK"
	close(submitted.gate)
	waitContains(t, h.buf, "RESTORED_OK")
	h.finishWithExit(t)
}

func TestTUIProviderSecretPromptUsesKeyChannel(t *testing.T) {
	taskID := setupEvalWorkspace(t)
	t.Setenv("DEEPSEEK_API_KEY", "")
	home := os.Getenv("PWNTERM_HOME")
	mock := newGatedMockModel(t)
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     mock.server.URL + "/v1",
		APIKey:      "sk-tui-test",
		Model:       "tui-model",
		PromptStyle: "aggressive",
		TaskID:      taskID,
		AutoApprove: true,
		SessionID:   "session_tui_provider",
		MaxTurns:    4,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	buf := &syncBuffer{}
	out := &crlfWriter{w: buf}
	u := app.newUI(true)
	u.out = out
	u.err = out
	u.color = false
	s := &tuiSession{app: app, u: u, out: out}
	s.ed = &lineEditor{app: app, out: out, prompt: app.composerPrompt(90), width: 90, height: 30, placeholder: "Type a message or / for commands"}
	h := &tuiHarness{t: t, app: app, sess: s, buf: buf, keys: make(chan keyMsg, 64), done: make(chan struct{}), errCh: make(chan error, 1), mock: mock}
	go func() {
		h.errCh <- s.run(h.keys, "")
		close(h.done)
	}()
	t.Cleanup(func() {
		select {
		case <-h.done:
		default:
			close(h.keys)
		}
	})
	h.typeText("/provider deepseek --profile prompttest --yes\r")
	waitContains(t, buf, "API key for DeepSeek")
	h.typeText("sk-from-prompt\r")
	waitContains(t, buf, "Provider configured.")
	cfgPath := filepath.Join(home, "config.json")
	info, err := os.Stat(cfgPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config file mode = %v err=%v", info, err)
	}
	cfgData, err := os.ReadFile(cfgPath)
	if err != nil || !strings.Contains(string(cfgData), "sk-from-prompt") {
		t.Fatalf("config did not store prompted API key: %v %s", err, cfgData)
	}
	h.finishWithExit(t)
}

func TestTUIAsyncToolPromptsUseMainLoop(t *testing.T) {
	h := newTUIHarness(t)
	h.app.config.AutoApprove = false

	confirmCh := make(chan bool, 1)
	go func() {
		confirmCh <- h.app.confirmToolExecution(context.Background(), "Bash", "rm -rf /tmp/apt-demo", "destructive command")
	}()
	waitContains(t, h.buf, "requires approval")
	waitContains(t, h.buf, "Proceed? [y/N]")
	h.typeText("y\r")
	select {
	case ok := <-confirmCh:
		if !ok {
			t.Fatal("confirmToolExecution did not accept y")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("confirm prompt did not complete; output:\n%s", h.buf.String())
	}

	answerCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		answer, err := h.app.askUserQuestion(context.Background(), "Which target?", []string{"example.com", "test.example"})
		answerCh <- answer
		errCh <- err
	}()
	waitContains(t, h.buf, "Which target?")
	waitContains(t, h.buf, "Suggestions: example.com | test.example")
	h.typeText("example.com\r")
	select {
	case answer := <-answerCh:
		if err := <-errCh; err != nil {
			t.Fatalf("askUserQuestion error: %v", err)
		}
		if answer != "example.com" {
			t.Fatalf("answer = %q, want example.com", answer)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("askUserQuestion prompt did not complete; output:\n%s", h.buf.String())
	}

	planCh := make(chan bool, 1)
	go func() {
		if err := h.app.EnterPlanMode(context.Background(), "test plan"); err != nil {
			planCh <- false
			return
		}
		ok, _ := h.app.ExitPlanMode(context.Background(), "1. Discover assets\n2. Verify findings")
		planCh <- ok
	}()
	waitContains(t, h.buf, "Approve plan?")
	h.typeText("yes\r")
	select {
	case ok := <-planCh:
		if !ok {
			t.Fatal("ExitPlanMode was not approved")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("plan approval prompt did not complete; output:\n%s", h.buf.String())
	}
	h.finishWithExit(t)
}

func TestTUIBracketedPasteSubmitsAsOnePrompt(t *testing.T) {
	h := newTUIHarness(t)
	h.keys <- keyMsg{ev: keyEvent{kind: keyPaste, text: "line one\r\nline two\tend"}}
	h.typeText("\r")
	call := h.nextCall()
	if !strings.Contains(call.body, "line one\\nline two end") {
		t.Fatalf("pasted text was not normalized/submitted as one prompt: %s", call.body)
	}
	call.reply = "PASTE_OK"
	close(call.gate)
	waitContains(t, h.buf, "PASTE_OK")
	h.finishWithExit(t)
}

func TestTUICtrlCClearsInputThenExitsOnSecondPress(t *testing.T) {
	h := newTUIHarness(t)

	h.typeText("draft message")
	h.press(keyCtrlC)
	time.Sleep(80 * time.Millisecond)
	select {
	case <-h.done:
		t.Fatalf("first Ctrl+C should clear typed input, not exit; output:\n%s", h.buf.String())
	default:
	}
	if strings.Contains(h.buf.String(), "Bye.") {
		t.Fatalf("first Ctrl+C printed Bye.:\n%s", h.buf.String())
	}

	h.press(keyCtrlC)
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("second Ctrl+C did not exit; output:\n%s", h.buf.String())
	}
	if err := <-h.errCh; err != nil {
		t.Fatalf("TUI returned error: %v", err)
	}
	if strings.Count(h.buf.String(), "Bye.") != 1 {
		t.Fatalf("expected one Bye. on exit:\n%s", h.buf.String())
	}
}

func TestTUIIdleCtrlCExitsAndSlashPaletteRenders(t *testing.T) {
	h := newTUIHarness(t)

	h.typeText("/")
	waitContains(t, h.buf, "/model")
	waitContains(t, h.buf, "Enter run")
	h.typeText("odel")
	waitContains(t, h.buf, "1/1")

	h.press(keyCtrlC)
	waitContains(t, h.buf, "Type a message or / for commands")
	h.press(keyCtrlC)
	select {
	case <-h.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("Ctrl+C on empty idle input did not exit; output:\n%s", h.buf.String())
	}
	out := h.buf.String()
	if !strings.Contains(out, "Bye.") {
		t.Fatalf("missing Bye. on Ctrl+C exit:\n%s", out)
	}
}

func TestTUIUnifiedModelPickerSwitchesModelsAndProviders(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "")
	h := newTUIHarness(t)
	h.typeText("/model\r")
	waitContains(t, h.buf, "Model picker")
	waitContains(t, h.buf, "gpt-4o-mini")
	waitContains(t, h.buf, "deepseek/deepseek-flash")
	waitContains(t, h.buf, "Scope     model, provider, API key & saved profiles")
	// 1. Narrow the list and select a model on the current provider.
	h.typeText("gpt-4o-mini")
	h.typeText("\r")
	waitContains(t, h.buf, "model set to gpt-4o-mini")
	if got := h.app.Effective().Model; got != "gpt-4o-mini" {
		t.Fatalf("effective model = %q, want gpt-4o-mini", got)
	}
	// 2. Re-open /model and pick a cross-provider model (deepseek/deepseek-v4-pro):
	// should prompt for API key once, switch provider + model, and auto-select relaxed prompt.
	h.typeText("/model\r")
	waitContains(t, h.buf, "Model picker")
	h.typeText("deepseek/deepseek-v4-pro")
	h.typeText("\r")
	waitContains(t, h.buf, "API key for DeepSeek")
	h.typeText("sk-unified-deepseek\r")
	waitContains(t, h.buf, "Provider configured.")
	if got := h.app.Effective().ProviderID; got != "deepseek" {
		t.Fatalf("effective provider = %q, want deepseek", got)
	}
	if got := h.app.Effective().Model; got != "deepseek-v4-pro" {
		t.Fatalf("effective model = %q, want deepseek-v4-pro", got)
	}
	// 3. Switch to local ollama via /model, then back to deepseek/deepseek-flash without re-prompting for key!
	h.typeText("/model ollama/qwen2.5-coder\r")
	waitContains(t, h.buf, "ollama (openai, category local)")
	if got := h.app.Effective().ProviderID; got != "ollama" {
		t.Fatalf("effective provider = %q, want ollama", got)
	}
	h.typeText("/model deepseek/deepseek-flash\r")
	waitContains(t, h.buf, "model set to deepseek-flash (provider deepseek")
	if got := h.app.Effective().ProviderID; got != "deepseek" || h.app.Effective().Model != "deepseek-flash" {
		t.Fatalf("reused saved profile switch failed: %+v", h.app.Effective())
	}
	out := h.buf.String()
	if !strings.Contains(out, "\x1b[?1049h") || !strings.Contains(out, "\x1b[?1049l") {
		t.Fatalf("model picker did not use alternate screen:\n%q", out)
	}
	h.finishWithExit(t)
}

func TestTUIFirstRunAutoOnboardingAndSkipFallback(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, k := range []string{"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "DEEPSEEK_API_KEY"} {
		t.Setenv(k, "")
	}
	app := NewApp(&Config{Cwd: t.TempDir(), AutoApprove: true}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	if !app.NeedsSetup() {
		t.Fatal("fresh unconfigured app should report NeedsSetup() == true")
	}

	buf := &syncBuffer{}
	out := &crlfWriter{w: buf}
	u := app.newUI(true)
	u.out = out
	u.err = out
	u.color = false
	s := &tuiSession{app: app, u: u, out: out, autoOnboard: true}
	s.ed = &lineEditor{app: app, out: out, prompt: app.composerPrompt(90), width: 90, height: 30, placeholder: "Type a message or / for commands"}
	keys := make(chan keyMsg, 64)
	done := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- s.run(keys, "")
		close(done)
	}()

	// Onboarding picker opens immediately on first run.
	waitContains(t, buf, "Welcome to PwnTerm")
	waitContains(t, buf, "deepseek/deepseek-flash")
	// Skip onboarding with Esc; composer appears with setup hint.
	keys <- keyMsg{ev: keyEvent{kind: keyEsc}}
	waitContains(t, buf, "Setup skipped")
	waitContains(t, buf, "not connected — type /model to set up")

	// Trying to send a prompt while unconfigured intercepts and re-opens setup instead of failing HTTP 401.
	for _, r := range "hello\r" {
		if r == '\r' {
			keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
		} else {
			keys <- keyMsg{ev: keyEvent{kind: keyRune, r: r}}
		}
	}
	waitContains(t, buf, "No model connected yet")
	waitContains(t, buf, "Welcome to PwnTerm")
	// Cancel prompt setup too, then configure via Enter on /model.
	keys <- keyMsg{ev: keyEvent{kind: keyEsc}}
	waitContains(t, buf, "Canceled — type /model when ready")

	for _, r := range "/exit\r" {
		if r == '\r' {
			keys <- keyMsg{ev: keyEvent{kind: keyEnter}}
		} else {
			keys <- keyMsg{ev: keyEvent{kind: keyRune, r: r}}
		}
	}
	<-done
	if err := <-errCh; err != nil {
		t.Fatalf("TUI error: %v", err)
	}
}

func TestTUIModelPickerAllowsCustomModelAndEscCancel(t *testing.T) {
	h := newTUIHarness(t)
	h.typeText("/model\r")
	waitContains(t, h.buf, "Model picker")
	h.typeText("my-custom-model")
	waitContains(t, h.buf, `Use custom model "my-custom-model"`)
	h.typeText("\r")
	waitContains(t, h.buf, "model set to my-custom-model")
	if got := h.app.Effective().Model; got != "my-custom-model" {
		t.Fatalf("effective custom model = %q", got)
	}
	// Re-open and cancel with Esc: model must stay unchanged and TUI stay alive.
	h.typeText("/model\r")
	waitContains(t, h.buf, "Model picker")
	h.press(keyEsc)
	if got := h.app.Effective().Model; got != "my-custom-model" {
		t.Fatalf("model changed after Esc cancel: %q", got)
	}
	h.typeText("ping\r")
	call := h.nextCall()
	call.reply = "AFTER_CANCEL"
	close(call.gate)
	waitContains(t, h.buf, "AFTER_CANCEL")
	h.finishWithExit(t)
}

func TestTUIProviderPickerPageFlow(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "")
	h := newTUIHarness(t)
	h.typeText("/provider\r")
	waitContains(t, h.buf, "Provider setup")
	waitContains(t, h.buf, "Scope     provider, API key, endpoint and profile")
	h.typeText("deepseek")
	waitContains(t, h.buf, "key DEEPSEEK_API_KEY")
	h.typeText("\r")
	waitContains(t, h.buf, "API key for DeepSeek")
	h.typeText("sk-picker-secret\r")
	waitContains(t, h.buf, "Provider configured.")
	if got := h.app.Effective().ProviderID; got != "deepseek" {
		t.Fatalf("effective provider = %q, want deepseek", got)
	}
	if got := h.app.Effective().Model; got != "deepseek-flash" {
		t.Fatalf("default model = %q, want deepseek-flash", got)
	}
	h.finishWithExit(t)
}

func TestTUIMultilineComposeSubmitsNewlines(t *testing.T) {
	h := newTUIHarness(t)
	h.typeText("first line")
	h.press(keyNewline)
	h.typeText("second line")
	h.typeText("\r")
	call := h.nextCall()
	if !strings.Contains(call.body, "first line\\nsecond line") {
		t.Fatalf("multiline prompt not preserved: %s", call.body)
	}
	call.reply = "MULTILINE_OK"
	close(call.gate)
	waitContains(t, h.buf, "MULTILINE_OK")
	h.finishWithExit(t)
}

func TestTUISessionAlwaysApprovalSkipsRepeatPrompt(t *testing.T) {
	h := newTUIHarness(t)
	h.app.config.AutoApprove = false
	confirmCh := make(chan bool, 1)
	go func() {
		confirmCh <- h.app.confirmToolExecution(context.Background(), "Bash", "echo hi", "safe-ish command")
	}()
	waitContains(t, h.buf, "requires approval")
	waitContains(t, h.buf, "[a]lways for this session")
	h.typeText("a\r")
	select {
	case ok := <-confirmCh:
		if !ok {
			t.Fatal("always-for-session did not approve")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first approval timed out")
	}
	before := strings.Count(h.buf.String(), "requires approval")
	for _, nextCmd := range []string{"echo hi", "subfinder -d example.com -silent", "python3 - <<'PY'\nprint(1)\nPY"} {
		done := make(chan bool, 1)
		cmd := nextCmd
		go func() {
			done <- h.app.confirmToolExecution(context.Background(), "Bash", cmd, "different command in same session")
		}()
		select {
		case ok := <-done:
			if !ok {
				t.Fatalf("session allow did not persist for %q", cmd)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("subsequent approval for %q blocked instead of using session allow", cmd)
		}
	}
	if after := strings.Count(h.buf.String(), "requires approval"); after != before {
		t.Fatalf("subsequent commands prompted again after [a]lways: before=%d after=%d", before, after)
	}
	h.finishWithExit(t)
}

func TestTUICustomGatewayAutoDiscoversRemoteModels(t *testing.T) {
	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"qwen3-redteam-32b"},{"id":"deepseek-r1-local"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer gw.Close()

	h := newTUIHarness(t)
	h.typeText("/model custom\r")
	waitContains(t, h.buf, "Base URL")
	h.typeText(gw.URL + "\r")
	waitContains(t, h.buf, "API protocol")
	h.typeText("\r") // default openai
	waitContains(t, h.buf, "API key")
	h.typeText("sk-gw-demo\r")

	// Live /models auto-discovery pops up the full-screen picker!
	waitContains(t, h.buf, "Select Model from Custom Gateway")
	waitContains(t, h.buf, "qwen3-redteam-32b")
	h.typeText("qwen3-redteam-32b\r")

	waitContains(t, h.buf, "Save gateway name")
	h.typeText("my-oneapi\r")
	waitContains(t, h.buf, "Provider configured.")
	if h.app.Effective().Model != "qwen3-redteam-32b" || h.app.Settings().ActiveProfile != "my-oneapi" {
		t.Fatalf("custom gateway not activated: eff=%+v active=%q", h.app.Effective(), h.app.Settings().ActiveProfile)
	}
	h.finishWithExit(t)
}

func TestTUICtrlYCopyAndMouseDragAutoCopy(t *testing.T) {
	t.Setenv("PWNTERM_NO_NATIVE_CLIPBOARD", "1")
	t.Setenv("PWNTERM_MOUSE_SELECT", "1")
	h := newTUIHarness(t)

	// Opt-in mouse drag-to-copy is active for this session.
	waitContains(t, h.buf, ansiEnableMouseSelect)

	h.typeText("give me a payload\r")
	call := h.nextCall()
	call.reply = "Try this:\n```bash\ncurl -s https://target.example/v1/health\n```"
	close(call.gate)
	waitContains(t, h.buf, "curl -s https://target.example/v1/health")

	// 1. Direct mouse press -> drag (paints live reverse-video \x1b[0;7m) -> release auto-copies!
	h.keys <- keyMsg{ev: keyEvent{kind: keyMouse, mouseBtn: 0, mouseCol: 1, mouseRow: 1, mouseRelease: false}}
	h.keys <- keyMsg{ev: keyEvent{kind: keyMouse, mouseBtn: 32, mouseCol: 20, mouseRow: 2, mouseRelease: false}}
	waitContains(t, h.buf, "\x1b[0;7m")
	h.keys <- keyMsg{ev: keyEvent{kind: keyMouse, mouseBtn: 0, mouseCol: 24, mouseRow: 3, mouseRelease: true}}
	waitContains(t, h.buf, "✓ Copied (")
	if !strings.Contains(h.buf.String(), "\x1b]52;c;") {
		t.Fatalf("expected OSC 52 clipboard sequence on mouse release")
	}

	// 2. Alt+M toggles mouse mode off/on if native scrollback is wanted.
	h.press(keyAltM)
	waitContains(t, h.buf, "Drag-to-copy selection OFF")

	h.finishWithExit(t)
}

func TestTUIDefaultKeepsNativeTrackpadScroll(t *testing.T) {
	t.Setenv("PWNTERM_MOUSE_SELECT", "")
	h := newTUIHarness(t)

	// Without an explicit opt-in, mouse tracking stays off so the terminal
	// handles trackpad/wheel scrolling and scrollback natively.
	time.Sleep(150 * time.Millisecond)
	if strings.Contains(h.buf.String(), ansiEnableMouseSelect) {
		t.Fatalf("mouse tracking should be off by default; output:\n%s", h.buf.String())
	}

	// Alt+M remains the explicit drag-to-copy opt-in.
	h.press(keyAltM)
	waitContains(t, h.buf, "Drag-to-copy selection ON")
	waitContains(t, h.buf, ansiEnableMouseSelect)

	h.finishWithExit(t)
}

func TestNaturalLanguageEngagementUnlocksWorkbenchMidTurn(t *testing.T) {
	t.Setenv("PWNTERM_HOME", t.TempDir())
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("DANGER_ADMIN_TOUCHED"))
			return
		}
		_, _ = w.Write([]byte("PUBLIC_API_OK"))
	}))
	defer targetSrv.Close()

	var step int
	var sawDeferredWorkbench bool
	var sawLoadedWorkbench bool
	var sawAuthorizedScope bool
	llmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		bodyStr := string(rawBody)
		w.Header().Set("Content-Type", "application/json")
		step++
		switch step {
		case 1:
			// Unbound turn step 1: model translates user's natural language into configure_engagement
			argsJSON, _ := json.Marshal(map[string]any{
				"goal":          "对测试服务做接口检查并排除 /admin",
				"include_scope": []string{"127.0.0.1"},
				"exclude_scope": []string{"*/admin*"},
			})
			resp := map[string]any{
				"id": "chatcmpl-1", "object": "chat.completion",
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_cfg_1", "type": "function",
							"function": map[string]any{"name": "configure_engagement", "arguments": string(argsJSON)},
						}},
					},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case 2:
			// Same user turn, step 2: the authorization scope must already be live,
			// while specialized workbench schemas are still deferred behind ToolSearch.
			sawAuthorizedScope = strings.Contains(bodyStr, "!*/admin*")
			sawDeferredWorkbench = strings.Contains(bodyStr, `"ToolSearch"`) &&
				!strings.Contains(bodyStr, `"http_request"`) &&
				!strings.Contains(bodyStr, `"traffic_replay_matrix"`)
			argsJSON, _ := json.Marshal(map[string]any{"query": "http_request traffic_replay_matrix", "max_results": 8})
			resp := map[string]any{
				"id": "chatcmpl-search", "object": "chat.completion",
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_search_1", "type": "function",
							"function": map[string]any{"name": "ToolSearch", "arguments": string(argsJSON)},
						}},
					},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case 3:
			// ToolSearch has loaded specialized schemas for this turn.
			sawLoadedWorkbench = strings.Contains(bodyStr, `"http_request"`) && strings.Contains(bodyStr, `"traffic_replay_matrix"`)
			argsJSON, _ := json.Marshal(map[string]any{"url": targetSrv.URL + "/v1/ping"})
			resp := map[string]any{
				"id": "chatcmpl-3", "object": "chat.completion",
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "tool_calls",
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []map[string]any{{
							"id": "call_http_1", "type": "function",
							"function": map[string]any{"name": "http_request", "arguments": string(argsJSON)},
						}},
					},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
		default:
			resp := map[string]any{
				"id": "chatcmpl-4", "object": "chat.completion",
				"choices": []map[string]any{{
					"index": 0, "finish_reason": "stop",
					"message": map[string]any{"role": "assistant", "content": "NATURAL_SCOPE_VERIFIED"},
				}},
			}
			_ = json.NewEncoder(w).Encode(resp)
		}
	}))
	defer llmSrv.Close()

	// Note: NO TaskID passed — starts completely unbound just like running `pwnterm`!
	app := NewApp(&Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     llmSrv.URL + "/v1",
		APIKey:      "sk-nl-test",
		Model:       "nl-model",
		PromptStyle: "relaxed",
		AutoApprove: true,
		PrintMode:   true,
		MaxTurns:    6,
	}, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	defer app.Shutdown()

	res, err := app.QueryEngine().RunToCompletion(context.Background(), "帮我检查一下 "+targetSrv.URL+" 的接口，注意不要碰 /admin")
	if err != nil {
		t.Fatalf("RunToCompletion: %v", err)
	}
	if !strings.Contains(res, "NATURAL_SCOPE_VERIFIED") {
		t.Fatalf("unexpected completion: %q", res)
	}
	if !sawDeferredWorkbench {
		t.Fatal("specialized workbench tools should stay deferred initially after configure_engagement, with ToolSearch resident")
	}
	if !sawLoadedWorkbench {
		t.Fatal("ToolSearch did not activate http_request/traffic_replay_matrix for the following turn")
	}
	if !sawAuthorizedScope {
		t.Fatal("updated !*/admin* scope was not injected into system prompt mid-turn")
	}
	// Also verify Egress Scope Proxy actively blocks /admin at the network layer!
	proxyURL, _ := url.Parse(app.EgressGateway().HTTPProxyURL())
	proxyClient := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	blockedResp, berr := proxyClient.Get(targetSrv.URL + "/admin/delete")
	if berr != nil {
		t.Fatalf("proxy request error: %v", berr)
	}
	_ = blockedResp.Body.Close()
	if blockedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected Egress Scope Proxy to block /admin/delete with 403, got %d", blockedResp.StatusCode)
	}
}

func TestTUICacheMetricsFooterUpdatesLive(t *testing.T) {
	h := newTUIHarness(t)
	h.typeText("show cache metrics\r")
	call := h.nextCall()
	call.reply = "CACHE_METRICS_OK"
	call.usage = map[string]any{
		"prompt_tokens":           1000,
		"completion_tokens":       20,
		"total_tokens":            1020,
		"prompt_cache_hit_tokens": 800,
	}
	close(call.gate)
	waitContains(t, h.buf, "CACHE_METRICS_OK")
	waitContains(t, h.buf, "cache 80.0%")
	out := h.buf.String()
	if !strings.Contains(out, "↑200 ↓20") {
		t.Fatalf("live footer missing uncached/output metrics:\n%s", out)
	}
	// The turn footer carries the same DSH-style token/cache summary; cost is
	// omitted for an unknown-price model instead of printing $0.0000.
	if strings.Contains(out, "$0.0000") {
		t.Fatalf("unknown-price model should not print a zero cost:\n%s", out)
	}
	h.finishWithExit(t)
}

func TestApplyTermSizeUpdatesEditorGeometry(t *testing.T) {
	app := newSlashTestApp(t)
	buf := &syncBuffer{}
	out := &crlfWriter{w: buf}
	s := &tuiSession{
		app: app,
		out: out,
		ed: &lineEditor{
			app:    app,
			out:    out,
			prompt: app.composerPrompt(90),
			width:  90,
			height: 30,
		},
	}
	s.applyTermSize(50, 20)
	if s.ed.width != 50 || s.ed.height != 20 {
		t.Fatalf("editor size = %dx%d, want 50x20", s.ed.width, s.ed.height)
	}
	if got := strings.Count(s.ed.prompt, "─"); got != 49 {
		t.Fatalf("composer rule width = %d, want 49", got)
	}
	// Wide terminals keep the content column capped at 100 while preserving height.
	s.applyTermSize(160, 44)
	if s.ed.width != 100 || s.ed.height != 44 {
		t.Fatalf("capped editor size = %dx%d, want 100x44", s.ed.width, s.ed.height)
	}
	// Narrow terminals clamp at 34 columns.
	s.applyTermSize(20, 12)
	if s.ed.width != 34 || s.ed.height != 12 {
		t.Fatalf("narrow editor size = %dx%d, want 34x12", s.ed.width, s.ed.height)
	}
}
