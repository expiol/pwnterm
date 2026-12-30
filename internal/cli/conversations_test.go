package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/query"
	"github.com/expiol/pwnterm/internal/types"
)

func conversationTestEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	for _, key := range []string{
		"API_PROVIDER", "LLM_PROVIDER", "AI_PROVIDER", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
		"OPENAI_BASE_URL", "ANTHROPIC_BASE_URL", "PWNTERM_MODEL", "OPENAI_MODEL",
		"PWNTERM_PROMPT_STYLE", "PWNTERM_COLOR", "NO_COLOR", "PWNTERM_PLAIN", "PWNTERM_NO_ANIMATION",
		"PWNTERM_SESSION_CONTINUOUS", "PWNTERM_BASH_SANDBOX",
	} {
		t.Setenv(key, "")
	}
	return home
}

func conversationTestConfig(t *testing.T) *Config {
	t.Helper()
	return &Config{
		Cwd:         t.TempDir(),
		Provider:    "openai",
		BaseURL:     "http://127.0.0.1:1",
		APIKey:      "sk-test",
		Model:       "mock",
		PrintMode:   true,
		AutoApprove: true,
		MaxTurns:    1,
	}
}

func newConversationTestApp(t *testing.T, mutate func(*Config)) *App {
	t.Helper()
	cfg := conversationTestConfig(t)
	if mutate != nil {
		mutate(cfg)
	}
	app := NewApp(cfg, "test")
	if err := app.Initialize(); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	t.Cleanup(app.Shutdown)
	return app
}

func mustCreateTask(t *testing.T, app *App, name string) platform.Task {
	t.Helper()
	task, err := app.platform.Store().CreateTask(context.Background(), platform.CreateTaskInput{
		Name: name, Goal: name, Scope: []string{strings.ToLower(name) + ".example.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask %s: %v", name, err)
	}
	return task
}

// seedConversationRun starts (or reuses) the active run and appends one user
// and one assistant RunEvent so FoldSurface can rebuild a real message surface.
func seedConversationRun(t *testing.T, app *App, userText, assistantText string) platform.Run {
	t.Helper()
	ctx := context.Background()
	runID, err := app.ensureActiveRun(ctx)
	if err != nil {
		t.Fatalf("ensureActiveRun: %v", err)
	}
	store := app.platform.Store()
	userData := mustJSONString(map[string]any{
		"message": map[string]any{
			"role":    "user",
			"content": []map[string]any{{"type": "text", "text": userText}},
		},
	})
	if _, err := store.AppendRunEvent(ctx, platform.RunEvent{
		RunID: runID, Type: platform.RunEventUserMessage, Trust: platform.TrustOperator,
		SurfaceOp: platform.SurfaceOpAppend, Data: userData,
	}); err != nil {
		t.Fatalf("append user_message: %v", err)
	}
	assistantData := mustJSONString(map[string]any{
		"message": map[string]any{
			"role":    "assistant",
			"content": []map[string]any{{"type": "text", "text": assistantText}},
		},
	})
	if _, err := store.AppendRunEvent(ctx, platform.RunEvent{
		RunID: runID, Type: platform.RunEventAssistantMessage, Trust: platform.TrustSystem,
		SurfaceOp: platform.SurfaceOpAppend, Data: assistantData,
	}); err != nil {
		t.Fatalf("append assistant_message: %v", err)
	}
	run, err := store.GetRun(ctx, runID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	return run
}

func engineMessageText(t *testing.T, app *App) string {
	t.Helper()
	eng := app.QueryEngine()
	if eng == nil {
		return ""
	}
	var b strings.Builder
	for _, msg := range eng.GetMessages() {
		b.WriteString(string(msg.Content))
		b.WriteString("\n")
	}
	return b.String()
}

func TestConversationEnsureOpenNew(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()

	if got := app.currentConversationID(); !strings.HasPrefix(got, "ses_") {
		t.Fatalf("new session ID = %q, want ses_ prefix", got)
	}
	if got := app.CurrentConversationID(); got != app.currentConversationID() {
		t.Fatalf("CurrentConversationID = %q, want %q", got, app.currentConversationID())
	}
	if _, ok := app.activeConversationSnapshot(ctx); ok {
		t.Fatal("new conversation should be created lazily, not before first need")
	}

	conv, err := app.ensureConversation(ctx)
	if err != nil {
		t.Fatalf("ensureConversation: %v", err)
	}
	if conv.ID != app.currentConversationID() {
		t.Fatalf("ensureConversation ID = %q, active = %q", conv.ID, app.currentConversationID())
	}
	if conv.TaskID != "" || strings.TrimSpace(conv.RuntimeID) == "" {
		t.Fatalf("new unbound conversation = %+v, want empty task + runtime id", conv)
	}
	stored, err := store.GetConversation(ctx, conv.ID)
	if err != nil || stored.ID != conv.ID {
		t.Fatalf("GetConversation = %+v err=%v", stored, err)
	}

	task := mustCreateTask(t, app, "alpha")
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	stored, err = store.GetConversation(ctx, conv.ID)
	if err != nil || stored.TaskID != task.ID {
		t.Fatalf("conversation after bindTask = %+v err=%v, want task %s", stored, err, task.ID)
	}

	second, err := app.NewConversation(ctx, "", "Second chat")
	if err != nil {
		t.Fatalf("NewConversation: %v", err)
	}
	if second.ID == conv.ID || second.Title != "Second chat" || second.TaskID != task.ID {
		t.Fatalf("NewConversation = %+v, want new conversation under %s", second, task.ID)
	}
	if app.currentConversationID() != second.ID {
		t.Fatalf("active conversation = %q, want %q", app.currentConversationID(), second.ID)
	}
	if old, oerr := store.GetConversation(ctx, conv.ID); oerr != nil || old.TaskID != task.ID {
		t.Fatalf("old conversation after NewConversation = %+v err=%v, want preserved", old, oerr)
	}

	if err := app.OpenConversation(ctx, conv.ID); err != nil {
		t.Fatalf("OpenConversation: %v", err)
	}
	if app.currentConversationID() != conv.ID {
		t.Fatalf("active conversation after open = %q, want %q", app.currentConversationID(), conv.ID)
	}
	if app.Task() == nil || app.Task().ID != task.ID {
		t.Fatalf("OpenConversation task = %+v, want %s", app.Task(), task.ID)
	}
}

func TestConversationSurvivesTaskSwitch(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()
	taskA := mustCreateTask(t, app, "alpha")
	taskB := mustCreateTask(t, app, "bravo")

	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A: %v", err)
	}
	convA := app.currentConversationID()
	seedConversationRun(t, app, "hello engagement A", "reply for A")
	if surface := app.conversationSurface(ctx, convA); len(surface) != 2 {
		t.Fatalf("conversation A durable surface before switch has %d messages, want 2", len(surface))
	}

	if err := app.bindTask(taskB.ID); err != nil {
		t.Fatalf("bindTask B: %v", err)
	}
	convB := app.currentConversationID()
	if convB == convA {
		t.Fatalf("task switch reused conversation A (%q); want a conversation for B", convA)
	}
	if old, err := store.GetConversation(ctx, convA); err != nil || old.TaskID != taskA.ID {
		t.Fatalf("conversation A after switch = %+v err=%v, want preserved under task A", old, err)
	}
	if gotA, err := store.GetTask(ctx, taskA.ID); err != nil || gotA.SessionID != convA {
		t.Fatalf("task A session_id = %q err=%v, want preserved %q", gotA.SessionID, err, convA)
	}
	if gotB, err := store.GetTask(ctx, taskB.ID); err != nil || gotB.SessionID != convB {
		t.Fatalf("task B session_id = %q err=%v, want %q", gotB.SessionID, err, convB)
	}
	if got := len(app.QueryEngine().GetMessages()); got != 0 {
		t.Fatalf("new engagement conversation kept %d messages from A", got)
	}
	if conv, err := store.GetConversation(ctx, convB); err != nil || conv.TaskID != taskB.ID {
		t.Fatalf("conversation B = %+v err=%v, want bound to %s", conv, err, taskB.ID)
	}

	// Switching back to A opens A's most recent conversation and restores its
	// durable message surface from RunEvents.
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A again: %v", err)
	}
	if app.currentConversationID() != convA {
		t.Fatalf("switch back to A opened %q, want %q", app.currentConversationID(), convA)
	}
	if got := engineMessageText(t, app); !strings.Contains(got, "hello engagement A") {
		t.Fatalf("switch back to A did not restore conversation surface: %q", got)
	}
}

func TestTaskUsePreservesCurrentConversation(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()
	taskA := mustCreateTask(t, app, "alpha")
	taskB := mustCreateTask(t, app, "bravo")

	conv, err := app.ensureConversation(ctx)
	if err != nil {
		t.Fatalf("ensureConversation: %v", err)
	}
	content, _ := json.Marshal([]map[string]string{{"type": "text", "text": "keep this context"}})
	app.QueryEngine().ImportState(query.EngineState{Messages: []types.Message{{Role: "user", Content: content}}})

	out, handled, _ := app.handleSlash("/task use " + taskA.ID)
	if !handled || !strings.Contains(out, taskA.IssueKey) {
		t.Fatalf("/task use A = %q handled=%v", out, handled)
	}
	if app.currentConversationID() != conv.ID {
		t.Fatalf("/task use A switched conversation from %q to %q; want in-place binding", conv.ID, app.currentConversationID())
	}
	if got := engineMessageText(t, app); !strings.Contains(got, "keep this context") {
		t.Fatalf("/task use A unconditionally reset the engine: %q", got)
	}
	if bound, err := store.GetConversation(ctx, conv.ID); err != nil || bound.TaskID != taskA.ID {
		t.Fatalf("conversation after /task use A = %+v err=%v", bound, err)
	}

	out, _, _ = app.handleSlash("/engagement use " + taskB.ID)
	if !strings.Contains(out, taskB.IssueKey) || !strings.Contains(out, "session:") {
		t.Fatalf("/engagement use B = %q, want engagement + session info", out)
	}
	if app.currentConversationID() == conv.ID {
		t.Fatal("/engagement use B reused A's conversation")
	}
	if old, err := store.GetConversation(ctx, conv.ID); err != nil || old.TaskID != taskA.ID {
		t.Fatalf("conversation A after /engagement use B = %+v err=%v, want preserved", old, err)
	}
	if got := len(app.QueryEngine().GetMessages()); got != 0 {
		t.Fatalf("new B conversation kept %d messages from A", got)
	}
}

func TestSessionFlagOpensExistingConversation(t *testing.T) {
	conversationTestEnv(t)
	app1 := newConversationTestApp(t, nil)
	task := mustCreateTask(t, app1, "alpha")
	if err := app1.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	convID := app1.currentConversationID()
	run := seedConversationRun(t, app1, "durable hello", "durable reply")
	app1.finalizeRunResult(&query.ResultMessage{Type: "result", Subtype: "success"})
	app1.Shutdown()

	app2 := newConversationTestApp(t, func(c *Config) {
		c.SessionID = convID
		c.OpenExistingSession = true
	})
	if app2.currentConversationID() != convID {
		t.Fatalf("--session active conversation = %q, want %q", app2.currentConversationID(), convID)
	}
	if app2.Task() == nil || app2.Task().ID != task.ID {
		t.Fatalf("--session did not adopt engagement: %+v", app2.Task())
	}
	if got := engineMessageText(t, app2); !strings.Contains(got, "durable hello") || !strings.Contains(got, "durable reply") {
		t.Fatalf("--session did not restore durable message surface: %q", got)
	}
	_ = run
	app2.Shutdown()

	missingCfg := conversationTestConfig(t)
	missingCfg.SessionID = "ses_does_not_exist"
	missingCfg.OpenExistingSession = true
	missing := NewApp(missingCfg, "test")
	if err := missing.Initialize(); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("--session missing conversation err = %v, want not found", err)
	}
	missing.Shutdown()
}

func TestContinueSessionOpensLatestConversation(t *testing.T) {
	conversationTestEnv(t)
	app1 := newConversationTestApp(t, nil)
	ctx := context.Background()
	taskA := mustCreateTask(t, app1, "alpha")
	taskB := mustCreateTask(t, app1, "bravo")
	if err := app1.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A: %v", err)
	}
	convA, err := app1.NewConversation(ctx, "", "A chat")
	if err != nil {
		t.Fatalf("NewConversation A: %v", err)
	}
	if err := app1.bindTask(taskB.ID); err != nil {
		t.Fatalf("bindTask B: %v", err)
	}
	convB, err := app1.NewConversation(ctx, "", "B chat")
	if err != nil {
		t.Fatalf("NewConversation B: %v", err)
	}
	app1.Shutdown()

	// --continue without --task opens the most recent conversation globally.
	app2 := newConversationTestApp(t, func(c *Config) { c.ContinueSession = true })
	if app2.currentConversationID() != convB.ID {
		t.Fatalf("--continue active = %q, want latest %q", app2.currentConversationID(), convB.ID)
	}
	if app2.Task() == nil || app2.Task().ID != taskB.ID {
		t.Fatalf("--continue did not adopt conversation engagement: %+v", app2.Task())
	}
	app2.Shutdown()

	// --continue with --task opens the most recent conversation for that engagement.
	app3 := newConversationTestApp(t, func(c *Config) {
		c.ContinueSession = true
		c.TaskID = taskA.ID
	})
	if app3.currentConversationID() != convA.ID {
		t.Fatalf("--continue --task A active = %q, want %q", app3.currentConversationID(), convA.ID)
	}
	if app3.Task() == nil || app3.Task().ID != taskA.ID {
		t.Fatalf("--continue --task A bound %+v, want %s", app3.Task(), taskA.ID)
	}
	app3.Shutdown()

	// No saved conversations: --continue must fall back to a new conversation.
	conversationTestEnv(t)
	fresh := newConversationTestApp(t, func(c *Config) { c.ContinueSession = true })
	if got := fresh.currentConversationID(); !strings.HasPrefix(got, "ses_") {
		t.Fatalf("--continue with no history produced %q", got)
	}
}

func TestForkConversationSeedsMessagesAndKeepsSource(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()
	taskA := mustCreateTask(t, app, "alpha")
	taskB := mustCreateTask(t, app, "bravo")
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A: %v", err)
	}
	sourceConvID := app.currentConversationID()
	sourceRun := seedConversationRun(t, app, "hello fork source", "reply for fork")

	conv, err := app.forkConversation(ctx, &platform.Conversation{ID: sourceConvID, TaskID: taskA.ID}, taskB.ID, "Branch B")
	if err != nil {
		t.Fatalf("forkConversation: %v", err)
	}
	if conv.ID == sourceConvID || conv.TaskID != taskB.ID || conv.Title != "Branch B" {
		t.Fatalf("forked conversation = %+v, want new conversation under B", conv)
	}
	if app.currentConversationID() != conv.ID {
		t.Fatalf("active after fork = %q, want %q", app.currentConversationID(), conv.ID)
	}
	if app.Task() == nil || app.Task().ID != taskB.ID {
		t.Fatalf("active task after fork = %+v, want %s", app.Task(), taskB.ID)
	}
	if got := engineMessageText(t, app); !strings.Contains(got, "hello fork source") {
		t.Fatalf("forked conversation was not seeded with source surface: %q", got)
	}
	if app.currentRunID() != "" {
		t.Fatalf("fork left active run %q; want closed", app.currentRunID())
	}
	// Source conversation and its run are untouched.
	if src, err := store.GetConversation(ctx, sourceConvID); err != nil || src.TaskID != taskA.ID {
		t.Fatalf("source conversation after fork = %+v err=%v, want preserved under A", src, err)
	}
	if run, err := store.GetRun(ctx, sourceRun.ID); err != nil || run.SessionID != sourceConvID {
		t.Fatalf("source run after fork = %+v err=%v, want session %s", run, err, sourceConvID)
	}
}

func TestForkFlagOnStartup(t *testing.T) {
	conversationTestEnv(t)
	app1 := newConversationTestApp(t, nil)
	taskA := mustCreateTask(t, app1, "alpha")
	taskB := mustCreateTask(t, app1, "bravo")
	if err := app1.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask A: %v", err)
	}
	sourceConvID := app1.currentConversationID()
	seedConversationRun(t, app1, "startup fork seed", "startup fork reply")
	app1.finalizeRunResult(&query.ResultMessage{Type: "result", Subtype: "success"})
	app1.Shutdown()

	app2 := newConversationTestApp(t, func(c *Config) {
		c.SessionID = sourceConvID
		c.OpenExistingSession = true
		c.TaskID = taskB.ID
		c.ForkSession = true
	})
	if app2.currentConversationID() == sourceConvID {
		t.Fatal("--fork reused the source conversation; want a new one")
	}
	forked, err := app2.platform.Store().GetConversation(context.Background(), app2.currentConversationID())
	if err != nil || forked.TaskID != taskB.ID {
		t.Fatalf("--fork conversation = %+v err=%v, want bound to %s", forked, err, taskB.ID)
	}
	if app2.Task() == nil || app2.Task().ID != taskB.ID {
		t.Fatalf("--fork active task = %+v, want %s", app2.Task(), taskB.ID)
	}
	if got := engineMessageText(t, app2); !strings.Contains(got, "startup fork seed") {
		t.Fatalf("--fork did not seed the engine with source messages: %q", got)
	}
	if src, err := app2.platform.Store().GetConversation(context.Background(), sourceConvID); err != nil || src.TaskID != taskA.ID {
		t.Fatalf("--fork modified source conversation: %+v err=%v", src, err)
	}
}

func TestRunCarriesSessionAndRuntimeID(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()
	task := mustCreateTask(t, app, "alpha")
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	runID, err := app.ensureActiveRun(ctx)
	if err != nil {
		t.Fatalf("ensureActiveRun: %v", err)
	}
	run, err := store.GetRun(ctx, runID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if run.SessionID != app.currentConversationID() || run.SessionID == "" {
		t.Fatalf("run session_id = %q, want conversation %q", run.SessionID, app.currentConversationID())
	}
	if run.RuntimeID == "" || run.RuntimeID != app.localRuntimeID() {
		t.Fatalf("run runtime_id = %q, want %q", run.RuntimeID, app.localRuntimeID())
	}
	if run.TaskID != task.ID {
		t.Fatalf("run task_id = %q, want %q", run.TaskID, task.ID)
	}

	second, err := app.NewConversation(ctx, "", "second")
	if err != nil {
		t.Fatalf("NewConversation: %v", err)
	}
	runID2, err := app.ensureActiveRun(ctx)
	if err != nil {
		t.Fatalf("ensureActiveRun after switch: %v", err)
	}
	if runID2 == runID {
		t.Fatal("conversation switch reused the previous run")
	}
	run2, err := store.GetRun(ctx, runID2)
	if err != nil {
		t.Fatalf("GetRun 2: %v", err)
	}
	if run2.SessionID != second.ID {
		t.Fatalf("new run session_id = %q, want %q", run2.SessionID, second.ID)
	}

	// finishTurnRun finalizes and clears the active run so the next prompt gets
	// a fresh run in the same conversation.
	app.finishTurnRun(&query.ResultMessage{Type: "result", Subtype: "success"})
	if app.currentRunID() != "" {
		t.Fatalf("finishTurnRun left active run %q", app.currentRunID())
	}
	finished, err := store.GetRun(ctx, runID2)
	if err != nil {
		t.Fatalf("GetRun finished: %v", err)
	}
	if finished.Status == platform.RunStatusRunning || finished.EndedAt == nil {
		t.Fatalf("finished run = %+v, want a terminal finalized run", finished)
	}
	runID3, err := app.ensureActiveRun(ctx)
	if err != nil {
		t.Fatalf("ensureActiveRun after finish: %v", err)
	}
	if runID3 == runID2 {
		t.Fatal("ensureActiveRun after finish reused the finalized run")
	}
}

func TestBannerAndPromptShowEngagementSessionRun(t *testing.T) {
	t.Setenv("COLUMNS", "100")
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)

	unbound := renderPlainBanner(t, app)
	for _, want := range []string{"engagement", "unscoped, no RoE", "session", app.currentConversationID(), "run"} {
		if !strings.Contains(unbound, want) {
			t.Fatalf("unbound banner missing %q:\n%s", want, unbound)
		}
	}
	if strings.Contains(unbound, "scope    auto") || strings.Contains(unbound, "scope auto") {
		t.Fatalf("unbound banner still shows legacy scope auto:\n%s", unbound)
	}
	if line := app.promptContextLine(120); !strings.Contains(line, "unscoped, no RoE") || !strings.Contains(line, app.currentConversationID()) {
		t.Fatalf("unbound prompt context = %q", line)
	}

	taskA := mustCreateTask(t, app, "alpha")
	if err := app.bindTask(taskA.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	run := seedConversationRun(t, app, "hello", "reply")
	bound := renderPlainBanner(t, app)
	for _, want := range []string{"engagement", taskA.IssueKey, "session", app.currentConversationID(), "run", run.ID} {
		if !strings.Contains(bound, want) {
			t.Fatalf("bound banner missing %q:\n%s", want, bound)
		}
	}
	if strings.Contains(bound, "unscoped, no RoE") {
		t.Fatalf("bound banner still shows unscoped text:\n%s", bound)
	}
	line := app.promptContextLine(200)
	for _, want := range []string{"engagement " + taskA.IssueKey, "session " + app.currentConversationID(), "run " + run.ID} {
		if !strings.Contains(line, want) {
			t.Fatalf("prompt context missing %q: %q", want, line)
		}
	}

	// Switching engagement refreshes banner/prompt context.
	taskB := mustCreateTask(t, app, "bravo")
	if err := app.bindTask(taskB.ID); err != nil {
		t.Fatalf("bindTask B: %v", err)
	}
	switched := renderPlainBanner(t, app)
	if !strings.Contains(switched, taskB.IssueKey) || strings.Contains(switched, taskA.IssueKey) {
		t.Fatalf("banner did not refresh after switch:\n%s", switched)
	}
	if got := app.promptContextLine(200); !strings.Contains(got, "engagement "+taskB.IssueKey) || strings.Contains(got, taskA.IssueKey) {
		t.Fatalf("prompt context did not refresh after switch: %q", got)
	}
}

func TestSessionsAndSessionSlashCommands(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	store := app.platform.Store()
	task := mustCreateTask(t, app, "alpha")
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	alpha, err := app.NewConversation(ctx, "", "Alpha chat")
	if err != nil {
		t.Fatalf("NewConversation Alpha: %v", err)
	}
	beta, err := app.NewConversation(ctx, "", "Beta chat")
	if err != nil {
		t.Fatalf("NewConversation Beta: %v", err)
	}

	out, handled, _ := app.handleSlash("/sessions")
	if !handled || !strings.Contains(out, alpha.ID) || !strings.Contains(out, beta.ID) || !strings.Contains(out, "Alpha chat") {
		t.Fatalf("/sessions = %q handled=%v", out, handled)
	}
	if _, _, _ = app.handleSlash("/sessions " + alpha.ID); app.currentConversationID() != alpha.ID {
		t.Fatalf("/sessions <id> did not open Alpha; active=%q", app.currentConversationID())
	}
	if _, _, _ = app.handleSlash("/session open " + beta.ID); app.currentConversationID() != beta.ID {
		t.Fatalf("/session open did not open Beta; active=%q", app.currentConversationID())
	}
	out, _, _ = app.handleSlash("/session rename Beta renamed")
	if !strings.Contains(out, "Beta renamed") {
		t.Fatalf("/session rename = %q", out)
	}
	if got, err := store.GetConversation(ctx, beta.ID); err != nil || got.Title != "Beta renamed" {
		t.Fatalf("renamed conversation = %+v err=%v", got, err)
	}
	out, _, _ = app.handleSlash("/session new Fresh chat")
	if !strings.Contains(out, "Fresh chat") || app.currentConversationID() == beta.ID {
		t.Fatalf("/session new = %q active=%q", out, app.currentConversationID())
	}
	freshID := app.currentConversationID()
	out, _, _ = app.handleSlash("/new Another chat")
	if !strings.Contains(out, "Another chat") || app.currentConversationID() == freshID {
		t.Fatalf("/new = %q active=%q", out, app.currentConversationID())
	}
	beforeFork := app.currentConversationID()
	out, _, _ = app.handleSlash("/new --fork")
	if !strings.Contains(out, "forked") || app.currentConversationID() == beforeFork {
		t.Fatalf("/new --fork = %q active=%q", out, app.currentConversationID())
	}
	if src, err := store.GetConversation(ctx, beforeFork); err != nil || src.ID != beforeFork {
		t.Fatalf("/new --fork removed source conversation: %+v err=%v", src, err)
	}
	out, _, _ = app.handleSlash("/session")
	if !strings.Contains(out, app.currentConversationID()) {
		t.Fatalf("/session show = %q", out)
	}
	out, _, _ = app.handleSlash("/engagement list")
	if !strings.Contains(out, task.IssueKey) {
		t.Fatalf("/engagement alias = %q", out)
	}
}

func TestInteractiveResumeFoldsRunEvents(t *testing.T) {
	conversationTestEnv(t)
	app1 := newConversationTestApp(t, nil)
	task := mustCreateTask(t, app1, "alpha")
	if err := app1.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	convID := app1.currentConversationID()
	run := seedConversationRun(t, app1, "resume me", "resumed reply")
	app1.finalizeRunResult(&query.ResultMessage{Type: "result", Subtype: "success"})
	app1.Shutdown()

	app2 := newConversationTestApp(t, func(c *Config) {
		c.SessionID = convID
		c.OpenExistingSession = true
	})
	// Drop any startup hydration so the fold in prepareResumeRun is what
	// repopulates the engine.
	app2.QueryEngine().ImportState(query.EngineState{Messages: []types.Message{}})
	if got := len(app2.QueryEngine().GetMessages()); got != 0 {
		t.Fatalf("precondition: engine has %d messages, want 0", got)
	}
	resumed, err := app2.prepareResumeRun(context.Background(), run.ID)
	if err != nil {
		t.Fatalf("prepareResumeRun: %v", err)
	}
	if resumed.ID != run.ID || app2.currentRunID() != run.ID {
		t.Fatalf("resumed run = %q active=%q, want %q", resumed.ID, app2.currentRunID(), run.ID)
	}
	if app2.currentConversationID() != convID {
		t.Fatalf("resume active conversation = %q, want %q", app2.currentConversationID(), convID)
	}
	msgs := app2.QueryEngine().GetMessages()
	if len(msgs) != 2 {
		t.Fatalf("interactive resume folded %d messages, want 2: %+v", len(msgs), msgs)
	}
	if got := engineMessageText(t, app2); !strings.Contains(got, "resume me") || !strings.Contains(got, "resumed reply") {
		t.Fatalf("interactive resume folded wrong surface: %q", got)
	}
	latest, err := app2.resolveResumeRun(context.Background(), "last")
	if err != nil || latest.ID != run.ID {
		t.Fatalf("resolveResumeRun(last) = %+v err=%v, want conversation run %s", latest, err, run.ID)
	}
}

func TestTUITurnFinalizesRun(t *testing.T) {
	h := newTUIHarness(t)
	taskID := h.app.activeTaskID()
	h.typeText("finalize the durable run\r")
	call := h.nextCall()
	call.reply = "FINALIZE_OK"
	close(call.gate)
	waitContains(t, h.buf, "FINALIZE_OK")

	waitForCondition(t, 5*time.Second, "TUI run to finalize", func() bool {
		return h.app.currentRunID() == ""
	})
	runs, err := h.app.platform.Store().ListRuns(context.Background(), taskID, 5)
	if err != nil {
		t.Fatalf("ListRuns: %v", err)
	}
	var finalized *platform.Run
	for i := range runs {
		if runs[i].Kind == platform.RunKindMain && runs[i].Status != platform.RunStatusRunning {
			finalized = &runs[i]
			break
		}
	}
	if finalized == nil {
		t.Fatalf("no finalized main run after TUI turn: %+v", runs)
	}
	if finalized.SessionID != h.app.currentConversationID() {
		t.Fatalf("finalized run session_id = %q, want %q", finalized.SessionID, h.app.currentConversationID())
	}
	if finalized.RuntimeID == "" {
		t.Fatalf("finalized run missing runtime_id: %+v", finalized)
	}
	h.finishWithExit(t)
}

func TestOpenConversationRefreshesLiveTranscript(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	task := mustCreateTask(t, app, "transcript-refresh")
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	_ = app.ensureLiveBuffer()
	convA := app.currentConversationID()
	seedConversationRun(t, app, "hello session A", "reply A")
	convB, err := app.NewConversation(ctx, task.ID, "Session B")
	if err != nil {
		t.Fatalf("NewConversation B: %v", err)
	}
	seedConversationRun(t, app, "hello session B", "reply B")
	if convB.ID == convA {
		t.Fatal("new conversation reused the old ID")
	}
	if err := app.OpenConversation(ctx, convA); err != nil {
		t.Fatalf("OpenConversation A: %v", err)
	}
	entries, _, _, _ := app.ensureLiveBuffer().State()
	foundA, foundB := false, false
	for _, entry := range entries {
		if strings.Contains(entry.Text, "hello session A") {
			foundA = true
		}
		if strings.Contains(entry.Text, "hello session B") {
			foundB = true
		}
	}
	if !foundA || foundB {
		t.Fatalf("live transcript after session switch = %+v, want A only", entries)
	}
}

func TestEmptyConversationHydrationDoesNotLeakOtherRuns(t *testing.T) {
	conversationTestEnv(t)
	app := newConversationTestApp(t, nil)
	ctx := context.Background()
	task := mustCreateTask(t, app, "empty-conv-hydrate")
	if err := app.bindTask(task.ID); err != nil {
		t.Fatalf("bindTask: %v", err)
	}
	seedConversationRun(t, app, "old conversation message", "old reply")
	if _, err := app.NewConversation(ctx, task.ID, "Empty session"); err != nil {
		t.Fatalf("NewConversation: %v", err)
	}
	// Simulate a daemon restart: the active conversation has no runs.
	app.webMu.Lock()
	app.liveBuffer = nil
	app.liveHydrated = false
	app.webMu.Unlock()
	entries, _, _, _ := app.ensureLiveBuffer().State()
	if len(entries) != 0 {
		t.Fatalf("empty conversation leaked %d entries: %+v", len(entries), entries)
	}
}
