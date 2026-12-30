package cli

import (
	"context"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestLiveBufferHydratesFromRunEvents(t *testing.T) {
	app := newSlashTestApp(t)
	ctx := context.Background()
	store := app.platform.Store()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "hydrate transcript"})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	conv, err := store.CreateConversation(ctx, platform.Conversation{Title: "hydrate", TaskID: task.ID})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	if err := app.activateConversation(conv, false); err != nil {
		t.Fatalf("activateConversation: %v", err)
	}
	run, err := store.CreateRun(ctx, platform.Run{
		TaskID: task.ID, SessionID: conv.ID, Kind: platform.RunKindMain, Status: platform.RunStatusCompleted,
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	if _, err := store.AppendRunEvent(ctx, platform.RunEvent{
		RunID: run.ID, Type: platform.RunEventUserMessage, Trust: platform.TrustOperator,
		SurfaceOp: platform.SurfaceOpAppend, Data: `{"message":{"role":"user","content":[{"type":"text","text":"hello persisted"}]}}`,
	}); err != nil {
		t.Fatalf("append user event: %v", err)
	}
	if _, err := store.AppendRunEvent(ctx, platform.RunEvent{
		RunID: run.ID, Type: platform.RunEventAssistantMessage, Trust: platform.TrustSystem,
		SurfaceOp: platform.SurfaceOpAppend, Data: `{"message":{"role":"assistant","content":[{"type":"text","text":"hi persisted"}]}}`,
	}); err != nil {
		t.Fatalf("append assistant event: %v", err)
	}
	// Force a fresh buffer as if the daemon had just restarted.
	app.webMu.Lock()
	app.liveBuffer = nil
	app.liveHydrated = false
	app.webMu.Unlock()
	buf := app.ensureLiveBuffer()
	entries, _, _, _ := buf.State()
	if len(entries) != 2 {
		t.Fatalf("hydrated entries = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Kind != "user" || entries[0].Text != "hello persisted" || entries[0].RunID != run.ID {
		t.Fatalf("hydrated user entry = %+v", entries[0])
	}
	if entries[1].Kind != "assistant" || entries[1].Text != "hi persisted" || entries[1].RunID != run.ID {
		t.Fatalf("hydrated assistant entry = %+v", entries[1])
	}
}
