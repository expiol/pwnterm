package memory

import (
	"context"
	"path/filepath"
	"testing"

	"claude-code-go/pkg/api"
)

func TestManagerSessionLifecycleAndDeltaMerge(t *testing.T) {
	manager := NewManager(NewStore(filepath.Join(t.TempDir(), "history")))

	user := api.Message{Role: "user", Content: []api.ContentBlock{{Type: "text", Text: "hello"}}}
	got := manager.BeginUserTurn(user, user)
	if len(got) != 1 {
		t.Fatalf("BeginUserTurn() messages = %d, want 1", len(got))
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "message", ID: "u1", Role: "user", Content: "hello", Timestamp: 1}); err != nil {
		t.Fatalf("PersistDisplayEvent(user) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "assistant_start", ID: "a1", Role: "assistant", Timestamp: 2}); err != nil {
		t.Fatalf("PersistDisplayEvent(start) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "delta", ID: "a1", Role: "assistant", Content: "he", Timestamp: 3}); err != nil {
		t.Fatalf("PersistDisplayEvent(delta1) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "delta", ID: "a1", Role: "assistant", Content: "llo", Timestamp: 4}); err != nil {
		t.Fatalf("PersistDisplayEvent(delta2) error = %v", err)
	}
	if _, err := manager.PersistDisplayEvent(ChatMessage{Type: "message", ID: "a1", Role: "assistant", Content: "hello", Timestamp: 5}); err != nil {
		t.Fatalf("PersistDisplayEvent(final assistant) error = %v", err)
	}

	sessions, err := manager.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v, want one", sessions)
	}
	loaded, err := manager.LoadSession(sessions[0].ID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 2 {
		t.Fatalf("messages = %#v, want user + assistant", loaded.Messages)
	}
	if loaded.Messages[1].Content != "hello" {
		t.Fatalf("assistant content = %q, want merged delta", loaded.Messages[1].Content)
	}
	for _, message := range loaded.Messages {
		if message.Type == "assistant_start" {
			t.Fatalf("assistant_start persisted: %#v", loaded.Messages)
		}
	}
	if err := manager.DeleteSession(sessions[0].ID); err != nil {
		t.Fatalf("DeleteSession() error = %v", err)
	}
	sessions, err = manager.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() after delete error = %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("sessions after delete = %#v, want empty", sessions)
	}
}

func TestLoadSessionReturnsLiveCachedDeltas(t *testing.T) {
	manager := NewManager(NewStore(filepath.Join(t.TempDir(), "history")))
	sessionID, err := manager.PersistDisplayEventForSession("session-live-delta", ChatMessage{
		Type:      "message",
		ID:        "user-1",
		Role:      "user",
		Content:   "hello",
		Timestamp: 1,
	})
	if err != nil {
		t.Fatalf("PersistDisplayEventForSession(user) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "delta",
		ID:        "assistant-1",
		Role:      "assistant",
		Content:   "first ",
		Timestamp: 2,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(delta1) error = %v", err)
	}
	if _, err := manager.PersistDisplayEventForSession(sessionID, ChatMessage{
		Type:      "delta",
		ID:        "assistant-1",
		Role:      "assistant",
		Content:   "second",
		Timestamp: 3,
	}); err != nil {
		t.Fatalf("PersistDisplayEventForSession(delta2) error = %v", err)
	}

	loaded, err := manager.LoadSession(sessionID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 2 {
		t.Fatalf("messages = %#v, want user + live assistant delta", loaded.Messages)
	}
	if loaded.Messages[1].Content != "first second" {
		t.Fatalf("assistant content = %q, want live cached delta content", loaded.Messages[1].Content)
	}
}

func TestCompactorThresholdAndContextReplacement(t *testing.T) {
	manager := NewManager(NewStore(filepath.Join(t.TempDir(), "history")))
	_, _ = manager.PersistDisplayEvent(ChatMessage{Type: "message", Role: "user", Content: "visible history", Timestamp: 1})

	var events []CompactEvent
	compactor := NewCompactor(manager, func() SummaryClient {
		return summaryClientFunc(func(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
			return &api.MessageResponse{
				Content: []api.ContentBlock{{Type: "text", Text: "<summary>older summary</summary>"}},
			}, nil
		})
	}, func(event CompactEvent) {
		events = append(events, event)
	})

	messages := make([]api.Message, 0, 20)
	for i := 0; i < 20; i++ {
		messages = append(messages, api.Message{
			Role: "user",
			Content: []api.ContentBlock{
				{Type: "text", Text: "0123456789 0123456789 0123456789 0123456789"},
			},
		})
	}

	unchanged, compacted, err := compactor.MaybeCompact(context.Background(), messages, CompactConfig{
		ThresholdTokens:      100000,
		RecentMessagesToKeep: 12,
		Model:                "test-model",
	})
	if err != nil {
		t.Fatalf("MaybeCompact() below threshold error = %v", err)
	}
	if compacted || len(unchanged) != len(messages) {
		t.Fatalf("below threshold compacted=%v len=%d, want unchanged", compacted, len(unchanged))
	}

	got, compacted, err := compactor.MaybeCompact(context.Background(), messages, CompactConfig{
		ThresholdTokens:      1,
		RecentMessagesToKeep: 12,
		Model:                "test-model",
	})
	if err != nil {
		t.Fatalf("MaybeCompact() error = %v", err)
	}
	if !compacted {
		t.Fatal("MaybeCompact() compacted=false, want true")
	}
	if len(got) != 13 {
		t.Fatalf("compacted len = %d, want summary + 12 recent", len(got))
	}
	if got[0].Role != "user" || got[0].Content[0].Type != "text" {
		t.Fatalf("summary message = %#v", got[0])
	}
	apiMessages := manager.APIMessages()
	if len(apiMessages) != len(got) {
		t.Fatalf("manager api messages = %d, want %d", len(apiMessages), len(got))
	}
	sessions, err := manager.ListSessions()
	if err != nil {
		t.Fatalf("ListSessions() error = %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions = %#v, want one visible history session", sessions)
	}
	loaded, err := manager.LoadSession(sessions[0].ID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if len(loaded.Messages) != 1 || loaded.Messages[0].Content != "visible history" {
		t.Fatalf("visible history changed: %#v", loaded.Messages)
	}
	if len(events) < 2 || events[0].Phase != "start" || events[len(events)-1].Phase != "complete" {
		t.Fatalf("events = %#v, want start and complete", events)
	}
}

type summaryClientFunc func(context.Context, api.MessageRequest) (*api.MessageResponse, error)

func (f summaryClientFunc) CreateMessage(ctx context.Context, req api.MessageRequest) (*api.MessageResponse, error) {
	return f(ctx, req)
}
