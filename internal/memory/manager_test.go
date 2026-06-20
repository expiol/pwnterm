package memory

import (
	"path/filepath"
	"testing"
	"time"

	"autopentest-go/pkg/api"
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

func TestTokenUsagePersistsAndSummarizes(t *testing.T) {
	manager := NewManager(NewStore(filepath.Join(t.TempDir(), "history")))
	session := manager.StartSession()
	timestamp := time.Date(2026, 6, 20, 9, 30, 0, 0, time.Local).UnixMilli()

	usage, err := manager.AddTokenUsage(session.ID, TokenUsageEvent{
		Timestamp:    timestamp,
		TurnID:       "turn-1",
		Provider:     "openai",
		Model:        "gpt-4o-mini",
		InputTokens:  120,
		OutputTokens: 30,
	})
	if err != nil {
		t.Fatalf("AddTokenUsage() error = %v", err)
	}
	if usage.TotalTokens != 150 || usage.InputTokens != 120 || usage.OutputTokens != 30 {
		t.Fatalf("usage = %#v, want 120/30/150", usage)
	}

	loaded, err := manager.LoadSession(session.ID)
	if err != nil {
		t.Fatalf("LoadSession() error = %v", err)
	}
	if loaded.Usage.TotalTokens != 150 || len(loaded.TokenEvents) != 1 {
		t.Fatalf("loaded usage = %#v events=%#v", loaded.Usage, loaded.TokenEvents)
	}

	summary, err := manager.UsageSummary(time.Date(2026, 6, 20, 18, 0, 0, 0, time.Local))
	if err != nil {
		t.Fatalf("UsageSummary() error = %v", err)
	}
	if summary.Total.TotalTokens != 150 || summary.Today.TotalTokens != 150 {
		t.Fatalf("summary = %#v, want today/total 150", summary)
	}
	if summary.Sessions != 1 || summary.Turns != 1 || summary.Requests != 1 {
		t.Fatalf("summary counts = sessions:%d turns:%d requests:%d", summary.Sessions, summary.Turns, summary.Requests)
	}
	if len(summary.Days) != 1 || summary.Days[0].Date != "2026-06-20" || summary.Days[0].TotalTokens != 150 {
		t.Fatalf("summary days = %#v", summary.Days)
	}
}
