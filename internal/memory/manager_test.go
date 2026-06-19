package memory

import (
	"path/filepath"
	"testing"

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
