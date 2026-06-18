package memory

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"claude-code-go/pkg/api"
)

// Manager owns the active conversation memory and session persistence.
type Manager struct {
	mu          sync.Mutex
	store       *Store
	currentID   string
	apiMessages []api.Message
	uiMessages  []ChatMessage
}

func NewManager(store *Store) *Manager {
	return &Manager{store: store}
}

func (m *Manager) ClearHistory() error {
	m.mu.Lock()
	m.currentID = ""
	m.apiMessages = nil
	m.uiMessages = nil
	m.mu.Unlock()
	if m.store == nil {
		return nil
	}
	return m.store.Clear()
}

func (m *Manager) BeginUserTurn(historyMessage api.Message, requestMessage api.Message) []api.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	prior := append([]api.Message(nil), m.apiMessages...)
	m.apiMessages = append(m.apiMessages, historyMessage)
	m.ensureSessionIDLocked()
	out := append(prior, requestMessage)
	return out
}

func (m *Manager) AppendAPIMessages(messages ...api.Message) error {
	m.mu.Lock()
	m.ensureSessionIDLocked()
	m.apiMessages = append(m.apiMessages, messages...)
	session := m.sessionSnapshotLocked()
	m.mu.Unlock()
	return m.writeSession(session)
}

func (m *Manager) SetAPIMessages(messages []api.Message) error {
	m.mu.Lock()
	m.ensureSessionIDLocked()
	m.apiMessages = append([]api.Message(nil), messages...)
	session := m.sessionSnapshotLocked()
	m.mu.Unlock()
	return m.writeSession(session)
}

func (m *Manager) APIMessages() []api.Message {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]api.Message(nil), m.apiMessages...)
}

func (m *Manager) PersistDisplayEvent(message ChatMessage) (string, error) {
	m.mu.Lock()
	m.ensureSessionIDLocked()
	message.SessionID = m.currentID
	m.uiMessages = appendOrMergeChatMessage(m.uiMessages, message)
	session := m.sessionSnapshotLocked()
	sessionID := m.currentID
	m.mu.Unlock()
	if message.Type == "delta" {
		return sessionID, nil
	}
	return sessionID, m.writeSession(session)
}

func (m *Manager) Reset() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentID = ""
	m.apiMessages = nil
	m.uiMessages = nil
}

func (m *Manager) ListSessions() ([]ChatSessionSummary, error) {
	if m.store == nil {
		return []ChatSessionSummary{}, nil
	}
	return m.store.ListSessions()
}

func (m *Manager) LoadSession(id string) (ChatSession, error) {
	if m.store == nil {
		return ChatSession{}, fmt.Errorf("session store is not configured")
	}
	session, err := m.store.ReadSession(id)
	if err != nil {
		return ChatSession{}, err
	}
	m.mu.Lock()
	m.currentID = session.ID
	m.uiMessages = append([]ChatMessage(nil), session.Messages...)
	m.apiMessages = append([]api.Message(nil), session.APIMessages...)
	m.mu.Unlock()
	return session, nil
}

func (m *Manager) DeleteSession(id string) error {
	if !ValidSessionID(id) {
		return fmt.Errorf("invalid session id")
	}
	m.mu.Lock()
	if m.currentID == id {
		m.currentID = ""
		m.apiMessages = nil
		m.uiMessages = nil
	}
	m.mu.Unlock()
	if m.store == nil {
		return nil
	}
	return m.store.DeleteSession(id)
}

func (m *Manager) CurrentSessionID() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.currentID
}

func (m *Manager) ensureSessionIDLocked() {
	if m.currentID == "" {
		m.currentID = NewSessionID()
	}
}

func (m *Manager) sessionSnapshotLocked() ChatSession {
	now := time.Now().UnixMilli()
	createdAt := now
	if len(m.uiMessages) > 0 && m.uiMessages[0].Timestamp > 0 {
		createdAt = m.uiMessages[0].Timestamp
	}
	updatedAt := now
	if len(m.uiMessages) > 0 && m.uiMessages[len(m.uiMessages)-1].Timestamp > 0 {
		updatedAt = m.uiMessages[len(m.uiMessages)-1].Timestamp
	}
	return ChatSession{
		ID:          m.currentID,
		Title:       SessionTitle(m.uiMessages),
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		Messages:    append([]ChatMessage(nil), m.uiMessages...),
		APIMessages: append([]api.Message(nil), m.apiMessages...),
	}
}

func (m *Manager) writeSession(session ChatSession) error {
	if m.store == nil {
		return nil
	}
	return m.store.WriteSession(session)
}

func appendOrMergeChatMessage(messages []ChatMessage, message ChatMessage) []ChatMessage {
	if message.Type == "delta" {
		id := message.ID
		if id == "" {
			id = message.TurnID + "-assistant"
		}
		for index := range messages {
			if messages[index].ID == id && messages[index].Type == "message" {
				messages[index].Content += message.Content
				messages[index].Timestamp = message.Timestamp
				return messages
			}
		}
		return append(messages, ChatMessage{
			Type:      "message",
			ID:        id,
			TurnID:    message.TurnID,
			Role:      "assistant",
			Content:   message.Content,
			Timestamp: message.Timestamp,
		})
	}
	if message.Type == "assistant_start" {
		return messages
	}
	if message.Type == "message" && message.ID != "" {
		for index := range messages {
			if messages[index].ID == message.ID && messages[index].Type == "message" {
				messages[index] = message
				return messages
			}
		}
	}
	return append(messages, message)
}

func SessionTitle(messages []ChatMessage) string {
	for _, message := range messages {
		if message.Role == "user" && strings.TrimSpace(message.Content) != "" {
			text := strings.TrimSpace(message.Content)
			if len([]rune(text)) > 24 {
				return string([]rune(text)[:24]) + "..."
			}
			return text
		}
	}
	return "未命名安全会话"
}

func cleanPersistedChatMessages(messages []ChatMessage) []ChatMessage {
	cleaned := make([]ChatMessage, 0, len(messages))
	for _, message := range messages {
		if message.Type == "assistant_start" {
			continue
		}
		cleaned = append(cleaned, message)
	}
	return cleaned
}

func NewSessionID() string {
	return fmt.Sprintf("session-%d", time.Now().UnixNano())
}

func ValidSessionID(id string) bool {
	if id == "" {
		return false
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return false
	}
	return true
}
