package memory

import (
	"fmt"
	"os"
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
	sessions    map[string]ChatSession
}

func NewManager(store *Store) *Manager {
	return &Manager{store: store, sessions: make(map[string]ChatSession)}
}

func (m *Manager) ClearHistory() error {
	m.mu.Lock()
	m.currentID = ""
	m.apiMessages = nil
	m.uiMessages = nil
	m.sessions = make(map[string]ChatSession)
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
	m.cacheCurrentSessionLocked()
	out := append(prior, requestMessage)
	return out
}

func (m *Manager) BeginUserTurnForSession(sessionID string, historyMessage api.Message, requestMessage api.Message) (string, []api.Message, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if strings.TrimSpace(sessionID) == "" {
		sessionID = NewSessionID()
	} else if !ValidSessionID(sessionID) {
		return "", nil, fmt.Errorf("invalid session id")
	}
	session, err := m.sessionForIDLocked(sessionID)
	if err != nil {
		return "", nil, err
	}
	prior := append([]api.Message(nil), session.APIMessages...)
	session.APIMessages = append(session.APIMessages, historyMessage)
	session = normalizeSessionSnapshot(session)
	m.sessions[sessionID] = session
	if m.currentID == sessionID {
		m.apiMessages = append([]api.Message(nil), session.APIMessages...)
		m.uiMessages = append([]ChatMessage(nil), session.Messages...)
	}
	out := append(prior, requestMessage)
	return sessionID, out, nil
}

func (m *Manager) AppendAPIMessages(messages ...api.Message) error {
	m.mu.Lock()
	m.ensureSessionIDLocked()
	m.apiMessages = append(m.apiMessages, messages...)
	session := m.sessionSnapshotLocked()
	m.sessions[session.ID] = session
	m.mu.Unlock()
	return m.writeSession(session)
}

func (m *Manager) AppendAPIMessagesForSession(sessionID string, messages ...api.Message) error {
	m.mu.Lock()
	if !ValidSessionID(sessionID) {
		m.mu.Unlock()
		return fmt.Errorf("invalid session id")
	}
	session, err := m.sessionForIDLocked(sessionID)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	session.APIMessages = append(session.APIMessages, messages...)
	session = normalizeSessionSnapshot(session)
	m.sessions[sessionID] = session
	if m.currentID == sessionID {
		m.apiMessages = append([]api.Message(nil), session.APIMessages...)
		m.uiMessages = append([]ChatMessage(nil), session.Messages...)
	}
	m.mu.Unlock()
	return m.writeSession(session)
}

func (m *Manager) SetAPIMessages(messages []api.Message) error {
	m.mu.Lock()
	m.ensureSessionIDLocked()
	m.apiMessages = append([]api.Message(nil), messages...)
	session := m.sessionSnapshotLocked()
	m.sessions[session.ID] = session
	m.mu.Unlock()
	return m.writeSession(session)
}

func (m *Manager) SetAPIMessagesForSession(sessionID string, messages []api.Message) error {
	m.mu.Lock()
	if !ValidSessionID(sessionID) {
		m.mu.Unlock()
		return fmt.Errorf("invalid session id")
	}
	session, err := m.sessionForIDLocked(sessionID)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	session.APIMessages = append([]api.Message(nil), messages...)
	session = normalizeSessionSnapshot(session)
	m.sessions[sessionID] = session
	if m.currentID == sessionID {
		m.apiMessages = append([]api.Message(nil), session.APIMessages...)
		m.uiMessages = append([]ChatMessage(nil), session.Messages...)
	}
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
	m.sessions[session.ID] = session
	sessionID := m.currentID
	m.mu.Unlock()
	if message.Type == "delta" {
		return sessionID, nil
	}
	return sessionID, m.writeSession(session)
}

func (m *Manager) PersistDisplayEventForSession(sessionID string, message ChatMessage) (string, error) {
	m.mu.Lock()
	if strings.TrimSpace(sessionID) == "" {
		sessionID = NewSessionID()
	} else if !ValidSessionID(sessionID) {
		m.mu.Unlock()
		return "", fmt.Errorf("invalid session id")
	}
	session, err := m.sessionForIDLocked(sessionID)
	if err != nil {
		m.mu.Unlock()
		return "", err
	}
	message.SessionID = sessionID
	session.Messages = appendOrMergeChatMessage(session.Messages, message)
	session = normalizeSessionSnapshot(session)
	m.sessions[sessionID] = session
	if m.currentID == sessionID {
		m.uiMessages = append([]ChatMessage(nil), session.Messages...)
		m.apiMessages = append([]api.Message(nil), session.APIMessages...)
	}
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

func (m *Manager) StartSession() ChatSession {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentID = NewSessionID()
	m.apiMessages = nil
	m.uiMessages = nil
	if m.sessions == nil {
		m.sessions = make(map[string]ChatSession)
	}
	session := m.sessionSnapshotLocked()
	m.sessions[m.currentID] = session
	return session
}

func (m *Manager) ListSessions() ([]ChatSessionSummary, error) {
	if m.store == nil {
		return []ChatSessionSummary{}, nil
	}
	return m.store.ListSessions()
}

func (m *Manager) LoadSession(id string) (ChatSession, error) {
	if !ValidSessionID(id) {
		return ChatSession{}, fmt.Errorf("invalid session id")
	}
	m.mu.Lock()
	session, err := m.sessionForIDLocked(id)
	if err != nil {
		m.mu.Unlock()
		return ChatSession{}, err
	}
	m.currentID = session.ID
	m.uiMessages = append([]ChatMessage(nil), session.Messages...)
	m.apiMessages = append([]api.Message(nil), session.APIMessages...)
	m.sessions[session.ID] = cloneSession(session)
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
	delete(m.sessions, id)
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
	if m.sessions == nil {
		m.sessions = make(map[string]ChatSession)
	}
}

func (m *Manager) sessionSnapshotLocked() ChatSession {
	return normalizeSessionSnapshot(ChatSession{
		ID:          m.currentID,
		Messages:    append([]ChatMessage(nil), m.uiMessages...),
		APIMessages: append([]api.Message(nil), m.apiMessages...),
	})
}

func (m *Manager) cacheCurrentSessionLocked() {
	if m.currentID == "" {
		return
	}
	if m.sessions == nil {
		m.sessions = make(map[string]ChatSession)
	}
	m.sessions[m.currentID] = m.sessionSnapshotLocked()
}

func (m *Manager) sessionForIDLocked(id string) (ChatSession, error) {
	if m.sessions == nil {
		m.sessions = make(map[string]ChatSession)
	}
	if session, ok := m.sessions[id]; ok {
		return cloneSession(session), nil
	}
	if m.currentID == id {
		return m.sessionSnapshotLocked(), nil
	}
	if m.store != nil {
		session, err := m.store.ReadSession(id)
		if err == nil {
			m.sessions[id] = cloneSession(session)
			return session, nil
		}
		if !os.IsNotExist(err) {
			return ChatSession{}, err
		}
	}
	return normalizeSessionSnapshot(ChatSession{ID: id}), nil
}

func normalizeSessionSnapshot(session ChatSession) ChatSession {
	now := time.Now().UnixMilli()
	createdAt := now
	if session.CreatedAt > 0 {
		createdAt = session.CreatedAt
	} else if len(session.Messages) > 0 && session.Messages[0].Timestamp > 0 {
		createdAt = session.Messages[0].Timestamp
	}
	updatedAt := now
	if len(session.Messages) > 0 && session.Messages[len(session.Messages)-1].Timestamp > 0 {
		updatedAt = session.Messages[len(session.Messages)-1].Timestamp
	} else if session.UpdatedAt > 0 {
		updatedAt = session.UpdatedAt
	}
	messages := append([]ChatMessage(nil), session.Messages...)
	apiMessages := append([]api.Message(nil), session.APIMessages...)
	return ChatSession{
		ID:          session.ID,
		Title:       SessionTitle(messages),
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		Messages:    messages,
		APIMessages: apiMessages,
	}
}

func cloneSession(session ChatSession) ChatSession {
	session.Messages = append([]ChatMessage(nil), session.Messages...)
	session.APIMessages = append([]api.Message(nil), session.APIMessages...)
	return session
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
