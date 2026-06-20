package memory

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"autopentest-go/pkg/api"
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

func (m *Manager) AddTokenUsage(sessionID string, event TokenUsageEvent) (TokenUsage, error) {
	m.mu.Lock()
	if !ValidSessionID(sessionID) {
		m.mu.Unlock()
		return TokenUsage{}, fmt.Errorf("invalid session id")
	}
	session, err := m.sessionForIDLocked(sessionID)
	if err != nil {
		m.mu.Unlock()
		return TokenUsage{}, err
	}
	if event.Timestamp <= 0 {
		event.Timestamp = time.Now().UnixMilli()
	}
	event.SessionID = sessionID
	event.InputTokens = maxInt(event.InputTokens, 0)
	event.OutputTokens = maxInt(event.OutputTokens, 0)
	event.TotalTokens = event.InputTokens + event.OutputTokens
	if event.TotalTokens == 0 {
		m.mu.Unlock()
		return normalizedTokenUsage(session.Usage, session.TokenEvents), nil
	}
	event.Estimated = true
	session.TokenEvents = append(session.TokenEvents, event)
	session.Usage = addTokenUsage(session.Usage, event)
	session = normalizeSessionSnapshot(session)
	m.sessions[sessionID] = session
	if m.currentID == sessionID {
		m.apiMessages = append([]api.Message(nil), session.APIMessages...)
		m.uiMessages = append([]ChatMessage(nil), session.Messages...)
	}
	usage := session.Usage
	m.mu.Unlock()
	return usage, m.writeSession(session)
}

func (m *Manager) SessionUsage(sessionID string) (TokenUsage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !ValidSessionID(sessionID) {
		return TokenUsage{}, fmt.Errorf("invalid session id")
	}
	session, err := m.sessionForIDLocked(sessionID)
	if err != nil {
		return TokenUsage{}, err
	}
	return normalizedTokenUsage(session.Usage, session.TokenEvents), nil
}

func (m *Manager) UsageSummary(now time.Time) (TokenUsageSummary, error) {
	if now.IsZero() {
		now = time.Now()
	}
	sessions, err := m.allSessionSnapshots()
	if err != nil {
		return TokenUsageSummary{}, err
	}

	today := localDateString(now)
	daysByDate := make(map[string]*TokenUsageDay)
	sessionDays := make(map[string]map[string]bool)
	turnKeys := make(map[string]bool)
	summary := TokenUsageSummary{
		Sessions: len(sessions),
	}
	for _, session := range sessions {
		summary.Total = mergeTokenUsage(summary.Total, normalizedTokenUsage(session.Usage, session.TokenEvents))
		for _, event := range session.TokenEvents {
			if event.TotalTokens == 0 {
				event.TotalTokens = event.InputTokens + event.OutputTokens
			}
			if event.TotalTokens <= 0 {
				continue
			}
			date := localDateString(time.UnixMilli(event.Timestamp))
			day := daysByDate[date]
			if day == nil {
				day = &TokenUsageDay{Date: date}
				daysByDate[date] = day
			}
			day.InputTokens += event.InputTokens
			day.OutputTokens += event.OutputTokens
			day.TotalTokens += event.TotalTokens
			day.Requests++
			summary.Requests++
			if date == today {
				summary.Today = mergeTokenUsage(summary.Today, TokenUsage{
					InputTokens:  event.InputTokens,
					OutputTokens: event.OutputTokens,
					TotalTokens:  event.TotalTokens,
					Estimated:    true,
					UpdatedAt:    event.Timestamp,
				})
			}
			if event.TurnID != "" {
				key := session.ID + "\x00" + event.TurnID
				if !turnKeys[key] {
					turnKeys[key] = true
					day.Turns++
					summary.Turns++
				}
			}
			if sessionDays[date] == nil {
				sessionDays[date] = make(map[string]bool)
			}
			sessionDays[date][session.ID] = true
			if event.Timestamp > summary.UpdatedAt {
				summary.UpdatedAt = event.Timestamp
			}
		}
	}

	summary.Total.Estimated = summary.Total.TotalTokens > 0
	summary.Today.Estimated = summary.Today.TotalTokens > 0
	for date, ids := range sessionDays {
		if day := daysByDate[date]; day != nil {
			day.Sessions = len(ids)
		}
	}
	for _, day := range daysByDate {
		summary.Days = append(summary.Days, *day)
	}
	sortUsageDays(summary.Days)
	return summary, nil
}

func (m *Manager) allSessionSnapshots() ([]ChatSession, error) {
	m.mu.Lock()
	cached := make(map[string]ChatSession, len(m.sessions))
	for id, session := range m.sessions {
		cached[id] = cloneSession(session)
	}
	if m.currentID != "" {
		cached[m.currentID] = m.sessionSnapshotLocked()
	}
	m.mu.Unlock()

	if m.store == nil {
		sessions := make([]ChatSession, 0, len(cached))
		for _, session := range cached {
			sessions = append(sessions, normalizeSessionSnapshot(session))
		}
		return sessions, nil
	}

	summaries, err := m.store.ListSessions()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool)
	sessions := make([]ChatSession, 0, len(summaries)+len(cached))
	for _, summary := range summaries {
		session, err := m.store.ReadSession(summary.ID)
		if err != nil {
			continue
		}
		if cachedSession, ok := cached[summary.ID]; ok && cachedSession.UpdatedAt >= session.UpdatedAt {
			session = cachedSession
		}
		session = normalizeSessionSnapshot(session)
		sessions = append(sessions, session)
		seen[session.ID] = true
	}
	for id, session := range cached {
		if seen[id] {
			continue
		}
		sessions = append(sessions, normalizeSessionSnapshot(session))
	}
	return sessions, nil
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
	var usage TokenUsage
	var tokenEvents []TokenUsageEvent
	if m.currentID != "" {
		if current, ok := m.sessions[m.currentID]; ok {
			usage = current.Usage
			tokenEvents = append([]TokenUsageEvent(nil), current.TokenEvents...)
		}
	}
	return normalizeSessionSnapshot(ChatSession{
		ID:          m.currentID,
		Messages:    append([]ChatMessage(nil), m.uiMessages...),
		APIMessages: append([]api.Message(nil), m.apiMessages...),
		Usage:       usage,
		TokenEvents: tokenEvents,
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
	tokenEvents := append([]TokenUsageEvent(nil), session.TokenEvents...)
	usage := normalizedTokenUsage(session.Usage, tokenEvents)
	return ChatSession{
		ID:          session.ID,
		Title:       SessionTitle(messages),
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		Messages:    messages,
		APIMessages: apiMessages,
		Usage:       usage,
		TokenEvents: tokenEvents,
	}
}

func cloneSession(session ChatSession) ChatSession {
	session.Messages = append([]ChatMessage(nil), session.Messages...)
	session.APIMessages = append([]api.Message(nil), session.APIMessages...)
	session.TokenEvents = append([]TokenUsageEvent(nil), session.TokenEvents...)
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

func addTokenUsage(usage TokenUsage, event TokenUsageEvent) TokenUsage {
	usage.InputTokens += maxInt(event.InputTokens, 0)
	usage.OutputTokens += maxInt(event.OutputTokens, 0)
	usage.TotalTokens = usage.InputTokens + usage.OutputTokens
	usage.Estimated = usage.TotalTokens > 0
	if event.Timestamp > usage.UpdatedAt {
		usage.UpdatedAt = event.Timestamp
	}
	return usage
}

func mergeTokenUsage(total TokenUsage, next TokenUsage) TokenUsage {
	total.InputTokens += maxInt(next.InputTokens, 0)
	total.OutputTokens += maxInt(next.OutputTokens, 0)
	total.TotalTokens = total.InputTokens + total.OutputTokens
	total.Estimated = total.TotalTokens > 0 || total.Estimated || next.Estimated
	if next.UpdatedAt > total.UpdatedAt {
		total.UpdatedAt = next.UpdatedAt
	}
	return total
}

func normalizedTokenUsage(usage TokenUsage, events []TokenUsageEvent) TokenUsage {
	if len(events) > 0 {
		var total TokenUsage
		for _, event := range events {
			total = addTokenUsage(total, event)
		}
		return total
	}
	usage.InputTokens = maxInt(usage.InputTokens, 0)
	usage.OutputTokens = maxInt(usage.OutputTokens, 0)
	if usage.TotalTokens <= 0 {
		usage.TotalTokens = usage.InputTokens + usage.OutputTokens
	}
	usage.Estimated = usage.TotalTokens > 0 || usage.Estimated
	return usage
}

func sortUsageDays(days []TokenUsageDay) {
	for i := 1; i < len(days); i++ {
		item := days[i]
		j := i - 1
		for j >= 0 && days[j].Date > item.Date {
			days[j+1] = days[j]
			j--
		}
		days[j+1] = item
	}
}

func localDateString(t time.Time) string {
	if t.IsZero() {
		t = time.Now()
	}
	return t.Local().Format("2006-01-02")
}

func maxInt(value, min int) int {
	if value < min {
		return min
	}
	return value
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
