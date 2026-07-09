package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
)

func (s *Service) StartSession() ChatSession {
	sessionID := NewSessionID()
	now := time.Now().UnixMilli()
	_ = s.ensureSession(context.Background(), sessionID, now)
	s.setCurrentSessionID(sessionID)
	session, _ := s.LoadSession(sessionID)
	return session
}

func (s *Service) ListSessions() ([]ChatSessionSummary, error) {
	rows, err := s.db.QueryContext(context.Background(), `SELECT id, title, updated_at FROM sessions ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatSessionSummary
	for rows.Next() {
		var summary ChatSessionSummary
		if err := rows.Scan(&summary.ID, &summary.Title, &summary.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, summary)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Count = s.messageCount(out[i].ID)
		usage, _ := s.SessionUsage(out[i].ID)
		out[i].Usage = usage
		if strings.TrimSpace(out[i].Title) == "" {
			session, _ := s.LoadSession(out[i].ID)
			out[i].Title = SessionTitle(session.Messages)
		}
	}
	return out, nil
}

func (s *Service) LoadSession(id string) (ChatSession, error) {
	if !ValidSessionID(id) {
		return ChatSession{}, fmt.Errorf("invalid session id")
	}
	var session ChatSession
	row := s.db.QueryRowContext(context.Background(), `SELECT id, title, created_at, updated_at FROM sessions WHERE id = ?`, id)
	if err := row.Scan(&session.ID, &session.Title, &session.CreatedAt, &session.UpdatedAt); err != nil {
		if err != sql.ErrNoRows {
			return ChatSession{}, err
		}
		now := time.Now().UnixMilli()
		if err := s.ensureSession(context.Background(), id, now); err != nil {
			return ChatSession{}, err
		}
		session = ChatSession{ID: id, CreatedAt: now, UpdatedAt: now}
	}
	messages, err := s.loadChatMessages(id)
	if err != nil {
		return ChatSession{}, err
	}
	apiMessages, err := s.loadAPIMessages(id)
	if err != nil {
		return ChatSession{}, err
	}
	events, err := s.loadUsageEvents(id)
	if err != nil {
		return ChatSession{}, err
	}
	session.Messages = cleanPersistedChatMessages(messages)
	session.APIMessages = apiMessages
	session.TokenEvents = events
	session.Usage = normalizedTokenUsage(TokenUsage{}, events)
	if strings.TrimSpace(session.Title) == "" {
		session.Title = SessionTitle(session.Messages)
	}
	s.setCurrentSessionID(id)
	return session, nil
}

func (s *Service) DeleteSession(id string) error {
	if !ValidSessionID(id) {
		return fmt.Errorf("invalid session id")
	}
	ctx := context.Background()
	_, _ = s.db.ExecContext(ctx, `DELETE FROM memory_fts WHERE memory_id IN (SELECT id FROM memories WHERE source_session_id = ? AND scope = 'session')`, id)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM memory_vec WHERE memory_id IN (SELECT id FROM memories WHERE source_session_id = ? AND scope = 'session')`, id)
	_, _ = s.db.ExecContext(ctx, `UPDATE memories SET deleted_at = ? WHERE source_session_id = ? AND scope = 'session'`, time.Now().UnixMilli(), id)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM session_summaries WHERE session_id = ?`, id)
	// Run state has no FK to sessions, so purge it explicitly to avoid orphaned
	// task_runs / run_observations rows growing unbounded.
	_, _ = s.db.ExecContext(ctx, `DELETE FROM run_observations WHERE session_id = ?`, id)
	_, _ = s.db.ExecContext(ctx, `DELETE FROM task_runs WHERE session_id = ?`, id)
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, id)
	if s.CurrentSessionID() == id {
		s.setCurrentSessionID("")
	}
	return err
}

func (s *Service) TruncateSessionFromMessage(sessionID, messageID string) error {
	if !ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	messageID = strings.TrimSpace(messageID)
	if messageID == "" {
		return fmt.Errorf("message id is required")
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var chatRowID int64
	var role string
	var targetTimestamp int64
	if err := tx.QueryRowContext(ctx, `SELECT id, role, timestamp FROM messages WHERE session_id = ? AND kind = 'chat' AND message_id = ? AND message_type = 'message' ORDER BY id DESC LIMIT 1`, sessionID, messageID).Scan(&chatRowID, &role, &targetTimestamp); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("message to rerun was not found")
		}
		return err
	}
	if role != "user" {
		return fmt.Errorf("only user messages can be rerun")
	}

	deleteFromID := chatRowID
	deleteFromTimestamp := targetTimestamp
	var previousID int64
	var previousKind, previousRole string
	var previousTimestamp int64
	err = tx.QueryRowContext(ctx, `SELECT id, kind, role, timestamp FROM messages WHERE session_id = ? AND id < ? ORDER BY id DESC LIMIT 1`, sessionID, chatRowID).Scan(&previousID, &previousKind, &previousRole, &previousTimestamp)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && previousKind == "api" && previousRole == "user" {
		deleteFromID = previousID
		deleteFromTimestamp = previousTimestamp
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM message_artifacts WHERE session_id = ? AND message_row_id >= ?`, sessionID, deleteFromID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE session_id = ? AND id >= ?`, sessionID, deleteFromID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM message_fts WHERE session_id = ?`, sessionID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO message_fts(session_id, message_id, content)
		SELECT session_id, message_id, content FROM messages WHERE session_id = ? AND content <> ''`, sessionID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM usage_events WHERE session_id = ? AND timestamp >= ?`, sessionID, deleteFromTimestamp); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM evidence_entries WHERE session_id = ? AND timestamp >= ?`, sessionID, deleteFromTimestamp); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM session_summaries WHERE session_id = ? AND created_at >= ?`, sessionID, deleteFromTimestamp); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_fts WHERE memory_id IN (SELECT id FROM memories WHERE source_session_id = ? AND scope = 'session' AND created_at >= ? AND deleted_at = 0)`, sessionID, deleteFromTimestamp); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM memory_vec WHERE memory_id IN (SELECT id FROM memories WHERE source_session_id = ? AND scope = 'session' AND created_at >= ? AND deleted_at = 0)`, sessionID, deleteFromTimestamp); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	if _, err := tx.ExecContext(ctx, `UPDATE memories SET deleted_at = ?, updated_at = ? WHERE source_session_id = ? AND scope = 'session' AND created_at >= ? AND deleted_at = 0`, now, now, sessionID, deleteFromTimestamp); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.setCurrentSessionID(sessionID)
	_ = s.touchSession(ctx, sessionID, now)
	return nil
}

func (s *Service) BeginUserTurnForSession(sessionID string, historyMessage api.Message, requestMessage api.Message) (string, []api.Message, error) {
	ctx := context.Background()
	if strings.TrimSpace(sessionID) == "" {
		sessionID = NewSessionID()
	} else if !ValidSessionID(sessionID) {
		return "", nil, fmt.Errorf("invalid session id")
	}
	now := time.Now().UnixMilli()
	if err := s.ensureSession(ctx, sessionID, now); err != nil {
		return "", nil, err
	}
	prior, err := s.loadAPIMessages(sessionID)
	if err != nil {
		return "", nil, err
	}
	if err := s.appendAPIMessage(ctx, sessionID, historyMessage, "", now); err != nil {
		return "", nil, err
	}
	s.setCurrentSessionID(sessionID)
	out := append([]api.Message(nil), prior...)
	out = append(out, requestMessage)
	return sessionID, out, nil
}

func (s *Service) BeginTurn(req BuildContextRequest, historyMessage api.Message, requestMessage api.Message) (BeginTurnResult, error) {
	return s.coordinator.BeginTurn(context.Background(), BeginTurnRequest{
		SessionID:       req.SessionID,
		UserText:        req.Query,
		Cwd:             req.Cwd,
		Mode:            req.Mode,
		Goal:            req.Goal,
		Paths:           req.Paths,
		Tools:           req.Tools,
		HistoryMessage:  historyMessage,
		CurrentMessage:  requestMessage,
		Budget:          req.Budget,
		PersistUserTurn: true,
	})
}

func (s *Service) AppendAPIMessagesForSession(sessionID string, messages ...api.Message) error {
	if !ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	now := time.Now().UnixMilli()
	if err := s.ensureSession(context.Background(), sessionID, now); err != nil {
		return err
	}
	for _, message := range messages {
		if err := s.appendAPIMessage(context.Background(), sessionID, message, "", now); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) SetAPIMessagesForSession(sessionID string, messages []api.Message) error {
	if !ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	ctx := context.Background()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM messages WHERE session_id = ? AND kind = 'api'`, sessionID); err != nil {
		return err
	}
	now := time.Now().UnixMilli()
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO sessions(id, title, created_at, updated_at) VALUES(?, '', ?, ?)`, sessionID, now, now); err != nil {
		return err
	}
	for _, message := range messages {
		stored, artifacts := prepareAPIMessageForStorage(message, now)
		data, _ := json.Marshal(stored)
		text := apiMessageText(stored)
		result, err := tx.ExecContext(ctx, `INSERT INTO messages(session_id, kind, role, content, api_json, timestamp) VALUES(?, 'api', ?, ?, ?, ?)`, sessionID, message.Role, text, string(data), now)
		if err != nil {
			return err
		}
		rowID, _ := result.LastInsertId()
		if err := insertPendingMessageArtifacts(ctx, tx, sessionID, rowID, artifacts); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE sessions SET updated_at = ? WHERE id = ?`, now, sessionID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) AppendAPIMessages(messages ...api.Message) error {
	id := s.CurrentSessionID()
	if id == "" {
		id = NewSessionID()
	}
	return s.AppendAPIMessagesForSession(id, messages...)
}

func (s *Service) SetAPIMessages(messages []api.Message) error {
	id := s.CurrentSessionID()
	if id == "" {
		id = NewSessionID()
	}
	return s.SetAPIMessagesForSession(id, messages)
}

func (s *Service) APIMessages() []api.Message {
	id := s.CurrentSessionID()
	if id == "" {
		return nil
	}
	messages, _ := s.loadAPIMessages(id)
	return messages
}

func (s *Service) PersistDisplayEventForSession(sessionID string, message ChatMessage) (string, error) {
	if strings.TrimSpace(sessionID) == "" {
		sessionID = NewSessionID()
	} else if !ValidSessionID(sessionID) {
		return "", fmt.Errorf("invalid session id")
	}
	if message.Timestamp <= 0 {
		message.Timestamp = time.Now().UnixMilli()
	}
	message.SessionID = sessionID
	if message.Type == "assistant_start" {
		s.setCurrentSessionID(sessionID)
		return sessionID, s.ensureSession(context.Background(), sessionID, message.Timestamp)
	}
	if message.Type == "delta" {
		if err := s.mergeDeltaMessage(sessionID, message); err != nil {
			return "", err
		}
		s.setCurrentSessionID(sessionID)
		return sessionID, nil
	}
	if err := s.persistChatMessage(sessionID, message); err != nil {
		return "", err
	}
	s.setCurrentSessionID(sessionID)
	return sessionID, nil
}

func (s *Service) PersistDisplayEvent(message ChatMessage) (string, error) {
	id := s.CurrentSessionID()
	if id == "" {
		id = NewSessionID()
	}
	return s.PersistDisplayEventForSession(id, message)
}

func (s *Service) ensureSession(ctx context.Context, sessionID string, timestamp int64) error {
	if timestamp <= 0 {
		timestamp = time.Now().UnixMilli()
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO sessions(id, title, created_at, updated_at) VALUES(?, '', ?, ?)`, sessionID, timestamp, timestamp)
	return err
}

func (s *Service) touchSession(ctx context.Context, sessionID string, timestamp int64) error {
	if timestamp <= 0 {
		timestamp = time.Now().UnixMilli()
	}
	title := ""
	if messages, err := s.loadChatMessages(sessionID); err == nil {
		title = SessionTitle(messages)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET title = ?, updated_at = ? WHERE id = ?`, title, timestamp, sessionID)
	return err
}

func (s *Service) appendAPIMessage(ctx context.Context, sessionID string, message api.Message, turnID string, timestamp int64) error {
	if timestamp <= 0 {
		timestamp = time.Now().UnixMilli()
	}
	stored, artifacts := prepareAPIMessageForStorage(message, timestamp)
	data, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	text := apiMessageText(stored)
	result, err := s.db.ExecContext(ctx, `INSERT INTO messages(session_id, turn_id, kind, role, content, api_json, timestamp) VALUES(?, ?, 'api', ?, ?, ?, ?)`, sessionID, turnID, message.Role, text, string(data), timestamp)
	if err != nil {
		return err
	}
	rowID, _ := result.LastInsertId()
	if err := insertPendingMessageArtifacts(ctx, s.db, sessionID, rowID, artifacts); err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `INSERT INTO message_fts(session_id, message_id, content) VALUES(?, ?, ?)`, sessionID, "", text)
	return s.touchSession(ctx, sessionID, timestamp)
}

func (s *Service) persistChatMessage(sessionID string, message ChatMessage) error {
	message, artifacts := prepareChatMessageForStorage(message)
	ctx := context.Background()
	if err := s.ensureSession(ctx, sessionID, message.Timestamp); err != nil {
		return err
	}
	if message.Type == "message" && message.ID != "" {
		var rowID int64
		err := s.db.QueryRowContext(ctx, `SELECT id FROM messages WHERE session_id = ? AND kind = 'chat' AND message_id = ? AND message_type = 'message' ORDER BY id DESC LIMIT 1`, sessionID, message.ID).Scan(&rowID)
		if err == nil {
			data, _ := json.Marshal(message)
			if _, err := s.db.ExecContext(ctx, `UPDATE messages SET role = ?, content = ?, chat_json = ?, tool_name = ?, tool_use_id = ?, is_error = ?, timestamp = ? WHERE id = ?`,
				message.Role, message.Content, string(data), message.ToolName, message.ToolUseID, boolInt(message.IsError), message.Timestamp, rowID); err != nil {
				return err
			}
			return s.touchSession(ctx, sessionID, message.Timestamp)
		}
	}
	data, err := json.Marshal(message)
	if err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO messages(session_id, turn_id, kind, role, message_type, message_id, content, chat_json, tool_name, tool_use_id, is_error, timestamp) VALUES(?, ?, 'chat', ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sessionID, message.TurnID, message.Role, message.Type, message.ID, message.Content, string(data), message.ToolName, message.ToolUseID, boolInt(message.IsError), message.Timestamp)
	if err != nil {
		return err
	}
	rowID, _ := result.LastInsertId()
	if err := insertPendingMessageArtifacts(ctx, s.db, sessionID, rowID, artifacts); err != nil {
		return err
	}
	_, _ = s.db.ExecContext(ctx, `INSERT INTO message_fts(session_id, message_id, content) VALUES(?, ?, ?)`, sessionID, message.ID, message.Content)
	return s.touchSession(ctx, sessionID, message.Timestamp)
}

func (s *Service) mergeDeltaMessage(sessionID string, message ChatMessage) error {
	message = redactChatMessageForStorage(message)
	id := message.ID
	if id == "" {
		id = message.TurnID + "-assistant"
	}
	ctx := context.Background()
	if err := s.ensureSession(ctx, sessionID, message.Timestamp); err != nil {
		return err
	}
	var existing ChatMessage
	var rowID int64
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT id, chat_json FROM messages WHERE session_id = ? AND kind = 'chat' AND message_id = ? AND message_type = 'message' ORDER BY id DESC LIMIT 1`, sessionID, id).Scan(&rowID, &raw)
	if err == nil && json.Unmarshal([]byte(raw), &existing) == nil {
		existing.Content += message.Content
		existing.Timestamp = message.Timestamp
		data, _ := json.Marshal(existing)
		_, err = s.db.ExecContext(ctx, `UPDATE messages SET content = ?, chat_json = ?, timestamp = ? WHERE id = ?`, existing.Content, string(data), existing.Timestamp, rowID)
		if err != nil {
			return err
		}
		return s.touchSession(ctx, sessionID, message.Timestamp)
	}
	merged := ChatMessage{
		Type:      "message",
		ID:        id,
		SessionID: sessionID,
		TurnID:    message.TurnID,
		Role:      "assistant",
		Content:   message.Content,
		Timestamp: message.Timestamp,
	}
	return s.persistChatMessage(sessionID, merged)
}

func (s *Service) loadChatMessages(sessionID string) ([]ChatMessage, error) {
	rows, err := s.db.QueryContext(context.Background(), `SELECT chat_json FROM messages WHERE session_id = ? AND kind = 'chat' ORDER BY id ASC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ChatMessage
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var message ChatMessage
		if err := json.Unmarshal([]byte(raw), &message); err == nil && message.Type != "assistant_start" {
			out = append(out, message)
		}
	}
	return out, rows.Err()
}

func (s *Service) loadAPIMessages(sessionID string) ([]api.Message, error) {
	rows, err := s.db.QueryContext(context.Background(), `SELECT api_json FROM messages WHERE session_id = ? AND kind = 'api' ORDER BY id ASC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []api.Message
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var message api.Message
		if err := json.Unmarshal([]byte(raw), &message); err == nil {
			out = append(out, message)
		}
	}
	return out, rows.Err()
}

func (s *Service) messageCount(sessionID string) int {
	var count int
	_ = s.db.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM messages WHERE session_id = ? AND kind = 'chat'`, sessionID).Scan(&count)
	return count
}

func apiMessageText(message api.Message) string {
	var parts []string
	for _, block := range message.Content {
		if strings.TrimSpace(block.Text) != "" {
			parts = append(parts, block.Text)
		}
		if text, ok := block.Content.(string); ok && strings.TrimSpace(text) != "" {
			parts = append(parts, text)
		}
		if block.Name != "" {
			parts = append(parts, block.Name)
		}
	}
	return strings.TrimSpace(strings.Join(parts, "\n"))
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}
