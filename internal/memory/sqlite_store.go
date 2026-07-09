package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"autopentest-go/internal/api"
)

type sqliteStore struct {
	service *Service
}

func newSQLiteStore(service *Service) *sqliteStore {
	return &sqliteStore{service: service}
}

func (s *sqliteStore) StartSession(ctx context.Context) (ChatSession, error) {
	sessionID := NewSessionID()
	now := time.Now().UnixMilli()
	if err := s.EnsureSession(ctx, sessionID, now); err != nil {
		return ChatSession{}, err
	}
	s.SetCurrentSessionID(sessionID)
	return s.LoadSession(ctx, sessionID)
}

func (s *sqliteStore) EnsureSession(ctx context.Context, sessionID string, timestamp int64) error {
	return s.service.ensureSession(ctx, sessionID, timestamp)
}

func (s *sqliteStore) ListSessions(_ context.Context) ([]ChatSessionSummary, error) {
	return s.service.ListSessions()
}

func (s *sqliteStore) LoadSession(_ context.Context, sessionID string) (ChatSession, error) {
	return s.service.LoadSession(sessionID)
}

func (s *sqliteStore) DeleteSession(_ context.Context, sessionID string) error {
	return s.service.DeleteSession(sessionID)
}

func (s *sqliteStore) LoadAPIMessages(_ context.Context, sessionID string) ([]api.Message, error) {
	return s.service.loadAPIMessages(sessionID)
}

func (s *sqliteStore) SetAPIMessages(_ context.Context, sessionID string, messages []api.Message) error {
	return s.service.SetAPIMessagesForSession(sessionID, messages)
}

func (s *sqliteStore) AppendAPIMessages(_ context.Context, sessionID string, messages ...api.Message) error {
	return s.service.AppendAPIMessagesForSession(sessionID, messages...)
}

func (s *sqliteStore) PersistDisplayEvent(_ context.Context, sessionID string, message ChatMessage) (string, error) {
	return s.service.PersistDisplayEventForSession(sessionID, message)
}

func (s *sqliteStore) CurrentSessionID() string {
	return s.service.CurrentSessionID()
}

func (s *sqliteStore) SetCurrentSessionID(sessionID string) {
	s.service.setCurrentSessionID(sessionID)
}

func (s *sqliteStore) UpsertMemory(ctx context.Context, entry Entry, batchID string) (Entry, error) {
	if entry.ID == "" {
		return Entry{}, fmt.Errorf("memory id is required")
	}
	if stringsTrim(entry.Text) == "" {
		return Entry{}, fmt.Errorf("memory text is required")
	}
	if entry.Scope == "" {
		entry.Scope = MemoryScopeSession
	}
	if entry.Scope == MemoryScopeSession && !ValidSessionID(entry.SourceSessionID) {
		return Entry{}, fmt.Errorf("session memory requires source session id")
	}
	tags, _ := json.Marshal(entry.Tags)
	_, err := s.service.db.ExecContext(ctx, `INSERT INTO memories(id, scope, category, text, summary, evidence, confidence, source_session_id, source_turn_id, repo_id, cwd, tags_json, expires_at, supersedes_id, redaction_status, batch_id, created_at, updated_at, deleted_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			scope = excluded.scope,
			category = excluded.category,
			text = excluded.text,
			summary = excluded.summary,
			evidence = excluded.evidence,
			confidence = excluded.confidence,
			source_session_id = excluded.source_session_id,
			source_turn_id = excluded.source_turn_id,
			repo_id = excluded.repo_id,
			cwd = excluded.cwd,
			tags_json = excluded.tags_json,
			expires_at = excluded.expires_at,
			supersedes_id = excluded.supersedes_id,
			redaction_status = excluded.redaction_status,
			batch_id = excluded.batch_id,
			updated_at = excluded.updated_at,
			deleted_at = 0`,
		entry.ID, entry.Scope, entry.Category, entry.Text, entry.Summary, entry.Evidence, entry.Confidence,
		entry.SourceSessionID, entry.SourceTurnID, entry.RepoID, entry.Cwd, string(tags), entry.ExpiresAt,
		entry.SupersedesID, entry.RedactionStatus, batchID, entry.CreatedAt, entry.UpdatedAt)
	if err != nil {
		return Entry{}, err
	}
	_, _ = s.service.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, memory_id, action, detail, created_at) VALUES(?, ?, 'upsert', ?, ?)`, batchID, entry.ID, RedactSensitiveText(entry.Text), time.Now().UnixMilli())
	return entry, nil
}

func (s *sqliteStore) ListMemories(ctx context.Context, sessionID string) ([]Entry, error) {
	if ValidSessionID(sessionID) {
		return s.service.listMemoriesForSession(ctx, sessionID)
	}
	return s.service.ListMemories()
}

func (s *sqliteStore) GetMemories(ctx context.Context, req RetrieveRequest, ids []string) ([]Entry, error) {
	return s.service.getMemoriesByID(ctx, req, ids)
}

func (s *sqliteStore) DeleteMemory(ctx context.Context, id string) error {
	_, err := s.service.db.ExecContext(ctx, `UPDATE memories SET deleted_at = ? WHERE id = ?`, time.Now().UnixMilli(), id)
	return err
}

func (s *sqliteStore) UndoMemoryBatch(ctx context.Context, batchID string) error {
	if stringsTrim(batchID) == "" {
		return fmt.Errorf("batch id is required")
	}
	now := time.Now().UnixMilli()
	_, err := s.service.db.ExecContext(ctx, `UPDATE memories SET deleted_at = ? WHERE batch_id = ?`, now, batchID)
	if err == nil {
		_, _ = s.service.db.ExecContext(ctx, `INSERT INTO memory_audit(batch_id, action, detail, created_at) VALUES(?, 'undo_batch', '', ?)`, batchID, now)
	}
	return err
}

func (s *sqliteStore) UndoLatestMemoryBatch(ctx context.Context) (string, error) {
	var batchID string
	err := s.service.db.QueryRowContext(ctx, `SELECT batch_id FROM memory_audit WHERE action = 'upsert' AND batch_id != '' ORDER BY created_at DESC LIMIT 1`).Scan(&batchID)
	if err != nil {
		if err == sql.ErrNoRows {
			return "", fmt.Errorf("no memory batch to undo")
		}
		return "", err
	}
	if err := s.UndoMemoryBatch(ctx, batchID); err != nil {
		return "", err
	}
	return batchID, nil
}

func stringsTrim(value string) string {
	return strings.TrimSpace(value)
}
