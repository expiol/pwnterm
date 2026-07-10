package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

func (s *Service) UpsertMemory(ctx context.Context, entry Entry, batchID string) (Entry, error) {
	if s == nil || s.writer == nil {
		return Entry{}, fmt.Errorf("memory writer is not configured")
	}
	return s.writer.Upsert(ctx, entry, batchID)
}

func (s *Service) ListMemories() ([]Entry, error) {
	if sessionID := s.CurrentSessionID(); ValidSessionID(sessionID) {
		return s.listMemoriesForSession(context.Background(), sessionID)
	}
	rows, err := s.db.QueryContext(context.Background(), `SELECT id, scope, category, text, summary, evidence, confidence, source_session_id, source_turn_id, repo_id, cwd, tags_json, expires_at, supersedes_id, redaction_status, created_at, updated_at, deleted_at FROM memories WHERE deleted_at = 0 ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEntries(rows)
}

func (s *Service) listMemoriesForSession(ctx context.Context, sessionID string) ([]Entry, error) {
	if !ValidSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session id")
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id, scope, category, text, summary, evidence, confidence, source_session_id, source_turn_id, repo_id, cwd, tags_json, expires_at, supersedes_id, redaction_status, created_at, updated_at, deleted_at FROM memories WHERE source_session_id = ? AND scope = 'session' AND deleted_at = 0 ORDER BY updated_at DESC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEntries(rows)
}

func (s *Service) listVisibleMemories(ctx context.Context, sessionID, cwd string) ([]Entry, error) {
	if !ValidSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session id")
	}
	query := `SELECT id, scope, category, text, summary, evidence, confidence, source_session_id, source_turn_id, repo_id, cwd, tags_json, expires_at, supersedes_id, redaction_status, created_at, updated_at, deleted_at FROM memories
		WHERE deleted_at = 0
		  AND (
			(scope = 'session' AND source_session_id = ?)
			OR scope = 'global'
			OR (scope = 'project' AND ` + projectCwdSQLClause("cwd") + `)
		  )
		ORDER BY updated_at DESC`
	cleanCwd := normalizedCwd(cwd)
	rows, err := s.db.QueryContext(ctx, query, sessionID, cleanCwd, cleanCwd, cleanCwd+"/%", cleanCwd)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEntries(rows)
}

func (s *Service) getMemoriesByID(ctx context.Context, req RetrieveRequest, ids []string) ([]Entry, error) {
	if !ValidSessionID(req.SessionID) {
		return nil, fmt.Errorf("invalid session id")
	}
	if len(ids) == 0 {
		return nil, nil
	}
	cleanCwd := normalizedCwd(req.Cwd)
	out := make([]Entry, 0, len(ids))
	for _, id := range ids {
		row := s.db.QueryRowContext(ctx, `SELECT id, scope, category, text, summary, evidence, confidence, source_session_id, source_turn_id, repo_id, cwd, tags_json, expires_at, supersedes_id, redaction_status, created_at, updated_at, deleted_at FROM memories
			WHERE id = ? AND deleted_at = 0
			  AND (
				(scope = 'session' AND source_session_id = ?)
				OR scope = 'global'
				OR (scope = 'project' AND `+projectCwdSQLClause("cwd")+`)
			  )`, id, req.SessionID, cleanCwd, cleanCwd, cleanCwd+"/%", cleanCwd)
		var entry Entry
		var tags string
		if err := row.Scan(&entry.ID, &entry.Scope, &entry.Category, &entry.Text, &entry.Summary, &entry.Evidence, &entry.Confidence,
			&entry.SourceSessionID, &entry.SourceTurnID, &entry.RepoID, &entry.Cwd, &tags, &entry.ExpiresAt,
			&entry.SupersedesID, &entry.RedactionStatus, &entry.CreatedAt, &entry.UpdatedAt, &entry.DeletedAt); err != nil {
			if err == sql.ErrNoRows {
				continue
			}
			return nil, err
		}
		_ = json.Unmarshal([]byte(tags), &entry.Tags)
		out = append(out, entry)
	}
	return out, nil
}

// projectCwdSQLClause returns the SQL predicate (with 4 positional parameters)
// that matches a project-scoped memory's cwd column against the request cwd, in
// either containment direction. Callers must supply, in order:
// cleanCwd, cleanCwd, cleanCwd+"/%", cleanCwd. An empty request cwd matches no
// project memory, mirroring projectMemoryMatchesCwd.
func projectCwdSQLClause(cwdColumn string) string {
	c := "replace(" + cwdColumn + ", '\\', '/')"
	return "? != '' AND (" + c + " = ? OR " + c + " LIKE ? OR ? LIKE " + c + " || '/%')"
}

func normalizedCwd(cwd string) string {
	cwd = strings.TrimSpace(cwd)
	if cwd == "" {
		return ""
	}
	clean := filepath.Clean(cwd)
	if clean == "." {
		return ""
	}
	return strings.TrimRight(filepath.ToSlash(clean), "/")
}

func (s *Service) DeleteMemory(id string) error {
	if s == nil || s.store == nil {
		return fmt.Errorf("memory store is not configured")
	}
	ctx := context.Background()
	if err := s.store.DeleteMemory(ctx, id); err != nil {
		return err
	}
	// Drop the FTS/vector index entries so the deleted memory stops polluting
	// lexical and nearest-neighbour search results.
	if s.indexer != nil {
		_ = s.indexer.DeleteMemoryIndex(ctx, id)
	}
	return nil
}

func (s *Service) UndoMemoryBatch(batchID string) error {
	if s == nil || s.store == nil {
		return fmt.Errorf("memory store is not configured")
	}
	ctx := context.Background()
	ids := s.memoryIDsForBatch(ctx, batchID)
	if err := s.store.UndoMemoryBatch(ctx, batchID); err != nil {
		return err
	}
	if s.indexer != nil {
		for _, id := range ids {
			_ = s.indexer.DeleteMemoryIndex(ctx, id)
		}
	}
	return nil
}

// memoryIDsForBatch returns the live memory IDs belonging to a batch, used to
// clean their search-index entries when the batch is undone.
func (s *Service) memoryIDsForBatch(ctx context.Context, batchID string) []string {
	if s.db == nil || strings.TrimSpace(batchID) == "" {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM memories WHERE batch_id = ? AND deleted_at = 0`, batchID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return ids
		}
		ids = append(ids, id)
	}
	return ids
}

func (s *Service) UndoLatestMemoryBatch() (string, error) {
	if s == nil || s.store == nil {
		return "", fmt.Errorf("memory store is not configured")
	}
	return s.store.UndoLatestMemoryBatch(context.Background())
}

func (s *Service) ListMemoryAudits(limit int) ([]MemoryAuditRecord, error) {
	if s == nil || s.db == nil {
		return nil, nil
	}
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(context.Background(), `
		SELECT id, batch_id, memory_id, action, detail, created_at
		FROM memory_audit
		WHERE action IN ('proposal', 'proposal_empty', 'proposal_degraded', 'accepted', 'rejected')
		   OR (memory_id != '' AND memory_id IN (SELECT id FROM memories WHERE deleted_at = 0))
		ORDER BY created_at DESC, id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MemoryAuditRecord, 0, limit)
	for rows.Next() {
		var record MemoryAuditRecord
		if err := rows.Scan(&record.ID, &record.BatchID, &record.MemoryID, &record.Action, &record.Detail, &record.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, record)
	}
	return out, rows.Err()
}

func (s *Service) ClearProjectMemories(repoID, cwd string) error {
	now := time.Now().UnixMilli()
	ctx := context.Background()

	// Resolve the affected ids before the soft delete so their FTS/vector
	// index entries can be purged afterwards; otherwise cleared memories keep
	// polluting lexical and nearest-neighbour search results. Each branch uses
	// a complete literal statement (no dynamic SQL) with caller values bound as
	// ? parameters.
	var ids []string
	var err error
	switch {
	case strings.TrimSpace(repoID) != "":
		ids = s.collectMemoryIDs(ctx, `SELECT id FROM memories WHERE deleted_at = 0 AND repo_id = ? AND scope = 'project'`, repoID)
		_, err = s.db.ExecContext(ctx, `UPDATE memories SET deleted_at = ? WHERE repo_id = ? AND scope = 'project'`, now, repoID)
	default:
		cleanCwd := filepath.Clean(strings.TrimSpace(cwd))
		if cleanCwd == "." || cleanCwd == "" {
			ids = s.collectMemoryIDs(ctx, `SELECT id FROM memories WHERE deleted_at = 0 AND scope = 'project'`)
			_, err = s.db.ExecContext(ctx, `UPDATE memories SET deleted_at = ? WHERE scope = 'project'`, now)
		} else {
			slash := filepath.ToSlash(cleanCwd)
			like := strings.TrimRight(slash, "/") + "/%"
			ids = s.collectMemoryIDs(ctx, `SELECT id FROM memories WHERE deleted_at = 0 AND scope = 'project' AND (replace(cwd, '\', '/') = ? OR replace(cwd, '\', '/') LIKE ? OR ? LIKE replace(cwd, '\', '/') || '/%')`, slash, like, slash)
			_, err = s.db.ExecContext(ctx, `UPDATE memories SET deleted_at = ? WHERE scope = 'project' AND (replace(cwd, '\', '/') = ? OR replace(cwd, '\', '/') LIKE ? OR ? LIKE replace(cwd, '\', '/') || '/%')`, now, slash, like, slash)
		}
	}
	if err != nil {
		return err
	}
	if s.indexer != nil {
		for _, id := range ids {
			_ = s.indexer.DeleteMemoryIndex(ctx, id)
		}
	}
	return nil
}

// collectMemoryIDs runs a literal id-selection query and returns the ids, used
// to purge search-index entries for memories that are about to be soft-deleted.
func (s *Service) collectMemoryIDs(ctx context.Context, query string, args ...any) []string {
	if s.db == nil {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return ids
		}
		ids = append(ids, id)
	}
	return ids
}

func scanEntries(rows *sql.Rows) ([]Entry, error) {
	var out []Entry
	for rows.Next() {
		var entry Entry
		var tags string
		if err := rows.Scan(&entry.ID, &entry.Scope, &entry.Category, &entry.Text, &entry.Summary, &entry.Evidence,
			&entry.Confidence, &entry.SourceSessionID, &entry.SourceTurnID, &entry.RepoID, &entry.Cwd, &tags,
			&entry.ExpiresAt, &entry.SupersedesID, &entry.RedactionStatus, &entry.CreatedAt, &entry.UpdatedAt, &entry.DeletedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(tags), &entry.Tags)
		out = append(out, entry)
	}
	return out, rows.Err()
}
