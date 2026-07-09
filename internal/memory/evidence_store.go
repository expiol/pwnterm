package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// This file owns evidence persistence: schema, atomic idempotent inserts, and
// the read/delete/export queries. Every evidence record is written in a single
// statement guarded by a per-session identity so the same finding is never
// stored twice, whether it arrives from the live per-tool path or the
// end-of-run batch extraction.

func (s *Service) ListEvidence(sessionID string) ([]EvidenceEntry, error) {
	if strings.TrimSpace(sessionID) == "" {
		sessionID = s.CurrentSessionID()
	}
	if !ValidSessionID(sessionID) {
		return nil, fmt.Errorf("invalid session id")
	}
	if err := s.ensureEvidenceSchema(context.Background()); err != nil {
		return nil, err
	}
	return s.loadEvidenceEntries(context.Background(), sessionID)
}

func (s *Service) DeleteEvidence(sessionID, evidenceID string) error {
	if !ValidSessionID(sessionID) {
		return fmt.Errorf("invalid session id")
	}
	evidenceID = strings.TrimSpace(evidenceID)
	if evidenceID == "" {
		return fmt.Errorf("evidence id is required")
	}
	if err := s.ensureEvidenceSchema(context.Background()); err != nil {
		return err
	}
	_, err := s.db.ExecContext(context.Background(), `DELETE FROM evidence_entries WHERE session_id = ? AND id = ?`, sessionID, evidenceID)
	return err
}

func (s *Service) ExportEvidence(sessionID string) (string, error) {
	items, err := s.ListEvidence(sessionID)
	if err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func (s *Service) loadEvidenceEntries(ctx context.Context, sessionID string) ([]EvidenceEntry, error) {
	// Newest first, with rowid as a stable tie-breaker so entries saved within
	// the same millisecond keep a deterministic order.
	rows, err := s.db.QueryContext(ctx, `SELECT id, session_id, turn_id, source, tool_name, title, evidence, severity, target, path, timestamp, confidence FROM evidence_entries WHERE session_id = ? ORDER BY timestamp DESC, rowid DESC`, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []EvidenceEntry
	for rows.Next() {
		var item EvidenceEntry
		if err := rows.Scan(&item.ID, &item.SessionID, &item.TurnID, &item.Source, &item.ToolName, &item.Title, &item.Evidence, &item.Severity, &item.Target, &item.Path, &item.Timestamp, &item.Confidence); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// insertEvidenceEntry atomically persists one evidence record. It returns
// (true, nil) when a new row was written and (false, nil) when an identical
// record already exists for the session (idempotent no-op), so callers can
// safely retry and can avoid emitting duplicate live events.
func (s *Service) insertEvidenceEntry(ctx context.Context, entry EvidenceEntry) (bool, error) {
	if !ValidSessionID(entry.SessionID) {
		return false, fmt.Errorf("invalid session id")
	}
	if err := s.ensureEvidenceSchema(ctx); err != nil {
		return false, err
	}
	if entry.Timestamp <= 0 {
		entry.Timestamp = time.Now().UnixMilli()
	}
	if err := s.ensureSession(ctx, entry.SessionID, entry.Timestamp); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	identity := evidenceIdentity(entry)
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO evidence_entries(id, session_id, turn_id, source, tool_name, title, evidence, severity, target, path, timestamp, confidence, identity) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, entry.SessionID, entry.TurnID, entry.Source, entry.ToolName, entry.Title, entry.Evidence, entry.Severity, entry.Target, entry.Path, entry.Timestamp, entry.Confidence, identity)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		// Some drivers may not report affected rows; treat as inserted.
		return true, nil
	}
	return affected > 0, nil
}

// evidenceIdentity is the stable per-session dedup key persisted alongside each
// row and enforced by a partial unique index.
func evidenceIdentity(entry EvidenceEntry) string {
	return normalizeEvidenceIdentity(entry.Target + " " + entry.Path + " " + entry.Evidence)
}

func (s *Service) ensureEvidenceSchema(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("memory database is not configured")
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS evidence_entries (
			id TEXT PRIMARY KEY,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			timestamp INTEGER NOT NULL,
			confidence REAL NOT NULL DEFAULT 0,
			identity TEXT NOT NULL DEFAULT '',
			FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_session_timestamp ON evidence_entries(session_id, timestamp DESC)`,
	}
	for _, stmt := range stmts {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	// Migrate older tables that predate the identity column, then enforce the
	// per-session dedup index only over non-empty identities.
	if err := s.ensureColumn(ctx, "evidence_entries", "identity", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_identity ON evidence_entries(session_id, identity) WHERE identity <> ''`); err != nil {
		return err
	}
	return nil
}

// ensureColumn adds a column if it is missing, tolerating the "duplicate column"
// error so the migration is safe to run on every startup.
func (s *Service) ensureColumn(ctx context.Context, table, column, definition string) error {
	stmt := fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, definition)
	if _, err := s.db.ExecContext(ctx, stmt); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "duplicate column name") {
			return nil
		}
		return err
	}
	return nil
}
