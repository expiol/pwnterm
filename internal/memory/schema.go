package memory

import (
	"context"
	"database/sql"
	"fmt"
)

const schemaVersion = 3

func initializeSchema(ctx context.Context, db *sql.DB, dimensions int) error {
	if db == nil {
		return fmt.Errorf("memory database is not configured")
	}
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA journal_mode = WAL`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA synchronous = NORMAL`); err != nil {
		return err
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version INTEGER PRIMARY KEY,
			applied_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			title TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			status TEXT NOT NULL DEFAULT 'active',
			cwd TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS messages (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT '',
			message_type TEXT NOT NULL DEFAULT '',
			message_id TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			api_json TEXT NOT NULL DEFAULT '',
			chat_json TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			is_error INTEGER NOT NULL DEFAULT 0,
			timestamp INTEGER NOT NULL,
			FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_messages_session_kind_id ON messages(session_id, kind, id)`,
		`CREATE INDEX IF NOT EXISTS idx_messages_session_turn ON messages(session_id, turn_id)`,
		`CREATE TABLE IF NOT EXISTS message_artifacts (
			id TEXT PRIMARY KEY,
			session_id TEXT NOT NULL,
			message_row_id INTEGER NOT NULL,
			message_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL,
			tool_name TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			block_index INTEGER NOT NULL DEFAULT 0,
			content TEXT NOT NULL DEFAULT '',
			content_json TEXT NOT NULL DEFAULT '',
			mime_type TEXT NOT NULL DEFAULT '',
			original_chars INTEGER NOT NULL DEFAULT 0,
			original_bytes INTEGER NOT NULL DEFAULT 0,
			preview_chars INTEGER NOT NULL DEFAULT 0,
			sha256 TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE,
			FOREIGN KEY(message_row_id) REFERENCES messages(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_message_artifacts_session ON message_artifacts(session_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_message_artifacts_message ON message_artifacts(message_row_id)`,
		`CREATE TABLE IF NOT EXISTS usage_events (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			input_tokens INTEGER NOT NULL DEFAULT 0,
			output_tokens INTEGER NOT NULL DEFAULT 0,
			total_tokens INTEGER NOT NULL DEFAULT 0,
			estimated INTEGER NOT NULL DEFAULT 1,
			timestamp INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_usage_session_timestamp ON usage_events(session_id, timestamp)`,
		`CREATE TABLE IF NOT EXISTS session_summaries (
			id TEXT PRIMARY KEY,
			session_id TEXT NOT NULL,
			summary TEXT NOT NULL,
			source TEXT NOT NULL DEFAULT 'compact',
			before_tokens INTEGER NOT NULL DEFAULT 0,
			after_tokens INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS memories (
			id TEXT PRIMARY KEY,
			scope TEXT NOT NULL,
			category TEXT NOT NULL,
			text TEXT NOT NULL,
			summary TEXT NOT NULL DEFAULT '',
			evidence TEXT NOT NULL DEFAULT '',
			confidence REAL NOT NULL DEFAULT 0,
			source_session_id TEXT NOT NULL DEFAULT '',
			source_turn_id TEXT NOT NULL DEFAULT '',
			repo_id TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL DEFAULT '',
			tags_json TEXT NOT NULL DEFAULT '[]',
			expires_at INTEGER NOT NULL DEFAULT 0,
			supersedes_id TEXT NOT NULL DEFAULT '',
			redaction_status TEXT NOT NULL DEFAULT '',
			batch_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			deleted_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_memories_scope_category ON memories(scope, category, deleted_at)`,
		`CREATE INDEX IF NOT EXISTS idx_memories_repo ON memories(repo_id, deleted_at)`,
		`CREATE TABLE IF NOT EXISTS memory_edges (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			memory_id TEXT NOT NULL,
			edge_type TEXT NOT NULL,
			target TEXT NOT NULL,
			weight REAL NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			FOREIGN KEY(memory_id) REFERENCES memories(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_memory_edges_target ON memory_edges(edge_type, target)`,
		`CREATE TABLE IF NOT EXISTS memory_audit (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			batch_id TEXT NOT NULL DEFAULT '',
			memory_id TEXT NOT NULL DEFAULT '',
			action TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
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
			FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_session_timestamp ON evidence_entries(session_id, timestamp DESC)`,
		`CREATE TABLE IF NOT EXISTS settings_state (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
		`CREATE VIRTUAL TABLE IF NOT EXISTS memory_fts USING fts5(
			memory_id UNINDEXED,
			text,
			summary,
			evidence,
			tokenize='unicode61'
		)`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	vectorStmts := []string{
		`CREATE TABLE IF NOT EXISTS memory_vec (
			memory_id TEXT PRIMARY KEY,
			embedding BLOB NOT NULL,
			dimensions INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS summary_vec (
			summary_id TEXT PRIMARY KEY,
			embedding BLOB NOT NULL,
			dimensions INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	}
	for _, stmt := range vectorStmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("initialize sqlite vector tables: %w", err)
		}
	}
	if err := migrateUsageEventsNoCascade(ctx, db); err != nil {
		return err
	}
	if err := migrateLargeToolMessagesToArtifacts(ctx, db); err != nil {
		return err
	}
	if err := pruneRetention(ctx, db); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES(?, strftime('%s','now') * 1000)`, schemaVersion); err != nil {
		return err
	}
	return nil
}

// Retention caps bound the append-only telemetry/audit tables, which otherwise
// grow without limit: usage_events intentionally survives session deletion, and
// memory_audit is never pruned elsewhere. The caps are generous so normal
// history is preserved; they only trim pathological long-run growth. Pruning
// runs on every open (cheap indexed delete) to bound size across restarts.
const (
	maxRetainedUsageEvents = 100000
	maxRetainedMemoryAudit = 50000
)

func pruneRetention(ctx context.Context, db *sql.DB) error {
	return pruneRetentionWithCaps(ctx, db, maxRetainedUsageEvents, maxRetainedMemoryAudit)
}

func pruneRetentionWithCaps(ctx context.Context, db *sql.DB, usageKeep, auditKeep int) error {
	// Keep the N most recent rows (highest autoincrement ids) and delete
	// everything older. The subquery yields the id of the (keep+1)-th newest
	// row; when there are fewer rows than the cap it is NULL and the
	// `id <= NULL` predicate deletes nothing. Statements use fixed literal SQL
	// (no dynamic table names) so there is no injection surface.
	if usageKeep > 0 {
		if _, err := db.ExecContext(ctx,
			`DELETE FROM usage_events WHERE id <= (SELECT id FROM usage_events ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			usageKeep); err != nil {
			return fmt.Errorf("prune usage_events: %w", err)
		}
	}
	if auditKeep > 0 {
		if _, err := db.ExecContext(ctx,
			`DELETE FROM memory_audit WHERE id <= (SELECT id FROM memory_audit ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			auditKeep); err != nil {
			return fmt.Errorf("prune memory_audit: %w", err)
		}
	}
	return nil
}

func migrateUsageEventsNoCascade(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA foreign_key_list(usage_events)`)
	if err != nil {
		return err
	}
	hasSessionFK := false
	for rows.Next() {
		var id, seq int
		var table, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &seq, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			_ = rows.Close()
			return err
		}
		if table == "sessions" {
			hasSessionFK = true
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !hasSessionFK {
		return nil
	}
	stmts := []string{
		`PRAGMA foreign_keys = OFF`,
		`CREATE TABLE IF NOT EXISTS usage_events_v2 (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			input_tokens INTEGER NOT NULL DEFAULT 0,
			output_tokens INTEGER NOT NULL DEFAULT 0,
			total_tokens INTEGER NOT NULL DEFAULT 0,
			estimated INTEGER NOT NULL DEFAULT 1,
			timestamp INTEGER NOT NULL
		)`,
		`INSERT INTO usage_events_v2(id, session_id, turn_id, provider, model, input_tokens, output_tokens, total_tokens, estimated, timestamp)
			SELECT id, session_id, turn_id, provider, model, input_tokens, output_tokens, total_tokens, estimated, timestamp FROM usage_events`,
		`DROP TABLE usage_events`,
		`ALTER TABLE usage_events_v2 RENAME TO usage_events`,
		`CREATE INDEX IF NOT EXISTS idx_usage_session_timestamp ON usage_events(session_id, timestamp)`,
		`PRAGMA foreign_keys = ON`,
	}
	for _, stmt := range stmts {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}

func probeFeatures(ctx context.Context, db *sql.DB) (FeatureStatus, error) {
	status := FeatureStatus{SQLite: true}
	var version string
	if err := db.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&version); err != nil {
		return status, err
	}
	status.SQLiteVersion = version
	if _, err := db.ExecContext(ctx, `CREATE VIRTUAL TABLE IF NOT EXISTS __memory_probe_fts USING fts5(content)`); err == nil {
		status.FTS5 = true
		_, _ = db.ExecContext(ctx, `DROP TABLE IF EXISTS __memory_probe_fts`)
	} else {
		status.Degraded = true
		status.DegradedReason = "FTS5 unavailable: " + err.Error()
	}
	status.LocalVector = true
	status.VectorVersion = "sqlite_blob_cosine"
	return status, nil
}

// FeatureStatus describes local memory index capability.
type FeatureStatus struct {
	SQLite         bool   `json:"sqlite"`
	SQLiteVersion  string `json:"sqliteVersion,omitempty"`
	FTS5           bool   `json:"fts5"`
	LocalVector    bool   `json:"localVector"`
	VectorVersion  string `json:"vectorVersion,omitempty"`
	Degraded       bool   `json:"degraded,omitempty"`
	DegradedReason string `json:"degradedReason,omitempty"`
}
