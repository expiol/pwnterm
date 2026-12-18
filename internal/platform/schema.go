package platform

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"sort"
)

// Migrations are append-only and idempotent: each open replays entries newer
// than the recorded version.
type migration struct {
	version int
	stmts   []string
}

var migrations = []migration{
	{version: 1, stmts: []string{
		`CREATE TABLE IF NOT EXISTS tasks (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			goal TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			scope_json TEXT NOT NULL DEFAULT '[]',
			status TEXT NOT NULL DEFAULT 'queued',
			category TEXT NOT NULL DEFAULT '',
			priority INTEGER NOT NULL DEFAULT 0,
			session_id TEXT NOT NULL DEFAULT '',
			llm_profile_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			started_at INTEGER NOT NULL DEFAULT 0,
			completed_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_session ON tasks(session_id)`,

		`CREATE TABLE IF NOT EXISTS assets (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			type TEXT NOT NULL,
			value TEXT NOT NULL,
			root_domain TEXT NOT NULL DEFAULT '',
			ip TEXT NOT NULL DEFAULT '',
			port INTEGER NOT NULL DEFAULT 0,
			url TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			status_code INTEGER NOT NULL DEFAULT 0,
			tech_json TEXT NOT NULL DEFAULT '[]',
			tags_json TEXT NOT NULL DEFAULT '[]',
			source TEXT NOT NULL DEFAULT '',
			first_seen_at INTEGER NOT NULL,
			last_seen_at INTEGER NOT NULL,
			UNIQUE(task_id, type, value)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_assets_task_seen ON assets(task_id, last_seen_at DESC)`,

		`CREATE TABLE IF NOT EXISTS findings (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			asset_id TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL,
			severity TEXT NOT NULL DEFAULT 'info',
			confidence REAL NOT NULL DEFAULT 0.5,
			status TEXT NOT NULL DEFAULT 'open',
			category TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			description TEXT NOT NULL DEFAULT '',
			impact TEXT NOT NULL DEFAULT '',
			reproduction TEXT NOT NULL DEFAULT '',
			remediation TEXT NOT NULL DEFAULT '',
			request TEXT NOT NULL DEFAULT '',
			response TEXT NOT NULL DEFAULT '',
			cve TEXT NOT NULL DEFAULT '',
			cvss REAL NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT '',
			tool TEXT NOT NULL DEFAULT '',
			evidence_ids_json TEXT NOT NULL DEFAULT '[]',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_findings_task_sev ON findings(task_id, severity)`,
		`CREATE INDEX IF NOT EXISTS idx_findings_task_created ON findings(task_id, created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS evidence (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			finding_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'note',
			title TEXT NOT NULL DEFAULT '',
			content TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			sha256 TEXT NOT NULL DEFAULT '',
			size INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_task_created ON evidence(task_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id)`,

		`CREATE TABLE IF NOT EXISTS approvals (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			turn_id TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_input TEXT NOT NULL DEFAULT '',
			risk_level TEXT NOT NULL DEFAULT '',
			risk_reason TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			decision TEXT NOT NULL DEFAULT '',
			decided_by TEXT NOT NULL DEFAULT '',
			decided_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_approvals_status_created ON approvals(status, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_approvals_task ON approvals(task_id, created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS traffic (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT 'GET',
			url TEXT NOT NULL DEFAULT '',
			host TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			status_code INTEGER NOT NULL DEFAULT 0,
			request_headers TEXT NOT NULL DEFAULT '',
			request_body TEXT NOT NULL DEFAULT '',
			response_headers TEXT NOT NULL DEFAULT '',
			response_body TEXT NOT NULL DEFAULT '',
			duration_ms INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_traffic_task_created ON traffic(task_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_traffic_host ON traffic(host, created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS reports (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			title TEXT NOT NULL DEFAULT '',
			format TEXT NOT NULL DEFAULT 'markdown',
			content TEXT NOT NULL DEFAULT '',
			finding_count INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_reports_task_created ON reports(task_id, created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS activities (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL DEFAULT '{}',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_activities_task_seq ON activities(task_id, seq DESC)`,

		`CREATE TABLE IF NOT EXISTS graph_nodes (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			title TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL DEFAULT '{}',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_graph_nodes_task ON graph_nodes(task_id, kind)`,

		`CREATE TABLE IF NOT EXISTS graph_edges (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			src TEXT NOT NULL,
			dst TEXT NOT NULL,
			rel TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			UNIQUE(task_id, src, dst, rel)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_graph_edges_task ON graph_edges(task_id)`,
	}},
	{version: 2, stmts: []string{
		`ALTER TABLE approvals ADD COLUMN feedback TEXT NOT NULL DEFAULT ''`,
	}},
	{version: 3, stmts: []string{
		`ALTER TABLE tasks ADD COLUMN auto_run INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE tasks ADD COLUMN auto_turns INTEGER NOT NULL DEFAULT 0`,
	}},
	{version: 7, stmts: []string{
		`CREATE TABLE IF NOT EXISTS notify_channels (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'webhook',
			url TEXT NOT NULL DEFAULT '',
			secret TEXT NOT NULL DEFAULT '',
			events_json TEXT NOT NULL DEFAULT '[]',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS notify_deliveries (
			id TEXT PRIMARY KEY,
			channel_id TEXT NOT NULL DEFAULT '',
			event TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_notify_deliveries_created ON notify_deliveries(created_at DESC)`,
	}},
	{version: 6, stmts: []string{
		`CREATE TABLE IF NOT EXISTS capture_rules (
			id TEXT PRIMARY KEY,
			pattern TEXT NOT NULL,
			action TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
	}},
	{version: 5, stmts: []string{
		`ALTER TABLE findings ADD COLUMN merged_into TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN retest_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE findings ADD COLUMN last_retested_at INTEGER NOT NULL DEFAULT 0`,
		`CREATE TABLE IF NOT EXISTS finding_retests (
			id TEXT PRIMARY KEY,
			finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
			status TEXT NOT NULL,
			note TEXT NOT NULL DEFAULT '',
			traffic_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_finding_retests_finding ON finding_retests(finding_id, created_at DESC)`,
	}},
	{version: 4, stmts: []string{
		`CREATE TABLE IF NOT EXISTS llm_profiles (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT 'anthropic',
			base_url TEXT NOT NULL DEFAULT '',
			api_key TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			is_default INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_llm_profiles_default ON llm_profiles(is_default)`,
	}},
	{version: 8, stmts: []string{
		`ALTER TABLE tasks ADD COLUMN scope_policy_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE tasks ADD COLUMN budget_json TEXT NOT NULL DEFAULT '{}'`,

		`CREATE TABLE IF NOT EXISTS identities (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			role_name TEXT NOT NULL,
			kind TEXT NOT NULL DEFAULT 'header_set',
			headers_json TEXT NOT NULL DEFAULT '{}',
			cookies_raw TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			valid INTEGER NOT NULL DEFAULT 1,
			source TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(task_id, role_name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_identities_task ON identities(task_id, updated_at DESC)`,

		`CREATE TABLE IF NOT EXISTS hypotheses (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			parent_id TEXT NOT NULL DEFAULT '',
			domain TEXT NOT NULL DEFAULT 'web',
			target_asset_id TEXT NOT NULL DEFAULT '',
			target_value TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL,
			rationale TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			priority INTEGER NOT NULL DEFAULT 50,
			risk_level TEXT NOT NULL DEFAULT 'L1',
			attempts INTEGER NOT NULL DEFAULT 0,
			max_turns INTEGER NOT NULL DEFAULT 15,
			stagnant_turns INTEGER NOT NULL DEFAULT 0,
			source_loc TEXT NOT NULL DEFAULT '',
			conclusion TEXT NOT NULL DEFAULT '',
			approval_id TEXT NOT NULL DEFAULT '',
			checkpoint_json TEXT NOT NULL DEFAULT '{}',
			finding_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_hypotheses_task_status ON hypotheses(task_id, status, priority DESC, created_at ASC)`,

		`CREATE TABLE IF NOT EXISTS artifacts (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			hypothesis_id TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'raw_output',
			blob_path TEXT NOT NULL DEFAULT '',
			sha256 TEXT NOT NULL DEFAULT '',
			byte_size INTEGER NOT NULL DEFAULT 0,
			distilled_summary TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_artifacts_task_created ON artifacts(task_id, created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS steering_inbox (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			source TEXT NOT NULL DEFAULT 'cli',
			author TEXT NOT NULL DEFAULT '',
			instruction TEXT NOT NULL,
			consumed_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_steering_task_unconsumed ON steering_inbox(task_id, consumed_at, seq ASC)`,
	}},
	{version: 9, stmts: []string{
		`CREATE TABLE IF NOT EXISTS workspace_counters (
			name TEXT PRIMARY KEY,
			val INTEGER NOT NULL DEFAULT 0
		)`,
		`ALTER TABLE tasks ADD COLUMN issue_number INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE tasks ADD COLUMN issue_key TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN board_status TEXT NOT NULL DEFAULT 'todo'`,
		`ALTER TABLE tasks ADD COLUMN parent_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN assignee_runtime TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN position REAL NOT NULL DEFAULT 0`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_issue_key ON tasks(issue_key)`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_board_status ON tasks(board_status, position ASC, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_tasks_parent ON tasks(parent_id)`,

		`CREATE TABLE IF NOT EXISTS task_comments (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			author_type TEXT NOT NULL DEFAULT 'agent',
			author_name TEXT NOT NULL DEFAULT 'pwnterm',
			kind TEXT NOT NULL DEFAULT 'comment',
			milestone TEXT NOT NULL DEFAULT '',
			body TEXT NOT NULL,
			metadata_json TEXT NOT NULL DEFAULT '{}',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_task_comments_task ON task_comments(task_id, created_at ASC)`,

		`CREATE TABLE IF NOT EXISTS runtimes (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			hostname TEXT NOT NULL DEFAULT '',
			os_arch TEXT NOT NULL DEFAULT '',
			version TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'offline',
			active_task_id TEXT NOT NULL DEFAULT '',
			capabilities_json TEXT NOT NULL DEFAULT '[]',
			last_seen_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS hub_users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'admin',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS hub_runtime_tokens (
			id TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			runtime_id TEXT NOT NULL DEFAULT '',
			revoked INTEGER NOT NULL DEFAULT 0,
			last_used_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
	}},
}

var addColumnStmtRE = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([A-Za-z_][A-Za-z0-9_]*)\s+ADD\s+(?:COLUMN\s+)?([A-Za-z_][A-Za-z0-9_]*)`)

func initializeSchema(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA journal_mode = WAL`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA synchronous = NORMAL`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS platform_migrations (
		version INTEGER PRIMARY KEY,
		applied_at INTEGER NOT NULL
	)`); err != nil {
		return err
	}
	if err := applyMigrations(ctx, db, migrations); err != nil {
		return err
	}
	return backfillTaskIssueKeys(ctx, db)
}

// applyMigrations applies pending migrations in strict ascending version order.
// The previous implementation iterated the slice in declaration order (1,2,3,7,6,5,4,8,9)
// and trusted MAX(version), so a crash after v7 permanently skipped v4/v5/v6.
// Each migration now runs in a single transaction together with its version row;
// ADD COLUMN statements pre-check existing columns so a previously half-applied
// migration heals instead of failing with "duplicate column".
func applyMigrations(ctx context.Context, db *sql.DB, list []migration) error {
	sorted := append([]migration(nil), list...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].version < sorted[j].version })
	seen := make(map[int]bool, len(sorted))
	for _, m := range sorted {
		if m.version <= 0 {
			return fmt.Errorf("platform migration has invalid version %d", m.version)
		}
		if seen[m.version] {
			return fmt.Errorf("platform migration version %d is duplicated", m.version)
		}
		seen[m.version] = true
	}

	rows, err := db.QueryContext(ctx, `SELECT version FROM platform_migrations`)
	if err != nil {
		return err
	}
	applied := make(map[int]bool)
	for rows.Next() {
		var version int
		if err := rows.Scan(&version); err != nil {
			_ = rows.Close()
			return err
		}
		applied[version] = true
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}

	for _, m := range sorted {
		if applied[m.version] {
			continue
		}
		if err := applyMigration(ctx, db, m); err != nil {
			return fmt.Errorf("platform migration %d: %w", m.version, err)
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, m migration) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	for _, stmt := range m.stmts {
		if match := addColumnStmtRE.FindStringSubmatch(stmt); match != nil {
			exists, err := columnExistsTx(ctx, tx, match[1], match[2])
			if err != nil {
				return err
			}
			if exists {
				continue
			}
		}
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO platform_migrations(version, applied_at) VALUES(?, strftime('%s','now') * 1000)`,
		m.version); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

func columnExistsTx(ctx context.Context, tx *sql.Tx, table, column string) (bool, error) {
	rows, err := tx.QueryContext(ctx, `PRAGMA table_info(`+table+`)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func backfillTaskIssueKeys(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `SELECT id, status FROM tasks WHERE issue_number = 0 OR issue_key = '' ORDER BY created_at ASC, rowid ASC`)
	if err != nil {
		return err
	}
	type pending struct {
		id     string
		status string
	}
	var items []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.status); err != nil {
			_ = rows.Close()
			return err
		}
		items = append(items, p)
	}
	_ = rows.Close()
	if len(items) == 0 {
		return nil
	}
	var maxNum int
	_ = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(issue_number), 0) FROM tasks`).Scan(&maxNum)
	var counterVal int
	_ = db.QueryRowContext(ctx, `SELECT COALESCE(val, 0) FROM workspace_counters WHERE name = 'issue_seq'`).Scan(&counterVal)
	if counterVal > maxNum {
		maxNum = counterVal
	}
	for i, item := range items {
		maxNum++
		key := fmt.Sprintf("PWN-%d", maxNum)
		boardStatus := BoardStatusFromTaskStatus(item.status, "")
		pos := float64((i + 1) * 1024)
		if _, err := db.ExecContext(ctx,
			`UPDATE tasks SET issue_number = ?, issue_key = ?, board_status = ?, position = ? WHERE id = ?`,
			maxNum, key, boardStatus, pos, item.id); err != nil {
			return err
		}
	}
	_, err = db.ExecContext(ctx,
		`INSERT INTO workspace_counters(name, val) VALUES('issue_seq', ?)
		 ON CONFLICT(name) DO UPDATE SET val = CASE WHEN excluded.val > workspace_counters.val THEN excluded.val ELSE workspace_counters.val END`,
		maxNum)
	return err
}
