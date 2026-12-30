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
	version   int
	preTxHook func(ctx context.Context, tx *sql.Tx) error
	stmts     []string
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
	{version: 10, stmts: []string{
		// PwnTerm 2.0.0 Long-Horizon Harness Core Schema
		`CREATE TABLE IF NOT EXISTS roe_versions (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			version INTEGER NOT NULL,
			status TEXT NOT NULL DEFAULT 'active',
			hash TEXT NOT NULL,
			roe_json TEXT NOT NULL,
			proposed_by TEXT NOT NULL DEFAULT 'operator',
			approved_by TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			UNIQUE(task_id, version)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_roe_versions_task_status ON roe_versions(task_id, status, version DESC)`,

		`CREATE TABLE IF NOT EXISTS objectives (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL UNIQUE REFERENCES tasks(id) ON DELETE CASCADE,
			statement TEXT NOT NULL,
			authorization_ref TEXT NOT NULL DEFAULT '',
			roe_version_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,

		`CREATE TABLE IF NOT EXISTS criteria (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			statement TEXT NOT NULL,
			check_mode TEXT NOT NULL DEFAULT 'evidence',
			check_config_json TEXT NOT NULL DEFAULT '{}',
			required_evidence_kinds TEXT NOT NULL DEFAULT '[]',
			required INTEGER NOT NULL DEFAULT 1,
			status TEXT NOT NULL DEFAULT 'unmet',
			confidence REAL NOT NULL DEFAULT 0,
			blocker TEXT NOT NULL DEFAULT '',
			verifier_run_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_criteria_task_status ON criteria(task_id, status, created_at ASC)`,

		`ALTER TABLE evidence ADD COLUMN run_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN artifact_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN blob_ref TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN source_tool TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN host TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN trust TEXT NOT NULL DEFAULT 'target'`,
		`ALTER TABLE evidence ADD COLUMN redaction_state TEXT NOT NULL DEFAULT 'redacted'`,
		`ALTER TABLE evidence ADD COLUMN verification_status TEXT NOT NULL DEFAULT 'unverified'`,
		`ALTER TABLE evidence ADD COLUMN verifier_run_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN captured_at INTEGER NOT NULL DEFAULT 0`,

		`CREATE TABLE IF NOT EXISTS evidence_links (
			evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
			target_kind TEXT NOT NULL,
			target_id TEXT NOT NULL,
			relation TEXT NOT NULL,
			confidence REAL NOT NULL DEFAULT 1.0,
			created_by TEXT NOT NULL DEFAULT 'host_auto',
			created_at INTEGER NOT NULL,
			PRIMARY KEY (evidence_id, target_kind, target_id, relation)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_links_target ON evidence_links(target_kind, target_id)`,

		`CREATE TABLE IF NOT EXISTS evidence_verifications (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			evidence_id TEXT NOT NULL DEFAULT '',
			criterion_id TEXT NOT NULL DEFAULT '',
			verifier_run_id TEXT NOT NULL DEFAULT '',
			verified_by TEXT NOT NULL DEFAULT 'verifier_agent',
			method TEXT NOT NULL DEFAULT '',
			result TEXT NOT NULL,
			details TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_evidence_verifications_criterion ON evidence_verifications(criterion_id, created_at DESC)`,

		`CREATE TABLE IF NOT EXISTS runs (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			parent_run_id TEXT NOT NULL DEFAULT '',
			forked_from_seq INTEGER NOT NULL DEFAULT 0,
			kind TEXT NOT NULL DEFAULT 'main',
			status TEXT NOT NULL DEFAULT 'running',
			result_subtype TEXT NOT NULL DEFAULT '',
			model_id TEXT NOT NULL DEFAULT '',
			prompt_profile TEXT NOT NULL DEFAULT '',
			prompt_hash TEXT NOT NULL DEFAULT '',
			roe_hash TEXT NOT NULL DEFAULT '',
			checkpoint_id TEXT NOT NULL DEFAULT '',
			resume_after INTEGER NOT NULL DEFAULT 0,
			world_rev INTEGER NOT NULL DEFAULT 0,
			budget_json TEXT NOT NULL DEFAULT '{}',
			usage_json TEXT NOT NULL DEFAULT '{}',
			error_text TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			ended_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_runs_task_updated ON runs(task_id, updated_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_runs_status ON runs(status, resume_after ASC)`,

		`CREATE TABLE IF NOT EXISTS run_events (
			run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
			seq INTEGER NOT NULL,
			type TEXT NOT NULL,
			time INTEGER NOT NULL,
			trust TEXT NOT NULL DEFAULT 'system',
			tool TEXT NOT NULL DEFAULT '',
			technique TEXT NOT NULL DEFAULT '',
			idempotency_key TEXT NOT NULL DEFAULT '',
			input_hash TEXT NOT NULL DEFAULT '',
			stop_reason TEXT NOT NULL DEFAULT '',
			result_refs TEXT NOT NULL DEFAULT '[]',
			world_rev INTEGER NOT NULL DEFAULT 0,
			surface_op TEXT NOT NULL DEFAULT 'append',
			decision_context TEXT NOT NULL DEFAULT '{}',
			prev_event_hash TEXT NOT NULL DEFAULT '',
			data TEXT NOT NULL DEFAULT '{}',
			PRIMARY KEY (run_id, seq)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_run_events_idemp ON run_events(run_id, type, idempotency_key)`,

		`CREATE TABLE IF NOT EXISTS run_checkpoints (
			id TEXT PRIMARY KEY,
			run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
			seq INTEGER NOT NULL,
			surface_start_seq INTEGER NOT NULL DEFAULT 1,
			summary_json TEXT NOT NULL DEFAULT '{}',
			world_rev INTEGER NOT NULL DEFAULT 0,
			pending_actions_json TEXT NOT NULL DEFAULT '[]',
			budget_usage_json TEXT NOT NULL DEFAULT '{}',
			prompt_prefix_hash TEXT NOT NULL DEFAULT '',
			size_bytes INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_run_checkpoints_run_seq ON run_checkpoints(run_id, seq DESC)`,

		`CREATE TABLE IF NOT EXISTS leases (
			resource TEXT PRIMARY KEY,
			owner TEXT NOT NULL,
			run_id TEXT NOT NULL DEFAULT '',
			expires_at INTEGER NOT NULL,
			heartbeat_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_leases_expires ON leases(expires_at ASC)`,

		`CREATE TABLE IF NOT EXISTS sessions (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			owner_run_id TEXT NOT NULL DEFAULT '',
			backend TEXT NOT NULL DEFAULT 'pipe',
			target_scope TEXT NOT NULL DEFAULT 'local',
			name TEXT NOT NULL DEFAULT '',
			purpose TEXT NOT NULL DEFAULT '',
			command TEXT NOT NULL DEFAULT '',
			tmux_session TEXT NOT NULL DEFAULT '',
			pid INTEGER NOT NULL DEFAULT 0,
			pgid INTEGER NOT NULL DEFAULT 0,
			rows INTEGER NOT NULL DEFAULT 24,
			cols INTEGER NOT NULL DEFAULT 80,
			status TEXT NOT NULL DEFAULT 'running',
			exit_code INTEGER NOT NULL DEFAULT 0,
			last_seq INTEGER NOT NULL DEFAULT 0,
			last_seen INTEGER NOT NULL,
			expires_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_task_status ON sessions(task_id, status, created_at ASC)`,

		`CREATE TABLE IF NOT EXISTS session_chunks (
			session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
			seq INTEGER NOT NULL,
			start_offset INTEGER NOT NULL DEFAULT 0,
			end_offset INTEGER NOT NULL DEFAULT 0,
			raw_blob_ref TEXT NOT NULL DEFAULT '',
			sha256 TEXT NOT NULL DEFAULT '',
			stripped_text TEXT NOT NULL DEFAULT '',
			events_json TEXT NOT NULL DEFAULT '[]',
			created_at INTEGER NOT NULL,
			PRIMARY KEY (session_id, seq)
		)`,

		`CREATE TABLE IF NOT EXISTS listeners (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			run_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			protocol TEXT NOT NULL DEFAULT 'tcp',
			bind_addr TEXT NOT NULL DEFAULT '127.0.0.1',
			port INTEGER NOT NULL DEFAULT 0,
			pid INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'open',
			events_json TEXT NOT NULL DEFAULT '[]',
			created_at INTEGER NOT NULL,
			closed_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_listeners_task_status ON listeners(task_id, status)`,

		`ALTER TABLE assets ADD COLUMN service TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE assets ADD COLUMN protocol TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE assets ADD COLUMN version TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE assets ADD COLUMN banner TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE assets ADD COLUMN tls_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE assets ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0`,
		`ALTER TABLE assets ADD COLUMN source_evidence_id TEXT NOT NULL DEFAULT ''`,

		`ALTER TABLE graph_edges ADD COLUMN evidence_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE graph_edges ADD COLUMN attempt_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE graph_edges ADD COLUMN confidence REAL NOT NULL DEFAULT 1.0`,
		`ALTER TABLE graph_edges ADD COLUMN verified INTEGER NOT NULL DEFAULT 0`,

		`CREATE TABLE IF NOT EXISTS payloads (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			kind TEXT NOT NULL DEFAULT 'generic',
			sha256 TEXT NOT NULL,
			blob_ref TEXT NOT NULL DEFAULT '',
			preview TEXT NOT NULL DEFAULT '',
			notes TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			UNIQUE(task_id, sha256)
		)`,

		`CREATE TABLE IF NOT EXISTS attempts (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			run_id TEXT NOT NULL DEFAULT '',
			hypothesis_id TEXT NOT NULL DEFAULT '',
			target_asset_id TEXT NOT NULL DEFAULT '',
			target_addr TEXT NOT NULL DEFAULT '',
			technique TEXT NOT NULL DEFAULT '',
			tool TEXT NOT NULL,
			input_hash TEXT NOT NULL,
			payload_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			artifact_id TEXT NOT NULL DEFAULT '',
			result TEXT NOT NULL DEFAULT 'pending',
			noise_level TEXT NOT NULL DEFAULT 'low',
			started_at INTEGER NOT NULL,
			ended_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_attempts_task_started ON attempts(task_id, started_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_attempts_dedup ON attempts(task_id, target_addr, technique, input_hash)`,

		`CREATE TABLE IF NOT EXISTS cleanup_items (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			attempt_id TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			listener_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'file',
			target TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT '',
			cleanup_cmd TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'open',
			evidence_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cleanup_task_status ON cleanup_items(task_id, status)`,

		`CREATE TABLE IF NOT EXISTS detection_signals (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			attempt_id TEXT NOT NULL DEFAULT '',
			source TEXT NOT NULL DEFAULT 'waf',
			signal TEXT NOT NULL,
			target TEXT NOT NULL DEFAULT '',
			confidence REAL NOT NULL DEFAULT 0.8,
			noise_level TEXT NOT NULL DEFAULT 'medium',
			evidence_id TEXT NOT NULL DEFAULT '',
			observed_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_detection_task_obs ON detection_signals(task_id, observed_at DESC)`,

		`CREATE TABLE IF NOT EXISTS memory_notes (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			run_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL DEFAULT 'fact',
			text TEXT NOT NULL,
			refs_json TEXT NOT NULL DEFAULT '[]',
			importance INTEGER NOT NULL DEFAULT 1,
			source_event_seq INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_memory_notes_task ON memory_notes(task_id, kind, importance DESC)`,
	}},
	{version: 11, stmts: []string{
		// PwnTerm 2.1.0 Multi-Node Distributed Fleet & Relay Provenance Schema
		`ALTER TABLE runtimes ADD COLUMN role TEXT NOT NULL DEFAULT 'worker'`,
		`ALTER TABLE runtimes ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE runtimes ADD COLUMN egress_ip TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runtimes ADD COLUMN internal_cidrs_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE runtimes ADD COLUMN tools_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE runtimes ADD COLUMN transport TEXT NOT NULL DEFAULT 'ws'`,
		`ALTER TABLE runtimes ADD COLUMN ssh_target TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runtimes ADD COLUMN default_via TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE runtimes ADD COLUMN active_sessions INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE runtimes ADD COLUMN active_listeners INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE runtimes ADD COLUMN latency_ms INTEGER NOT NULL DEFAULT 0`,

		`ALTER TABLE assets ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE assets ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE artifacts ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE artifacts ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE traffic ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE traffic ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE graph_nodes ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE graph_nodes ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sessions ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE sessions ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE listeners ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE listeners ADD COLUMN via_runtime_id TEXT NOT NULL DEFAULT ''`,

		`CREATE TABLE IF NOT EXISTS relay_audit (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL DEFAULT '',
			src_runtime_id TEXT NOT NULL DEFAULT '',
			via_runtime_id TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			roe_hash TEXT NOT NULL DEFAULT '',
			outcome TEXT NOT NULL DEFAULT 'allowed',
			reason TEXT NOT NULL DEFAULT '',
			bytes_tx INTEGER NOT NULL DEFAULT 0,
			bytes_rx INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_relay_audit_task_created ON relay_audit(task_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_relay_audit_via ON relay_audit(via_runtime_id, created_at DESC)`,
	}},
	{version: 12, stmts: []string{
		// PwnTerm 2.1.1 Structured Security Proof Vault Schema (purely additive)
		`ALTER TABLE evidence ADD COLUMN category TEXT NOT NULL DEFAULT 'surface_proof'`,
		`ALTER TABLE evidence ADD COLUMN claim TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN repro_cmd TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE evidence ADD COLUMN meta_json TEXT NOT NULL DEFAULT '{}'`,
	}},
	{version: 13, stmts: []string{
		// Purge empty 0-result cold scanner artifact noise from legacy workspaces
		`DELETE FROM artifacts WHERE byte_size < 4096 AND distilled_summary LIKE '%Auto-ingested 0 %'`,
	}},
	{version: 14, stmts: []string{
		// v3.2 Proxy Profiles: task-scoped default/allowlist binding and
		// per-exchange egress attribution. Additive and safe for old databases
		// (empty default = current global /proxy behaviour).
		`ALTER TABLE tasks ADD COLUMN default_proxy_profile TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN allowed_proxy_profiles_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE traffic ADD COLUMN proxy_profile TEXT NOT NULL DEFAULT ''`,
	}},
	{version: 15, stmts: []string{
		// v3.2 Oracle core: per-exchange identity attribution. Every traffic row
		// records which registered role (or "unauth") produced it so multi-role
		// authorization matrices / deterministic oracles can be audited and
		// endpoint x role coverage can be computed. Additive and safe for old
		// databases (empty default = attribution unknown / legacy exchange).
		// Must stay strictly after v14 so existing proxy-profile databases
		// migrate in order (v14 before v15).
		`ALTER TABLE traffic ADD COLUMN identity_role TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS idx_traffic_task_role ON traffic(task_id, identity_role)`,
	}},
	{version: 16, stmts: []string{
		// P1 minimal slice: attack-chain prerequisites on hypotheses and the
		// operator-approved target gate for newly discovered hosts. Additive:
		// no new attack_chain table, no target status column on assets.
		`ALTER TABLE hypotheses ADD COLUMN depends_on_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE tasks ADD COLUMN target_gate_enabled INTEGER NOT NULL DEFAULT 1`,
		`CREATE TABLE IF NOT EXISTS target_approvals (
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			host TEXT NOT NULL,
			state TEXT NOT NULL DEFAULT 'pending',
			source TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			decided_at INTEGER NOT NULL DEFAULT 0,
			decided_by TEXT NOT NULL DEFAULT '',
			feedback TEXT NOT NULL DEFAULT '',
			PRIMARY KEY(task_id, host)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_target_approvals_task_state ON target_approvals(task_id, state, created_at)`,
	}},
	{version: 17, stmts: []string{
		// P1b worker trace sharing: task-scoped, redacted and bounded summaries
		// of tool calls made by scheduler workers, subagents and the planner.
		// Only summaries live here — raw tool input/output never does. The
		// table cascades on task deletion and is pruned to the newest rows per
		// task on insert (see worker_traces.go).
		`CREATE TABLE IF NOT EXISTS worker_traces (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			worker_kind TEXT NOT NULL DEFAULT '',
			worker_ref TEXT NOT NULL DEFAULT '',
			worker_label TEXT NOT NULL DEFAULT '',
			hypothesis_id TEXT NOT NULL DEFAULT '',
			agent_run_id TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_use_id TEXT NOT NULL DEFAULT '',
			decision TEXT NOT NULL DEFAULT '',
			input_summary TEXT NOT NULL DEFAULT '',
			output_summary TEXT NOT NULL DEFAULT '',
			error_summary TEXT NOT NULL DEFAULT '',
			is_error INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_worker_traces_task_created ON worker_traces(task_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_worker_traces_task_tool ON worker_traces(task_id, tool_name, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_worker_traces_task_kind ON worker_traces(task_id, worker_kind, created_at DESC)`,
	}},
	{version: 18, stmts: []string{
		// v3.3 plugin core (purely additive):
		//   - tasks.allowed_plugins_json: operator-maintained per-task plugin
		//     allowlist (same pattern as allowed_proxy_profiles_json). Empty
		//     means no plugin is authorized for the task; the model can only
		//     select ids already present here.
		//   - tasks.report_plugin_id: optional operator-selected report content
		//     pack reference (minimal placeholder for future report wiring).
		//   - c2_actions: durable state machine for the future C2 broker
		//     (pwnterm-c2/1). Rows are created by the broker before/after an
		//     adapter call so a crash/timeout is recorded as unknown_crash and
		//     is NEVER automatically retried. No C2 credentials live here.
		`ALTER TABLE tasks ADD COLUMN allowed_plugins_json TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE tasks ADD COLUMN report_plugin_id TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE IF NOT EXISTS c2_actions (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			plugin_id TEXT NOT NULL DEFAULT '',
			plugin_version TEXT NOT NULL DEFAULT '',
			action_id TEXT NOT NULL DEFAULT '',
			provider TEXT NOT NULL DEFAULT '',
			provider_task_id TEXT NOT NULL DEFAULT '',
			operation TEXT NOT NULL DEFAULT '',
			session_id TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			command_hash TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			output_artifact_id TEXT NOT NULL DEFAULT '',
			output_summary TEXT NOT NULL DEFAULT '',
			error TEXT NOT NULL DEFAULT '',
			error_code TEXT NOT NULL DEFAULT '',
			approval_id TEXT NOT NULL DEFAULT '',
			retryable INTEGER NOT NULL DEFAULT 0,
			accepted_at INTEGER NOT NULL DEFAULT 0,
			completed_at INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT 0,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_c2_actions_task_created ON c2_actions(task_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_c2_actions_task_action ON c2_actions(task_id, action_id)`,
		`CREATE INDEX IF NOT EXISTS idx_c2_actions_status ON c2_actions(status, updated_at DESC)`,
	}},
	{version: 19, stmts: []string{
		// v3.3 C2 broker idempotency (task-27): one c2_actions row per
		// (task_id, action_id). action_id is the broker-injected idempotency key
		// for a single approved execute/stop; a partial unique index ignores
		// legacy/empty action ids (''). This is the database-level guarantee
		// behind "replaying the same action_id never executes twice": the
		// broker checks + creates under a mutex and falls back to the existing
		// row if a concurrent process wins the insert.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_c2_actions_task_action_unique ON c2_actions(task_id, action_id) WHERE action_id <> ''`,
	}},
	{version: 20, stmts: []string{
		// v3.6 FTS5 Trigram Traffic Search + Binary CAS Offloading + Async OAST Callback Oracle + SecOps Primitives
		`ALTER TABLE traffic ADD COLUMN request_blob_ref TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE traffic ADD COLUMN response_blob_ref TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE traffic ADD COLUMN is_binary INTEGER NOT NULL DEFAULT 0`,
		`CREATE VIRTUAL TABLE IF NOT EXISTS traffic_fts USING fts5(traffic_id UNINDEXED, task_id UNINDEXED, url, request_headers, request_body, response_headers, response_body, tokenize='trigram')`,
		`INSERT INTO traffic_fts(traffic_id, task_id, url, request_headers, request_body, response_headers, response_body)
		 SELECT id, task_id, url, request_headers,
		        CASE WHEN is_binary != 0 THEN '' ELSE substr(request_body, 1, 262144) END,
		        response_headers,
		        CASE WHEN is_binary != 0 THEN '' ELSE substr(response_body, 1, 262144) END
		 FROM traffic WHERE (SELECT COUNT(*) FROM traffic_fts) = 0`,

		`CREATE TABLE IF NOT EXISTS oast_secrets (
			task_id TEXT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
			hmac_key_hex TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS oast_interactions (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			finding_id TEXT NOT NULL DEFAULT '',
			token TEXT NOT NULL UNIQUE,
			sig_hex TEXT NOT NULL,
			callback_path TEXT NOT NULL,
			callback_url TEXT NOT NULL,
			listen_addr TEXT NOT NULL DEFAULT '',
			label TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'active',
			expires_at INTEGER NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token)`,

		`CREATE TABLE IF NOT EXISTS oast_events (
			id TEXT PRIMARY KEY,
			interaction_id TEXT NOT NULL REFERENCES oast_interactions(id) ON DELETE CASCADE,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			remote_addr TEXT NOT NULL DEFAULT '',
			method TEXT NOT NULL DEFAULT '',
			path TEXT NOT NULL DEFAULT '',
			headers_summary TEXT NOT NULL DEFAULT '',
			body_preview TEXT NOT NULL DEFAULT '',
			raw_wire_blob_ref TEXT NOT NULL DEFAULT '',
			raw_sha256 TEXT NOT NULL DEFAULT '',
			byte_size INTEGER NOT NULL DEFAULT 0,
			hmac_valid INTEGER NOT NULL DEFAULT 0,
			late INTEGER NOT NULL DEFAULT 0,
			received_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_oast_events_interaction ON oast_events(interaction_id, received_at ASC)`,
		`CREATE INDEX IF NOT EXISTS idx_oast_events_task ON oast_events(task_id, received_at DESC)`,

		`CREATE TABLE IF NOT EXISTS request_mutators (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			name TEXT NOT NULL,
			kind TEXT NOT NULL,
			config_json TEXT NOT NULL DEFAULT '{}',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(task_id, name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_request_mutators_task ON request_mutators(task_id, updated_at DESC)`,

		`CREATE TABLE IF NOT EXISTS race_probe_runs (
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			idempotency_key TEXT NOT NULL,
			request_fingerprint TEXT NOT NULL,
			result_json TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			PRIMARY KEY(task_id, idempotency_key)
		)`,
	}},
	{version: 21, stmts: []string{
		// v3.7 SecOps v2: Identity Lifecycle & Canary Renewal + Cross-Endpoint Object/ID Dataflow Graph + Deterministic SemVer Vuln Advisories
		`ALTER TABLE identities ADD COLUMN tenant TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE identities ADD COLUMN canary_url TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE identities ADD COLUMN expected_status INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE identities ADD COLUMN expected_marker TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE identities ADD COLUMN renewal_recipe_json TEXT NOT NULL DEFAULT '{}'`,
		`ALTER TABLE identities ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1`,
		`ALTER TABLE identities ADD COLUMN last_verified_at INTEGER NOT NULL DEFAULT 0`,

		`CREATE TABLE IF NOT EXISTS resource_objects (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			role_name TEXT NOT NULL DEFAULT '',
			tenant TEXT NOT NULL DEFAULT '',
			object_type TEXT NOT NULL DEFAULT '',
			field_name TEXT NOT NULL,
			observed_id TEXT NOT NULL,
			source_url TEXT NOT NULL DEFAULT '',
			source_traffic_id TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(task_id, role_name, field_name, observed_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_resource_objects_task_type ON resource_objects(task_id, object_type, role_name)`,
		`CREATE INDEX IF NOT EXISTS idx_resource_objects_task_field ON resource_objects(task_id, field_name)`,

		`CREATE TABLE IF NOT EXISTS vuln_advisories (
			id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
			advisory_id TEXT NOT NULL,
			ecosystem TEXT NOT NULL,
			package_name TEXT NOT NULL,
			affected_ranges_json TEXT NOT NULL,
			severity TEXT NOT NULL DEFAULT 'medium',
			title TEXT NOT NULL DEFAULT '',
			cve_id TEXT NOT NULL DEFAULT '',
			fixed_version TEXT NOT NULL DEFAULT '',
			created_at INTEGER NOT NULL,
			UNIQUE(task_id, advisory_id, ecosystem, package_name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vuln_advisories_pkg ON vuln_advisories(task_id, ecosystem, package_name)`,
	}},
	{
		version:   22,
		preTxHook: migrateV22DrainTx,
		stmts:     migrationV22Stmts,
	},
	{
		version:   23,
		preTxHook: migrateV23ConversationsTx,
		stmts:     migrationV23Stmts,
	},
}

// migrationV23Stmts adds durable conversations plus the run conversation /
// runtime binding columns. The preTxHook backfills legacy runs; the statements
// here are intentionally idempotent so a re-run after a partial/manual repair
// is safe.
var migrationV23Stmts = func() []string {
	stmts := []string{conversationsTableDDL}
	stmts = append(stmts, conversationIndexDDLs...)
	stmts = append(stmts, runConversationColumnDDLs...)
	return stmts
}()

// migrateV23ConversationsTx ensures the v23 schema objects exist (guarding
// duplicate columns) and creates a legacy conversation for every run that has
// no session_id yet. Evidence rows are deliberately left untouched.
func migrateV23ConversationsTx(ctx context.Context, tx *sql.Tx) error {
	if err := ensureConversationsSchemaTx(ctx, tx); err != nil {
		return err
	}
	dbPath := resolveTxMainDBPath(ctx, tx)
	fsStore := &Store{path: dbPath}
	return backfillLegacyConversationsTx(ctx, tx, func(runID, taskID, modelID, kind string) string {
		return legacyConversationTitle(ctx, fsStore, runID, taskID, modelID, kind)
	})
}

var addColumnStmtRE = regexp.MustCompile(`(?is)^\s*ALTER\s+TABLE\s+([A-Za-z_][A-Za-z0-9_]*)\s+ADD\s+(?:COLUMN\s+)?([A-Za-z_][A-Za-z0-9_]*)`)

func initializeSchema(ctx context.Context, db *sql.DB) error {
	if _, err := db.ExecContext(ctx, `PRAGMA foreign_keys = ON`); err != nil {
		return err
	}
	var journalMode string
	if err := db.QueryRowContext(ctx, `PRAGMA journal_mode = WAL`).Scan(&journalMode); err != nil {
		return fmt.Errorf("enable SQLite WAL journal_mode: %w", err)
	}
	if journalMode != "wal" && journalMode != "WAL" {
		return fmt.Errorf("SQLite journal_mode=%q (expected wal on local filesystem)", journalMode)
	}
	if _, err := db.ExecContext(ctx, `PRAGMA synchronous = NORMAL`); err != nil {
		return err
	}
	if _, err := db.ExecContext(ctx, `PRAGMA wal_autocheckpoint = 1000`); err != nil {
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
	if err := backfillTaskIssueKeys(ctx, db); err != nil {
		return err
	}
	// Trigger sidecar creation immediately so securePlatformFiles can chmod 0600 -wal/-shm.
	_, _ = db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return nil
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
	if m.preTxHook != nil {
		if err := m.preTxHook(ctx, tx); err != nil {
			return err
		}
	}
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
