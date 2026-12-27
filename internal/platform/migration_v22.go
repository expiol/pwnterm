package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var retiredTablesV22 = []string{
	"run_events",
	"run_checkpoints",
	"session_chunks",
	"worker_traces",
	"objectives",
	"memory_notes",
	"cleanup_items",
	"steering_inbox",
	"task_comments",
	"activities",
	"reports",
	"finding_retests",
	"attempts",
	"payloads",
	"detection_signals",
	"listeners",
	"relay_audit",
	"notify_channels",
	"notify_deliveries",
	"llm_profiles",
	"capture_rules",
}

var migrationV22Stmts = func() []string {
	stmts := []string{
		`ALTER TABLE tasks ADD COLUMN comment_count INTEGER NOT NULL DEFAULT 0`,
	}
	for _, tbl := range retiredTablesV22 {
		stmts = append(stmts, `DROP TABLE IF EXISTS `+tbl)
	}
	return stmts
}()

func tableExistsTx(ctx context.Context, tx *sql.Tx, table string) (bool, error) {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

func resolveTxMainDBPath(ctx context.Context, tx *sql.Tx) string {
	rows, err := tx.QueryContext(ctx, `PRAGMA database_list`)
	if err != nil {
		return ""
	}
	defer rows.Close()
	for rows.Next() {
		var seq int
		var name, file string
		if err := rows.Scan(&seq, &name, &file); err != nil {
			continue
		}
		if name == "main" {
			return strings.TrimSpace(file)
		}
	}
	return ""
}

func backfillTaskIssueKeysTx(ctx context.Context, tx *sql.Tx) error {
	hasTasks, err := tableExistsTx(ctx, tx, "tasks")
	if err != nil || !hasTasks {
		return err
	}
	hasIssueKey, err := columnExistsTx(ctx, tx, "tasks", "issue_key")
	if err != nil || !hasIssueKey {
		return err
	}
	hasIssueNum, err := columnExistsTx(ctx, tx, "tasks", "issue_number")
	if err != nil || !hasIssueNum {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, status FROM tasks WHERE issue_number = 0 OR issue_key = '' ORDER BY created_at ASC, rowid ASC`)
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
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(issue_number), 0) FROM tasks`).Scan(&maxNum)
	hasCounters, _ := tableExistsTx(ctx, tx, "workspace_counters")
	if hasCounters {
		var counterVal int
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(val, 0) FROM workspace_counters WHERE name = 'issue_seq'`).Scan(&counterVal)
		if counterVal > maxNum {
			maxNum = counterVal
		}
	}
	for i, item := range items {
		maxNum++
		key := fmt.Sprintf("PWN-%d", maxNum)
		boardStatus := BoardStatusFromTaskStatus(item.status, "")
		pos := float64((i + 1) * 1024)
		if _, err := tx.ExecContext(ctx,
			`UPDATE tasks SET issue_number = ?, issue_key = ?, board_status = ?, position = ? WHERE id = ?`,
			maxNum, key, boardStatus, pos, item.id); err != nil {
			return err
		}
	}
	if hasCounters {
		_, err = tx.ExecContext(ctx,
			`INSERT INTO workspace_counters(name, val) VALUES('issue_seq', ?)
			 ON CONFLICT(name) DO UPDATE SET val = CASE WHEN excluded.val > workspace_counters.val THEN excluded.val ELSE workspace_counters.val END`,
			maxNum)
		return err
	}
	return nil
}

// migrateV22DrainTx backfills task issue keys & comment_count, and drains any
// existing rows from the 21 retired SQLite tables into the v22 hybrid filesystem
// layout before the tables are dropped.
func migrateV22DrainTx(ctx context.Context, tx *sql.Tx) error {
	hasTasks, err := tableExistsTx(ctx, tx, "tasks")
	if err != nil {
		return err
	}
	if hasTasks {
		hasCommentCount, cerr := columnExistsTx(ctx, tx, "tasks", "comment_count")
		if cerr != nil {
			return cerr
		}
		if !hasCommentCount {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE tasks ADD COLUMN comment_count INTEGER NOT NULL DEFAULT 0`); err != nil {
				return err
			}
		}
		if err := backfillTaskIssueKeysTx(ctx, tx); err != nil {
			return err
		}
		if hasComments, terr := tableExistsTx(ctx, tx, "task_comments"); terr != nil {
			return terr
		} else if hasComments {
			if _, err := tx.ExecContext(ctx,
				`UPDATE tasks SET comment_count = (SELECT COUNT(*) FROM task_comments WHERE task_comments.task_id = tasks.id)`); err != nil {
				return err
			}
		}
	}

	dbPath := resolveTxMainDBPath(ctx, tx)
	if dbPath == "" || dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:") {
		return nil
	}

	fsStore := &Store{path: dbPath}
	taskIssueKeys := map[string]string{}
	if hasTasks {
		hasIssueKey, _ := columnExistsTx(ctx, tx, "tasks", "issue_key")
		if hasIssueKey {
			rows, qerr := tx.QueryContext(ctx, `SELECT id, issue_key FROM tasks`)
			if qerr != nil {
				return qerr
			}
			for rows.Next() {
				var id, key string
				if err := rows.Scan(&id, &key); err != nil {
					_ = rows.Close()
					return err
				}
				id = strings.TrimSpace(id)
				key = strings.TrimSpace(key)
				taskIssueKeys[id] = key
				_, _ = fsStore.cacheEngagementSlug(id, key)
			}
			if err := rows.Close(); err != nil {
				return err
			}
		}
	}

	// 1. Global config files: llm_profiles, capture_rules, notify_channels
	if ok, err := tableExistsTx(ctx, tx, "llm_profiles"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, name, provider, base_url, api_key, model, is_default, created_at, updated_at
			FROM llm_profiles ORDER BY is_default DESC, updated_at DESC`)
		if err != nil {
			return err
		}
		var profiles []LLMProfile
		for rows.Next() {
			var p LLMProfile
			var isDef int
			var created, updated int64
			if err := rows.Scan(&p.ID, &p.Name, &p.Provider, &p.BaseURL, &p.APIKey, &p.Model, &isDef, &created, &updated); err != nil {
				_ = rows.Close()
				return err
			}
			p.IsDefault = isDef != 0
			p.CreatedAt, p.UpdatedAt = fromMS(created), fromMS(updated)
			profiles = append(profiles, p)
		}
		_ = rows.Close()
		if len(profiles) > 0 {
			if err := fsStore.writeAtomicJSON(fsStore.llmProfilesPath(), profiles); err != nil {
				return err
			}
		}
	}

	if ok, err := tableExistsTx(ctx, tx, "capture_rules"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, pattern, action, note, created_at FROM capture_rules ORDER BY created_at ASC`)
		if err != nil {
			return err
		}
		var rules []CaptureRule
		for rows.Next() {
			var r CaptureRule
			var created int64
			if err := rows.Scan(&r.ID, &r.Pattern, &r.Action, &r.Note, &created); err != nil {
				_ = rows.Close()
				return err
			}
			r.CreatedAt = fromMS(created)
			rules = append(rules, r)
		}
		_ = rows.Close()
		if len(rules) > 0 {
			if err := fsStore.writeAtomicJSON(fsStore.captureRulesPath(), rules); err != nil {
				return err
			}
		}
	}

	if ok, err := tableExistsTx(ctx, tx, "notify_channels"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, url, secret, events_json, enabled, created_at, updated_at
			FROM notify_channels ORDER BY created_at ASC`)
		if err != nil {
			return err
		}
		var channels []NotifyChannel
		for rows.Next() {
			var c NotifyChannel
			var eventsRaw string
			var enabled int
			var created, updated int64
			if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.URL, &c.Secret, &eventsRaw, &enabled, &created, &updated); err != nil {
				_ = rows.Close()
				return err
			}
			c.Enabled = enabled != 0
			c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
			_ = json.Unmarshal([]byte(eventsRaw), &c.Events)
			if c.Events == nil {
				c.Events = []string{}
			}
			channels = append(channels, c)
		}
		_ = rows.Close()
		if len(channels) > 0 {
			if err := fsStore.writeAtomicJSON(fsStore.notifyChannelsPath(), channels); err != nil {
				return err
			}
		}
	}

	// 2. Global notify_deliveries log
	if ok, err := tableExistsTx(ctx, tx, "notify_deliveries"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, channel_id, event, status, error, created_at
			FROM notify_deliveries ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		var deliveries []NotifyDelivery
		for rows.Next() {
			var d NotifyDelivery
			var created int64
			if err := rows.Scan(&d.ID, &d.ChannelID, &d.Event, &d.Status, &d.Error, &created); err != nil {
				_ = rows.Close()
				return err
			}
			d.CreatedAt = fromMS(created)
			deliveries = append(deliveries, d)
		}
		_ = rows.Close()
		if len(deliveries) > 0 {
			if err := rewriteJSONLinesUnlocked(fsStore.notifyDeliveriesPath(), deliveries); err != nil {
				return err
			}
		}
	}

	// 3. Per-engagement manifest state: objectives, memory_notes, cleanup_items, steering_inbox, payloads
	manifests := map[string]*EngagementManifest{}
	getManifest := func(taskID string) *EngagementManifest {
		taskID = strings.TrimSpace(taskID)
		m, ok := manifests[taskID]
		if !ok {
			m = &EngagementManifest{
				SchemaVersion: EngagementManifestSchemaVersion,
				TaskID:        taskID,
				IssueKey:      taskIssueKeys[taskID],
				UpdatedAt:     time.Now().UTC(),
			}
			manifests[taskID] = m
		}
		return m
	}
	for id := range taskIssueKeys {
		_ = getManifest(id)
	}

	if ok, err := tableExistsTx(ctx, tx, "objectives"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, statement, authorization_ref, roe_version_id, created_at, updated_at FROM objectives`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var o Objective
			var created, updated int64
			if err := rows.Scan(&o.ID, &o.TaskID, &o.Statement, &o.AuthorizationRef, &o.RoEVersionID, &created, &updated); err != nil {
				_ = rows.Close()
				return err
			}
			o.TaskID = strings.TrimSpace(o.TaskID)
			if o.TaskID == "" {
				continue
			}
			o.CreatedAt, o.UpdatedAt = fromMS(created), fromMS(updated)
			cp := o
			getManifest(o.TaskID).Objective = &cp
		}
		_ = rows.Close()
	}

	if ok, err := tableExistsTx(ctx, tx, "memory_notes"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, run_id, kind, text, refs_json, importance, source_event_seq, created_at, expires_at
			FROM memory_notes ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var n MemoryNote
			var refsRaw string
			var created, exp int64
			if err := rows.Scan(&n.ID, &n.TaskID, &n.RunID, &n.Kind, &n.Text, &refsRaw, &n.Importance, &n.SourceEventSeq, &created, &exp); err != nil {
				_ = rows.Close()
				return err
			}
			n.TaskID = strings.TrimSpace(n.TaskID)
			if n.TaskID == "" {
				continue
			}
			_ = json.Unmarshal([]byte(refsRaw), &n.Refs)
			n.CreatedAt, n.ExpiresAt = fromMS(created), fromMS(exp)
			m := getManifest(n.TaskID)
			m.MemoryNotes = append(m.MemoryNotes, n)
		}
		_ = rows.Close()
	}

	if ok, err := tableExistsTx(ctx, tx, "cleanup_items"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, attempt_id, session_id, listener_id, kind, target, detail, cleanup_cmd, status, evidence_id, created_at, updated_at
			FROM cleanup_items ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var c CleanupItem
			var created, updated int64
			if err := rows.Scan(&c.ID, &c.TaskID, &c.AttemptID, &c.SessionID, &c.ListenerID, &c.Kind, &c.Target, &c.Detail, &c.CleanupCmd, &c.Status, &c.EvidenceID, &created, &updated); err != nil {
				_ = rows.Close()
				return err
			}
			c.TaskID = strings.TrimSpace(c.TaskID)
			if c.TaskID == "" {
				continue
			}
			c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
			m := getManifest(c.TaskID)
			m.CleanupItems = append(m.CleanupItems, c)
		}
		_ = rows.Close()
	}

	if ok, err := tableExistsTx(ctx, tx, "steering_inbox"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT seq, task_id, source, author, instruction, consumed_at, created_at
			FROM steering_inbox ORDER BY seq ASC`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var sm SteeringMessage
			var consumed, created int64
			if err := rows.Scan(&sm.Seq, &sm.TaskID, &sm.Source, &sm.Author, &sm.Instruction, &consumed, &created); err != nil {
				_ = rows.Close()
				return err
			}
			sm.TaskID = strings.TrimSpace(sm.TaskID)
			if sm.TaskID == "" {
				continue
			}
			sm.ConsumedAt = fromMSPtr(consumed)
			sm.CreatedAt = fromMS(created)
			m := getManifest(sm.TaskID)
			m.SteeringInbox = append(m.SteeringInbox, sm)
		}
		_ = rows.Close()
	}

	if ok, err := tableExistsTx(ctx, tx, "payloads"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, kind, sha256, blob_ref, preview, notes, created_at
			FROM payloads ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p PayloadRecord
			var created int64
			if err := rows.Scan(&p.ID, &p.TaskID, &p.Kind, &p.SHA256, &p.BlobRef, &p.Preview, &p.Notes, &created); err != nil {
				_ = rows.Close()
				return err
			}
			p.TaskID = strings.TrimSpace(p.TaskID)
			if p.TaskID == "" {
				continue
			}
			p.CreatedAt = fromMS(created)
			m := getManifest(p.TaskID)
			m.Payloads = append(m.Payloads, p)
		}
		_ = rows.Close()
	}

	for taskID, manifest := range manifests {
		if taskID == "" {
			continue
		}
		dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
		if err != nil {
			return err
		}
		if err := fsStore.writeAtomicJSON(filepath.Join(dir, "engagement.json"), manifest); err != nil {
			return err
		}
	}

	// 4. task_comments -> <engDir>/comments.jsonl
	if ok, err := tableExistsTx(ctx, tx, "task_comments"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, author_type, author_name, kind, milestone, body, metadata_json, created_at, updated_at
			FROM task_comments ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		byTask := map[string][]TaskComment{}
		for rows.Next() {
			var c TaskComment
			var metaRaw string
			var created, updated int64
			if err := rows.Scan(&c.ID, &c.TaskID, &c.AuthorType, &c.AuthorName, &c.Kind, &c.Milestone, &c.Body, &metaRaw, &created, &updated); err != nil {
				_ = rows.Close()
				return err
			}
			c.TaskID = strings.TrimSpace(c.TaskID)
			if c.TaskID == "" {
				continue
			}
			c.IssueKey = taskIssueKeys[c.TaskID]
			if metaRaw != "" && metaRaw != "{}" {
				_ = json.Unmarshal([]byte(metaRaw), &c.Metadata)
			}
			c.CreatedAt, c.UpdatedAt = fromMS(created), fromMS(updated)
			byTask[c.TaskID] = append(byTask[c.TaskID], c)
		}
		_ = rows.Close()
		for taskID, list := range byTask {
			dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "comments.jsonl"), list); err != nil {
				return err
			}
		}
	}

	// 5. activities -> logs/global_activities.jsonl + <engDir>/activities.jsonl
	if ok, err := tableExistsTx(ctx, tx, "activities"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT seq, task_id, session_id, kind, title, detail, payload_json, created_at
			FROM activities ORDER BY seq ASC`)
		if err != nil {
			return err
		}
		var all []Activity
		var maxActSeq int64
		byTask := map[string][]Activity{}
		for rows.Next() {
			var a Activity
			var payloadRaw string
			var created int64
			if err := rows.Scan(&a.Seq, &a.TaskID, &a.SessionID, &a.Kind, &a.Title, &a.Detail, &payloadRaw, &created); err != nil {
				_ = rows.Close()
				return err
			}
			if a.Seq > maxActSeq {
				maxActSeq = a.Seq
			}
			a.TaskID = strings.TrimSpace(a.TaskID)
			if payloadRaw != "" && payloadRaw != "{}" {
				_ = json.Unmarshal([]byte(payloadRaw), &a.Payload)
			}
			a.CreatedAt = fromMS(created)
			all = append(all, a)
			if a.TaskID != "" {
				byTask[a.TaskID] = append(byTask[a.TaskID], a)
			}
		}
		_ = rows.Close()
		if maxActSeq > 0 {
			if hasCounters, cerr := tableExistsTx(ctx, tx, "workspace_counters"); cerr == nil && hasCounters {
				_, _ = tx.ExecContext(ctx,
					`INSERT INTO workspace_counters(name, val) VALUES('activity_seq', ?)
					 ON CONFLICT(name) DO UPDATE SET val = CASE WHEN excluded.val > workspace_counters.val THEN excluded.val ELSE workspace_counters.val END`,
					maxActSeq)
			}
		}
		if len(all) > 0 {
			if err := rewriteJSONLinesUnlocked(filepath.Join(fsStore.WorkspaceLogsDir(), "global_activities.jsonl"), all); err != nil {
				return err
			}
		}
		for taskID, list := range byTask {
			dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "activities.jsonl"), list); err != nil {
				return err
			}
		}
	}

	// 6. reports -> <engDir>/reports/index.json + <engDir>/reports/<id>.<ext>
	if ok, err := tableExistsTx(ctx, tx, "reports"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, title, format, content, finding_count, created_at
			FROM reports ORDER BY created_at ASC`)
		if err != nil {
			return err
		}
		var reports []Report
		for rows.Next() {
			var r Report
			var created int64
			if err := rows.Scan(&r.ID, &r.TaskID, &r.Title, &r.Format, &r.Content, &r.FindingCount, &created); err != nil {
				_ = rows.Close()
				return err
			}
			r.CreatedAt = fromMS(created)
			reports = append(reports, r)
		}
		_ = rows.Close()
		for _, r := range reports {
			if _, err := fsStore.AddReport(ctx, r); err != nil {
				return err
			}
		}
	}

	// 7. finding_retests -> <engDir>/retests.jsonl
	if ok, err := tableExistsTx(ctx, tx, "finding_retests"); err != nil {
		return err
	} else if ok {
		hasFindings, _ := tableExistsTx(ctx, tx, "findings")
		if hasFindings {
			rows, err := tx.QueryContext(ctx, `SELECT fr.id, fr.finding_id, COALESCE(f.task_id, ''), fr.status, fr.note, fr.traffic_id, fr.created_at
				FROM finding_retests fr
				LEFT JOIN findings f ON f.id = fr.finding_id
				ORDER BY fr.created_at ASC, fr.rowid ASC`)
			if err != nil {
				return err
			}
			byTask := map[string][]FindingRetestRecord{}
			for rows.Next() {
				var r FindingRetestRecord
				var taskID string
				var created int64
				if err := rows.Scan(&r.ID, &r.FindingID, &taskID, &r.Status, &r.Note, &r.TrafficID, &created); err != nil {
					_ = rows.Close()
					return err
				}
				taskID = strings.TrimSpace(taskID)
				if taskID == "" {
					continue
				}
				r.CreatedAt = fromMS(created)
				byTask[taskID] = append(byTask[taskID], r)
			}
			_ = rows.Close()
			for taskID, list := range byTask {
				dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
				if err != nil {
					return err
				}
				if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "retests.jsonl"), list); err != nil {
					return err
				}
			}
		}
	}

	// 8. attempts -> <engDir>/attempts.jsonl
	if ok, err := tableExistsTx(ctx, tx, "attempts"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, run_id, hypothesis_id, target_asset_id,
			target_addr, technique, tool, input_hash, payload_id, session_id, artifact_id,
			result, noise_level, started_at, ended_at
			FROM attempts ORDER BY started_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		byTask := map[string][]AttemptRecord{}
		for rows.Next() {
			var a AttemptRecord
			var started, ended int64
			if err := rows.Scan(&a.ID, &a.TaskID, &a.RunID, &a.HypothesisID, &a.TargetAssetID,
				&a.TargetAddr, &a.Technique, &a.Tool, &a.InputHash, &a.PayloadID, &a.SessionID,
				&a.ArtifactID, &a.Result, &a.NoiseLevel, &started, &ended); err != nil {
				_ = rows.Close()
				return err
			}
			a.TaskID = strings.TrimSpace(a.TaskID)
			if a.TaskID == "" {
				continue
			}
			a.StartedAt, a.EndedAt = fromMS(started), fromMS(ended)
			byTask[a.TaskID] = append(byTask[a.TaskID], a)
		}
		_ = rows.Close()
		for taskID, list := range byTask {
			dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "attempts.jsonl"), list); err != nil {
				return err
			}
		}
	}

	// 9. detection_signals -> <engDir>/detections.jsonl
	if ok, err := tableExistsTx(ctx, tx, "detection_signals"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, attempt_id, source, signal, target, confidence, noise_level, evidence_id, observed_at
			FROM detection_signals ORDER BY observed_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		byTask := map[string][]DetectionSignal{}
		for rows.Next() {
			var d DetectionSignal
			var obs int64
			if err := rows.Scan(&d.ID, &d.TaskID, &d.AttemptID, &d.Source, &d.Signal, &d.Target,
				&d.Confidence, &d.NoiseLevel, &d.EvidenceID, &obs); err != nil {
				_ = rows.Close()
				return err
			}
			d.TaskID = strings.TrimSpace(d.TaskID)
			if d.TaskID == "" {
				continue
			}
			d.ObservedAt = fromMS(obs)
			byTask[d.TaskID] = append(byTask[d.TaskID], d)
		}
		_ = rows.Close()
		for taskID, list := range byTask {
			dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "detections.jsonl"), list); err != nil {
				return err
			}
		}
	}

	// 10. relay_audit -> logs/relay_audit.jsonl + <engDir>/relay_audit.jsonl
	if ok, err := tableExistsTx(ctx, tx, "relay_audit"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, src_runtime_id, via_runtime_id, target, roe_hash,
			outcome, reason, bytes_tx, bytes_rx, duration_ms, created_at
			FROM relay_audit ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		var all []RelayAuditRecord
		byTask := map[string][]RelayAuditRecord{}
		for rows.Next() {
			var r RelayAuditRecord
			var created int64
			if err := rows.Scan(&r.ID, &r.TaskID, &r.SrcRuntimeID, &r.ViaRuntimeID, &r.Target, &r.RoEHash,
				&r.Outcome, &r.Reason, &r.BytesTX, &r.BytesRX, &r.DurationMS, &created); err != nil {
				_ = rows.Close()
				return err
			}
			r.TaskID = strings.TrimSpace(r.TaskID)
			r.CreatedAt = fromMS(created)
			all = append(all, r)
			if r.TaskID != "" {
				byTask[r.TaskID] = append(byTask[r.TaskID], r)
			}
		}
		_ = rows.Close()
		if len(all) > 0 {
			if err := rewriteJSONLinesUnlocked(filepath.Join(fsStore.WorkspaceLogsDir(), "relay_audit.jsonl"), all); err != nil {
				return err
			}
		}
		for taskID, list := range byTask {
			dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "relay_audit.jsonl"), list); err != nil {
				return err
			}
		}
	}

	// 11. listeners -> <engDir>/listeners.json (or sessions/listeners.json when unbound)
	if ok, err := tableExistsTx(ctx, tx, "listeners"); err != nil {
		return err
	} else if ok {
		hasRuntimeCols, _ := columnExistsTx(ctx, tx, "listeners", "runtime_id")
		query := `SELECT id, task_id, run_id, session_id, protocol, bind_addr, port, pid, status, events_json, '', '', created_at, closed_at FROM listeners ORDER BY created_at ASC`
		if hasRuntimeCols {
			query = `SELECT id, task_id, run_id, session_id, protocol, bind_addr, port, pid, status, events_json, runtime_id, via_runtime_id, created_at, closed_at FROM listeners ORDER BY created_at ASC`
		}
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		byTask := map[string][]StoredListener{}
		var unbound []StoredListener
		for rows.Next() {
			var l StoredListener
			var created, closed int64
			if err := rows.Scan(&l.ID, &l.TaskID, &l.RunID, &l.SessionID, &l.Protocol,
				&l.BindAddr, &l.Port, &l.PID, &l.Status, &l.EventsJSON, &l.RuntimeID, &l.ViaRuntimeID, &created, &closed); err != nil {
				_ = rows.Close()
				return err
			}
			l.TaskID = strings.TrimSpace(l.TaskID)
			l.CreatedAt, l.ClosedAt = fromMS(created), fromMS(closed)
			if l.TaskID != "" {
				byTask[l.TaskID] = append(byTask[l.TaskID], l)
			} else {
				unbound = append(unbound, l)
			}
		}
		_ = rows.Close()
		for taskID, list := range byTask {
			dir, err := fsStore.EnsureEngagementDir(ctx, taskID)
			if err != nil {
				return err
			}
			if err := fsStore.writeAtomicJSON(filepath.Join(dir, "listeners.json"), list); err != nil {
				return err
			}
		}
		if len(unbound) > 0 {
			if err := fsStore.writeAtomicJSON(filepath.Join(fsStore.GlobalSessionsDir(), "listeners.json"), unbound); err != nil {
				return err
			}
		}
	}

	// 12. run_events & run_checkpoints -> <engDir>/sessions/run_<runID>.{events,checkpoints}.jsonl (or runs/ when unbound)
	runTaskMap := map[string]string{}
	if hasRuns, err := tableExistsTx(ctx, tx, "runs"); err != nil {
		return err
	} else if hasRuns {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id FROM runs`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, tid string
			if err := rows.Scan(&id, &tid); err != nil {
				_ = rows.Close()
				return err
			}
			runTaskMap[strings.TrimSpace(id)] = strings.TrimSpace(tid)
		}
		_ = rows.Close()
	}

	runDirFor := func(runID string) (string, error) {
		tid := strings.TrimSpace(runTaskMap[runID])
		if tid != "" {
			engDir, err := fsStore.EnsureEngagementDir(ctx, tid, "sessions")
			if err != nil {
				return "", err
			}
			return filepath.Join(engDir, "sessions"), nil
		}
		dir := fsStore.GlobalRunsDir()
		if err := ensurePrivateDir(dir); err != nil {
			return "", err
		}
		return dir, nil
	}

	if ok, err := tableExistsTx(ctx, tx, "run_events"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT run_id, seq, type, time, trust, tool, technique, idempotency_key, input_hash,
			stop_reason, result_refs, world_rev, surface_op, decision_context, prev_event_hash, data
			FROM run_events ORDER BY run_id ASC, seq ASC`)
		if err != nil {
			return err
		}
		byRun := map[string][]RunEvent{}
		for rows.Next() {
			var ev RunEvent
			var tMS int64
			var refsRaw string
			if err := rows.Scan(&ev.RunID, &ev.Seq, &ev.Type, &tMS, &ev.Trust, &ev.Tool, &ev.Technique,
				&ev.IdempotencyKey, &ev.InputHash, &ev.StopReason, &refsRaw, &ev.WorldRev, &ev.SurfaceOp,
				&ev.DecisionContext, &ev.PrevEventHash, &ev.Data); err != nil {
				_ = rows.Close()
				return err
			}
			ev.RunID = strings.TrimSpace(ev.RunID)
			if ev.RunID == "" {
				continue
			}
			if _, serr := sanitizeStorageID(ev.RunID); serr != nil {
				continue
			}
			_ = json.Unmarshal([]byte(refsRaw), &ev.ResultRefs)
			ev.Time = fromMS(tMS)
			byRun[ev.RunID] = append(byRun[ev.RunID], ev)
		}
		_ = rows.Close()
		for runID, list := range byRun {
			safeRunID, serr := sanitizeStorageID(runID)
			if serr != nil {
				continue
			}
			dir, err := runDirFor(runID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "run_"+safeRunID+".events.jsonl"), list); err != nil {
				return err
			}
		}
	}

	if ok, err := tableExistsTx(ctx, tx, "run_checkpoints"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, run_id, seq, surface_start_seq, summary_json, world_rev,
			pending_actions_json, budget_usage_json, prompt_prefix_hash, size_bytes, created_at
			FROM run_checkpoints ORDER BY run_id ASC, seq ASC, created_at ASC`)
		if err != nil {
			return err
		}
		byRun := map[string][]RunCheckpoint{}
		for rows.Next() {
			var cp RunCheckpoint
			var pendingRaw string
			var created int64
			if err := rows.Scan(&cp.ID, &cp.RunID, &cp.Seq, &cp.SurfaceStartSeq, &cp.SummaryJSON,
				&cp.WorldRev, &pendingRaw, &cp.BudgetUsageJSON, &cp.PromptPrefixHash, &cp.SizeBytes, &created); err != nil {
				_ = rows.Close()
				return err
			}
			cp.RunID = strings.TrimSpace(cp.RunID)
			if cp.RunID == "" {
				continue
			}
			if _, serr := sanitizeStorageID(cp.RunID); serr != nil {
				continue
			}
			if pendingRaw != "" && pendingRaw != "[]" {
				_ = json.Unmarshal([]byte(pendingRaw), &cp.PendingActions)
			}
			cp.CreatedAt = fromMS(created)
			byRun[cp.RunID] = append(byRun[cp.RunID], cp)
		}
		_ = rows.Close()
		for runID, list := range byRun {
			safeRunID, serr := sanitizeStorageID(runID)
			if serr != nil {
				continue
			}
			dir, err := runDirFor(runID)
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, "run_"+safeRunID+".checkpoints.jsonl"), list); err != nil {
				return err
			}
		}
	}

	// 13. session_chunks -> <engDir>/sessions/<sessionID>.chunks.jsonl + <sessionID>.cast (or sessions/ when unbound)
	sessionMetaMap := map[string]StoredSession{}
	if hasSessions, err := tableExistsTx(ctx, tx, "sessions"); err != nil {
		return err
	} else if hasSessions {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, name, command, rows, cols, created_at FROM sessions`)
		if err != nil {
			return err
		}
		for rows.Next() {
			var meta StoredSession
			var created int64
			if err := rows.Scan(&meta.ID, &meta.TaskID, &meta.Name, &meta.Command, &meta.Rows, &meta.Cols, &created); err != nil {
				_ = rows.Close()
				return err
			}
			meta.ID = strings.TrimSpace(meta.ID)
			meta.TaskID = strings.TrimSpace(meta.TaskID)
			meta.CreatedAt = fromMS(created)
			sessionMetaMap[meta.ID] = meta
		}
		_ = rows.Close()
	}

	if ok, err := tableExistsTx(ctx, tx, "session_chunks"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT session_id, seq, start_offset, end_offset,
			raw_blob_ref, sha256, stripped_text, events_json, created_at
			FROM session_chunks ORDER BY session_id ASC, seq ASC`)
		if err != nil {
			return err
		}
		bySession := map[string][]StoredSessionChunk{}
		for rows.Next() {
			var c StoredSessionChunk
			var created int64
			if err := rows.Scan(&c.SessionID, &c.Seq, &c.StartOffset, &c.EndOffset,
				&c.RawBlobRef, &c.SHA256, &c.StrippedText, &c.EventsJSON, &created); err != nil {
				_ = rows.Close()
				return err
			}
			c.SessionID = strings.TrimSpace(c.SessionID)
			if c.SessionID == "" {
				continue
			}
			if _, serr := sanitizeStorageID(c.SessionID); serr != nil {
				continue
			}
			c.CreatedAt = fromMS(created)
			bySession[c.SessionID] = append(bySession[c.SessionID], c)
		}
		_ = rows.Close()
		for sessionID, list := range bySession {
			safeSesID, serr := sanitizeStorageID(sessionID)
			if serr != nil {
				continue
			}
			meta := sessionMetaMap[sessionID]
			tid := strings.TrimSpace(meta.TaskID)
			var dir string
			if tid != "" {
				engDir, derr := fsStore.EnsureEngagementDir(ctx, tid, "sessions")
				if derr != nil {
					return derr
				}
				dir = filepath.Join(engDir, "sessions")
			} else {
				dir = fsStore.GlobalSessionsDir()
				if err := ensurePrivateDir(dir); err != nil {
					return err
				}
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(dir, safeSesID+".chunks.jsonl"), list); err != nil {
				return err
			}
			castPath := filepath.Join(dir, safeSesID+".cast")
			tmpCast := castPath + ".v22tmp"
			_ = os.Remove(tmpCast)
			for _, ch := range list {
				castChunk := ch
				if castChunk.RawText == "" && strings.TrimSpace(castChunk.RawBlobRef) != "" {
					if rawBytes, berr := fsStore.GetBlob(ctx, castChunk.RawBlobRef); berr == nil && len(rawBytes) > 0 {
						castChunk.RawText = string(rawBytes)
					}
				}
				if err := appendAsciinemaCastUnlocked(tmpCast, meta, castChunk); err != nil {
					_ = os.Remove(tmpCast)
					return err
				}
			}
			if _, stErr := os.Stat(tmpCast); stErr == nil {
				_ = os.Chmod(tmpCast, 0o600)
				if err := os.Rename(tmpCast, castPath); err != nil {
					_ = os.Remove(tmpCast)
					return err
				}
			}
		}
	}

	// 14. worker_traces -> <engDir>/sessions/worker_traces.jsonl
	if ok, err := tableExistsTx(ctx, tx, "worker_traces"); err != nil {
		return err
	} else if ok {
		rows, err := tx.QueryContext(ctx, `SELECT id, task_id, worker_kind, worker_ref, worker_label,
			hypothesis_id, agent_run_id, tool_name, tool_use_id, decision, input_summary,
			output_summary, error_summary, is_error, duration_ms, created_at
			FROM worker_traces ORDER BY created_at ASC, rowid ASC`)
		if err != nil {
			return err
		}
		byTask := map[string][]WorkerTrace{}
		for rows.Next() {
			var wt WorkerTrace
			var isErr int
			var created int64
			if err := rows.Scan(&wt.ID, &wt.TaskID, &wt.WorkerKind, &wt.WorkerRef, &wt.WorkerLabel,
				&wt.HypothesisID, &wt.AgentRunID, &wt.ToolName, &wt.ToolUseID, &wt.Decision,
				&wt.InputSummary, &wt.OutputSummary, &wt.ErrorSummary, &isErr, &wt.DurationMs, &created); err != nil {
				_ = rows.Close()
				return err
			}
			wt.TaskID = strings.TrimSpace(wt.TaskID)
			if wt.TaskID == "" {
				continue
			}
			wt.IsError = isErr != 0
			wt.CreatedAt = fromMS(created)
			byTask[wt.TaskID] = append(byTask[wt.TaskID], wt)
		}
		_ = rows.Close()
		for taskID, list := range byTask {
			if len(list) > MaxWorkerTracesPerTask {
				list = list[len(list)-MaxWorkerTracesPerTask:]
			}
			engDir, err := fsStore.EnsureEngagementDir(ctx, taskID, "sessions")
			if err != nil {
				return err
			}
			if err := rewriteJSONLinesUnlocked(filepath.Join(engDir, "sessions", "worker_traces.jsonl"), list); err != nil {
				return err
			}
		}
	}

	return nil
}
