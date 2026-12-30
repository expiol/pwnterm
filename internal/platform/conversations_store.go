package platform

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ErrConversationBoundToAnotherTask is returned by BindConversationToTask when
// the conversation already belongs to a different engagement. Conversation
// task binding is immutable once set, so callers must create a new
// conversation (or keep the existing binding) instead of stealing it.
var ErrConversationBoundToAnotherTask = errors.New("conversation is already bound to another task")

const (
	// ConversationIDPrefix is the durable chat-session identifier prefix.
	ConversationIDPrefix = "ses_"
	// LegacyConversationIDPrefix marks conversations synthesized by the
	// runs.session_id backfill for pre-conversation runs.
	LegacyConversationIDPrefix = "ses_legacy_"
	// MaxConversationTitleRunes caps titles derived from the first user message.
	MaxConversationTitleRunes = 80
)

// Conversation is a durable chat session (`conversations` table). A
// conversation belongs to at most one engagement (Task) at a time and groups
// the runs executed in that chat session.
type Conversation struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	TaskID     string     `json:"taskId,omitempty"`
	RuntimeID  string     `json:"runtimeId,omitempty"`
	CreatedAt  time.Time  `json:"createdAt"`
	UpdatedAt  time.Time  `json:"updatedAt"`
	ArchivedAt *time.Time `json:"archivedAt,omitempty"`
}

const conversationSelectColumns = `id, title, task_id, runtime_id, created_at, updated_at, archived_at`

const conversationsTableDDL = `CREATE TABLE IF NOT EXISTS conversations (
	id TEXT PRIMARY KEY,
	title TEXT NOT NULL DEFAULT '',
	task_id TEXT NOT NULL DEFAULT '',
	runtime_id TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	archived_at INTEGER NOT NULL DEFAULT 0
)`

var conversationIndexDDLs = []string{
	`CREATE INDEX IF NOT EXISTS idx_conversations_task_updated ON conversations(task_id, updated_at DESC)`,
	`CREATE INDEX IF NOT EXISTS idx_conversations_updated ON conversations(updated_at DESC)`,
}

var runConversationColumnDDLs = []string{
	`ALTER TABLE runs ADD COLUMN session_id TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE runs ADD COLUMN runtime_id TEXT NOT NULL DEFAULT ''`,
}

// ensureConversationsSchemaTx creates the conversations table/indexes and adds
// the runs.session_id / runs.runtime_id columns when missing. It is safe to
// call repeatedly (duplicate columns are skipped explicitly).
func ensureConversationsSchemaTx(ctx context.Context, tx *sql.Tx) error {
	if _, err := tx.ExecContext(ctx, conversationsTableDDL); err != nil {
		return err
	}
	for _, stmt := range conversationIndexDDLs {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	hasRuns, err := tableExistsTx(ctx, tx, "runs")
	if err != nil || !hasRuns {
		return err
	}
	for _, col := range []string{"session_id", "runtime_id"} {
		exists, err := columnExistsTx(ctx, tx, "runs", col)
		if err != nil {
			return err
		}
		if exists {
			continue
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE runs ADD COLUMN `+col+` TEXT NOT NULL DEFAULT ''`); err != nil {
			return err
		}
	}
	return nil
}

func scanConversation(sc scanner) (Conversation, error) {
	var c Conversation
	var created, updated, archived int64
	if err := sc.Scan(&c.ID, &c.Title, &c.TaskID, &c.RuntimeID, &created, &updated, &archived); err != nil {
		return Conversation{}, err
	}
	c.CreatedAt = fromMS(created)
	c.UpdatedAt = fromMS(updated)
	c.ArchivedAt = fromMSPtr(archived)
	return c, nil
}

// resolveTaskRefTx resolves a task ID or issue key to the canonical task ID.
// An empty result means the task was not found; callers decide whether that is
// an error or a permissive no-op.
func resolveTaskRefTx(ctx context.Context, tx *sql.Tx, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", nil
	}
	var id string
	err := tx.QueryRowContext(ctx,
		`SELECT id FROM tasks WHERE id = ? OR UPPER(issue_key) = UPPER(?) LIMIT 1`, ref, ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(id), nil
}

func resolveTaskRefRead(ctx context.Context, db *sql.DB, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" || db == nil {
		return "", nil
	}
	var id string
	err := db.QueryRowContext(ctx,
		`SELECT id FROM tasks WHERE id = ? OR UPPER(issue_key) = UPPER(?) LIMIT 1`, ref, ref).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(id), nil
}

// CreateConversation creates a durable conversation. An empty ID is generated
// with the `ses_` prefix. When TaskID is non-empty and the task has no active
// session pointer yet, the new conversation becomes tasks.session_id.
func (s *Store) CreateConversation(ctx context.Context, in Conversation) (Conversation, error) {
	in.ID = strings.TrimSpace(in.ID)
	in.Title = strings.TrimSpace(in.Title)
	in.TaskID = strings.TrimSpace(in.TaskID)
	in.RuntimeID = strings.TrimSpace(in.RuntimeID)
	if in.ID == "" {
		in.ID = NewID("ses")
	}
	now := time.Now().UTC()
	in.CreatedAt, in.UpdatedAt = now, now

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		taskID := in.TaskID
		if taskID != "" {
			resolved, err := resolveTaskRefTx(ctx, tx, taskID)
			if err != nil {
				return err
			}
			if resolved != "" {
				taskID = resolved
			}
		}
		in.TaskID = taskID
		if _, err := tx.ExecContext(ctx, `INSERT INTO conversations
			(id, title, task_id, runtime_id, created_at, updated_at, archived_at)
			VALUES(?,?,?,?,?,?,?)`,
			in.ID, in.Title, taskID, in.RuntimeID, ms(in.CreatedAt), ms(in.UpdatedAt), msPtr(in.ArchivedAt)); err != nil {
			return err
		}
		if taskID != "" {
			if _, err := tx.ExecContext(ctx,
				`UPDATE tasks SET session_id = ?, updated_at = ? WHERE id = ? AND session_id = ''`,
				in.ID, ms(now), taskID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return Conversation{}, err
	}
	return in, nil
}

// GetConversation returns a conversation by ID.
func (s *Store) GetConversation(ctx context.Context, id string) (Conversation, error) {
	row := s.ReadDB().QueryRowContext(ctx,
		`SELECT `+conversationSelectColumns+` FROM conversations WHERE id = ?`, strings.TrimSpace(id))
	c, err := scanConversation(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Conversation{}, ErrNotFound
	}
	return c, err
}

// ListConversations lists conversations, optionally narrowed to one engagement,
// newest activity first.
func (s *Store) ListConversations(ctx context.Context, taskID string, limit int) ([]Conversation, error) {
	limit = clampLimit(limit, 100)
	taskID = strings.TrimSpace(taskID)
	query := `SELECT ` + conversationSelectColumns + ` FROM conversations`
	var args []any
	if taskID != "" {
		resolved, err := resolveTaskRefRead(ctx, s.ReadDB(), taskID)
		if err != nil {
			return nil, err
		}
		canonical := resolved
		if canonical == "" {
			canonical = taskID
		}
		if canonical == taskID {
			query += ` WHERE task_id = ?`
			args = append(args, canonical)
		} else {
			query += ` WHERE task_id IN (?, ?)`
			args = append(args, canonical, taskID)
		}
	}
	query += ` ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conversation
	for rows.Next() {
		c, err := scanConversation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpdateConversationTitle trims and stores a new conversation title.
func (s *Store) UpdateConversationTitle(ctx context.Context, id, title string) (Conversation, error) {
	id = strings.TrimSpace(id)
	title = strings.TrimSpace(title)
	now := time.Now().UTC()
	var out Conversation
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE conversations SET title = ?, updated_at = ? WHERE id = ?`,
			title, ms(now), id); err != nil {
			return err
		}
		c, err := scanConversation(tx.QueryRowContext(ctx,
			`SELECT `+conversationSelectColumns+` FROM conversations WHERE id = ?`, id))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		out = c
		return nil
	})
	if err != nil {
		return Conversation{}, err
	}
	return out, nil
}

// BindConversationToTask binds an unbound conversation to an engagement and
// makes it the task's active conversation pointer. A conversation already
// bound to a different engagement is never stolen; ErrConversationBoundToAnotherTask
// is returned instead. Binding to the same engagement again is idempotent and
// can update the runtime.
func (s *Store) BindConversationToTask(ctx context.Context, conversationID, taskID, runtimeID string) (Conversation, error) {
	conversationID = strings.TrimSpace(conversationID)
	taskID = strings.TrimSpace(taskID)
	runtimeID = strings.TrimSpace(runtimeID)
	if conversationID == "" {
		return Conversation{}, fmt.Errorf("conversation id is required")
	}
	if taskID == "" {
		return Conversation{}, fmt.Errorf("task id is required")
	}
	now := time.Now().UTC()
	var out Conversation
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		conv, err := scanConversation(tx.QueryRowContext(ctx,
			`SELECT `+conversationSelectColumns+` FROM conversations WHERE id = ?`, conversationID))
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		targetID, err := resolveTaskRefTx(ctx, tx, taskID)
		if err != nil {
			return err
		}
		if targetID == "" {
			return ErrNotFound
		}
		if conv.TaskID != "" && conv.TaskID != targetID {
			existingID, rerr := resolveTaskRefTx(ctx, tx, conv.TaskID)
			if rerr != nil {
				return rerr
			}
			if existingID == "" || existingID != targetID {
				return ErrConversationBoundToAnotherTask
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE conversations SET
			task_id = ?,
			runtime_id = CASE WHEN ? != '' THEN ? ELSE runtime_id END,
			updated_at = ?
			WHERE id = ?`,
			targetID, runtimeID, runtimeID, ms(now), conversationID); err != nil {
			return err
		}
		// Keep the one-active-task-per-session pointer consistent: only one task
		// may point at this conversation through tasks.session_id.
		if _, err := tx.ExecContext(ctx,
			`UPDATE tasks SET session_id = '', updated_at = ? WHERE session_id = ? AND id <> ?`,
			ms(now), conversationID, targetID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE tasks SET session_id = ?, updated_at = ? WHERE id = ?`,
			conversationID, ms(now), targetID); err != nil {
			return err
		}
		c, err := scanConversation(tx.QueryRowContext(ctx,
			`SELECT `+conversationSelectColumns+` FROM conversations WHERE id = ?`, conversationID))
		if err != nil {
			return err
		}
		out = c
		return nil
	})
	if err != nil {
		return Conversation{}, err
	}
	return out, nil
}

// LatestConversationForTask returns the most recently active conversation for
// an engagement. It prefers conversations.task_id and falls back to a legacy
// tasks.session_id pointer when no conversation row is bound yet.
func (s *Store) LatestConversationForTask(ctx context.Context, taskID string) (Conversation, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return Conversation{}, ErrNotFound
	}
	resolved, err := resolveTaskRefRead(ctx, s.ReadDB(), taskID)
	if err != nil {
		return Conversation{}, err
	}
	canonical := resolved
	if canonical == "" {
		canonical = taskID
	}
	query := `SELECT ` + conversationSelectColumns + ` FROM conversations`
	var args []any
	if canonical == taskID {
		query += ` WHERE task_id = ?`
		args = append(args, canonical)
	} else {
		query += ` WHERE task_id IN (?, ?)`
		args = append(args, canonical, taskID)
	}
	query += ` ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT 1`
	row := s.ReadDB().QueryRowContext(ctx, query, args...)
	c, err := scanConversation(row)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Conversation{}, err
	}

	// Compatibility fallback: tasks.session_id may point at a conversation
	// created before task_id backfilling existed.
	var sessionID string
	if qerr := s.ReadDB().QueryRowContext(ctx,
		`SELECT session_id FROM tasks WHERE id = ?`, canonical).Scan(&sessionID); qerr == nil {
		sessionID = strings.TrimSpace(sessionID)
		if sessionID != "" {
			row = s.ReadDB().QueryRowContext(ctx,
				`SELECT `+conversationSelectColumns+` FROM conversations WHERE id = ?`, sessionID)
			c, cerr := scanConversation(row)
			if cerr == nil {
				return c, nil
			}
			if !errors.Is(cerr, sql.ErrNoRows) {
				return Conversation{}, cerr
			}
		}
	} else if !errors.Is(qerr, sql.ErrNoRows) {
		return Conversation{}, qerr
	}
	return Conversation{}, ErrNotFound
}

// ListRunsForConversation lists runs belonging to a conversation, newest first.
func (s *Store) ListRunsForConversation(ctx context.Context, conversationID string, limit int) ([]Run, error) {
	conversationID = strings.TrimSpace(conversationID)
	if conversationID == "" {
		return nil, nil
	}
	limit = clampLimit(limit, 100)
	rows, err := s.ReadDB().QueryContext(ctx,
		`SELECT `+runSelectColumns+` FROM runs WHERE session_id = ?
		 ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT ?`,
		conversationID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// BackfillLegacyConversations creates one legacy conversation per run that has
// no session_id and links the run to it. It is idempotent: runs that already
// have a session_id are skipped and an existing legacy conversation is reused
// without overwriting its title. Evidence rows are never touched.
func (s *Store) BackfillLegacyConversations(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("platform store is not initialized")
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		return backfillLegacyConversationsTx(ctx, tx, func(runID, taskID, modelID, kind string) string {
			return legacyConversationTitle(ctx, s, runID, taskID, modelID, kind)
		})
	})
}

// backfillLegacyConversationsTx is shared by the v23 migration hook and
// BackfillLegacyConversations. The caller must have ensured the conversations
// table and runs.session_id column exist.
func backfillLegacyConversationsTx(ctx context.Context, tx *sql.Tx, titleFor func(runID, taskID, modelID, kind string) string) error {
	hasRuns, err := tableExistsTx(ctx, tx, "runs")
	if err != nil || !hasRuns {
		return err
	}
	hasSession, err := columnExistsTx(ctx, tx, "runs", "session_id")
	if err != nil || !hasSession {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, COALESCE(task_id, ''), COALESCE(model_id, ''), COALESCE(kind, ''),
			created_at, updated_at
		FROM runs WHERE session_id = '' ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return err
	}
	type legacyRun struct {
		id, taskID, modelID, kind string
		created, updated          int64
	}
	var pending []legacyRun
	for rows.Next() {
		var p legacyRun
		if err := rows.Scan(&p.id, &p.taskID, &p.modelID, &p.kind, &p.created, &p.updated); err != nil {
			_ = rows.Close()
			return err
		}
		pending = append(pending, p)
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range pending {
		runID := strings.TrimSpace(p.id)
		if runID == "" {
			continue
		}
		conversationID := LegacyConversationIDPrefix + runID
		title := ""
		if titleFor != nil {
			title = strings.TrimSpace(titleFor(runID, strings.TrimSpace(p.taskID), p.modelID, p.kind))
		}
		if title == "" {
			title = legacyConversationFallbackTitle(p.modelID, p.kind)
		}
		created, updated := p.created, p.updated
		if created <= 0 {
			created = updated
		}
		if created <= 0 {
			created = ms(time.Now().UTC())
		}
		if updated <= 0 {
			updated = created
		}
		// INSERT ... ON CONFLICT preserves an existing title so re-running the
		// backfill is a no-op; it only fills a missing task binding.
		if _, err := tx.ExecContext(ctx, `INSERT INTO conversations
			(id, title, task_id, runtime_id, created_at, updated_at, archived_at)
			VALUES(?,?,?,'',?,?,0)
			ON CONFLICT(id) DO UPDATE SET
				task_id = CASE WHEN conversations.task_id = '' THEN excluded.task_id ELSE conversations.task_id END`,
			conversationID, title, strings.TrimSpace(p.taskID), created, updated); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`UPDATE runs SET session_id = ?, runtime_id = '' WHERE id = ? AND session_id = ''`,
			conversationID, runID); err != nil {
			return err
		}
	}
	return nil
}

func legacyConversationFallbackTitle(modelID, kind string) string {
	if m := strings.TrimSpace(modelID); m != "" {
		return truncateConversationTitle(m)
	}
	if k := strings.TrimSpace(kind); k != "" {
		return truncateConversationTitle(k)
	}
	return "Untitled"
}

// legacyConversationTitle derives a legacy conversation title from the first
// user_message event of the run, falling back to the run model or kind.
func legacyConversationTitle(ctx context.Context, s *Store, runID, taskID, modelID, kind string) string {
	if s != nil {
		if path, err := s.resolveExistingRunFilePath(ctx, runID, ".events.jsonl"); err == nil && path != "" {
			if events, rerr := readJSONLines[RunEvent](s, path); rerr == nil {
				sort.SliceStable(events, func(i, j int) bool { return events[i].Seq < events[j].Seq })
				for _, ev := range events {
					if ev.Type != RunEventUserMessage {
						continue
					}
					if title := conversationTitleFromUserMessage(ev.Data); title != "" {
						return title
					}
				}
			}
		}
	}
	return legacyConversationFallbackTitle(modelID, kind)
}

// conversationTitleFromUserMessage extracts the text of a RunEvent.user_message
// payload ({"message":{"content":...}}, {"content":...} or {"text":...}) and
// normalizes it into a bounded single-line title.
func conversationTitleFromUserMessage(data string) string {
	var payload struct {
		Message struct {
			Content json.RawMessage `json:"content"`
		} `json:"message"`
		Content json.RawMessage `json:"content"`
		Text    string          `json:"text"`
	}
	if err := json.Unmarshal([]byte(data), &payload); err != nil {
		return ""
	}
	text := contentText(payload.Message.Content)
	if text == "" {
		text = contentText(payload.Content)
	}
	if text == "" {
		text = payload.Text
	}
	return truncateConversationTitle(normalizeConversationTitle(text))
}

func contentText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var blocks []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &blocks) != nil {
		return ""
	}
	parts := make([]string, 0, len(blocks))
	for _, b := range blocks {
		if strings.TrimSpace(b.Text) != "" {
			parts = append(parts, b.Text)
		}
	}
	return strings.Join(parts, " ")
}

func normalizeConversationTitle(raw string) string {
	return strings.Join(strings.Fields(raw), " ")
}

func truncateConversationTitle(title string) string {
	title = strings.TrimSpace(title)
	runes := []rune(title)
	if len(runes) <= MaxConversationTitleRunes {
		return title
	}
	return string(runes[:MaxConversationTitleRunes-1]) + "…"
}
