package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	"github.com/ncruces/go-sqlite3/ext/fts5"
)

func init() {
	sqlite3.AutoExtension(fts5.Register)
}

// ErrNotFound is returned when a record does not exist.
var ErrNotFound = errors.New("record not found")

const (
	maxReaderPoolConns = 4
	// TrafficInlineMaxBytes is the 256 KiB inline threshold above which text
	// traffic request/response bodies spill to content-addressed blobs.
	TrafficInlineMaxBytes = 256 * 1024
	trafficBinarySample   = 4096
)

// Store is the SQLite-backed platform repository.
// In PwnTerm 2.0, writes serialize through a single writer connection (`db`)
// with `_txlock=immediate`, while concurrent reads run on a separate `readerDB`
// pool (`mode=rw&_pragma=query_only(1)`) under WAL mode.
type Store struct {
	db       *sql.DB
	readerDB *sql.DB
	path     string

	fsInitOnce sync.Once
	fs         *fsState

	activityMu      sync.Mutex
	activitySeqInit bool
	activitySeq     atomic.Int64

	oastMu sync.Mutex
	oast   *OASTReceiverManager
}

// Open creates (or opens) the platform database at path and applies migrations.
var (
	taskIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	issueKeyPattern = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)
)

func sqliteFileDSN(absPath, rawQuery string) string {
	u := url.URL{
		Scheme:   "file",
		Path:     filepath.ToSlash(absPath),
		RawQuery: rawQuery,
	}
	return u.String()
}

// ArchiveLegacyPre20DB inspects an existing database file at path and, if it
// predates PwnTerm 2.0 (missing migration version 10), safely archives the
// SQLite file and its sidecars to `<dir>/platform.v1.bak-<ts>.db` so 2.0 starts
// cleanly without destroying user files (REL-03).
func ArchiveLegacyPre20DB(path string) (string, error) {
	path = strings.TrimSpace(path)
	info, err := os.Stat(path)
	if err != nil || info.Size() == 0 {
		return "", nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	probe, err := driver.Open(sqliteFileDSN(absPath, "mode=rw&_pragma=busy_timeout(5000)&_pragma=query_only(1)"))
	if err != nil {
		return "", nil
	}
	var hasV10 int
	_ = probe.QueryRow(`SELECT COUNT(*) FROM platform_migrations WHERE version >= 10`).Scan(&hasV10)
	var migCount int
	_ = probe.QueryRow(`SELECT COUNT(*) FROM platform_migrations`).Scan(&migCount)
	_ = probe.Close()
	if hasV10 > 0 || migCount == 0 {
		return "", nil
	}
	ts := time.Now().UTC().Format("20060102-150405")
	ext := filepath.Ext(path)
	base := strings.TrimSuffix(path, ext)
	backupPath := fmt.Sprintf("%s.v1.bak-%s%s", base, ts, ext)
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		src := path + suffix
		if _, serr := os.Stat(src); serr == nil {
			if rerr := os.Rename(src, backupPath+suffix); rerr != nil {
				return "", fmt.Errorf("archive legacy pre-2.0 db %s: %w", src, rerr)
			}
			_ = os.Chmod(backupPath+suffix, 0o600)
		}
	}
	return backupPath, nil
}

func Open(path string) (*Store, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, fmt.Errorf("platform database path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Chmod(filepath.Dir(absPath), 0o700)
	if _, err := os.Stat(absPath); err == nil {
		_ = os.Chmod(absPath, 0o600)
	}

	writerDSN := sqliteFileDSN(absPath, "_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)")
	writerDB, err := driver.Open(writerDSN)
	if err != nil {
		return nil, err
	}
	writerDB.SetMaxOpenConns(1)
	writerDB.SetMaxIdleConns(1)
	if err := initializeSchema(context.Background(), writerDB); err != nil {
		_ = writerDB.Close()
		return nil, err
	}
	securePlatformFiles(absPath)

	readerDSN := sqliteFileDSN(absPath, "mode=rw&_pragma=busy_timeout(10000)&_pragma=foreign_keys(1)&_pragma=query_only(1)")
	readerDB, err := driver.Open(readerDSN)
	if err != nil {
		_ = writerDB.Close()
		return nil, err
	}
	readerDB.SetMaxOpenConns(maxReaderPoolConns)
	readerDB.SetMaxIdleConns(2)
	readerDB.SetConnMaxIdleTime(5 * time.Minute)

	store := &Store{db: writerDB, readerDB: readerDB, path: absPath}
	// Re-run the idempotent legacy backfill on every open so runs created by
	// older code paths (or after a failed partial migration) still get a
	// durable conversation. Existing session bindings are left untouched.
	if err := store.BackfillLegacyConversations(context.Background()); err != nil {
		_ = readerDB.Close()
		_ = writerDB.Close()
		return nil, err
	}
	return store, nil
}

// securePlatformFiles tightens the SQLite database and its WAL/SHM sidecars to
// owner-only permissions. The database contains identities, evidence, token
// hashes and LLM configuration, so it must not be world/group readable.
func securePlatformFiles(path string) {
	for _, candidate := range []string{path, path + "-wal", path + "-shm", path + "-journal"} {
		if _, err := os.Stat(candidate); err == nil {
			_ = os.Chmod(candidate, 0o600)
		}
	}
}

// Close flushes WAL sidecars, stops active OAST listeners, and releases reader
// and writer pools cleanly.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.oastMu.Lock()
	mgr := s.oast
	s.oast = nil
	s.oastMu.Unlock()
	if mgr != nil {
		_ = mgr.Close()
	}
	var firstErr error
	if s.readerDB != nil {
		if err := s.readerDB.Close(); err != nil {
			firstErr = err
		}
	}
	if s.db != nil {
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		if err := s.db.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Path returns the database file path.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// DB exposes the writer handle for advanced callers (tests, maintenance).
func (s *Store) DB() *sql.DB { return s.db }

// ReadDB returns the concurrent read-only WAL connection pool (`query_only=1`).
func (s *Store) ReadDB() *sql.DB {
	if s == nil {
		return nil
	}
	if s.readerDB != nil {
		return s.readerDB
	}
	return s.db
}

// WithWriteTx runs fn inside a short, serialized immediate write transaction on
// the single writer connection. Callers MUST NOT perform network I/O, LLM calls,
// or large blob disk writes inside fn.
func (s *Store) WithWriteTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("platform store is not initialized")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// ---------------------------------------------------------------------------
// Tasks

const taskSelectColumns = `id, issue_number, issue_key, board_status, parent_id, assignee_runtime, position,
		name, goal, description, scope_json, scope_policy_json, budget_json, status, category,
		priority, session_id, llm_profile_id, default_proxy_profile, allowed_proxy_profiles_json,
		allowed_plugins_json, report_plugin_id, target_gate_enabled, comment_count, created_at, updated_at, started_at,
		completed_at, auto_run, auto_turns`

// normalizeAllowedPluginList trims, lowercases, deduplicates and sorts the
// operator-maintained plugin allowlist (mirrors plugin.NormalizeIDList without
// importing the plugin package from platform).
func normalizeAllowedPluginList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// normalizeProxyProfileList trims, deduplicates and sorts operator-supplied
// proxy profile ids. Ordering is stable so task updates are idempotent.
func normalizeProxyProfileList(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

// CreateTask inserts a task (assigned sequential PWN-N issue key) and its origin goal node.
func (s *Store) CreateTask(ctx context.Context, in CreateTaskInput) (Task, error) {
	goal := strings.TrimSpace(in.Goal)
	if goal == "" {
		return Task{}, fmt.Errorf("task goal is required")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = truncateRunes(goal, 60)
	}
	normScope, policy := mergeScopeAndPolicy(in.Scope, in.ScopePolicy)
	scope, err := marshalStrings(normScope)
	if err != nil {
		return Task{}, err
	}
	policyJSON, err := json.Marshal(policy)
	if err != nil {
		return Task{}, err
	}
	var budget TaskBudget
	if in.Budget != nil {
		budget = *in.Budget
	}
	budgetJSON, err := json.Marshal(budget)
	if err != nil {
		return Task{}, err
	}

	parentID := strings.TrimSpace(in.ParentID)
	if parentID != "" {
		if parent, perr := s.GetTask(ctx, parentID); perr == nil {
			parentID = parent.ID
		}
	}

	boardStatus := NormalizeBoardStatus(in.BoardStatus)
	if boardStatus == "" {
		boardStatus = BoardTodo
	}
	taskStatus := TaskStatusFromBoardStatus(boardStatus)

	taskID := strings.TrimSpace(in.ExplicitID)
	if taskID != "" && !taskIDPattern.MatchString(taskID) {
		return Task{}, fmt.Errorf("invalid explicit task id: must match [A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")
	}
	if taskID == "" {
		taskID = NewID("tsk")
	}

	now := time.Now()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Task{}, err
	}
	defer func() { _ = tx.Rollback() }()

	issueNum := in.ExplicitIssueNumber
	issueKey := strings.ToUpper(strings.TrimSpace(in.ExplicitIssueKey))
	if issueKey != "" && !issueKeyPattern.MatchString(issueKey) {
		return Task{}, fmt.Errorf("invalid explicit issue key: must match [A-Z][A-Z0-9_-]{0,31}")
	}
	if issueNum <= 0 || issueKey == "" {
		var seqVal, maxTaskNum int
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(val, 0) FROM workspace_counters WHERE name = 'issue_seq'`).Scan(&seqVal)
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(issue_number), 0) FROM tasks`).Scan(&maxTaskNum)
		if maxTaskNum > seqVal {
			seqVal = maxTaskNum
		}
		issueNum = seqVal + 1
		issueKey = fmt.Sprintf("PWN-%d", issueNum)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO workspace_counters(name, val) VALUES('issue_seq', ?)
		 ON CONFLICT(name) DO UPDATE SET val = CASE WHEN excluded.val > workspace_counters.val THEN excluded.val ELSE workspace_counters.val END`,
		issueNum); err != nil {
		return Task{}, err
	}

	var maxPos float64
	_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(position), 0) FROM tasks WHERE board_status = ?`, boardStatus).Scan(&maxPos)
	position := maxPos + 1024

	task := Task{
		AutoRun:              in.AutoRun,
		ID:                   taskID,
		IssueNumber:          issueNum,
		IssueKey:             issueKey,
		BoardStatus:          boardStatus,
		ParentID:             parentID,
		AssigneeRuntime:      strings.TrimSpace(in.AssigneeRuntime),
		Position:             position,
		Name:                 name,
		Goal:                 goal,
		Description:          strings.TrimSpace(in.Description),
		Scope:                normScope,
		ScopePolicy:          policy,
		Budget:               budget,
		Status:               taskStatus,
		Category:             strings.TrimSpace(in.Category),
		Priority:             in.Priority,
		SessionID:            "",
		LLMProfileID:         strings.TrimSpace(in.LLMProfileID),
		DefaultProxyProfile:  strings.TrimSpace(in.DefaultProxyProfile),
		AllowedProxyProfiles: normalizeProxyProfileList(in.AllowedProxyProfiles),
		AllowedPlugins:       normalizeAllowedPluginList(in.AllowedPlugins),
		ReportPluginID:       strings.TrimSpace(in.ReportPluginID),
		TargetGateEnabled:    true,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	if in.TargetGateEnabled != nil {
		task.TargetGateEnabled = *in.TargetGateEnabled
	}
	if taskStatus == TaskRunning {
		task.StartedAt = &now
	}
	if taskStatus == TaskDone || taskStatus == TaskStopped {
		task.CompletedAt = &now
	}

	allowedProxyJSON, err := json.Marshal(task.AllowedProxyProfiles)
	if err != nil {
		return Task{}, err
	}
	allowedPluginsJSON, err := json.Marshal(task.AllowedPlugins)
	if err != nil {
		return Task{}, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO tasks
		(id, issue_number, issue_key, board_status, parent_id, assignee_runtime, position,
		 name, goal, description, scope_json, scope_policy_json, budget_json, status, category, priority,
		 session_id, llm_profile_id, default_proxy_profile, allowed_proxy_profiles_json,
		 allowed_plugins_json, report_plugin_id, target_gate_enabled,
		 auto_run, started_at, completed_at, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		task.ID, task.IssueNumber, task.IssueKey, task.BoardStatus, task.ParentID, task.AssigneeRuntime, task.Position,
		task.Name, task.Goal, task.Description, scope, string(policyJSON), string(budgetJSON), task.Status, task.Category,
		task.Priority, task.SessionID, task.LLMProfileID, task.DefaultProxyProfile, string(allowedProxyJSON),
		string(allowedPluginsJSON), task.ReportPluginID, boolInt(task.TargetGateEnabled),
		boolInt(task.AutoRun), msPtr(task.StartedAt), msPtr(task.CompletedAt), ms(now), ms(now)); err != nil {
		return Task{}, err
	}
	payload, _ := json.Marshal(map[string]any{"scope": task.Scope, "issueKey": task.IssueKey})
	if _, err := tx.ExecContext(ctx, `INSERT INTO graph_nodes
		(id, task_id, kind, title, status, payload_json, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		NewID("nod"), task.ID, NodeGoal, task.Name, "open", string(payload), ms(now), ms(now)); err != nil {
		return Task{}, err
	}
	if err := tx.Commit(); err != nil {
		return Task{}, err
	}
	_, _ = s.cacheEngagementSlug(task.ID, task.IssueKey)
	if err := s.initEngagementManifest(ctx, task.ID, task.IssueKey); err != nil {
		return Task{}, err
	}
	return task, nil
}

// GetTask loads a task by canonical ID ("tsk_...") or IssueKey ("PWN-1", "pwn-1", "#1") with rollup stats.
func (s *Store) GetTask(ctx context.Context, idOrKey string) (Task, error) {
	ref := strings.TrimSpace(idOrKey)
	if ref == "" {
		return Task{}, ErrNotFound
	}
	query := `SELECT ` + taskSelectColumns + ` FROM tasks WHERE id = ?`
	arg := ref
	if normKey, ok := NormalizeIssueKey(ref); ok {
		query = `SELECT ` + taskSelectColumns + ` FROM tasks WHERE issue_key = ?`
		arg = normKey
	}
	row := s.db.QueryRowContext(ctx, query, arg)
	task, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) && !strings.HasPrefix(strings.ToUpper(ref), "PWN-") {
		// Also try matching case-insensitive issue_key fallback
		row2 := s.db.QueryRowContext(ctx, `SELECT `+taskSelectColumns+` FROM tasks WHERE UPPER(issue_key) = UPPER(?)`, ref)
		task, err = scanTask(row2)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	if err != nil {
		return Task{}, err
	}
	if err := s.fillTaskStats(ctx, &task); err != nil {
		return Task{}, err
	}
	return task, nil
}

// ListTasks returns tasks filtered by status/boardStatus/parent/assignee/query, newest first.
func (s *Store) ListTasks(ctx context.Context, filter TaskFilter) ([]Task, error) {
	limit := clampLimit(filter.Limit, 200)
	var clauses []string
	var args []any
	if status := strings.TrimSpace(filter.Status); status != "" && status != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, status)
	}
	if bStatus := NormalizeBoardStatus(filter.BoardStatus); bStatus != "" {
		clauses = append(clauses, "board_status = ?")
		args = append(args, bStatus)
	}
	if parent := strings.TrimSpace(filter.ParentID); parent != "" {
		if parent == "root" {
			clauses = append(clauses, "parent_id = ''")
		} else {
			if pTask, err := s.GetTask(ctx, parent); err == nil {
				parent = pTask.ID
			}
			clauses = append(clauses, "parent_id = ?")
			args = append(args, parent)
		}
	}
	if rt := strings.TrimSpace(filter.AssigneeRuntime); rt != "" {
		clauses = append(clauses, "assignee_runtime = ?")
		args = append(args, rt)
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		clauses = append(clauses, "(issue_key LIKE ? OR name LIKE ? OR goal LIKE ? OR description LIKE ?)")
		like := "%" + q + "%"
		args = append(args, like, like, like, like)
	}
	where := ""
	if len(clauses) > 0 {
		where = " WHERE " + strings.Join(clauses, " AND ")
	}
	args = append(args, limit, clampOffset(filter.Offset))
	rows, err := s.db.QueryContext(ctx, `SELECT `+taskSelectColumns+` FROM tasks`+where+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []Task
	for rows.Next() {
		task, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if err := s.fillTaskStatsBatch(ctx, tasks); err != nil {
		return nil, err
	}
	return tasks, nil
}

// UpdateTask patches mutable task fields.
func (s *Store) UpdateTask(ctx context.Context, id string, in UpdateTaskInput) (Task, error) {
	current, err := s.GetTask(ctx, id)
	if err != nil {
		return Task{}, err
	}
	sets := []string{"updated_at = ?"}
	args := []any{ms(time.Now())}
	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			name = current.Name
		}
		sets = append(sets, "name = ?")
		args = append(args, name)
	}
	if in.Goal != nil {
		goal := strings.TrimSpace(*in.Goal)
		if goal == "" {
			return Task{}, fmt.Errorf("task goal cannot be empty")
		}
		sets = append(sets, "goal = ?")
		args = append(args, goal)
	}
	if in.Description != nil {
		sets = append(sets, "description = ?")
		args = append(args, strings.TrimSpace(*in.Description))
	}
	if in.Scope != nil || in.ScopePolicy != nil {
		rawScope := current.Scope
		if in.Scope != nil {
			rawScope = *in.Scope
		}
		var polPtr *ScopePolicy
		if in.ScopePolicy != nil {
			polPtr = in.ScopePolicy
		} else if in.Scope == nil {
			cp := current.ScopePolicy
			polPtr = &cp
		}
		normScope, mergedPolicy := mergeScopeAndPolicy(rawScope, polPtr)
		if in.Scope != nil && in.ScopePolicy == nil {
			// Preserve existing non-scope policy knobs (MaxRPS, AllowedPorts, etc.)
			mergedPolicy.AllowedPorts = current.ScopePolicy.AllowedPorts
			mergedPolicy.AllowPrivateIPs = current.ScopePolicy.AllowPrivateIPs
			mergedPolicy.MaxRPS = current.ScopePolicy.MaxRPS
			mergedPolicy.WAFErrorRatio = current.ScopePolicy.WAFErrorRatio
			// Also preserve explicit excludes unless overridden
			if len(mergedPolicy.Exclude) == 0 && len(current.ScopePolicy.Exclude) > 0 {
				mergedPolicy.Exclude = current.ScopePolicy.Exclude
			}
		}
		scope, err := marshalStrings(normScope)
		if err != nil {
			return Task{}, err
		}
		polJSON, err := json.Marshal(mergedPolicy)
		if err != nil {
			return Task{}, err
		}
		sets = append(sets, "scope_json = ?", "scope_policy_json = ?")
		args = append(args, scope, string(polJSON))
	}
	if in.Budget != nil {
		bJSON, err := json.Marshal(*in.Budget)
		if err != nil {
			return Task{}, err
		}
		sets = append(sets, "budget_json = ?")
		args = append(args, string(bJSON))
	}
	if in.Category != nil {
		sets = append(sets, "category = ?")
		args = append(args, strings.TrimSpace(*in.Category))
	}
	if in.Priority != nil {
		sets = append(sets, "priority = ?")
		args = append(args, *in.Priority)
	}
	if in.LLMProfileID != nil {
		sets = append(sets, "llm_profile_id = ?")
		args = append(args, strings.TrimSpace(*in.LLMProfileID))
	}
	if in.DefaultProxyProfile != nil {
		sets = append(sets, "default_proxy_profile = ?")
		args = append(args, strings.TrimSpace(*in.DefaultProxyProfile))
	}
	if in.AllowedProxyProfiles != nil {
		rawList := normalizeProxyProfileList(*in.AllowedProxyProfiles)
		allowedJSON, aerr := json.Marshal(rawList)
		if aerr != nil {
			return Task{}, aerr
		}
		sets = append(sets, "allowed_proxy_profiles_json = ?")
		args = append(args, string(allowedJSON))
	}
	if in.AllowedPlugins != nil {
		rawList := normalizeAllowedPluginList(*in.AllowedPlugins)
		allowedJSON, aerr := json.Marshal(rawList)
		if aerr != nil {
			return Task{}, aerr
		}
		sets = append(sets, "allowed_plugins_json = ?")
		args = append(args, string(allowedJSON))
	}
	if in.ReportPluginID != nil {
		sets = append(sets, "report_plugin_id = ?")
		args = append(args, strings.TrimSpace(*in.ReportPluginID))
	}
	if in.TargetGateEnabled != nil {
		sets = append(sets, "target_gate_enabled = ?")
		args = append(args, boolInt(*in.TargetGateEnabled))
	}
	if in.AutoRun != nil {
		sets = append(sets, "auto_run = ?")
		args = append(args, boolInt(*in.AutoRun))
	}
	if in.ParentID != nil {
		parentID := strings.TrimSpace(*in.ParentID)
		if parentID != "" {
			if pTask, perr := s.GetTask(ctx, parentID); perr == nil && pTask.ID != current.ID {
				parentID = pTask.ID
			}
		}
		sets = append(sets, "parent_id = ?")
		args = append(args, parentID)
	}
	if in.AssigneeRuntime != nil {
		sets = append(sets, "assignee_runtime = ?")
		args = append(args, strings.TrimSpace(*in.AssigneeRuntime))
	}
	if in.Position != nil {
		sets = append(sets, "position = ?")
		args = append(args, *in.Position)
	}
	if in.BoardStatus != nil {
		bStatus := NormalizeBoardStatus(*in.BoardStatus)
		if bStatus == "" {
			return Task{}, fmt.Errorf("invalid board status %q", *in.BoardStatus)
		}
		sets = append(sets, "board_status = ?")
		args = append(args, bStatus)
		if in.Status == nil {
			derived := TaskStatusFromBoardStatus(bStatus)
			in.Status = &derived
		}
	}
	if in.Status != nil {
		status := strings.TrimSpace(*in.Status)
		if !ValidTaskStatus(status) {
			return Task{}, fmt.Errorf("invalid task status %q", status)
		}
		sets = append(sets, "status = ?")
		args = append(args, status)
		if in.BoardStatus == nil {
			bStatus := BoardStatusFromTaskStatus(status, current.BoardStatus)
			sets = append(sets, "board_status = ?")
			args = append(args, bStatus)
		}
		if status == TaskRunning {
			sets = append(sets, "started_at = CASE WHEN started_at = 0 THEN ? ELSE started_at END")
			args = append(args, ms(time.Now()))
		}
		if status == TaskDone || status == TaskFailed || status == TaskStopped {
			sets = append(sets, "completed_at = ?")
			args = append(args, ms(time.Now()))
		}
	}
	args = append(args, current.ID)
	if _, err := s.db.ExecContext(ctx, `UPDATE tasks SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...); err != nil {
		return Task{}, err
	}
	return s.GetTask(ctx, current.ID)
}

// SetTaskStatus transitions the lifecycle and stamps start/completion times.
func (s *Store) SetTaskStatus(ctx context.Context, id, status string) (Task, error) {
	return s.UpdateTask(ctx, id, UpdateTaskInput{Status: &status})
}

// SetTaskAutoRun toggles unattended continuation for a task.
func (s *Store) SetTaskAutoRun(ctx context.Context, id string, enabled bool) error {
	_, err := s.db.ExecContext(ctx, `UPDATE tasks SET auto_run = ?, updated_at = ? WHERE id = ?`,
		boolInt(enabled), ms(time.Now()), id)
	return err
}

// ResetTaskAutoTurns clears the unattended continuation counter.
func (s *Store) ResetTaskAutoTurns(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE tasks SET auto_turns = 0, updated_at = ? WHERE id = ?`,
		ms(time.Now()), id)
	return err
}

// IncrementTaskAutoTurns bumps and returns the continuation counter.
func (s *Store) IncrementTaskAutoTurns(ctx context.Context, id string) (int, error) {
	var turns int
	err := s.db.QueryRowContext(ctx, `UPDATE tasks SET auto_turns = auto_turns + 1, updated_at = ?
		WHERE id = ? RETURNING auto_turns`, ms(time.Now()), id).Scan(&turns)
	return turns, err
}

// SetTaskSession binds a chat session to a task (idempotent). A chat session
// binds at most one task at a time: any other task previously bound to the
// same session is unbound in the same transaction, so TaskForSession never
// resolves a stale task after a task switch. Passing an empty sessionID
// unbinds the task from its session.
func (s *Store) SetTaskSession(ctx context.Context, id, sessionID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE tasks SET session_id = ?, updated_at = ? WHERE id = ?`,
		sessionID, ms(time.Now()), id)
	if err != nil {
		return err
	}
	if affected, _ := res.RowsAffected(); affected > 0 && sessionID != "" {
		if _, err := tx.ExecContext(ctx, `UPDATE tasks SET session_id = '', updated_at = ? WHERE session_id = ? AND id <> ?`,
			ms(time.Now()), sessionID, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteTask removes a task (by ID or PWN-N key) and every dependent record in
// one transaction, then removes artifact blobs that are no longer referenced by
// any task. Several legacy tables (traffic, activities, approvals, evidence)
// predate foreign-key cascades, so explicit cleanup is required; otherwise
// deleted engagements left orphaned traffic/evidence and dangling blob files.
func (s *Store) DeleteTask(ctx context.Context, id string) error {
	targetID := strings.TrimSpace(id)
	t, err := s.GetTask(ctx, targetID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrNotFound
		}
		return err
	}
	targetID = t.ID
	issueKey := t.IssueKey

	s.oastMu.Lock()
	oastMgr := s.oast
	s.oastMu.Unlock()
	if oastMgr != nil {
		oastMgr.CloseTaskListeners(targetID)
	}

	fsBlobPaths := s.taskEngagementBlobPaths(ctx, targetID)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()

	blobPaths, err := s.taskCandidateBlobPathsTx(ctx, tx, targetID)
	if err != nil {
		return err
	}
	blobPaths = appendUniquePaths(blobPaths, fsBlobPaths...)
	statements := []string{
		`DELETE FROM findings WHERE task_id = ?`,
		`DELETE FROM evidence WHERE task_id = ?`,
		`DELETE FROM approvals WHERE task_id = ?`,
		`DELETE FROM traffic_fts WHERE task_id = ?`,
		`DELETE FROM traffic WHERE task_id = ?`,
		`DELETE FROM oast_events WHERE task_id = ?`,
		`DELETE FROM oast_interactions WHERE task_id = ?`,
		`DELETE FROM oast_secrets WHERE task_id = ?`,
		`DELETE FROM request_mutators WHERE task_id = ?`,
		`DELETE FROM race_probe_runs WHERE task_id = ?`,
		`DELETE FROM resource_objects WHERE task_id = ?`,
		`DELETE FROM vuln_advisories WHERE task_id = ?`,
		`DELETE FROM graph_edges WHERE task_id = ?`,
		`DELETE FROM graph_nodes WHERE task_id = ?`,
		`DELETE FROM identities WHERE task_id = ?`,
		`DELETE FROM hypotheses WHERE task_id = ?`,
		`DELETE FROM artifacts WHERE task_id = ?`,
		`DELETE FROM assets WHERE task_id = ?`,
		`DELETE FROM sessions WHERE task_id = ?`,
		`DELETE FROM target_approvals WHERE task_id = ?`,
		`DELETE FROM runs WHERE task_id = ?`,
	}
	for _, stmt := range statements {
		if _, err := tx.ExecContext(ctx, stmt, targetID); err != nil {
			return fmt.Errorf("delete task dependents: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE tasks SET parent_id = '' WHERE parent_id = ?`, targetID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE runtimes SET active_task_id = '' WHERE active_task_id = ?`, targetID); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM tasks WHERE id = ?`, targetID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true

	s.RemoveEngagementDir(targetID, issueKey)
	s.scrubDeletedTaskGlobalLogs(targetID)

	// Content-addressed blobs may be shared by multiple tasks; delete only when
	// no remaining row in SQLite or remaining engagement manifest/session files references the file.
	if len(blobPaths) > 0 {
		artifactsDir := filepath.Join(filepath.Dir(s.path), "artifacts")
		blobsRoot := s.BlobDir()
		isManagedBlobPath := func(clean string) bool {
			for _, root := range []string{artifactsDir, blobsRoot} {
				if root == "" {
					continue
				}
				if rel, rerr := filepath.Rel(root, clean); rerr == nil && rel != "." && !strings.HasPrefix(rel, "..") {
					return true
				}
			}
			return false
		}
		for _, blob := range blobPaths {
			clean := filepath.Clean(blob)
			if !isManagedBlobPath(clean) {
				continue
			}
			baseHash := strings.TrimSuffix(filepath.Base(clean), ".blob")
			var refs int
			if err := s.db.QueryRowContext(ctx, `SELECT
				(SELECT COUNT(*) FROM artifacts WHERE blob_path = ? OR sha256 = ?) +
				(SELECT COUNT(*) FROM evidence WHERE blob_ref = ?) +
				(SELECT COUNT(*) FROM traffic WHERE request_blob_ref = ? OR response_blob_ref = ?) +
				(SELECT COUNT(*) FROM oast_events WHERE raw_wire_blob_ref = ?)`,
				blob, baseHash, baseHash, baseHash, baseHash, baseHash).Scan(&refs); err != nil {
				continue
			}
			if refs == 0 && !s.blobReferencedOnFilesystem(baseHash) {
				_ = os.Remove(clean)
			}
		}
	}
	return nil
}

func appendUniquePaths(dst []string, extra ...string) []string {
	seen := make(map[string]bool, len(dst)+len(extra))
	for _, p := range dst {
		seen[filepath.Clean(p)] = true
	}
	for _, p := range extra {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			dst = append(dst, p)
		}
	}
	return dst
}

func (s *Store) taskEngagementBlobPaths(ctx context.Context, taskID string) []string {
	var out []string
	addRef := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return
		}
		if p, err := s.blobFilePath(ref); err == nil {
			out = append(out, p)
		}
	}
	if m, ok, err := s.readEngagementManifest(ctx, taskID); err == nil && ok {
		for _, p := range m.Payloads {
			addRef(p.BlobRef)
		}
	}
	if dir, err := s.EngagementDir(ctx, taskID); err == nil {
		sessDir := filepath.Join(dir, "sessions")
		if entries, rerr := os.ReadDir(sessDir); rerr == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".chunks.jsonl") {
					continue
				}
				chunks, cerr := readJSONLines[StoredSessionChunk](s, filepath.Join(sessDir, e.Name()))
				if cerr == nil {
					for _, c := range chunks {
						addRef(c.RawBlobRef)
					}
				}
			}
		}
	}
	return out
}

func (s *Store) blobReferencedOnFilesystem(baseHash string) bool {
	baseHash = strings.TrimSpace(baseHash)
	if baseHash == "" {
		return false
	}
	dirs, err := s.ListEngagementDirs()
	if err != nil {
		// Fail safe: keep blob if engagement dirs cannot be enumerated.
		return true
	}
	for _, dir := range dirs {
		var m EngagementManifest
		if ok, rerr := s.readJSONFile(filepath.Join(dir, "engagement.json"), &m); rerr != nil {
			return true
		} else if ok {
			for _, p := range m.Payloads {
				if strings.EqualFold(strings.TrimSpace(p.BlobRef), baseHash) || strings.EqualFold(strings.TrimSpace(p.SHA256), baseHash) {
					return true
				}
			}
		}
		sessDir := filepath.Join(dir, "sessions")
		if entries, rerr := os.ReadDir(sessDir); rerr == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".chunks.jsonl") {
					continue
				}
				chunks, cerr := readJSONLines[StoredSessionChunk](s, filepath.Join(sessDir, e.Name()))
				if cerr != nil {
					return true
				}
				for _, c := range chunks {
					if strings.EqualFold(strings.TrimSpace(c.RawBlobRef), baseHash) {
						return true
					}
				}
			}
		}
	}
	if globalSessDir := s.GlobalSessionsDir(); globalSessDir != "" {
		if entries, rerr := os.ReadDir(globalSessDir); rerr == nil {
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".chunks.jsonl") {
					continue
				}
				chunks, cerr := readJSONLines[StoredSessionChunk](s, filepath.Join(globalSessDir, e.Name()))
				if cerr != nil {
					return true
				}
				for _, c := range chunks {
					if strings.EqualFold(strings.TrimSpace(c.RawBlobRef), baseHash) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *Store) scrubDeletedTaskGlobalLogs(taskID string) {
	logsDir := s.WorkspaceLogsDir()
	if logsDir == "" || strings.TrimSpace(taskID) == "" {
		return
	}
	actPath := filepath.Join(logsDir, "global_activities.jsonl")
	if _, err := os.Stat(actPath); err == nil {
		mu := s.lockForPath(actPath)
		mu.Lock()
		if items, rerr := readJSONLinesUnlocked[Activity](actPath); rerr == nil {
			kept := make([]Activity, 0, len(items))
			changed := false
			for _, a := range items {
				if a.TaskID == taskID {
					changed = true
					continue
				}
				kept = append(kept, a)
			}
			if changed {
				_ = rewriteJSONLinesUnlocked(actPath, kept)
			}
		}
		mu.Unlock()
	}
	relayPath := filepath.Join(logsDir, "relay_audit.jsonl")
	if _, err := os.Stat(relayPath); err == nil {
		mu := s.lockForPath(relayPath)
		mu.Lock()
		if items, rerr := readJSONLinesUnlocked[RelayAuditRecord](relayPath); rerr == nil {
			kept := make([]RelayAuditRecord, 0, len(items))
			changed := false
			for _, r := range items {
				if r.TaskID == taskID {
					changed = true
					continue
				}
				kept = append(kept, r)
			}
			if changed {
				_ = rewriteJSONLinesUnlocked(relayPath, kept)
			}
		}
		mu.Unlock()
	}
}

func (s *Store) taskCandidateBlobPathsTx(ctx context.Context, tx *sql.Tx, taskID string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	addPath := func(p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, p)
		}
	}

	artRows, err := tx.QueryContext(ctx, `SELECT DISTINCT blob_path FROM artifacts WHERE task_id = ? AND blob_path != ''`, taskID)
	if err != nil {
		return nil, err
	}
	for artRows.Next() {
		var path string
		if err := artRows.Scan(&path); err != nil {
			_ = artRows.Close()
			return nil, err
		}
		addPath(path)
	}
	if err := artRows.Close(); err != nil {
		return nil, err
	}
	if err := artRows.Err(); err != nil {
		return nil, err
	}

	casRefQueries := []string{
		`SELECT DISTINCT request_blob_ref FROM traffic WHERE task_id = ? AND request_blob_ref != ''`,
		`SELECT DISTINCT response_blob_ref FROM traffic WHERE task_id = ? AND response_blob_ref != ''`,
		`SELECT DISTINCT raw_wire_blob_ref FROM oast_events WHERE task_id = ? AND raw_wire_blob_ref != ''`,
		`SELECT DISTINCT blob_ref FROM evidence WHERE task_id = ? AND blob_ref != ''`,
	}
	for _, q := range casRefQueries {
		rows, qerr := tx.QueryContext(ctx, q, taskID)
		if qerr != nil {
			return nil, qerr
		}
		for rows.Next() {
			var ref string
			if err := rows.Scan(&ref); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if p, perr := s.blobFilePath(ref); perr == nil {
				addPath(p)
			}
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// IntegrityCheck runs SQLite's integrity check and fails unless it reports ok.
func (s *Store) IntegrityCheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `PRAGMA integrity_check`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var messages []string
	for rows.Next() {
		var msg string
		if err := rows.Scan(&msg); err != nil {
			return err
		}
		messages = append(messages, msg)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(messages) == 1 && strings.EqualFold(strings.TrimSpace(messages[0]), "ok") {
		return nil
	}
	return fmt.Errorf("platform database integrity check failed: %s", strings.Join(messages, "; "))
}

// Backup writes a consistent, owner-only snapshot using SQLite VACUUM INTO.
// The destination must not already exist; parent directories are created 0700.
func (s *Store) Backup(ctx context.Context, destPath string) error {
	destPath = strings.TrimSpace(destPath)
	if destPath == "" {
		return fmt.Errorf("backup destination is required")
	}
	if filepath.Clean(destPath) == filepath.Clean(s.path) {
		return fmt.Errorf("backup destination must differ from the live database path")
	}
	if _, err := os.Stat(destPath); err == nil {
		return fmt.Errorf("backup destination already exists: %s", destPath)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := s.IntegrityCheck(ctx); err != nil {
		return fmt.Errorf("integrity check before backup: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return err
	}
	escaped := strings.ReplaceAll(filepath.ToSlash(destPath), "'", "''")
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO '"+escaped+"'"); err != nil {
		return fmt.Errorf("vacuum into backup: %w", err)
	}
	if err := os.Chmod(destPath, 0o600); err != nil {
		return err
	}
	// Copy hybrid v22 companion workspace directories (<destPath>.workspace/) so
	// streams, asciinema casts, evidence docs, configs, and CAS blobs are backed
	// up alongside platform.db with strict 0700/0600 permissions.
	if wsRoot := s.WorkspaceRoot(); wsRoot != "" {
		companionDest := destPath + ".workspace"
		for _, sub := range []string{"engagements", "config", "logs", "runs", "sessions", "blobs"} {
			srcDir := filepath.Join(wsRoot, sub)
			if fi, serr := os.Stat(srcDir); serr == nil && fi.IsDir() {
				if cerr := copyPrivateTree(srcDir, filepath.Join(companionDest, sub)); cerr != nil {
					return fmt.Errorf("backup companion directory %s: %w", sub, cerr)
				}
			}
		}
	}
	return nil
}

func copyPrivateTree(srcDir, dstDir string) error {
	if err := ensurePrivateDir(dstDir); err != nil {
		return err
	}
	return filepath.WalkDir(srcDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil || rel == "." {
			return err
		}
		target := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return ensurePrivateDir(target)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if errors.Is(rerr, os.ErrNotExist) {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		if err := ensurePrivateDir(filepath.Dir(target)); err != nil {
			return err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return err
		}
		return os.Chmod(target, 0o600)
	})
}

// PruneTerminalTasks deletes done/failed/stopped tasks whose completion (or
// last update when completion is unset) predates the cutoff. When dryRun is
// true it only returns the matching task IDs.
func (s *Store) PruneTerminalTasks(ctx context.Context, before time.Time, dryRun bool) ([]string, error) {
	cutoff := before.UnixMilli()
	rows, err := s.db.QueryContext(ctx, `SELECT id, completed_at, updated_at FROM tasks
		WHERE status IN ('done','failed','stopped') ORDER BY updated_at ASC`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		var completedAt, updatedAt int64
		if err := rows.Scan(&id, &completedAt, &updatedAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		reference := completedAt
		if reference == 0 {
			reference = updatedAt
		}
		if reference < cutoff {
			ids = append(ids, id)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if dryRun {
		return ids, nil
	}
	removed := make([]string, 0, len(ids))
	for _, id := range ids {
		if err := s.DeleteTask(ctx, id); err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return removed, err
		}
		removed = append(removed, id)
	}
	return removed, nil
}

func (s *Store) fillTaskStats(ctx context.Context, task *Task) error {
	tasks := []Task{*task}
	if err := s.fillTaskStatsBatch(ctx, tasks); err != nil {
		return err
	}
	*task = tasks[0]
	return nil
}

// fillTaskStatsBatch loads asset/finding counters for a page of tasks without
// issuing one query per task.
func (s *Store) fillTaskStatsBatch(ctx context.Context, tasks []Task) error {
	if len(tasks) == 0 {
		return nil
	}
	byID := make(map[string]*Task, len(tasks))
	ids := make([]any, 0, len(tasks))
	taskIDs := make([]string, 0, len(tasks))
	placeholders := make([]string, 0, len(tasks))
	for i := range tasks {
		byID[tasks[i].ID] = &tasks[i]
		ids = append(ids, tasks[i].ID)
		taskIDs = append(taskIDs, tasks[i].ID)
		placeholders = append(placeholders, "?")
	}
	in := "(" + strings.Join(placeholders, ",") + ")"

	assetRows, err := s.db.QueryContext(ctx,
		`SELECT task_id, COUNT(*) FROM assets WHERE task_id IN `+in+` GROUP BY task_id`, ids...)
	if err != nil {
		return err
	}
	for assetRows.Next() {
		var id string
		var n int
		if err := assetRows.Scan(&id, &n); err != nil {
			_ = assetRows.Close()
			return err
		}
		if t := byID[id]; t != nil {
			t.Stats.Assets = n
		}
	}
	if err := assetRows.Close(); err != nil {
		return err
	}

	// Finding counters are evidence-derived: only findings verified by a trusted
	// deterministic_rule/operator authority count towards Findings/Critical/...
	// Candidate findings are excluded so unverified model claims do not alarm on
	// the board.
	severityByTask, err := s.verifiedFindingSeverityCounts(ctx, taskIDs)
	if err != nil {
		return err
	}
	for taskID, counts := range severityByTask {
		t := byID[taskID]
		if t == nil {
			continue
		}
		for severity, n := range counts {
			t.Stats.Findings += n
			switch severity {
			case SeverityCritical:
				t.Stats.Critical += n
			case SeverityHigh:
				t.Stats.High += n
			case SeverityMedium:
				t.Stats.Medium += n
			case SeverityLow:
				t.Stats.Low += n
			default:
				t.Stats.Info += n
			}
		}
	}

	subRows, err := s.db.QueryContext(ctx,
		`SELECT parent_id, board_status, COUNT(*) FROM tasks WHERE parent_id IN `+in+` GROUP BY parent_id, board_status`, ids...)
	if err == nil {
		for subRows.Next() {
			var pid, bStatus string
			var n int
			if err := subRows.Scan(&pid, &bStatus, &n); err == nil {
				if t := byID[pid]; t != nil {
					t.Stats.SubTasks += n
					if bStatus == BoardDone || bStatus == BoardCancelled {
						t.Stats.SubTasksDone += n
					}
				}
			}
		}
		_ = subRows.Close()
	}
	return nil
}

// ---------------------------------------------------------------------------
// Assets

// UpsertAsset inserts or refreshes an asset keyed by (task, type, value).
func (s *Store) UpsertAsset(ctx context.Context, asset Asset) (Asset, error) {
	asset.TaskID = strings.TrimSpace(asset.TaskID)
	asset.Type = strings.ToLower(strings.TrimSpace(asset.Type))
	asset.Value = strings.TrimSpace(asset.Value)
	if asset.TaskID == "" {
		return Asset{}, fmt.Errorf("asset task is required")
	}
	if asset.Type == "" || asset.Value == "" {
		return Asset{}, fmt.Errorf("asset type and value are required")
	}
	if asset.ID == "" {
		asset.ID = NewID("ast")
	}
	now := time.Now()
	if asset.FirstSeenAt.IsZero() {
		asset.FirstSeenAt = now
	}
	asset.LastSeenAt = now
	tech, err := marshalStrings(asset.Tech)
	if err != nil {
		return Asset{}, err
	}
	tags, err := marshalStrings(asset.Tags)
	if err != nil {
		return Asset{}, err
	}
	if asset.TLSJSON == "" {
		asset.TLSJSON = "{}"
	}
	if asset.Confidence <= 0 {
		asset.Confidence = 1.0
	}
	// Single discovery hook for the target approval gate (P1-B). It runs in the
	// same write transaction as the asset insert, BEFORE the insert, so a host
	// is only "already known" when another asset for it existed before. The
	// hook only INSERT OR IGNOREs target_approvals rows; rediscovery/updates
	// never change an operator's approve/deny decision.
	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if herr := registerTargetForAsset(ctx, tx, asset); herr != nil {
			return herr
		}
		_, xerr := tx.ExecContext(ctx, `INSERT INTO assets
			(id, task_id, type, value, root_domain, ip, port, protocol, service, version, banner, tls_json,
			 url, title, status_code, tech_json, tags_json, confidence, source, source_evidence_id,
			 runtime_id, via_runtime_id, first_seen_at, last_seen_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(task_id, type, value) DO UPDATE SET
				root_domain = CASE WHEN excluded.root_domain != '' THEN excluded.root_domain ELSE assets.root_domain END,
				ip = CASE WHEN excluded.ip != '' THEN excluded.ip ELSE assets.ip END,
				port = CASE WHEN excluded.port != 0 THEN excluded.port ELSE assets.port END,
				protocol = CASE WHEN excluded.protocol != '' THEN excluded.protocol ELSE assets.protocol END,
				service = CASE WHEN excluded.service != '' THEN excluded.service ELSE assets.service END,
				version = CASE WHEN excluded.version != '' THEN excluded.version ELSE assets.version END,
				banner = CASE WHEN excluded.banner != '' THEN excluded.banner ELSE assets.banner END,
				tls_json = CASE WHEN excluded.tls_json != '{}' AND excluded.tls_json != '' THEN excluded.tls_json ELSE assets.tls_json END,
				url = CASE WHEN excluded.url != '' THEN excluded.url ELSE assets.url END,
				title = CASE WHEN excluded.title != '' THEN excluded.title ELSE assets.title END,
				status_code = CASE WHEN excluded.status_code != 0 THEN excluded.status_code ELSE assets.status_code END,
				tech_json = CASE WHEN excluded.tech_json != '[]' THEN excluded.tech_json ELSE assets.tech_json END,
				tags_json = CASE WHEN excluded.tags_json != '[]' THEN excluded.tags_json ELSE assets.tags_json END,
				confidence = CASE WHEN excluded.confidence > assets.confidence THEN excluded.confidence ELSE assets.confidence END,
				source = CASE WHEN excluded.source != '' THEN excluded.source ELSE assets.source END,
				source_evidence_id = CASE WHEN excluded.source_evidence_id != '' THEN excluded.source_evidence_id ELSE assets.source_evidence_id END,
				runtime_id = CASE WHEN excluded.runtime_id != '' THEN excluded.runtime_id ELSE assets.runtime_id END,
				via_runtime_id = CASE WHEN excluded.via_runtime_id != '' THEN excluded.via_runtime_id ELSE assets.via_runtime_id END,
				last_seen_at = excluded.last_seen_at`,
			asset.ID, asset.TaskID, asset.Type, asset.Value, asset.RootDomain, asset.IP, asset.Port,
			asset.Protocol, asset.Service, asset.Version, asset.Banner, asset.TLSJSON,
			asset.URL, asset.Title, asset.StatusCode, tech, tags, asset.Confidence,
			asset.Source, asset.SourceEvidenceID, asset.RuntimeID, asset.ViaRuntimeID,
			ms(asset.FirstSeenAt), ms(now))
		return xerr
	})
	if err != nil {
		return Asset{}, err
	}
	row := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, type, value, root_domain, ip, port, protocol,
		service, version, banner, tls_json, url, title, status_code, tech_json, tags_json, confidence,
		source, source_evidence_id, runtime_id, via_runtime_id, first_seen_at, last_seen_at
		FROM assets WHERE task_id = ? AND type = ? AND value = ?`, asset.TaskID, asset.Type, asset.Value)
	got, err := scanAsset(row)
	if err != nil {
		return Asset{}, err
	}
	_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID:       got.TaskID,
		Kind:         "asset_upserted",
		NodeID:       got.ID,
		RuntimeID:    got.RuntimeID,
		ViaRuntimeID: got.ViaRuntimeID,
		EvidenceID:   got.SourceEvidenceID,
		Summary:      got.Type + ":" + got.Value,
	})
	return got, nil
}

// ListAssets returns assets of a task, most recently seen first.
func (s *Store) ListAssets(ctx context.Context, taskID, query string, limit int) ([]Asset, error) {
	limit = clampLimit(limit, 500)
	clauses := []string{"1=1"}
	var args []any
	if taskID = strings.TrimSpace(taskID); taskID != "" {
		clauses = append(clauses, "task_id = ?")
		args = append(args, taskID)
	}
	if q := strings.TrimSpace(query); q != "" {
		like := "%" + q + "%"
		clauses = append(clauses, "(value LIKE ? OR url LIKE ? OR title LIKE ? OR ip LIKE ? OR service LIKE ? OR version LIKE ? OR runtime_id LIKE ?)")
		args = append(args, like, like, like, like, like, like, like)
	}
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, type, value, root_domain, ip, port, protocol,
		service, version, banner, tls_json, url, title, status_code, tech_json, tags_json, confidence,
		source, source_evidence_id, runtime_id, via_runtime_id, first_seen_at, last_seen_at
		FROM assets WHERE `+strings.Join(clauses, " AND ")+` ORDER BY last_seen_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var assets []Asset
	for rows.Next() {
		asset, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		assets = append(assets, asset)
	}
	return assets, rows.Err()
}

// DeleteAsset removes one asset.
func (s *Store) DeleteAsset(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM assets WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ---------------------------------------------------------------------------
// Findings

// CreateFinding inserts a finding, defaulting severity/status/confidence.
func (s *Store) CreateFinding(ctx context.Context, finding Finding) (Finding, error) {
	finding.TaskID = strings.TrimSpace(finding.TaskID)
	finding.Title = strings.TrimSpace(finding.Title)
	if finding.TaskID == "" {
		return Finding{}, fmt.Errorf("finding task is required")
	}
	if finding.Title == "" {
		return Finding{}, fmt.Errorf("finding title is required")
	}
	if finding.ID == "" {
		finding.ID = NewID("fnd")
	}
	finding.Severity = NormalizeSeverity(finding.Severity)
	if finding.Status == "" {
		finding.Status = FindingOpen
	}
	if finding.Confidence <= 0 || finding.Confidence > 1 {
		finding.Confidence = 0.5
		if strings.TrimSpace(finding.Source) != "" {
			finding.Confidence = 0.8
		}
	}
	now := time.Now()
	finding.CreatedAt, finding.UpdatedAt = now, now
	evidence, err := marshalStrings(finding.EvidenceIDs)
	if err != nil {
		return Finding{}, err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO findings
		(id, task_id, asset_id, title, severity, confidence, status, category, target, url, description,
		 impact, reproduction, remediation, request, response, cve, cvss, source, tool, evidence_ids_json,
		 runtime_id, via_runtime_id, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		finding.ID, finding.TaskID, finding.AssetID, finding.Title, finding.Severity, finding.Confidence,
		finding.Status, finding.Category, finding.Target, finding.URL, finding.Description, finding.Impact,
		finding.Reproduction, finding.Remediation, finding.Request, finding.Response, finding.CVE,
		finding.CVSS, finding.Source, finding.Tool, evidence, finding.RuntimeID, finding.ViaRuntimeID,
		ms(now), ms(now)); err != nil {
		return Finding{}, err
	}
	_ = s.saveFindingNotes(ctx, finding.TaskID, finding.ID, findingSupplementalNote{
		Counterevidence:             finding.Counterevidence,
		Assumptions:                 finding.Assumptions,
		ClaimType:                   finding.ClaimType,
		Quote:                       finding.Quote,
		ControlRequest:              finding.ControlRequest,
		ControlEvidenceIDs:          finding.ControlEvidenceIDs,
		ContradictionOverride:       finding.ContradictionOverride,
		ContradictionOverrideBy:     finding.ContradictionOverrideBy,
		ContradictionOverrideReason: finding.ContradictionOverrideReason,
		ContradictionOverrideNote:   finding.ContradictionOverrideNote,
		ContradictionOverrideAt:     finding.ContradictionOverrideAt,
		Adjudication:                finding.Adjudication,
		AdjudicationBy:              finding.AdjudicationBy,
		AdjudicationReason:          finding.AdjudicationReason,
		AdjudicationNote:            finding.AdjudicationNote,
		AdjudicationAt:              finding.AdjudicationAt,
	})
	_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID:       finding.TaskID,
		Kind:         "finding_created",
		NodeID:       finding.ID,
		RuntimeID:    finding.RuntimeID,
		ViaRuntimeID: finding.ViaRuntimeID,
		Summary:      finding.Title,
	})
	return finding, nil
}

// UpdateFinding applies a full replacement of mutable finding fields.
func (s *Store) UpdateFinding(ctx context.Context, finding Finding) (Finding, error) {
	if finding.ID == "" {
		return Finding{}, fmt.Errorf("finding id is required")
	}
	current, err := s.GetFinding(ctx, finding.ID)
	if err != nil {
		return Finding{}, err
	}
	if strings.TrimSpace(finding.Title) == "" {
		finding.Title = current.Title
	}
	if finding.Severity == "" {
		finding.Severity = current.Severity
	}
	finding.Severity = NormalizeSeverity(finding.Severity)
	if finding.Status == "" {
		finding.Status = current.Status
	}
	if finding.Confidence <= 0 {
		finding.Confidence = current.Confidence
	}
	finding.TaskID = current.TaskID
	finding.CreatedAt = current.CreatedAt
	finding.UpdatedAt = time.Now()
	evidence, err := marshalStrings(finding.EvidenceIDs)
	if err != nil {
		return Finding{}, err
	}
	if finding.RuntimeID == "" {
		finding.RuntimeID = current.RuntimeID
	}
	if finding.ViaRuntimeID == "" {
		finding.ViaRuntimeID = current.ViaRuntimeID
	}
	if strings.TrimSpace(finding.ClaimType) == "" {
		finding.ClaimType = current.ClaimType
	}
	if strings.TrimSpace(finding.Quote) == "" {
		finding.Quote = current.Quote
	}
	if strings.TrimSpace(finding.ControlRequest) == "" {
		finding.ControlRequest = current.ControlRequest
	}
	if finding.ControlEvidenceIDs == nil {
		finding.ControlEvidenceIDs = append([]string(nil), current.ControlEvidenceIDs...)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE findings SET
		asset_id = ?, title = ?, severity = ?, confidence = ?, status = ?, category = ?, target = ?,
		url = ?, description = ?, impact = ?, reproduction = ?, remediation = ?, request = ?,
		response = ?, cve = ?, cvss = ?, source = ?, tool = ?, evidence_ids_json = ?,
		runtime_id = ?, via_runtime_id = ?, updated_at = ?
		WHERE id = ?`,
		finding.AssetID, finding.Title, finding.Severity, finding.Confidence, finding.Status,
		finding.Category, finding.Target, finding.URL, finding.Description, finding.Impact,
		finding.Reproduction, finding.Remediation, finding.Request, finding.Response, finding.CVE,
		finding.CVSS, finding.Source, finding.Tool, evidence, finding.RuntimeID, finding.ViaRuntimeID,
		ms(finding.UpdatedAt), finding.ID); err != nil {
		return Finding{}, err
	}
	_ = s.saveFindingNotes(ctx, current.TaskID, finding.ID, findingSupplementalNote{
		Counterevidence:             finding.Counterevidence,
		Assumptions:                 finding.Assumptions,
		ClaimType:                   finding.ClaimType,
		Quote:                       finding.Quote,
		ControlRequest:              finding.ControlRequest,
		ControlEvidenceIDs:          finding.ControlEvidenceIDs,
		ContradictionOverride:       finding.ContradictionOverride,
		ContradictionOverrideBy:     finding.ContradictionOverrideBy,
		ContradictionOverrideReason: finding.ContradictionOverrideReason,
		ContradictionOverrideNote:   finding.ContradictionOverrideNote,
		ContradictionOverrideAt:     finding.ContradictionOverrideAt,
		Adjudication:                finding.Adjudication,
		AdjudicationBy:              finding.AdjudicationBy,
		AdjudicationReason:          finding.AdjudicationReason,
		AdjudicationNote:            finding.AdjudicationNote,
		AdjudicationAt:              finding.AdjudicationAt,
	})
	updated, err := s.GetFinding(ctx, finding.ID)
	if err == nil {
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:       updated.TaskID,
			Kind:         "finding_updated",
			NodeID:       updated.ID,
			RuntimeID:    updated.RuntimeID,
			ViaRuntimeID: updated.ViaRuntimeID,
			Summary:      updated.Title,
		})
	}
	return updated, err
}

// GetFinding loads a single finding.
func (s *Store) GetFinding(ctx context.Context, id string) (Finding, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, task_id, asset_id, title, severity, confidence, status,
		category, target, url, description, impact, reproduction, remediation, request, response, cve,
		cvss, source, tool, evidence_ids_json, merged_into, retest_count, last_retested_at,
		runtime_id, via_runtime_id, created_at, updated_at FROM findings WHERE id = ?`, id)
	finding, err := scanFinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Finding{}, ErrNotFound
	}
	if err == nil {
		list := []Finding{finding}
		s.enrichFindingNotes(ctx, list)
		finding = list[0]
	}
	return finding, err
}

// ListFindings filters findings, newest first.
func (s *Store) ListFindings(ctx context.Context, filter FindingFilter) ([]Finding, error) {
	limit := clampLimit(filter.Limit, 500)
	clauses := []string{"1=1"}
	var args []any
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		clauses = append(clauses, "task_id = ?")
		args = append(args, taskID)
	}
	if rtID := strings.TrimSpace(filter.RuntimeID); rtID != "" && rtID != "all" {
		clauses = append(clauses, "(runtime_id = ? OR via_runtime_id = ?)")
		args = append(args, rtID, rtID)
	}
	if severity := strings.TrimSpace(filter.Severity); severity != "" && severity != "all" {
		clauses = append(clauses, "severity = ?")
		args = append(args, NormalizeSeverity(severity))
	}
	if status := strings.TrimSpace(filter.Status); status != "" && status != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, status)
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		like := "%" + q + "%"
		clauses = append(clauses, "(title LIKE ? OR target LIKE ? OR url LIKE ? OR category LIKE ? OR runtime_id LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	args = append(args, limit, clampOffset(filter.Offset))
	rows, err := s.db.QueryContext(ctx, `SELECT id, task_id, asset_id, title, severity, confidence, status,
		category, target, url, description, impact, reproduction, remediation, request, response, cve,
		cvss, source, tool, evidence_ids_json, merged_into, retest_count, last_retested_at,
		runtime_id, via_runtime_id, created_at, updated_at FROM findings WHERE `+
		strings.Join(clauses, " AND ")+
		` ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
			WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var findings []Finding
	for rows.Next() {
		finding, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.enrichFindingNotes(ctx, findings)
	return findings, nil
}

type findingSupplementalNote struct {
	Counterevidence             string     `json:"counterevidence,omitempty"`
	Assumptions                 string     `json:"assumptions,omitempty"`
	ClaimType                   string     `json:"claimType,omitempty"`
	Quote                       string     `json:"quote,omitempty"`
	ControlRequest              string     `json:"controlRequest,omitempty"`
	ControlEvidenceIDs          []string   `json:"controlEvidenceIds,omitempty"`
	ContradictionOverride       bool       `json:"contradictionOverride,omitempty"`
	ContradictionOverrideBy     string     `json:"contradictionOverrideBy,omitempty"`
	ContradictionOverrideReason string     `json:"contradictionOverrideReason,omitempty"`
	ContradictionOverrideNote   string     `json:"contradictionOverrideNote,omitempty"`
	ContradictionOverrideAt     *time.Time `json:"contradictionOverrideAt,omitempty"`
	Adjudication                string     `json:"adjudication,omitempty"`
	AdjudicationBy              string     `json:"adjudicationBy,omitempty"`
	AdjudicationReason          string     `json:"adjudicationReason,omitempty"`
	AdjudicationNote            string     `json:"adjudicationNote,omitempty"`
	AdjudicationAt              *time.Time `json:"adjudicationAt,omitempty"`
}

func (s *Store) saveFindingNotes(ctx context.Context, taskID, findingID string, note findingSupplementalNote) error {
	taskID = strings.TrimSpace(taskID)
	findingID = strings.TrimSpace(findingID)
	if taskID == "" || findingID == "" {
		return nil
	}
	note.Counterevidence = strings.TrimSpace(note.Counterevidence)
	note.Assumptions = strings.TrimSpace(note.Assumptions)
	note.ClaimType = strings.TrimSpace(note.ClaimType)
	note.Quote = strings.TrimSpace(note.Quote)
	note.ControlRequest = strings.TrimSpace(note.ControlRequest)
	note.ContradictionOverrideBy = strings.TrimSpace(note.ContradictionOverrideBy)
	note.ContradictionOverrideReason = strings.TrimSpace(note.ContradictionOverrideReason)
	note.ContradictionOverrideNote = strings.TrimSpace(note.ContradictionOverrideNote)
	note.Adjudication = strings.TrimSpace(note.Adjudication)
	note.AdjudicationBy = strings.TrimSpace(note.AdjudicationBy)
	note.AdjudicationReason = strings.TrimSpace(note.AdjudicationReason)
	note.AdjudicationNote = strings.TrimSpace(note.AdjudicationNote)
	var engDir string
	var err error
	if note.Counterevidence == "" && note.Assumptions == "" && note.ClaimType == "" && note.Quote == "" && note.ControlRequest == "" && len(note.ControlEvidenceIDs) == 0 && !note.ContradictionOverride && note.Adjudication == "" {
		engDir, err = s.EngagementDir(ctx, taskID)
		if err != nil || engDir == "" {
			return nil
		}
		path := filepath.Join(engDir, "finding_notes.json")
		if _, stErr := os.Stat(path); stErr != nil {
			return nil
		}
		var current map[string]findingSupplementalNote
		return s.updateJSONFile(path, &current, func(exists bool) (any, error) {
			if current == nil {
				current = map[string]findingSupplementalNote{}
			}
			delete(current, findingID)
			return current, nil
		})
	}
	engDir, err = s.EnsureEngagementDir(ctx, taskID)
	if err != nil {
		return err
	}
	path := filepath.Join(engDir, "finding_notes.json")
	var current map[string]findingSupplementalNote
	return s.updateJSONFile(path, &current, func(exists bool) (any, error) {
		if current == nil {
			current = map[string]findingSupplementalNote{}
		}
		current[findingID] = note
		return current, nil
	})
}

func (s *Store) enrichFindingNotes(ctx context.Context, findings []Finding) {
	if len(findings) == 0 {
		return
	}
	byTask := map[string]map[string]findingSupplementalNote{}
	for i := range findings {
		tid := strings.TrimSpace(findings[i].TaskID)
		if tid == "" {
			continue
		}
		notes, loaded := byTask[tid]
		if !loaded {
			notes = map[string]findingSupplementalNote{}
			if engDir, err := s.EngagementDir(ctx, tid); err == nil && engDir != "" {
				_, _ = s.readJSONFile(filepath.Join(engDir, "finding_notes.json"), &notes)
			}
			byTask[tid] = notes
		}
		if note, ok := notes[findings[i].ID]; ok {
			findings[i].Counterevidence = note.Counterevidence
			findings[i].Assumptions = note.Assumptions
			findings[i].ClaimType = note.ClaimType
			findings[i].Quote = note.Quote
			findings[i].ControlRequest = note.ControlRequest
			findings[i].ControlEvidenceIDs = append([]string(nil), note.ControlEvidenceIDs...)
			findings[i].ContradictionOverride = note.ContradictionOverride
			findings[i].ContradictionOverrideBy = note.ContradictionOverrideBy
			findings[i].ContradictionOverrideReason = note.ContradictionOverrideReason
			findings[i].ContradictionOverrideNote = note.ContradictionOverrideNote
			findings[i].ContradictionOverrideAt = note.ContradictionOverrideAt
			findings[i].Adjudication = note.Adjudication
			findings[i].AdjudicationBy = note.AdjudicationBy
			findings[i].AdjudicationReason = note.AdjudicationReason
			findings[i].AdjudicationNote = note.AdjudicationNote
			findings[i].AdjudicationAt = note.AdjudicationAt
		}
	}
}

// DeleteFinding removes one finding.
func (s *Store) DeleteFinding(ctx context.Context, id string) error {
	var taskID string
	_ = s.db.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id = ?`, id).Scan(&taskID)
	res, err := s.db.ExecContext(ctx, `DELETE FROM findings WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if taskID != "" {
		_ = s.saveFindingNotes(ctx, taskID, id, findingSupplementalNote{})
	}
	return nil
}

// FindingCount returns the number of findings attached to a task.
func (s *Store) FindingCount(ctx context.Context, taskID string) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings WHERE task_id = ? AND status NOT IN ('false_positive','duplicate')`, taskID).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// Evidence

// AddEvidence stores an evidence artifact, offloading payloads >16 KiB to CAS blobs.
func (s *Store) AddEvidence(ctx context.Context, evidence Evidence) (Evidence, error) {
	evidence.TaskID = strings.TrimSpace(evidence.TaskID)
	if evidence.TaskID == "" {
		return Evidence{}, fmt.Errorf("evidence task is required")
	}
	evidence.ID = strings.TrimSpace(evidence.ID)
	if evidence.ID == "" {
		evidence.ID = NewID("evd")
	}
	if err := ValidateEvidenceID(evidence.ID); err != nil {
		return Evidence{}, err
	}
	if evidence.Kind == "" {
		evidence.Kind = EvidenceNote
	}
	if cat := NormalizeEvidenceCategory(evidence.Category); cat != "" {
		evidence.Category = cat
	} else if evidence.FindingID != "" {
		evidence.Category = EvidenceCategoryFindingProof
	} else {
		evidence.Category = EvidenceCategorySurfaceProof
	}
	// Fail safe: evidence is only TrustTarget when the caller explicitly proves
	// it came from captured target traffic or a raw artifact. Model-authored or
	// otherwise unclassified content defaults to untrusted.
	if evidence.Trust == "" {
		evidence.Trust = TrustUntrusted
	}
	if evidence.RedactionState == "" {
		evidence.RedactionState = "redacted"
	}
	if evidence.VerificationStatus == "" {
		evidence.VerificationStatus = "unverified"
	}
	now := time.Now().UTC()
	if evidence.CreatedAt.IsZero() {
		evidence.CreatedAt = now
	}
	if evidence.CapturedAt.IsZero() {
		evidence.CapturedAt = evidence.CreatedAt
	}
	if evidence.Content != "" {
		raw := []byte(evidence.Content)
		if evidence.SHA256 == "" {
			sum := sha256.Sum256(raw)
			evidence.SHA256 = hex.EncodeToString(sum[:])
		}
		if evidence.Size == 0 {
			evidence.Size = int64(len(raw))
		}
		if len(raw) > InlineBlobMaxBytes {
			blobRef, shaHex, err := s.PutBlob(ctx, raw)
			if err != nil {
				return Evidence{}, err
			}
			evidence.BlobRef = blobRef
			evidence.SHA256 = shaHex
			evidence.Content = truncateRunes(evidence.Content, 4096)
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO evidence
		(id, task_id, finding_id, run_id, session_id, artifact_id, blob_ref, kind, category, title,
		 claim, repro_cmd, content, meta_json, path, sha256, size, source_tool, host, trust,
		 redaction_state, verification_status, verifier_run_id, runtime_id, via_runtime_id, captured_at, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		evidence.ID, evidence.TaskID, evidence.FindingID, evidence.RunID, evidence.SessionID,
		evidence.ArtifactID, evidence.BlobRef, evidence.Kind, evidence.Category, evidence.Title,
		evidence.Claim, evidence.ReproCmd, evidence.Content, marshalEvidenceMeta(evidence.Meta),
		evidence.Path, evidence.SHA256, evidence.Size, evidence.SourceTool, evidence.Host,
		evidence.Trust, evidence.RedactionState, evidence.VerificationStatus,
		evidence.VerifierRunID, evidence.RuntimeID, evidence.ViaRuntimeID,
		ms(evidence.CapturedAt), ms(evidence.CreatedAt)); err != nil {
		return Evidence{}, err
	}
	_ = s.SyncEvidenceDocument(ctx, evidence.TaskID, evidence.ID)
	_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID:       evidence.TaskID,
		Kind:         "evidence_added",
		EvidenceID:   evidence.ID,
		SessionID:    evidence.SessionID,
		RuntimeID:    evidence.RuntimeID,
		ViaRuntimeID: evidence.ViaRuntimeID,
		Summary:      evidence.Title,
	})
	return evidence, nil
}

// ListEvidence returns evidence for a task and/or finding, newest first.
func (s *Store) ListEvidence(ctx context.Context, taskID, findingID string, limit int) ([]Evidence, error) {
	limit = clampLimit(limit, 500)
	clauses := []string{"1=1"}
	var args []any
	if taskID != "" {
		clauses = append(clauses, "task_id = ?")
		args = append(args, taskID)
	}
	if findingID != "" {
		clauses = append(clauses, "(finding_id = ? OR id IN (SELECT evidence_id FROM evidence_links WHERE target_kind = 'finding' AND target_id = ?))")
		args = append(args, findingID, findingID)
	}
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, finding_id, run_id, session_id,
		artifact_id, blob_ref, kind, category, title, claim, repro_cmd, content, meta_json,
		path, sha256, size, source_tool, host, trust, redaction_state, verification_status,
		verifier_run_id, runtime_id, via_runtime_id, captured_at, created_at
		FROM evidence WHERE `+strings.Join(clauses, " AND ")+` ORDER BY created_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Evidence
	for rows.Next() {
		var e Evidence
		var metaRaw string
		var captured, created int64
		if err := rows.Scan(&e.ID, &e.TaskID, &e.FindingID, &e.RunID, &e.SessionID,
			&e.ArtifactID, &e.BlobRef, &e.Kind, &e.Category, &e.Title, &e.Claim, &e.ReproCmd,
			&e.Content, &metaRaw, &e.Path, &e.SHA256, &e.Size, &e.SourceTool, &e.Host,
			&e.Trust, &e.RedactionState, &e.VerificationStatus, &e.VerifierRunID,
			&e.RuntimeID, &e.ViaRuntimeID, &captured, &created); err != nil {
			return nil, err
		}
		e.Meta = unmarshalEvidenceMeta(metaRaw)
		e.CapturedAt = fromMS(captured)
		e.CreatedAt = fromMS(created)
		items = append(items, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	s.enrichEvidenceList(ctx, items)
	return items, nil
}

// GetEvidence loads a single evidence item by ID and enriches its links/metadata.
func (s *Store) GetEvidence(ctx context.Context, id string) (Evidence, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return Evidence{}, ErrNotFound
	}
	var e Evidence
	var metaRaw string
	var captured, created int64
	err := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, finding_id, run_id, session_id,
		artifact_id, blob_ref, kind, category, title, claim, repro_cmd, content, meta_json,
		path, sha256, size, source_tool, host, trust, redaction_state, verification_status,
		verifier_run_id, runtime_id, via_runtime_id, captured_at, created_at
		FROM evidence WHERE id = ?`, id).
		Scan(&e.ID, &e.TaskID, &e.FindingID, &e.RunID, &e.SessionID,
			&e.ArtifactID, &e.BlobRef, &e.Kind, &e.Category, &e.Title, &e.Claim, &e.ReproCmd,
			&e.Content, &metaRaw, &e.Path, &e.SHA256, &e.Size, &e.SourceTool, &e.Host,
			&e.Trust, &e.RedactionState, &e.VerificationStatus, &e.VerifierRunID,
			&e.RuntimeID, &e.ViaRuntimeID, &captured, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return Evidence{}, ErrNotFound
	}
	if err != nil {
		return Evidence{}, err
	}
	e.Meta = unmarshalEvidenceMeta(metaRaw)
	e.CapturedAt = fromMS(captured)
	e.CreatedAt = fromMS(created)
	list := []Evidence{e}
	s.enrichEvidenceList(ctx, list)
	return list[0], nil
}

// ---------------------------------------------------------------------------
// Approvals

// CreateApproval records a pending tool approval, deduplicating on tool_use_id.
func (s *Store) CreateApproval(ctx context.Context, approval Approval) (Approval, error) {
	if approval.ID == "" {
		approval.ID = NewID("apv")
	}
	if approval.Status == "" {
		approval.Status = ApprovalPending
	}
	if approval.CreatedAt.IsZero() {
		approval.CreatedAt = time.Now()
	}
	if approval.ToolUseID != "" {
		row := s.db.QueryRowContext(ctx, `SELECT id, task_id, session_id, turn_id, tool_use_id, tool_name,
			tool_input, risk_level, risk_reason, status, decision, feedback, decided_by, decided_at, created_at
			FROM approvals WHERE tool_use_id = ? AND session_id = ? ORDER BY created_at DESC LIMIT 1`,
			approval.ToolUseID, approval.SessionID)
		got, err := scanApproval(row)
		if err == nil {
			return got, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return Approval{}, err
		}
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO approvals
		(id, task_id, session_id, turn_id, tool_use_id, tool_name, tool_input, risk_level, risk_reason,
		 status, decision, feedback, decided_by, decided_at, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		approval.ID, approval.TaskID, approval.SessionID, approval.TurnID, approval.ToolUseID,
		approval.ToolName, approval.ToolInput, approval.RiskLevel, approval.RiskReason, approval.Status,
		approval.Decision, approval.Feedback, approval.DecidedBy, msPtr(approval.DecidedAt),
		ms(approval.CreatedAt)); err != nil {
		return Approval{}, err
	}
	return approval, nil
}

// ListApprovals returns approvals filtered by task/status, newest first.
func (s *Store) ListApprovals(ctx context.Context, taskID, status string, limit int) ([]Approval, error) {
	limit = clampLimit(limit, 500)
	clauses := []string{"1=1"}
	var args []any
	if taskID != "" {
		clauses = append(clauses, "task_id = ?")
		args = append(args, taskID)
	}
	if status != "" && status != "all" {
		clauses = append(clauses, "status = ?")
		args = append(args, status)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id, task_id, session_id, turn_id, tool_use_id, tool_name,
		tool_input, risk_level, risk_reason, status, decision, feedback, decided_by, decided_at, created_at
		FROM approvals WHERE `+strings.Join(clauses, " AND ")+
		` ORDER BY created_at DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, a)
	}
	return items, rows.Err()
}

// GetApproval loads one approval record by ID.
func (s *Store) GetApproval(ctx context.Context, id string) (Approval, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, task_id, session_id, turn_id, tool_use_id, tool_name,
		tool_input, risk_level, risk_reason, status, decision, feedback, decided_by, decided_at, created_at
		FROM approvals WHERE id = ?`, strings.TrimSpace(id))
	app, err := scanApproval(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Approval{}, ErrNotFound
	}
	return app, err
}

// UpdatePendingApprovalInput replaces tool_input on a still-pending approval
// when an operator uses Edit & Allow before resolving it.
func (s *Store) UpdatePendingApprovalInput(ctx context.Context, id, modifiedInput string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET tool_input = ? WHERE id = ? AND status = ?`,
		modifiedInput, strings.TrimSpace(id), ApprovalPending)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DecideApproval records approve/deny (plus optional operator feedback) for a
// pending approval.
func (s *Store) DecideApproval(ctx context.Context, id, decision, by, feedback string) (Approval, error) {
	status := ApprovalDenied
	if decision == ApprovalApproved {
		status = ApprovalApproved
	}
	if decision != ApprovalApproved && decision != ApprovalDenied {
		return Approval{}, fmt.Errorf("invalid approval decision %q", decision)
	}
	res, err := s.db.ExecContext(ctx, `UPDATE approvals SET status = ?, decision = ?, feedback = ?,
		decided_by = ?, decided_at = ? WHERE id = ? AND status = ?`,
		status, decision, strings.TrimSpace(feedback), by, ms(time.Now()), id, ApprovalPending)
	if err != nil {
		return Approval{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return Approval{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT id, task_id, session_id, turn_id, tool_use_id, tool_name,
		tool_input, risk_level, risk_reason, status, decision, feedback, decided_by, decided_at, created_at
		FROM approvals WHERE id = ?`, id)
	return scanApproval(row)
}

// PendingApprovalCount counts pending approvals (optionally for one task).
func (s *Store) PendingApprovalCount(ctx context.Context, taskID string) (int, error) {
	var n int
	var err error
	if taskID == "" {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE status = 'pending'`).Scan(&n)
	} else {
		err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM approvals WHERE status = 'pending' AND task_id = ?`,
			taskID).Scan(&n)
	}
	return n, err
}

// ---------------------------------------------------------------------------
// Traffic

const trafficSelectColumns = `id, task_id, method, url, host, path, status_code,
		request_headers, request_body, response_headers, response_body,
		request_blob_ref, response_blob_ref, is_binary, duration_ms, source,
		proxy_profile, identity_role, runtime_id, via_runtime_id, created_at`

// isBinaryPayload inspects up to the first 4096 bytes of raw and returns true
// when it contains NUL (\x00), invalid UTF-8 (ignoring a multi-byte rune split
// strictly at the 4096-byte sample boundary), or >30% non-whitespace ASCII
// control characters.
func isBinaryPayload(raw string) bool {
	if len(raw) == 0 {
		return false
	}
	sample := []byte(raw)
	truncated := false
	if len(sample) > trafficBinarySample {
		sample = sample[:trafficBinarySample]
		truncated = true
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	ctrlCount := 0
	for i := 0; i < len(sample); {
		b := sample[i]
		if b < 0x80 {
			if (b < 32 && b != '\t' && b != '\n' && b != '\r' && b != '\v' && b != '\f') || b == 0x7f {
				ctrlCount++
			}
			i++
			continue
		}
		if truncated && len(sample)-i < utf8.UTFMax && !utf8.FullRune(sample[i:]) {
			break
		}
		r, width := utf8.DecodeRune(sample[i:])
		if r == utf8.RuneError && width == 1 {
			return true
		}
		i += width
	}
	return float64(ctrlCount)/float64(len(sample)) > 0.30
}

// truncateUTF8Bytes returns at most maxBytes of s while backing up across any
// incomplete multi-byte UTF-8 trailing sequence.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && end > maxBytes-utf8.UTFMax && !utf8.RuneStart(s[end]) {
		end--
	}
	if end == 0 {
		return s[:maxBytes]
	}
	return s[:end]
}

func formatBinaryPreview(raw string, blobRef string) string {
	return fmt.Sprintf("[binary payload: %d bytes, blob=%s]", len(raw), blobRef)
}

// AddTraffic records an HTTP exchange, detecting binary request/response bodies,
// offloading oversized (>256 KiB, or >16 KiB binary) payloads to CAS blobs
// outside the write transaction, and indexing text metadata/bodies in traffic_fts.
func (s *Store) AddTraffic(ctx context.Context, traffic Traffic) (Traffic, error) {
	if traffic.ID == "" {
		traffic.ID = NewID("trf")
	}
	if traffic.CreatedAt.IsZero() {
		traffic.CreatedAt = time.Now()
	}
	if traffic.Method == "" {
		traffic.Method = "GET"
	}
	traffic = RedactTraffic(traffic)
	host := traffic.Host
	if host == "" {
		host = hostFromURL(traffic.URL)
	}
	traffic.Host = host

	origReqBody := traffic.RequestBody
	origRespBody := traffic.ResponseBody
	reqBinary := isBinaryPayload(origReqBody)
	respBinary := isBinaryPayload(origRespBody)
	traffic.IsBinary = traffic.IsBinary || reqBinary || respBinary

	inlineReqBody := origReqBody
	reqBlobRef := strings.TrimSpace(traffic.RequestBlobRef)
	if len(origReqBody) > TrafficInlineMaxBytes || (traffic.IsBinary && len(origReqBody) > InlineBlobMaxBytes) {
		ref, _, err := s.PutBlob(ctx, []byte(origReqBody))
		if err != nil {
			return Traffic{}, fmt.Errorf("spill traffic request body to blob: %w", err)
		}
		reqBlobRef = ref
		if reqBinary {
			inlineReqBody = formatBinaryPreview(origReqBody, ref)
		} else {
			inlineReqBody = truncateUTF8Bytes(origReqBody, InlineBlobMaxBytes)
		}
	}

	inlineRespBody := origRespBody
	respBlobRef := strings.TrimSpace(traffic.ResponseBlobRef)
	if len(origRespBody) > TrafficInlineMaxBytes || (traffic.IsBinary && len(origRespBody) > InlineBlobMaxBytes) {
		ref, _, err := s.PutBlob(ctx, []byte(origRespBody))
		if err != nil {
			return Traffic{}, fmt.Errorf("spill traffic response body to blob: %w", err)
		}
		respBlobRef = ref
		if respBinary {
			inlineRespBody = formatBinaryPreview(origRespBody, ref)
		} else {
			inlineRespBody = truncateUTF8Bytes(origRespBody, InlineBlobMaxBytes)
		}
	}

	ftsReqBody := ""
	if !reqBinary {
		ftsReqBody = truncateUTF8Bytes(origReqBody, TrafficInlineMaxBytes)
	}
	ftsRespBody := ""
	if !respBinary {
		ftsRespBody = truncateUTF8Bytes(origRespBody, TrafficInlineMaxBytes)
	}

	traffic.RequestBody = inlineReqBody
	traffic.ResponseBody = inlineRespBody
	traffic.RequestBlobRef = reqBlobRef
	traffic.ResponseBlobRef = respBlobRef

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, ierr := tx.ExecContext(ctx, `INSERT INTO traffic
			(id, task_id, method, url, host, path, status_code, request_headers, request_body,
			 response_headers, response_body, request_blob_ref, response_blob_ref, is_binary,
			 duration_ms, source, proxy_profile, identity_role, runtime_id, via_runtime_id, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			traffic.ID, traffic.TaskID, traffic.Method, traffic.URL, host, traffic.Path, traffic.StatusCode,
			traffic.RequestHeaders, traffic.RequestBody, traffic.ResponseHeaders, traffic.ResponseBody,
			traffic.RequestBlobRef, traffic.ResponseBlobRef, boolInt(traffic.IsBinary),
			traffic.DurationMS, traffic.Source, traffic.ProxyProfile, traffic.IdentityRole,
			traffic.RuntimeID, traffic.ViaRuntimeID, ms(traffic.CreatedAt)); ierr != nil {
			return ierr
		}
		_, ferr := tx.ExecContext(ctx, `INSERT INTO traffic_fts
			(traffic_id, task_id, url, request_headers, request_body, response_headers, response_body)
			VALUES(?,?,?,?,?,?,?)`,
			traffic.ID, traffic.TaskID, traffic.URL, traffic.RequestHeaders, ftsReqBody,
			traffic.ResponseHeaders, ftsRespBody)
		return ferr
	})
	if err != nil {
		return Traffic{}, err
	}
	if !traffic.IsBinary && strings.TrimSpace(traffic.TaskID) != "" {
		trimmedResp := strings.TrimSpace(origRespBody)
		if strings.HasPrefix(trimmedResp, "{") || strings.HasPrefix(trimmedResp, "[") {
			if objs := ExtractResourceIDsFromJSON(traffic.URL, trimmedResp); len(objs) > 0 {
				_, _ = s.UpsertResourceObjects(ctx, traffic.TaskID, traffic.IdentityRole, "", traffic.URL, traffic.ID, objs)
			}
		}
	}
	return traffic, nil
}

// RecordTraffic is an alias for AddTraffic that records an HTTP exchange and
// extracts observed JSON resource identifiers into the object dataflow graph.
func (s *Store) RecordTraffic(ctx context.Context, item Traffic) (Traffic, error) {
	return s.AddTraffic(ctx, item)
}

// ListTrafficAll returns traffic for evidence export without the UI-facing 500
// row clamp. Callers pass an explicit upper bound (ExportBundle uses 100000).
func (s *Store) ListTrafficAll(ctx context.Context, taskID string, limit int) ([]Traffic, error) {
	if limit <= 0 || limit > 100000 {
		limit = 100000
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+trafficSelectColumns+`
		FROM traffic WHERE task_id = ? ORDER BY created_at ASC LIMIT ?`, strings.TrimSpace(taskID), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Traffic, 0)
	for rows.Next() {
		t, err := scanTraffic(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// fts5LiteralPhrase escapes double quotes and strips NUL bytes so an arbitrary
// user search string is evaluated as a literal substring phrase by FTS5 trigram.
func fts5LiteralPhrase(q string) string {
	clean := strings.ReplaceAll(q, "\x00", "")
	return `"` + strings.ReplaceAll(clean, `"`, `""`) + `"`
}

func (s *Store) ListTraffic(ctx context.Context, filter TrafficFilter) ([]Traffic, error) {
	limit := clampLimit(filter.Limit, 500)
	clauses := []string{"1=1"}
	var args []any
	if taskID := strings.TrimSpace(filter.TaskID); taskID != "" {
		clauses = append(clauses, "task_id = ?")
		args = append(args, taskID)
	}
	if rtID := strings.TrimSpace(filter.RuntimeID); rtID != "" && rtID != "all" {
		clauses = append(clauses, "(runtime_id = ? OR via_runtime_id = ?)")
		args = append(args, rtID, rtID)
	}
	if host := strings.TrimSpace(filter.Host); host != "" {
		// Traffic rows store the authority as seen in the URL, which includes
		// an explicit non-default port (lab-target:8080). Agents commonly pass
		// the bare hostname when searching, so match both the exact authority
		// and the same host with any port suffix.
		hostLen := utf8.RuneCountInString(host)
		clauses = append(clauses, "(host = ? OR (substr(host, 1, ?) = ? AND substr(host, ?, 1) = ':'))")
		args = append(args, host, hostLen, host, hostLen+1)
	}
	if filter.Status > 0 {
		clauses = append(clauses, "status_code = ?")
		args = append(args, filter.Status)
	}
	if q := strings.TrimSpace(filter.Query); q != "" {
		cleanQ := strings.ReplaceAll(q, "\x00", "")
		if utf8.RuneCountInString(cleanQ) >= 3 {
			phrase := fts5LiteralPhrase(cleanQ)
			like := "%" + cleanQ + "%"
			clauses = append(clauses, "(id IN (SELECT traffic_id FROM traffic_fts WHERE traffic_fts MATCH ?) OR host LIKE ? OR runtime_id LIKE ?)")
			args = append(args, phrase, like, like)
		} else if cleanQ != "" {
			like := "%" + cleanQ + "%"
			clauses = append(clauses, "(url LIKE ? OR host LIKE ? OR runtime_id LIKE ? OR request_headers LIKE ? OR response_headers LIKE ? OR (is_binary = 0 AND (request_body LIKE ? OR response_body LIKE ?)))")
			args = append(args, like, like, like, like, like, like, like)
		}
	}
	args = append(args, limit, clampOffset(filter.Offset))
	rows, err := s.db.QueryContext(ctx, `SELECT `+trafficSelectColumns+`
		FROM traffic WHERE `+strings.Join(clauses, " AND ")+` ORDER BY created_at DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Traffic
	for rows.Next() {
		t, err := scanTraffic(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, t)
	}
	return items, rows.Err()
}

// GetTraffic loads one exchange, transparently restoring full non-binary text
// bodies when spilled to CAS blobs while preserving RequestBlobRef/ResponseBlobRef.
func (s *Store) GetTraffic(ctx context.Context, id string) (Traffic, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+trafficSelectColumns+`
		FROM traffic WHERE id = ?`, id)
	t, err := scanTraffic(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Traffic{}, ErrNotFound
	}
	if err != nil {
		return Traffic{}, err
	}
	if t.RequestBlobRef != "" {
		if raw, berr := s.GetBlob(ctx, t.RequestBlobRef); berr == nil && !isBinaryPayload(string(raw)) {
			t.RequestBody = string(raw)
		}
	}
	if t.ResponseBlobRef != "" {
		if raw, berr := s.GetBlob(ctx, t.ResponseBlobRef); berr == nil && !isBinaryPayload(string(raw)) {
			t.ResponseBody = string(raw)
		}
	}
	return t, nil
}

// DeleteTraffic removes one exchange or, with an empty id, all of a task's
// from both traffic and traffic_fts.
func (s *Store) DeleteTraffic(ctx context.Context, id, taskID string) error {
	if id != "" {
		return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_fts WHERE traffic_id = ?`, id); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM traffic WHERE id = ?`, id)
			return err
		})
	}
	if taskID == "" {
		return fmt.Errorf("traffic id or task id is required")
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_fts WHERE task_id = ?`, taskID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM traffic WHERE task_id = ?`, taskID)
		return err
	})
}

// ---------------------------------------------------------------------------
// Reports (<engDir>/reports/index.json + <engDir>/reports/<rpt_id>.{md,html,csv})

func reportFormatExt(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "html":
		return "html"
	case "csv":
		return "csv"
	default:
		return "md"
	}
}

func (s *Store) reportsDirForTask(ctx context.Context, taskID string, create bool) (string, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		root := s.WorkspaceRoot()
		if root == "" {
			return "", fmt.Errorf("store workspace root is unavailable")
		}
		dir := filepath.Join(root, "reports")
		if create {
			if err := ensurePrivateDir(dir); err != nil {
				return "", err
			}
		}
		return dir, nil
	}
	resolvedID, _ := s.resolveEngagementTask(ctx, taskID)
	if create {
		engDir, err := s.EnsureEngagementDir(ctx, resolvedID, "reports")
		if err != nil {
			return "", err
		}
		return filepath.Join(engDir, "reports"), nil
	}
	engDir, err := s.EngagementDir(ctx, resolvedID)
	if err != nil {
		return "", err
	}
	return filepath.Join(engDir, "reports"), nil
}

func (s *Store) allReportDirs() ([]string, error) {
	dirs, err := s.ListEngagementDirs()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(dirs)+1)
	for _, d := range dirs {
		out = append(out, filepath.Join(d, "reports"))
	}
	if root := s.WorkspaceRoot(); root != "" {
		out = append(out, filepath.Join(root, "reports"))
	}
	return out, nil
}

func writePrivateTextFile(path, content string) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-rpt-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.WriteString(content); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

// AddReport stores a rendered report.
func (s *Store) AddReport(ctx context.Context, report Report) (Report, error) {
	report.TaskID = strings.TrimSpace(report.TaskID)
	if report.TaskID != "" {
		resolvedID, _ := s.resolveEngagementTask(ctx, report.TaskID)
		report.TaskID = resolvedID
	}
	if report.ID == "" {
		report.ID = NewID("rpt")
	}
	if !safeEngagementSlugRE.MatchString(report.ID) {
		return Report{}, fmt.Errorf("invalid report id %q", report.ID)
	}
	if report.Title == "" {
		report.Title = "渗透测试报告"
	}
	if report.Format == "" {
		report.Format = "markdown"
	}
	if report.CreatedAt.IsZero() {
		report.CreatedAt = time.Now()
	}
	if report.TaskID != "" {
		if version, verr := s.TaskEvidenceVersion(ctx, report.TaskID); verr == nil {
			report.EvidenceVersion = version
		}
	}
	report.Stale = false
	reportsDir, err := s.reportsDirForTask(ctx, report.TaskID, true)
	if err != nil {
		return Report{}, err
	}
	ext := reportFormatExt(report.Format)
	payloadPath := filepath.Join(reportsDir, report.ID+"."+ext)
	if err := writePrivateTextFile(payloadPath, report.Content); err != nil {
		return Report{}, err
	}
	meta := report
	meta.Content = ""
	indexPath := filepath.Join(reportsDir, "index.json")
	var entries []Report
	if err := s.updateJSONFile(indexPath, &entries, func(_ bool) (any, error) {
		for i := range entries {
			if entries[i].ID == meta.ID {
				entries[i] = meta
				return entries, nil
			}
		}
		entries = append(entries, meta)
		return entries, nil
	}); err != nil {
		return Report{}, err
	}
	return report, nil
}

// ListReports returns report metadata (content omitted), newest first.
func (s *Store) ListReports(ctx context.Context, taskID string, limit int) ([]Report, error) {
	limit = clampLimit(limit, 100)
	var reportDirs []string
	if tid := strings.TrimSpace(taskID); tid != "" {
		dir, err := s.reportsDirForTask(ctx, tid, false)
		if err != nil {
			return nil, err
		}
		reportDirs = []string{dir}
	} else {
		var err error
		reportDirs, err = s.allReportDirs()
		if err != nil {
			return nil, err
		}
	}

	var items []Report
	versions := map[string]string{}
	for _, dir := range reportDirs {
		var entries []Report
		ok, err := s.readJSONFile(filepath.Join(dir, "index.json"), &entries)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		for _, r := range entries {
			r.Content = ""
			if r.TaskID != "" {
				current, ok := versions[r.TaskID]
				if !ok {
					current, _ = s.TaskEvidenceVersion(ctx, r.TaskID)
					versions[r.TaskID] = current
				}
				r.Stale = r.EvidenceVersion != "" && current != "" && r.EvidenceVersion != current
			}
			items = append(items, r)
		}
	}
	for i, j := 0, len(items)-1; i < j; i, j = i+1, j-1 {
		items[i], items[j] = items[j], items[i]
	}
	sort.SliceStable(items, func(i, j int) bool {
		return items[i].CreatedAt.After(items[j].CreatedAt)
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items, nil
}

// GetReport loads a full report.
func (s *Store) GetReport(ctx context.Context, id string) (Report, error) {
	id = strings.TrimSpace(id)
	if id == "" || !safeEngagementSlugRE.MatchString(id) {
		return Report{}, ErrNotFound
	}
	reportDirs, err := s.allReportDirs()
	if err != nil {
		return Report{}, err
	}
	for _, dir := range reportDirs {
		var entries []Report
		ok, rerr := s.readJSONFile(filepath.Join(dir, "index.json"), &entries)
		if rerr != nil {
			return Report{}, rerr
		}
		if !ok {
			continue
		}
		for _, r := range entries {
			if r.ID != id {
				continue
			}
			for _, ext := range []string{reportFormatExt(r.Format), "md", "html", "csv"} {
				if raw, ferr := os.ReadFile(filepath.Join(dir, r.ID+"."+ext)); ferr == nil {
					r.Content = string(raw)
					if r.TaskID != "" {
						if current, verr := s.TaskEvidenceVersion(ctx, r.TaskID); verr == nil {
							r.Stale = r.EvidenceVersion != "" && current != "" && r.EvidenceVersion != current
						}
					}
					return r, nil
				}
			}
			if r.TaskID != "" {
				if current, verr := s.TaskEvidenceVersion(ctx, r.TaskID); verr == nil {
					r.Stale = r.EvidenceVersion != "" && current != "" && r.EvidenceVersion != current
				}
			}
			return r, nil
		}
	}
	return Report{}, ErrNotFound
}

// DeleteReport removes one report.
func (s *Store) DeleteReport(_ context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" || !safeEngagementSlugRE.MatchString(id) {
		return nil
	}
	reportDirs, err := s.allReportDirs()
	if err != nil {
		return err
	}
	for _, dir := range reportDirs {
		indexPath := filepath.Join(dir, "index.json")
		if _, serr := os.Stat(indexPath); errors.Is(serr, os.ErrNotExist) {
			continue
		}
		var entries []Report
		var foundFormat string
		var matched bool
		if err := s.updateJSONFile(indexPath, &entries, func(exists bool) (any, error) {
			if !exists {
				return entries, nil
			}
			out := make([]Report, 0, len(entries))
			for _, r := range entries {
				if r.ID == id {
					matched = true
					foundFormat = r.Format
					continue
				}
				out = append(out, r)
			}
			return out, nil
		}); err != nil {
			return err
		}
		if matched {
			for _, ext := range []string{reportFormatExt(foundFormat), "md", "html", "csv"} {
				_ = os.Remove(filepath.Join(dir, id+"."+ext))
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Activity (<WorkspaceLogsDir()>/global_activities.jsonl + <engDir>/activities.jsonl)

const maxGlobalActivitiesLogLines = 10000

func (s *Store) activitySeqFloorFromFiles() int64 {
	var maxSeq int64
	if logsDir := s.WorkspaceLogsDir(); logsDir != "" {
		if items, err := readJSONLines[Activity](s, filepath.Join(logsDir, "global_activities.jsonl")); err == nil {
			for _, a := range items {
				if a.Seq > maxSeq {
					maxSeq = a.Seq
				}
			}
		}
	}
	if dirs, err := s.ListEngagementDirs(); err == nil {
		for _, dir := range dirs {
			if items, rerr := readJSONLines[Activity](s, filepath.Join(dir, "activities.jsonl")); rerr == nil {
				for _, a := range items {
					if a.Seq > maxSeq {
						maxSeq = a.Seq
					}
				}
			}
		}
	}
	return maxSeq
}

func (s *Store) nextActivitySeqLocked(ctx context.Context) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var floor int64
	if !s.activitySeqInit {
		floor = s.activitySeqFloorFromFiles()
		s.activitySeqInit = true
	}
	var next int64
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var cur int64
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(val, 0) FROM workspace_counters WHERE name = 'activity_seq'`).Scan(&cur)
		if floor > cur {
			cur = floor
		}
		if mem := s.activitySeq.Load(); mem > cur {
			cur = mem
		}
		next = cur + 1
		_, uerr := tx.ExecContext(ctx,
			`INSERT INTO workspace_counters(name, val) VALUES('activity_seq', ?)
			 ON CONFLICT(name) DO UPDATE SET val = CASE WHEN excluded.val > workspace_counters.val THEN excluded.val ELSE workspace_counters.val END`,
			next)
		return uerr
	})
	if err != nil {
		return 0, err
	}
	s.activitySeq.Store(next)
	return next, nil
}

// AppendActivity appends one timeline event and returns its sequence number.
func (s *Store) AppendActivity(ctx context.Context, activity Activity) (int64, error) {
	activity.TaskID = strings.TrimSpace(activity.TaskID)
	if activity.TaskID != "" {
		resolvedID, _ := s.resolveEngagementTask(ctx, activity.TaskID)
		activity.TaskID = resolvedID
	}
	if activity.CreatedAt.IsZero() {
		activity.CreatedAt = time.Now()
	}

	s.activityMu.Lock()
	seq, seqErr := s.nextActivitySeqLocked(ctx)
	if seqErr != nil {
		s.activityMu.Unlock()
		return 0, seqErr
	}
	activity.Seq = seq

	logsDir := s.WorkspaceLogsDir()
	if logsDir == "" {
		s.activityMu.Unlock()
		return 0, fmt.Errorf("store workspace logs directory is unavailable")
	}
	globalPath := filepath.Join(logsDir, "global_activities.jsonl")
	gErr := appendAndBoundJSONLine(s, globalPath, activity, maxGlobalActivitiesLogLines)
	var tErr error
	if gErr == nil && activity.TaskID != "" {
		var engDir string
		engDir, tErr = s.EnsureEngagementDir(ctx, activity.TaskID)
		if tErr == nil {
			tErr = s.appendJSONLine(filepath.Join(engDir, "activities.jsonl"), activity)
		}
	}
	s.activityMu.Unlock()

	if gErr != nil {
		return 0, gErr
	}
	if tErr != nil {
		return 0, tErr
	}
	return seq, nil
}

// ListActivity returns up to limit events with seq > afterSeq, oldest first.
func (s *Store) ListActivity(ctx context.Context, taskID string, afterSeq int64, limit int) ([]Activity, error) {
	limit = clampLimit(limit, 200)
	tid := strings.TrimSpace(taskID)
	var raw []Activity
	if tid != "" {
		resolvedID, _ := s.resolveEngagementTask(ctx, tid)
		tid = resolvedID
		engDir, err := s.EngagementDir(ctx, tid)
		if err != nil {
			return nil, err
		}
		var rerr error
		raw, rerr = readJSONLines[Activity](s, filepath.Join(engDir, "activities.jsonl"))
		if rerr != nil {
			return nil, rerr
		}
	} else {
		logsDir := s.WorkspaceLogsDir()
		if logsDir != "" {
			var rerr error
			raw, rerr = readJSONLines[Activity](s, filepath.Join(logsDir, "global_activities.jsonl"))
			if rerr != nil {
				return nil, rerr
			}
		}
		if len(raw) == 0 {
			if dirs, derr := s.ListEngagementDirs(); derr == nil {
				seenSeq := map[int64]bool{}
				for _, dir := range dirs {
					if items, rerr := readJSONLines[Activity](s, filepath.Join(dir, "activities.jsonl")); rerr == nil {
						for _, a := range items {
							if !seenSeq[a.Seq] {
								seenSeq[a.Seq] = true
								raw = append(raw, a)
							}
						}
					}
				}
			}
		}
	}

	filtered := make([]Activity, 0, len(raw))
	for _, a := range raw {
		if a.Seq <= afterSeq {
			continue
		}
		if tid != "" && a.TaskID != "" && a.TaskID != tid {
			continue
		}
		filtered = append(filtered, a)
	}
	sort.SliceStable(filtered, func(i, j int) bool {
		return filtered[i].Seq < filtered[j].Seq
	})
	if len(filtered) > limit {
		filtered = filtered[len(filtered)-limit:]
	}
	return filtered, nil
}

// TaskForSession resolves the task bound to a chat session. The primary path
// is the legacy tasks.session_id pointer; when no task points at sessionID we
// fall back to a conversation row's task_id for compatibility with the
// Conversation/Session model. It must not be used as the primary authorization
// path for new code.
func (s *Store) TaskForSession(ctx context.Context, sessionID string) (Task, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return Task{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+taskSelectColumns+`
		FROM tasks WHERE session_id = ? ORDER BY created_at DESC LIMIT 1`, sessionID)
	task, err := scanTask(row)
	if err == nil {
		return task, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return Task{}, err
	}
	// Compatibility fallback: sessionID may be a durable conversation ID whose
	// task binding lives on conversations.task_id.
	var taskID string
	if cerr := s.db.QueryRowContext(ctx,
		`SELECT task_id FROM conversations WHERE id = ?`, sessionID).Scan(&taskID); cerr != nil {
		if errors.Is(cerr, sql.ErrNoRows) {
			return Task{}, ErrNotFound
		}
		return Task{}, cerr
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return Task{}, ErrNotFound
	}
	row = s.db.QueryRowContext(ctx, `SELECT `+taskSelectColumns+`
		FROM tasks WHERE id = ? LIMIT 1`, taskID)
	task, err = scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrNotFound
	}
	return task, err
}

// ---------------------------------------------------------------------------
// Graph

// UpsertGraphNode inserts or updates an exploration node.
func (s *Store) UpsertGraphNode(ctx context.Context, node GraphNode) (GraphNode, error) {
	if node.ID == "" {
		node.ID = NewID("nod")
	}
	if node.TaskID == "" {
		return GraphNode{}, fmt.Errorf("graph node task is required")
	}
	now := time.Now()
	if node.CreatedAt.IsZero() {
		node.CreatedAt = now
	}
	node.UpdatedAt = now
	payload := "{}"
	if node.Payload != nil {
		encoded, err := json.Marshal(node.Payload)
		if err != nil {
			return GraphNode{}, err
		}
		payload = string(encoded)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO graph_nodes
		(id, task_id, kind, title, status, payload_json, runtime_id, via_runtime_id, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET title = excluded.title, status = excluded.status,
		 payload_json = excluded.payload_json,
		 runtime_id = CASE WHEN excluded.runtime_id != '' THEN excluded.runtime_id ELSE graph_nodes.runtime_id END,
		 via_runtime_id = CASE WHEN excluded.via_runtime_id != '' THEN excluded.via_runtime_id ELSE graph_nodes.via_runtime_id END,
		 updated_at = excluded.updated_at`,
		node.ID, node.TaskID, node.Kind, node.Title, node.Status, payload, node.RuntimeID, node.ViaRuntimeID, ms(node.CreatedAt), ms(now)); err != nil {
		return GraphNode{}, err
	}
	_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID:       node.TaskID,
		Kind:         "graph_node_upserted",
		NodeID:       node.ID,
		RuntimeID:    node.RuntimeID,
		ViaRuntimeID: node.ViaRuntimeID,
		Summary:      node.Kind + ":" + node.Title,
	})
	return node, nil
}

// AddGraphEdge inserts an edge, ignoring duplicates.
func (s *Store) AddGraphEdge(ctx context.Context, edge GraphEdge) error {
	if edge.CreatedAt.IsZero() {
		edge.CreatedAt = time.Now()
	}
	_, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO graph_edges
		(task_id, src, dst, rel, created_at) VALUES(?,?,?,?,?)`,
		edge.TaskID, edge.Src, edge.Dst, edge.Rel, ms(edge.CreatedAt))
	if err == nil && strings.TrimSpace(edge.TaskID) != "" {
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:  edge.TaskID,
			Kind:    "graph_edge_added",
			Src:     edge.Src,
			Dst:     edge.Dst,
			Rel:     edge.Rel,
			Summary: fmt.Sprintf("%s -[%s]-> %s", edge.Src, edge.Rel, edge.Dst),
		})
	}
	return err
}

// GetGraph loads a task's exploration graph.
func (s *Store) GetGraph(ctx context.Context, taskID string) (Graph, error) {
	var graph Graph
	nodeRows, err := s.db.QueryContext(ctx, `SELECT id, task_id, kind, title, status, payload_json, runtime_id, via_runtime_id, created_at, updated_at
		FROM graph_nodes WHERE task_id = ? ORDER BY created_at ASC`, taskID)
	if err != nil {
		return graph, err
	}
	for nodeRows.Next() {
		var n GraphNode
		var payload string
		var created, updated int64
		if err := nodeRows.Scan(&n.ID, &n.TaskID, &n.Kind, &n.Title, &n.Status, &payload, &n.RuntimeID, &n.ViaRuntimeID, &created, &updated); err != nil {
			_ = nodeRows.Close()
			return graph, err
		}
		n.CreatedAt, n.UpdatedAt = fromMS(created), fromMS(updated)
		if payload != "" && payload != "{}" {
			_ = json.Unmarshal([]byte(payload), &n.Payload)
		}
		graph.Nodes = append(graph.Nodes, n)
	}
	if err := nodeRows.Close(); err != nil {
		return graph, err
	}

	edgeRows, err := s.db.QueryContext(ctx, `SELECT id, task_id, src, dst, rel, created_at
		FROM graph_edges WHERE task_id = ? ORDER BY id ASC`, taskID)
	if err != nil {
		return graph, err
	}
	defer edgeRows.Close()
	for edgeRows.Next() {
		var e GraphEdge
		var created int64
		if err := edgeRows.Scan(&e.ID, &e.TaskID, &e.Src, &e.Dst, &e.Rel, &created); err != nil {
			return graph, err
		}
		e.CreatedAt = fromMS(created)
		graph.Edges = append(graph.Edges, e)
	}
	return graph, edgeRows.Err()
}

// SupersedeFact marks an existing graph fact node as "superseded", inserts a
// replacement fact node linked via derived_from, and retires any pending
// hypotheses in the task that cite oldFactNodeID in rationale or checkpoint_json.
func (s *Store) SupersedeFact(ctx context.Context, taskID, oldFactNodeID, newTitle, newDetail, reason string) (GraphNode, error) {
	taskID = strings.TrimSpace(taskID)
	oldFactNodeID = strings.TrimSpace(oldFactNodeID)
	newTitle = strings.TrimSpace(newTitle)
	newDetail = strings.TrimSpace(newDetail)
	reason = strings.TrimSpace(reason)
	if taskID == "" || oldFactNodeID == "" {
		return GraphNode{}, fmt.Errorf("task_id and old_fact_node_id are required")
	}
	if newTitle == "" {
		return GraphNode{}, fmt.Errorf("new_title is required")
	}
	now := time.Now().UTC()
	newNode := GraphNode{
		ID:        NewID("nod"),
		TaskID:    taskID,
		Kind:      NodeFact,
		Title:     newTitle,
		Status:    "active",
		Payload:   map[string]any{"detail": newDetail, "supersedes": oldFactNodeID, "reason": reason},
		CreatedAt: now,
		UpdatedAt: now,
	}
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var existingTask, existingKind, oldPayloadRaw string
		qerr := tx.QueryRowContext(ctx, `SELECT task_id, kind, payload_json FROM graph_nodes WHERE id = ?`, oldFactNodeID).
			Scan(&existingTask, &existingKind, &oldPayloadRaw)
		if errors.Is(qerr, sql.ErrNoRows) {
			return ErrNotFound
		}
		if qerr != nil {
			return qerr
		}
		if strings.TrimSpace(existingTask) != taskID {
			return fmt.Errorf("graph node %s does not belong to task %s", oldFactNodeID, taskID)
		}
		oldPayload := map[string]any{}
		if oldPayloadRaw != "" && oldPayloadRaw != "{}" {
			_ = json.Unmarshal([]byte(oldPayloadRaw), &oldPayload)
		}
		oldPayload["status"] = "superseded"
		oldPayload["supersededBy"] = newNode.ID
		oldPayload["supersededReason"] = reason
		oldPayload["supersededAt"] = ms(now)
		oldPayloadBytes, merr := json.Marshal(oldPayload)
		if merr != nil {
			return merr
		}
		if _, uerr := tx.ExecContext(ctx, `UPDATE graph_nodes SET status = 'superseded', payload_json = ?, updated_at = ? WHERE id = ? AND task_id = ?`,
			string(oldPayloadBytes), ms(now), oldFactNodeID, taskID); uerr != nil {
			return uerr
		}
		newPayloadBytes, merr := json.Marshal(newNode.Payload)
		if merr != nil {
			return merr
		}
		if _, ierr := tx.ExecContext(ctx, `INSERT INTO graph_nodes
			(id, task_id, kind, title, status, payload_json, runtime_id, via_runtime_id, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?)`,
			newNode.ID, newNode.TaskID, newNode.Kind, newNode.Title, newNode.Status,
			string(newPayloadBytes), "", "", ms(now), ms(now)); ierr != nil {
			return ierr
		}
		if _, eerr := tx.ExecContext(ctx, `INSERT OR IGNORE INTO graph_edges
			(task_id, src, dst, rel, created_at) VALUES(?,?,?,?,?)`,
			taskID, newNode.ID, oldFactNodeID, EdgeDerivedFrom, ms(now)); eerr != nil {
			return eerr
		}
		// Retire pending hypotheses in the same task citing oldFactNodeID in rationale or checkpoint_json.
		like := "%" + oldFactNodeID + "%"
		retireNote := fmt.Sprintf("retired: cited fact %s superseded by %s", oldFactNodeID, newNode.ID)
		if reason != "" {
			retireNote += " (" + reason + ")"
		}
		_, herr := tx.ExecContext(ctx, `UPDATE hypotheses
			SET status = ?, conclusion = CASE WHEN conclusion = '' THEN ? ELSE conclusion || '; ' || ? END, updated_at = ?
			WHERE task_id = ? AND status = ? AND (rationale LIKE ? OR checkpoint_json LIKE ?)`,
			HypothesisFalsified, retireNote, retireNote, ms(now), taskID, HypothesisPending, like, like)
		return herr
	})
	if err != nil {
		return GraphNode{}, err
	}
	return newNode, nil
}

// ---------------------------------------------------------------------------
// Request Mutators & Race Probe Idempotency Ledger

// UpsertRequestMutator inserts or updates a task-scoped request mutator recipe.
func (s *Store) UpsertRequestMutator(ctx context.Context, rec RequestMutatorRecord) (RequestMutatorRecord, error) {
	rec.TaskID = strings.TrimSpace(rec.TaskID)
	rec.Name = strings.TrimSpace(rec.Name)
	rec.Kind = strings.TrimSpace(rec.Kind)
	if rec.TaskID == "" || rec.Name == "" || rec.Kind == "" {
		return RequestMutatorRecord{}, fmt.Errorf("task_id, name, and kind are required")
	}
	if rec.ID == "" {
		rec.ID = NewID("mut")
	}
	if strings.TrimSpace(rec.ConfigJSON) == "" {
		rec.ConfigJSON = "{}"
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, xerr := tx.ExecContext(ctx, `INSERT INTO request_mutators
			(id, task_id, name, kind, config_json, created_at, updated_at)
			VALUES(?,?,?,?,?,?,?)
			ON CONFLICT(task_id, name) DO UPDATE SET
				kind = excluded.kind,
				config_json = excluded.config_json,
				updated_at = excluded.updated_at`,
			rec.ID, rec.TaskID, rec.Name, rec.Kind, rec.ConfigJSON, ms(rec.CreatedAt), ms(rec.UpdatedAt))
		return xerr
	})
	if err != nil {
		return RequestMutatorRecord{}, err
	}
	return s.GetRequestMutator(ctx, rec.TaskID, rec.Name)
}

// GetRequestMutator resolves a task-scoped request mutator by id or name.
func (s *Store) GetRequestMutator(ctx context.Context, taskID, idOrName string) (RequestMutatorRecord, error) {
	taskID = strings.TrimSpace(taskID)
	idOrName = strings.TrimSpace(idOrName)
	if taskID == "" || idOrName == "" {
		return RequestMutatorRecord{}, ErrNotFound
	}
	var rec RequestMutatorRecord
	var created, updated int64
	err := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, name, kind, config_json, created_at, updated_at
		FROM request_mutators WHERE task_id = ? AND (id = ? OR name = ?) LIMIT 1`,
		taskID, idOrName, idOrName).
		Scan(&rec.ID, &rec.TaskID, &rec.Name, &rec.Kind, &rec.ConfigJSON, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return RequestMutatorRecord{}, ErrNotFound
	}
	if err != nil {
		return RequestMutatorRecord{}, err
	}
	rec.CreatedAt = fromMS(created)
	rec.UpdatedAt = fromMS(updated)
	return rec, nil
}

// ListRequestMutators lists all request mutators registered for a task.
func (s *Store) ListRequestMutators(ctx context.Context, taskID string) ([]RequestMutatorRecord, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, name, kind, config_json, created_at, updated_at
		FROM request_mutators WHERE task_id = ? ORDER BY updated_at DESC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RequestMutatorRecord
	for rows.Next() {
		var rec RequestMutatorRecord
		var created, updated int64
		if err := rows.Scan(&rec.ID, &rec.TaskID, &rec.Name, &rec.Kind, &rec.ConfigJSON, &created, &updated); err != nil {
			return nil, err
		}
		rec.CreatedAt = fromMS(created)
		rec.UpdatedAt = fromMS(updated)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// DeleteRequestMutator deletes a task-scoped request mutator by id or name.
func (s *Store) DeleteRequestMutator(ctx context.Context, taskID, idOrName string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM request_mutators WHERE task_id = ? AND (id = ? OR name = ?)`,
		strings.TrimSpace(taskID), strings.TrimSpace(idOrName), strings.TrimSpace(idOrName))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// GetRaceProbeRun fetches a previously recorded race probe run by (task_id, idempotency_key).
func (s *Store) GetRaceProbeRun(ctx context.Context, taskID, idempotencyKey string) (RaceProbeRunRecord, error) {
	var rec RaceProbeRunRecord
	var created int64
	err := s.ReadDB().QueryRowContext(ctx, `SELECT task_id, idempotency_key, request_fingerprint, result_json, created_at
		FROM race_probe_runs WHERE task_id = ? AND idempotency_key = ?`,
		strings.TrimSpace(taskID), strings.TrimSpace(idempotencyKey)).
		Scan(&rec.TaskID, &rec.IdempotencyKey, &rec.RequestFingerprint, &rec.ResultJSON, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return RaceProbeRunRecord{}, ErrNotFound
	}
	if err != nil {
		return RaceProbeRunRecord{}, err
	}
	rec.CreatedAt = fromMS(created)
	return rec, nil
}

// SaveRaceProbeRun stores an idempotency-keyed race probe result. If a concurrent
// writer already stored a different request fingerprint for the same key, an error
// is returned; if the same fingerprint was stored, the existing record is returned.
func (s *Store) SaveRaceProbeRun(ctx context.Context, rec RaceProbeRunRecord) (RaceProbeRunRecord, bool, error) {
	rec.TaskID = strings.TrimSpace(rec.TaskID)
	rec.IdempotencyKey = strings.TrimSpace(rec.IdempotencyKey)
	if rec.TaskID == "" || rec.IdempotencyKey == "" {
		return RaceProbeRunRecord{}, false, fmt.Errorf("task_id and idempotency_key are required")
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	reused := false
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var existingFP, existingJSON string
		var existingCreated int64
		qerr := tx.QueryRowContext(ctx, `SELECT request_fingerprint, result_json, created_at FROM race_probe_runs WHERE task_id = ? AND idempotency_key = ?`,
			rec.TaskID, rec.IdempotencyKey).Scan(&existingFP, &existingJSON, &existingCreated)
		if qerr == nil {
			if existingFP != rec.RequestFingerprint {
				return fmt.Errorf("409 conflict: idempotency_key %q was already used with a different request payload in task %s", rec.IdempotencyKey, rec.TaskID)
			}
			rec.ResultJSON = existingJSON
			rec.CreatedAt = fromMS(existingCreated)
			reused = true
			return nil
		}
		if !errors.Is(qerr, sql.ErrNoRows) {
			return qerr
		}
		_, ierr := tx.ExecContext(ctx, `INSERT INTO race_probe_runs
			(task_id, idempotency_key, request_fingerprint, result_json, created_at)
			VALUES(?,?,?,?,?)`,
			rec.TaskID, rec.IdempotencyKey, rec.RequestFingerprint, rec.ResultJSON, ms(rec.CreatedAt))
		return ierr
	})
	if err != nil {
		return RaceProbeRunRecord{}, false, err
	}
	return rec, reused, nil
}

// ---------------------------------------------------------------------------
// Dashboard

// Dashboard aggregates the overview page counters.
func (s *Store) Dashboard(ctx context.Context) (DashboardStats, error) {
	stats := DashboardStats{ByStatus: map[string]int{}}
	rows, err := s.db.QueryContext(ctx, `SELECT status, COUNT(*) FROM tasks GROUP BY status`)
	if err != nil {
		return stats, err
	}
	for rows.Next() {
		var status string
		var n int
		if err := rows.Scan(&status, &n); err != nil {
			_ = rows.Close()
			return stats, err
		}
		stats.ByStatus[status] = n
		stats.Tasks += n
	}
	if err := rows.Close(); err != nil {
		return stats, err
	}
	stats.ActiveTasks = stats.ByStatus[TaskRunning] + stats.ByStatus[TaskPaused] + stats.ByStatus[TaskQueued]
	stats.Completed = stats.ByStatus[TaskDone]

	counts := []struct {
		query string
		dest  *int
	}{
		{`SELECT COUNT(*) FROM assets`, &stats.Assets},
		{`SELECT COUNT(*) FROM evidence`, &stats.Evidence},
		{`SELECT COUNT(*) FROM traffic`, &stats.Traffic},
		{`SELECT COUNT(*) FROM approvals WHERE status = 'pending'`, &stats.Pending},
	}
	for _, c := range counts {
		if err := s.db.QueryRowContext(ctx, c.query).Scan(c.dest); err != nil {
			return stats, err
		}
	}
	// Findings counters use the read-time verification ledger: candidates,
	// false positives and duplicates never count as verified findings.
	severityTotals, err := s.allVerifiedFindingSeverityCounts(ctx)
	if err != nil {
		return stats, err
	}
	for severity, n := range severityTotals {
		stats.Findings += n
		switch severity {
		case SeverityCritical:
			stats.Critical += n
		case SeverityHigh:
			stats.High += n
		case SeverityMedium:
			stats.Medium += n
		case SeverityLow:
			stats.Low += n
		default:
			stats.Info += n
		}
	}

	recent, err := s.ListTasks(ctx, TaskFilter{Limit: 6})
	if err != nil {
		return stats, err
	}
	stats.RecentTasks = recent
	findings, err := s.ListFindings(ctx, FindingFilter{Limit: 6})
	if err != nil {
		return stats, err
	}
	stats.RecentFind = findings

	var last int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(updated_at), 0) FROM tasks`).Scan(&last); err != nil {
		return stats, err
	}
	if logsDir := s.WorkspaceLogsDir(); logsDir != "" {
		if items, rerr := readJSONLines[Activity](s, filepath.Join(logsDir, "global_activities.jsonl")); rerr == nil {
			for _, a := range items {
				if ts := ms(a.CreatedAt); ts > last {
					last = ts
				}
			}
		}
	}
	if last > 0 {
		t := fromMS(last)
		stats.LastActivity = &t
	}
	return stats, nil
}

// ---------------------------------------------------------------------------
// Scanning helpers

type scanner interface {
	Scan(dest ...any) error
}

func scanTask(sc scanner) (Task, error) {
	var t Task
	var scope, policyRaw, budgetRaw, allowedProxyRaw, allowedPluginsRaw string
	var created, updated, started, completed int64
	var autoRun, targetGate int
	if err := sc.Scan(&t.ID, &t.IssueNumber, &t.IssueKey, &t.BoardStatus, &t.ParentID, &t.AssigneeRuntime, &t.Position,
		&t.Name, &t.Goal, &t.Description, &scope, &policyRaw, &budgetRaw, &t.Status, &t.Category,
		&t.Priority, &t.SessionID, &t.LLMProfileID, &t.DefaultProxyProfile, &allowedProxyRaw,
		&allowedPluginsRaw, &t.ReportPluginID, &targetGate, &t.Stats.Comments, &created, &updated, &started, &completed,
		&autoRun, &t.AutoTurns); err != nil {
		return Task{}, err
	}
	t.TargetGateEnabled = targetGate != 0
	if t.BoardStatus == "" {
		t.BoardStatus = BoardStatusFromTaskStatus(t.Status, "")
	}
	t.AutoRun = autoRun != 0
	_ = json.Unmarshal([]byte(scope), &t.Scope)
	if t.Scope == nil {
		t.Scope = []string{}
	}
	if policyRaw != "" && policyRaw != "{}" {
		_ = json.Unmarshal([]byte(policyRaw), &t.ScopePolicy)
	}
	if len(t.ScopePolicy.Include) == 0 && len(t.Scope) > 0 {
		_, t.ScopePolicy = mergeScopeAndPolicy(t.Scope, &t.ScopePolicy)
	}
	if budgetRaw != "" && budgetRaw != "{}" {
		_ = json.Unmarshal([]byte(budgetRaw), &t.Budget)
	}
	if allowedProxyRaw != "" && allowedProxyRaw != "[]" {
		_ = json.Unmarshal([]byte(allowedProxyRaw), &t.AllowedProxyProfiles)
	}
	if allowedPluginsRaw != "" && allowedPluginsRaw != "[]" {
		_ = json.Unmarshal([]byte(allowedPluginsRaw), &t.AllowedPlugins)
	}
	t.CreatedAt, t.UpdatedAt = fromMS(created), fromMS(updated)
	t.StartedAt = fromMSPtr(started)
	t.CompletedAt = fromMSPtr(completed)
	return t, nil
}

func mergeScopeAndPolicy(rawScope []string, explicit *ScopePolicy) ([]string, ScopePolicy) {
	var policy ScopePolicy
	if explicit != nil {
		policy = *explicit
	}
	var inc, exc []string
	inc = append(inc, policy.Include...)
	exc = append(exc, policy.Exclude...)
	for _, entry := range rawScope {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "!") || strings.HasPrefix(entry, "-") {
			trimmed := strings.TrimSpace(entry[1:])
			if trimmed != "" {
				exc = append(exc, trimmed)
			}
		} else {
			inc = append(inc, entry)
		}
	}
	policy.Include = normalizeScope(inc)
	policy.Exclude = normalizeScope(exc)
	combined := make([]string, 0, len(policy.Include)+len(policy.Exclude))
	combined = append(combined, policy.Include...)
	for _, e := range policy.Exclude {
		combined = append(combined, "!"+e)
	}
	return combined, policy
}

func scanAsset(sc scanner) (Asset, error) {
	var a Asset
	var tech, tags string
	var first, last int64
	if err := sc.Scan(&a.ID, &a.TaskID, &a.Type, &a.Value, &a.RootDomain, &a.IP, &a.Port,
		&a.Protocol, &a.Service, &a.Version, &a.Banner, &a.TLSJSON,
		&a.URL, &a.Title, &a.StatusCode, &tech, &tags, &a.Confidence,
		&a.Source, &a.SourceEvidenceID, &a.RuntimeID, &a.ViaRuntimeID, &first, &last); err != nil {
		return Asset{}, err
	}
	_ = json.Unmarshal([]byte(tech), &a.Tech)
	_ = json.Unmarshal([]byte(tags), &a.Tags)
	a.FirstSeenAt, a.LastSeenAt = fromMS(first), fromMS(last)
	return a, nil
}

func scanFinding(sc scanner) (Finding, error) {
	var f Finding
	var evidence string
	var lastRetested int64
	var created, updated int64
	if err := sc.Scan(&f.ID, &f.TaskID, &f.AssetID, &f.Title, &f.Severity, &f.Confidence, &f.Status,
		&f.Category, &f.Target, &f.URL, &f.Description, &f.Impact, &f.Reproduction, &f.Remediation,
		&f.Request, &f.Response, &f.CVE, &f.CVSS, &f.Source, &f.Tool, &evidence,
		&f.MergedInto, &f.RetestCount, &lastRetested, &f.RuntimeID, &f.ViaRuntimeID, &created, &updated); err != nil {
		return Finding{}, err
	}
	_ = json.Unmarshal([]byte(evidence), &f.EvidenceIDs)
	f.LastRetestedAt = fromMSPtr(lastRetested)
	f.CreatedAt, f.UpdatedAt = fromMS(created), fromMS(updated)
	return f, nil
}

func scanApproval(sc scanner) (Approval, error) {
	var a Approval
	var decided, created int64
	if err := sc.Scan(&a.ID, &a.TaskID, &a.SessionID, &a.TurnID, &a.ToolUseID, &a.ToolName,
		&a.ToolInput, &a.RiskLevel, &a.RiskReason, &a.Status, &a.Decision, &a.Feedback, &a.DecidedBy,
		&decided, &created); err != nil {
		return Approval{}, err
	}
	a.DecidedAt = fromMSPtr(decided)
	a.CreatedAt = fromMS(created)
	return a, nil
}

func scanTraffic(sc scanner) (Traffic, error) {
	var t Traffic
	var isBinary int
	var created int64
	if err := sc.Scan(&t.ID, &t.TaskID, &t.Method, &t.URL, &t.Host, &t.Path, &t.StatusCode,
		&t.RequestHeaders, &t.RequestBody, &t.ResponseHeaders, &t.ResponseBody,
		&t.RequestBlobRef, &t.ResponseBlobRef, &isBinary, &t.DurationMS,
		&t.Source, &t.ProxyProfile, &t.IdentityRole, &t.RuntimeID, &t.ViaRuntimeID, &created); err != nil {
		return Traffic{}, err
	}
	t.IsBinary = isBinary != 0
	t.CreatedAt = fromMS(created)
	return t, nil
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func msPtr(t *time.Time) int64 {
	if t == nil || t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v)
}

func fromMSPtr(v int64) *time.Time {
	if v == 0 {
		return nil
	}
	t := time.UnixMilli(v)
	return &t
}

func marshalStrings(values []string) (string, error) {
	if values == nil {
		values = []string{}
	}
	encoded, err := json.Marshal(values)
	if err != nil {
		return "", err
	}
	return string(encoded), nil
}

func normalizeScope(scope []string) []string {
	out := make([]string, 0, len(scope))
	seen := map[string]bool{}
	for _, item := range scope {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	return out
}

func boolInt(value bool) int {
	if value {
		return 1
	}
	return 0
}

func clampLimit(limit, max int) int {
	if limit <= 0 {
		return max
	}
	if limit > max {
		return max
	}
	return limit
}

func clampOffset(offset int) int {
	if offset < 0 {
		return 0
	}
	return offset
}

func truncateRunes(text string, n int) string {
	runes := []rune(strings.TrimSpace(text))
	if len(runes) <= n {
		return string(runes)
	}
	return string(runes[:n]) + "…"
}

func hostFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	return raw
}
