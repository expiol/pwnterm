package platform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// MaxCheckpointSummaryBytes caps serialized checkpoint summary_json payloads so
// an oversized summary can never brick session recovery (Codex #24191 lesson).
const MaxCheckpointSummaryBytes = 256 * 1024

// Run kinds.
const (
	RunKindMain       = "main"
	RunKindWorker     = "worker"
	RunKindPlanner    = "planner"
	RunKindChallenger = "challenger"
	RunKindSubagent   = "subagent"
	RunKindVerifier   = "verifier"
	RunKindBackground = "background"
)

// Run lifecycle statuses.
const (
	RunStatusRunning         = "running"
	RunStatusWaitingApproval = "waiting_approval"
	RunStatusWaitingWindow   = "waiting_window"
	RunStatusCompleted       = "completed"
	RunStatusPartial         = "partial"
	RunStatusBlocked         = "blocked"
	RunStatusNeedsOperator   = "needs_operator"
	RunStatusRefused         = "refused"
	RunStatusFailed          = "failed"
	RunStatusInterrupted     = "interrupted"
)

// RunStatuses returns the known run lifecycle statuses in display order.
func RunStatuses() []string {
	return []string{
		RunStatusRunning,
		RunStatusWaitingApproval,
		RunStatusWaitingWindow,
		RunStatusCompleted,
		RunStatusPartial,
		RunStatusBlocked,
		RunStatusNeedsOperator,
		RunStatusRefused,
		RunStatusFailed,
		RunStatusInterrupted,
	}
}

// IsValidRunStatus reports whether status is a known run lifecycle status.
func IsValidRunStatus(status string) bool {
	for _, known := range RunStatuses() {
		if status == known {
			return true
		}
	}
	return false
}

// Canonical 2.0 result subtypes (shared across ResultMessage, Run, TUI, --json, /remote).
const (
	ResultSubtypeVerified      = "verified"
	ResultSubtypePartial       = "partial"
	ResultSubtypeBlocked       = "blocked"
	ResultSubtypeFalsified     = "falsified"
	ResultSubtypeNeedsOperator = "needs_operator"
	ResultSubtypeRefused       = "refused"
)

// Trust levels attached to every event, tool result, and evidence item.
const (
	TrustSystem    = "system"
	TrustOperator  = "operator"
	TrustTarget    = "target"
	TrustUntrusted = "untrusted"
)

// Surface operations controlling how run_events fold into model-visible messages.
const (
	SurfaceOpAppend         = "append"
	SurfaceOpMetaOnly       = "meta_only"
	SurfaceOpCompactReplace = "compact_replace"
	SurfaceOpStripTurn      = "strip_turn"
)

// Run Event types.
const (
	RunEventStarted           = "run_started"
	RunEventRequestHeader     = "request_header"
	RunEventUserMessage       = "user_message"
	RunEventAssistantMessage  = "assistant_message"
	RunEventToolCall          = "tool_call"
	RunEventToolResult        = "tool_result"
	RunEventPolicyDecision    = "policy_decision"
	RunEventCompactionStart   = "compaction_start"
	RunEventCompactionSummary = "compaction_summary"
	RunEventCompactionEnd     = "compaction_end"
	RunEventCheckpoint        = "checkpoint"
	RunEventRefusal           = "refusal"
	RunEventRefusalRecovery   = "refusal_recovery"
	RunEventResumed           = "resumed"
	RunEventFinished          = "run_finished"
)

// ErrLeaseHeld indicates another active owner holds a non-expired lease.
var ErrLeaseHeld = errors.New("resource lease is held by another active owner")

// ErrCheckpointTooLarge indicates summary_json exceeded MaxCheckpointSummaryBytes.
var ErrCheckpointTooLarge = errors.New("checkpoint summary exceeds maximum size cap")

// Run represents one durable agent execution record (`runs` table).
type Run struct {
	ID            string     `json:"id"`
	TaskID        string     `json:"taskId"`
	SessionID     string     `json:"sessionId,omitempty"`
	RuntimeID     string     `json:"runtimeId,omitempty"`
	ParentRunID   string     `json:"parentRunId,omitempty"`
	ForkedFromSeq int64      `json:"forkedFromSeq,omitempty"`
	Kind          string     `json:"kind"`
	Status        string     `json:"status"`
	ResultSubtype string     `json:"resultSubtype,omitempty"`
	ModelID       string     `json:"modelId,omitempty"`
	PromptProfile string     `json:"promptProfile,omitempty"`
	PromptHash    string     `json:"promptHash,omitempty"`
	RoEHash       string     `json:"roeHash,omitempty"`
	CheckpointID  string     `json:"checkpointId,omitempty"`
	ResumeAfter   *time.Time `json:"resumeAfter,omitempty"`
	WorldRev      int64      `json:"worldRev"`
	BudgetJSON    string     `json:"budgetJson,omitempty"`
	UsageJSON     string     `json:"usageJson,omitempty"`
	ErrorText     string     `json:"errorText,omitempty"`
	CreatedAt     time.Time  `json:"createdAt"`
	UpdatedAt     time.Time  `json:"updatedAt"`
	EndedAt       *time.Time `json:"endedAt,omitempty"`
}

// runSelectColumns is the canonical projection for scanRun. Keep the order in
// sync with scanRun and CreateRun's INSERT column list.
const runSelectColumns = `id, task_id, session_id, runtime_id, parent_run_id, forked_from_seq, kind, status,
		result_subtype, model_id, prompt_profile, prompt_hash, roe_hash, checkpoint_id, resume_after,
		world_rev, budget_json, usage_json, error_text, created_at, updated_at, ended_at`

// RunEvent is one immutable event in the append-only session log (`run_<id>.events.jsonl`).
type RunEvent struct {
	RunID           string    `json:"runId"`
	Seq             int64     `json:"seq"`
	Type            string    `json:"type"`
	Time            time.Time `json:"time"`
	Trust           string    `json:"trust"`
	Tool            string    `json:"tool,omitempty"`
	Technique       string    `json:"technique,omitempty"`
	IdempotencyKey  string    `json:"idempotencyKey,omitempty"`
	InputHash       string    `json:"inputHash,omitempty"`
	StopReason      string    `json:"stopReason,omitempty"`
	ResultRefs      []string  `json:"resultRefs,omitempty"`
	WorldRev        int64     `json:"worldRev,omitempty"`
	SurfaceOp       string    `json:"surfaceOp"`
	DecisionContext string    `json:"decisionContext,omitempty"`
	PrevEventHash   string    `json:"prevEventHash,omitempty"`
	EventHash       string    `json:"eventHash,omitempty"`
	Data            string    `json:"data"`
}

// PendingToolIntent tracks a write-ahead tool_call that had no matching
// tool_result before interruption/checkpointing.
type PendingToolIntent struct {
	EventSeq       int64  `json:"eventSeq"`
	ToolUseID      string `json:"toolUseId"`
	ToolName       string `json:"toolName"`
	SideEffectKind string `json:"sideEffectKind"` // read_only | idempotent | side_effect
	IdempotencyKey string `json:"idempotencyKey,omitempty"`
	InputHash      string `json:"inputHash,omitempty"`
}

// RunCheckpoint is a slim safe-point pointer into run_events (`run_checkpoints`).
type RunCheckpoint struct {
	ID               string              `json:"id"`
	RunID            string              `json:"runId"`
	Seq              int64               `json:"seq"`
	SurfaceStartSeq  int64               `json:"surfaceStartSeq"`
	SummaryJSON      string              `json:"summaryJson"`
	WorldRev         int64               `json:"worldRev"`
	PendingActions   []PendingToolIntent `json:"pendingActions,omitempty"`
	BudgetUsageJSON  string              `json:"budgetUsageJson,omitempty"`
	PromptPrefixHash string              `json:"promptPrefixHash,omitempty"`
	SizeBytes        int                 `json:"sizeBytes"`
	CreatedAt        time.Time           `json:"createdAt"`
}

// Lease represents an exclusive TTL ownership lock (`leases` table).
type Lease struct {
	Resource    string    `json:"resource"`
	Owner       string    `json:"owner"`
	RunID       string    `json:"runId,omitempty"`
	ExpiresAt   time.Time `json:"expiresAt"`
	HeartbeatAt time.Time `json:"heartbeatAt"`
}

// =============================================================================
// Runs CRUD
// =============================================================================

func (s *Store) CreateRun(ctx context.Context, r Run) (Run, error) {
	r.TaskID = strings.TrimSpace(r.TaskID)
	r.SessionID = strings.TrimSpace(r.SessionID)
	r.RuntimeID = strings.TrimSpace(r.RuntimeID)
	if r.ID == "" {
		r.ID = NewID("run")
	}
	if r.Kind == "" {
		r.Kind = RunKindMain
	}
	if r.Status == "" {
		r.Status = RunStatusRunning
	}
	if r.BudgetJSON == "" {
		r.BudgetJSON = "{}"
	}
	if r.UsageJSON == "" {
		r.UsageJSON = "{}"
	}
	now := time.Now().UTC()
	r.CreatedAt, r.UpdatedAt = now, now
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO runs
			(id, task_id, session_id, runtime_id, parent_run_id, forked_from_seq, kind, status, result_subtype, model_id,
			 prompt_profile, prompt_hash, roe_hash, checkpoint_id, resume_after, world_rev,
			 budget_json, usage_json, error_text, created_at, updated_at, ended_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.TaskID, r.SessionID, r.RuntimeID, r.ParentRunID, r.ForkedFromSeq, r.Kind, r.Status, r.ResultSubtype, r.ModelID,
			r.PromptProfile, r.PromptHash, r.RoEHash, r.CheckpointID, msPtr(r.ResumeAfter), r.WorldRev,
			r.BudgetJSON, r.UsageJSON, r.ErrorText, ms(now), ms(now), msPtr(r.EndedAt))
		if err != nil {
			return err
		}
		// A run is the unit that advances a conversation; touch its ordering
		// timestamp so --continue/daemon startup opens the conversation with the
		// most recent activity, not the one created last.
		if r.SessionID != "" {
			if _, terr := tx.ExecContext(ctx, `UPDATE conversations SET updated_at = ? WHERE id = ?`, ms(now), r.SessionID); terr != nil {
				return terr
			}
		}
		return nil
	})
	return r, err
}

func (s *Store) GetRun(ctx context.Context, runID string) (Run, error) {
	row := s.ReadDB().QueryRowContext(ctx, `SELECT `+runSelectColumns+`
		FROM runs WHERE id = ?`, strings.TrimSpace(runID))
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

func (s *Store) LatestRun(ctx context.Context, taskID string) (Run, error) {
	t := strings.TrimSpace(taskID)
	baseSelect := `SELECT ` + runSelectColumns + ` FROM runs`
	// Prefer top-level main session runs so crash recovery (`--resume`) and `/why`
	// never accidentally pick a completed sub-agent or DAG branch worker run.
	mainQuery := baseSelect + ` WHERE kind = ?`
	mainArgs := []any{RunKindMain}
	if t != "" {
		mainQuery += ` AND task_id = ?`
		mainArgs = append(mainArgs, t)
	}
	mainQuery += ` ORDER BY updated_at DESC, created_at DESC LIMIT 1`
	if r, err := scanRun(s.ReadDB().QueryRowContext(ctx, mainQuery, mainArgs...)); err == nil {
		return r, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Run{}, err
	}

	query := baseSelect
	var args []any
	if t != "" {
		query += ` WHERE task_id = ?`
		args = append(args, t)
	}
	query += ` ORDER BY updated_at DESC, created_at DESC LIMIT 1`
	row := s.ReadDB().QueryRowContext(ctx, query, args...)
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

// ListChildRuns returns direct child runs (sub-agents, planner/worker passes)
// spawned under parentRunID in chronological order.
func (s *Store) ListChildRuns(ctx context.Context, parentRunID string) ([]Run, error) {
	parentRunID = strings.TrimSpace(parentRunID)
	if parentRunID == "" {
		return nil, nil
	}
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT `+runSelectColumns+`
		FROM runs WHERE parent_run_id = ? ORDER BY created_at ASC, id ASC`, parentRunID)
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

// BindRunToTask attaches an initially unbound durable run (`task_id = ”`) to
// taskID when an engagement is created or bound mid-run (e.g. Turn-1
// `configure_engagement`), and migrates any pre-existing GlobalRunsDir() JSONL
// rollout files into the engagement's `sessions/` directory. Runs already bound
// to another task are never stolen.
func (s *Store) BindRunToTask(ctx context.Context, runID, taskID string) (bool, error) {
	runID = strings.TrimSpace(runID)
	taskID = strings.TrimSpace(taskID)
	if runID == "" || taskID == "" {
		return false, nil
	}
	now := time.Now().UTC()
	bound := false
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runs SET task_id = ?, updated_at = ? WHERE id = ? AND task_id = ''`,
			taskID, ms(now), runID)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		bound = n > 0
		return nil
	})
	if err != nil || !bound {
		return false, err
	}
	for _, suffix := range []string{".events.jsonl", ".checkpoints.jsonl"} {
		targetPath, perr := s.runRolloutWritePath(ctx, taskID, runID, suffix)
		if perr != nil || targetPath == "" {
			continue
		}
		mu := s.lockForPath(targetPath)
		mu.Lock()
		_ = s.adoptUnboundRunFileUnlocked(targetPath)
		mu.Unlock()
	}
	return true, nil
}

func (s *Store) ListRuns(ctx context.Context, taskID string, limit int) ([]Run, error) {
	return s.ListRunsFiltered(ctx, taskID, "", limit)
}

// ListRunsFiltered lists durable runs, optionally narrowed to one task and one
// lifecycle status. Empty filters keep the previous ListRuns behavior.
func (s *Store) ListRunsFiltered(ctx context.Context, taskID, status string, limit int) ([]Run, error) {
	limit = clampLimit(limit, 100)
	query := `SELECT ` + runSelectColumns + ` FROM runs`
	var args []any
	var clauses []string
	if t := strings.TrimSpace(taskID); t != "" {
		clauses = append(clauses, "task_id = ?")
		args = append(args, t)
	}
	if st := strings.TrimSpace(status); st != "" {
		clauses = append(clauses, "status = ?")
		args = append(args, st)
	}
	if len(clauses) > 0 {
		query += ` WHERE ` + strings.Join(clauses, ` AND `)
	}
	query += ` ORDER BY updated_at DESC, created_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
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

func (s *Store) UpdateRunStatus(ctx context.Context, runID, status, resultSubtype, errorText, usageJSON string, resumeAfter *time.Time) error {
	now := time.Now().UTC()
	var endedAt int64
	switch status {
	case RunStatusCompleted, RunStatusPartial, RunStatusBlocked, RunStatusRefused, RunStatusFailed, RunStatusInterrupted:
		endedAt = ms(now)
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE runs SET
			status = ?,
			result_subtype = CASE WHEN ? != '' THEN ? ELSE result_subtype END,
			error_text = ?,
			usage_json = CASE WHEN ? != '' THEN ? ELSE usage_json END,
			resume_after = ?,
			updated_at = ?,
			ended_at = CASE WHEN ? > 0 THEN ? ELSE ended_at END
			WHERE id = ?`,
			status, resultSubtype, resultSubtype, errorText, usageJSON, usageJSON,
			msPtr(resumeAfter), ms(now), endedAt, endedAt, strings.TrimSpace(runID))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return nil
	})
}

func scanRun(sc scanner) (Run, error) {
	var r Run
	var resumeMS, created, updated, ended int64
	if err := sc.Scan(&r.ID, &r.TaskID, &r.SessionID, &r.RuntimeID, &r.ParentRunID, &r.ForkedFromSeq, &r.Kind, &r.Status,
		&r.ResultSubtype, &r.ModelID, &r.PromptProfile, &r.PromptHash, &r.RoEHash, &r.CheckpointID,
		&resumeMS, &r.WorldRev, &r.BudgetJSON, &r.UsageJSON, &r.ErrorText, &created, &updated, &ended); err != nil {
		return Run{}, err
	}
	r.ResumeAfter = fromMSPtr(resumeMS)
	r.CreatedAt = fromMS(created)
	r.UpdatedAt = fromMS(updated)
	r.EndedAt = fromMSPtr(ended)
	return r, nil
}

// =============================================================================
// Append-Only Run Events (JSONL Chain-Hashed & Strictly Monotonic Seq)
// =============================================================================

func sanitizeStorageID(raw string) (string, error) {
	id := strings.TrimSpace(raw)
	if id == "" {
		return "", fmt.Errorf("identifier is required")
	}
	if id == "." || id == ".." || strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return "", fmt.Errorf("unsafe storage identifier %q", raw)
	}
	var b strings.Builder
	for i, r := range id {
		if i >= 96 {
			break
		}
		switch {
		case (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		case r == '_' || r == '-' || r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "", fmt.Errorf("unsafe storage identifier %q", raw)
	}
	return out, nil
}

func computeRunEventHash(runID string, seq int64, prevEventHash, data string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%s", runID, seq, prevEventHash, data)))
	return hex.EncodeToString(sum[:])
}

func (s *Store) lookupRunTaskID(ctx context.Context, runID string) string {
	if s == nil || s.ReadDB() == nil {
		return ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var taskID string
	_ = s.ReadDB().QueryRowContext(ctx, `SELECT task_id FROM runs WHERE id = ?`, strings.TrimSpace(runID)).Scan(&taskID)
	return strings.TrimSpace(taskID)
}

// runEventsFilePath resolves (and ensures parent directories for) the JSONL
// rollout file storing RunEvent records for (taskID, runID).
func (s *Store) runEventsFilePath(ctx context.Context, taskID, runID string) (string, error) {
	return s.runRolloutWritePath(ctx, taskID, runID, ".events.jsonl")
}

// runCheckpointsFilePath resolves (and ensures parent directories for) the
// JSONL checkpoint file storing RunCheckpoint records for (taskID, runID).
func (s *Store) runCheckpointsFilePath(ctx context.Context, taskID, runID string) (string, error) {
	return s.runRolloutWritePath(ctx, taskID, runID, ".checkpoints.jsonl")
}

func (s *Store) runRolloutWritePath(ctx context.Context, taskID, runID, suffix string) (string, error) {
	safeID, err := sanitizeStorageID(runID)
	if err != nil {
		return "", fmt.Errorf("invalid run_id: %w", err)
	}
	fileName := "run_" + safeID + suffix
	if t := strings.TrimSpace(taskID); t != "" {
		engDir, err := s.EnsureEngagementDir(ctx, t, "sessions")
		if err != nil {
			return "", err
		}
		return filepath.Join(engDir, "sessions", fileName), nil
	}
	runsDir := s.GlobalRunsDir()
	if runsDir == "" {
		return "", fmt.Errorf("store workspace root is unavailable")
	}
	if err := ensurePrivateDir(runsDir); err != nil {
		return "", err
	}
	return filepath.Join(runsDir, fileName), nil
}

// resolveExistingRunFilePath locates an existing run JSONL file without
// creating directories. When a run was initially unbound and later bound to a
// task mid-flight, it falls back to GlobalRunsDir() if the engagement file has
// not been created yet.
func (s *Store) resolveExistingRunFilePath(ctx context.Context, runID, suffix string) (string, error) {
	safeID, err := sanitizeStorageID(runID)
	if err != nil {
		return "", fmt.Errorf("invalid run_id: %w", err)
	}
	fileName := "run_" + safeID + suffix
	taskID := s.lookupRunTaskID(ctx, runID)
	if taskID != "" {
		if engDir, err := s.EngagementDir(ctx, taskID); err == nil {
			p := filepath.Join(engDir, "sessions", fileName)
			if _, serr := os.Stat(p); serr == nil {
				return p, nil
			}
		}
	}
	if runsDir := s.GlobalRunsDir(); runsDir != "" {
		gp := filepath.Join(runsDir, fileName)
		if _, serr := os.Stat(gp); serr == nil {
			return gp, nil
		}
	}
	if dirs, derr := s.ListEngagementDirs(); derr == nil {
		for _, d := range dirs {
			p := filepath.Join(d, "sessions", fileName)
			if _, serr := os.Stat(p); serr == nil {
				return p, nil
			}
		}
	}
	return "", nil
}

// adoptUnboundRunFileUnlocked migrates a pre-existing GlobalRunsDir() JSONL
// rollout into targetPath when a run starts unbound and binds a task mid-flight,
// preserving monotonic seq numbers and hash-chain continuity. Caller must hold
// s.lockForPath(targetPath).
func (s *Store) adoptUnboundRunFileUnlocked(targetPath string) error {
	if _, err := os.Stat(targetPath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	runsDir := s.GlobalRunsDir()
	if runsDir == "" {
		return nil
	}
	globalPath := filepath.Join(runsDir, filepath.Base(targetPath))
	if filepath.Clean(globalPath) == filepath.Clean(targetPath) {
		return nil
	}
	gmu := s.lockForPath(globalPath)
	gmu.Lock()
	defer gmu.Unlock()
	return atomicAdoptFileUnlocked(globalPath, targetPath, true)
}

func (s *Store) AppendRunEvent(ctx context.Context, ev RunEvent) (RunEvent, error) {
	ev.RunID = strings.TrimSpace(ev.RunID)
	if ev.RunID == "" || strings.TrimSpace(ev.Type) == "" {
		return RunEvent{}, fmt.Errorf("run_id and event type are required")
	}
	if ev.Trust == "" {
		ev.Trust = TrustSystem
	}
	if ev.SurfaceOp == "" {
		ev.SurfaceOp = SurfaceOpAppend
	}
	if ev.DecisionContext == "" {
		ev.DecisionContext = "{}"
	}
	if ev.Data == "" {
		ev.Data = "{}"
	}
	if ev.Time.IsZero() {
		ev.Time = time.Now().UTC()
	} else {
		ev.Time = ev.Time.UTC()
	}

	taskID := s.lookupRunTaskID(ctx, ev.RunID)
	eventsPath, err := s.runEventsFilePath(ctx, taskID, ev.RunID)
	if err != nil {
		return RunEvent{}, err
	}

	err = func() error {
		mu := s.lockForPath(eventsPath)
		mu.Lock()
		defer mu.Unlock()

		if taskID != "" {
			if err := s.adoptUnboundRunFileUnlocked(eventsPath); err != nil {
				return err
			}
		}
		existing, err := readJSONLinesUnlocked[RunEvent](eventsPath)
		if err != nil {
			return err
		}
		if len(existing) == 0 {
			ev.Seq = 1
			ev.PrevEventHash = "genesis"
		} else {
			last := existing[len(existing)-1]
			prevHash := strings.TrimSpace(last.EventHash)
			if prevHash == "" {
				prevHash = computeRunEventHash(last.RunID, last.Seq, last.PrevEventHash, last.Data)
			}
			ev.Seq = last.Seq + 1
			ev.PrevEventHash = prevHash
		}
		ev.EventHash = computeRunEventHash(ev.RunID, ev.Seq, ev.PrevEventHash, ev.Data)
		return appendJSONLineUnlocked(eventsPath, ev)
	}()
	if err != nil {
		return RunEvent{}, err
	}

	if s.db != nil {
		_ = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
			_, _ = tx.ExecContext(ctx, `UPDATE runs SET updated_at = ? WHERE id = ?`, ms(ev.Time), ev.RunID)
			return nil
		})
	}
	return ev, nil
}

func (s *Store) ListRunEvents(ctx context.Context, runID string, fromSeq int64, limit int) ([]RunEvent, error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return nil, nil
	}
	if fromSeq < 1 {
		fromSeq = 1
	}
	eventsPath, err := s.resolveExistingRunFilePath(ctx, runID, ".events.jsonl")
	if err != nil || eventsPath == "" {
		return nil, err
	}
	all, err := readJSONLines[RunEvent](s, eventsPath)
	if err != nil {
		return nil, err
	}
	out := make([]RunEvent, 0, len(all))
	for _, ev := range all {
		if ev.Seq >= fromSeq {
			out = append(out, ev)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// FindCompletedIdempotentToolResult checks whether a read_only/idempotent tool
// call with idempotencyKey already recorded a tool_result in this run.
func (s *Store) FindCompletedIdempotentToolResult(ctx context.Context, runID, idempotencyKey string) (RunEvent, bool, error) {
	runID = strings.TrimSpace(runID)
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if runID == "" || idempotencyKey == "" {
		return RunEvent{}, false, nil
	}
	eventsPath, err := s.resolveExistingRunFilePath(ctx, runID, ".events.jsonl")
	if err != nil || eventsPath == "" {
		return RunEvent{}, false, err
	}
	all, err := readJSONLines[RunEvent](s, eventsPath)
	if err != nil {
		return RunEvent{}, false, err
	}
	var best RunEvent
	found := false
	for i := len(all) - 1; i >= 0; i-- {
		ev := all[i]
		if ev.Type == RunEventToolResult && ev.IdempotencyKey == idempotencyKey {
			if !found || ev.Seq > best.Seq {
				best = ev
				found = true
			}
		}
	}
	return best, found, nil
}

// =============================================================================
// Slim Safe-Point Checkpoints (with Size Cap & Automatic Corrupt Fallback)
// =============================================================================

func (s *Store) SaveRunCheckpoint(ctx context.Context, cp RunCheckpoint, keepMax int) (RunCheckpoint, error) {
	cp.RunID = strings.TrimSpace(cp.RunID)
	if cp.RunID == "" || cp.Seq < 0 {
		return RunCheckpoint{}, fmt.Errorf("checkpoint run_id and non-negative seq are required")
	}
	if cp.ID == "" {
		cp.ID = NewID("chk")
	}
	if cp.SurfaceStartSeq <= 0 {
		cp.SurfaceStartSeq = 1
	}
	if cp.SummaryJSON == "" {
		cp.SummaryJSON = "{}"
	}
	if cp.BudgetUsageJSON == "" {
		cp.BudgetUsageJSON = "{}"
	}
	if len(cp.SummaryJSON) > MaxCheckpointSummaryBytes {
		return RunCheckpoint{}, fmt.Errorf("%w: %d > %d bytes", ErrCheckpointTooLarge, len(cp.SummaryJSON), MaxCheckpointSummaryBytes)
	}
	if !json.Valid([]byte(cp.SummaryJSON)) {
		return RunCheckpoint{}, fmt.Errorf("checkpoint summary_json is not valid JSON")
	}
	pendingRaw, err := json.Marshal(cp.PendingActions)
	if err != nil {
		return RunCheckpoint{}, err
	}
	if cp.PendingActions == nil {
		pendingRaw = []byte("[]")
	}
	cp.SizeBytes = len(cp.SummaryJSON) + len(pendingRaw) + len(cp.BudgetUsageJSON)
	now := time.Now().UTC()
	cp.CreatedAt = now

	taskID := s.lookupRunTaskID(ctx, cp.RunID)
	cpPath, err := s.runCheckpointsFilePath(ctx, taskID, cp.RunID)
	if err != nil {
		return RunCheckpoint{}, err
	}

	err = func() error {
		mu := s.lockForPath(cpPath)
		mu.Lock()
		defer mu.Unlock()

		if taskID != "" {
			if err := s.adoptUnboundRunFileUnlocked(cpPath); err != nil {
				return err
			}
		}
		if keepMax <= 0 {
			return appendJSONLineUnlocked(cpPath, cp)
		}
		existing, _, err := readCheckpointsTolerantUnlocked(cpPath)
		if err != nil {
			return err
		}
		all := append(existing, decodedCheckpointLine{lineIdx: len(existing), cp: cp})
		if len(all) <= keepMax {
			return appendJSONLineUnlocked(cpPath, cp)
		}
		sort.SliceStable(all, func(i, j int) bool {
			if all[i].cp.Seq != all[j].cp.Seq {
				return all[i].cp.Seq > all[j].cp.Seq
			}
			if !all[i].cp.CreatedAt.Equal(all[j].cp.CreatedAt) {
				return all[i].cp.CreatedAt.After(all[j].cp.CreatedAt)
			}
			return all[i].lineIdx > all[j].lineIdx
		})
		all = all[:keepMax]
		sort.SliceStable(all, func(i, j int) bool {
			if all[i].cp.Seq != all[j].cp.Seq {
				return all[i].cp.Seq < all[j].cp.Seq
			}
			return all[i].lineIdx < all[j].lineIdx
		})
		kept := make([]RunCheckpoint, len(all))
		for i := range all {
			kept[i] = all[i].cp
		}
		return rewriteJSONLinesUnlocked(cpPath, kept)
	}()
	if err != nil {
		return RunCheckpoint{}, err
	}

	if s.db != nil {
		if err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE runs SET checkpoint_id = ?, world_rev = CASE WHEN ? > world_rev THEN ? ELSE world_rev END, updated_at = ? WHERE id = ?`,
				cp.ID, cp.WorldRev, cp.WorldRev, ms(now), cp.RunID)
			return err
		}); err != nil {
			return RunCheckpoint{}, err
		}
	}
	return cp, nil
}

type decodedCheckpointLine struct {
	lineIdx int
	cp      RunCheckpoint
}

type corruptCheckpointLine struct {
	lineIdx int
	warning string
}

func readCheckpointsTolerantUnlocked(path string) ([]decodedCheckpointLine, []corruptCheckpointLine, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) || len(bytes.TrimSpace(data)) == 0 {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), maxJSONLineScannerBytes)

	var decoded []decodedCheckpointLine
	var corrupt []corruptCheckpointLine
	lineIdx := 0
	for scanner.Scan() {
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		var item RunCheckpoint
		if uerr := json.Unmarshal(raw, &item); uerr != nil {
			corrupt = append(corrupt, corruptCheckpointLine{
				lineIdx: lineIdx,
				warning: fmt.Sprintf("skipping corrupt checkpoint JSON at line %d: %v", lineIdx+1, uerr),
			})
		} else {
			decoded = append(decoded, decodedCheckpointLine{lineIdx: lineIdx, cp: item})
		}
		lineIdx++
	}
	if serr := scanner.Err(); serr != nil {
		return nil, nil, serr
	}
	return decoded, corrupt, nil
}

// LatestValidCheckpoint scans checkpoints for runID newest-first, automatically
// falling back to the previous valid checkpoint if the newest entry is corrupt
// or oversized, and reports whether a fallback occurred.
func (s *Store) LatestValidCheckpoint(ctx context.Context, runID string) (cp RunCheckpoint, fellBack bool, warnings []string, err error) {
	runID = strings.TrimSpace(runID)
	if runID == "" {
		return RunCheckpoint{}, false, nil, ErrNotFound
	}
	cpPath, rerr := s.resolveExistingRunFilePath(ctx, runID, ".checkpoints.jsonl")
	if rerr != nil {
		return RunCheckpoint{}, false, nil, rerr
	}
	if cpPath == "" {
		return RunCheckpoint{}, false, nil, ErrNotFound
	}

	mu := s.lockForPath(cpPath)
	mu.Lock()
	decoded, corrupt, lerr := readCheckpointsTolerantUnlocked(cpPath)
	mu.Unlock()
	if lerr != nil {
		return RunCheckpoint{}, false, nil, lerr
	}

	sort.SliceStable(decoded, func(i, j int) bool {
		if decoded[i].cp.Seq != decoded[j].cp.Seq {
			return decoded[i].cp.Seq > decoded[j].cp.Seq
		}
		if !decoded[i].cp.CreatedAt.Equal(decoded[j].cp.CreatedAt) {
			return decoded[i].cp.CreatedAt.After(decoded[j].cp.CreatedAt)
		}
		return decoded[i].lineIdx > decoded[j].lineIdx
	})

	skipped := 0
	for _, entry := range decoded {
		item := entry.cp
		if len(item.SummaryJSON) > MaxCheckpointSummaryBytes || !json.Valid([]byte(item.SummaryJSON)) {
			warnings = append(warnings, fmt.Sprintf("skipping corrupt/oversized checkpoint %s at seq %d", item.ID, item.Seq))
			skipped++
			continue
		}
		var newerCorrupt []string
		for _, c := range corrupt {
			if c.lineIdx > entry.lineIdx {
				newerCorrupt = append(newerCorrupt, c.warning)
			}
		}
		if len(newerCorrupt) > 0 {
			warnings = append(newerCorrupt, warnings...)
		}
		return item, skipped > 0 || len(newerCorrupt) > 0, warnings, nil
	}
	for _, c := range corrupt {
		warnings = append(warnings, c.warning)
	}
	return RunCheckpoint{}, false, warnings, ErrNotFound
}

// =============================================================================
// Leases (Exclusive Resource Ownership + TTL Expiry Reclaim)
// =============================================================================

func (s *Store) AcquireLease(ctx context.Context, resource, owner, runID string, ttl time.Duration, now time.Time) (Lease, error) {
	resource = strings.TrimSpace(resource)
	owner = strings.TrimSpace(owner)
	if resource == "" || owner == "" {
		return Lease{}, fmt.Errorf("lease resource and owner are required")
	}
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp := now.Add(ttl)
	var out Lease
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curOwner string
		var curExp int64
		err := tx.QueryRowContext(ctx, `SELECT owner, expires_at FROM leases WHERE resource = ?`, resource).Scan(&curOwner, &curExp)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			// Free to insert.
		case err != nil:
			return err
		default:
			if curOwner != owner && curExp > ms(now) && !isDeadLocalLeaseOwner(curOwner) {
				return fmt.Errorf("%w: resource %s held by %s until %s", ErrLeaseHeld, resource, curOwner, fromMS(curExp).UTC().Format(time.RFC3339))
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO leases (resource, owner, run_id, expires_at, heartbeat_at)
			VALUES(?,?,?,?,?)
			ON CONFLICT(resource) DO UPDATE SET
				owner = excluded.owner,
				run_id = excluded.run_id,
				expires_at = excluded.expires_at,
				heartbeat_at = excluded.heartbeat_at`,
			resource, owner, strings.TrimSpace(runID), ms(exp), ms(now)); err != nil {
			return err
		}
		out = Lease{
			Resource:    resource,
			Owner:       owner,
			RunID:       runID,
			ExpiresAt:   exp,
			HeartbeatAt: now,
		}
		return nil
	})
	return out, err
}

func (s *Store) RenewLease(ctx context.Context, resource, owner string, ttl time.Duration, now time.Time) (Lease, error) {
	resource = strings.TrimSpace(resource)
	owner = strings.TrimSpace(owner)
	if ttl <= 0 {
		ttl = 30 * time.Second
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp := now.Add(ttl)
	var out Lease
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var curOwner, runID string
		err := tx.QueryRowContext(ctx, `SELECT owner, run_id FROM leases WHERE resource = ?`, resource).Scan(&curOwner, &runID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if curOwner != owner {
			return fmt.Errorf("%w: lease %s now owned by %s", ErrLeaseHeld, resource, curOwner)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE leases SET expires_at = ?, heartbeat_at = ? WHERE resource = ? AND owner = ?`,
			ms(exp), ms(now), resource, owner); err != nil {
			return err
		}
		out = Lease{
			Resource:    resource,
			Owner:       owner,
			RunID:       runID,
			ExpiresAt:   exp,
			HeartbeatAt: now,
		}
		return nil
	})
	return out, err
}

func (s *Store) ReleaseLease(ctx context.Context, resource, owner string) error {
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM leases WHERE resource = ? AND owner = ?`,
			strings.TrimSpace(resource), strings.TrimSpace(owner))
		return err
	})
}

// ReconcileOrphanRuns marks runs left in `running` with no live lease as
// interrupted. It is called by long-lived coordinators at startup so stale
// pre-crash/pre-restart runs do not appear as still running in Run history.
// Runs with an active (unexpired) lease are left untouched.
func (s *Store) ReconcileOrphanRuns(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, `UPDATE runs
		SET status = ?, result_subtype = ?, error_text = ?, ended_at = ?, updated_at = ?
		WHERE status = ? AND NOT EXISTS (
			SELECT 1 FROM leases l
			WHERE l.resource = 'run:' || runs.id AND l.expires_at > ?
		)`,
		RunStatusInterrupted, "interrupted", "orphaned run: no active lease", ms(now), ms(now),
		RunStatusRunning, ms(now))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// isDeadLocalLeaseOwner detects leases formatted as "pid:<N>:..." whose local OS
// process already terminated (for example via SIGKILL or OOM) so immediate
// `pwnterm resume` reclaims the orphaned lease without waiting for TTL expiry,
// while still blocking takeover when PID <N> is alive.
func isDeadLocalLeaseOwner(owner string) bool {
	if !strings.HasPrefix(owner, "pid:") {
		return false
	}
	rest := strings.TrimPrefix(owner, "pid:")
	pidStr := rest
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		pidStr = rest[:idx]
	}
	pid, err := strconv.Atoi(pidStr)
	if err != nil || pid <= 0 || pid == os.Getpid() {
		return false
	}
	return !isLocalProcessAlive(pid)
}
