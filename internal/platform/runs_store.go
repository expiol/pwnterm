package platform

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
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

// RunEvent is one immutable event in the append-only session log (`run_events`).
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
			(id, task_id, parent_run_id, forked_from_seq, kind, status, result_subtype, model_id,
			 prompt_profile, prompt_hash, roe_hash, checkpoint_id, resume_after, world_rev,
			 budget_json, usage_json, error_text, created_at, updated_at, ended_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			r.ID, r.TaskID, r.ParentRunID, r.ForkedFromSeq, r.Kind, r.Status, r.ResultSubtype, r.ModelID,
			r.PromptProfile, r.PromptHash, r.RoEHash, r.CheckpointID, msPtr(r.ResumeAfter), r.WorldRev,
			r.BudgetJSON, r.UsageJSON, r.ErrorText, ms(now), ms(now), msPtr(r.EndedAt))
		return err
	})
	return r, err
}

func (s *Store) GetRun(ctx context.Context, runID string) (Run, error) {
	row := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, parent_run_id, forked_from_seq, kind, status,
		result_subtype, model_id, prompt_profile, prompt_hash, roe_hash, checkpoint_id, resume_after,
		world_rev, budget_json, usage_json, error_text, created_at, updated_at, ended_at
		FROM runs WHERE id = ?`, strings.TrimSpace(runID))
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrNotFound
	}
	return r, err
}

func (s *Store) LatestRun(ctx context.Context, taskID string) (Run, error) {
	query := `SELECT id, task_id, parent_run_id, forked_from_seq, kind, status,
		result_subtype, model_id, prompt_profile, prompt_hash, roe_hash, checkpoint_id, resume_after,
		world_rev, budget_json, usage_json, error_text, created_at, updated_at, ended_at
		FROM runs`
	var args []any
	if t := strings.TrimSpace(taskID); t != "" {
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

func (s *Store) ListRuns(ctx context.Context, taskID string, limit int) ([]Run, error) {
	limit = clampLimit(limit, 100)
	query := `SELECT id, task_id, parent_run_id, forked_from_seq, kind, status,
		result_subtype, model_id, prompt_profile, prompt_hash, roe_hash, checkpoint_id, resume_after,
		world_rev, budget_json, usage_json, error_text, created_at, updated_at, ended_at
		FROM runs`
	var args []any
	if t := strings.TrimSpace(taskID); t != "" {
		query += ` WHERE task_id = ?`
		args = append(args, t)
	}
	query += ` ORDER BY updated_at DESC, created_at DESC LIMIT ?`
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
	if err := sc.Scan(&r.ID, &r.TaskID, &r.ParentRunID, &r.ForkedFromSeq, &r.Kind, &r.Status,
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
// Append-Only Run Events (Chain-Hashed & Strictly Monotonic Seq)
// =============================================================================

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
	}
	refsJSON, err := marshalStrings(ev.ResultRefs)
	if err != nil {
		return RunEvent{}, err
	}

	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var lastSeq int64
		var prevData, prevChain string
		row := tx.QueryRowContext(ctx, `SELECT seq, prev_event_hash, data FROM run_events WHERE run_id = ? ORDER BY seq DESC LIMIT 1`, ev.RunID)
		switch scanErr := row.Scan(&lastSeq, &prevChain, &prevData); {
		case errors.Is(scanErr, sql.ErrNoRows):
			lastSeq = 0
			ev.PrevEventHash = "genesis"
		case scanErr != nil:
			return scanErr
		default:
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d|%s|%s", ev.RunID, lastSeq, prevChain, prevData)))
			ev.PrevEventHash = hex.EncodeToString(sum[:])
		}
		ev.Seq = lastSeq + 1
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_events
			(run_id, seq, type, time, trust, tool, technique, idempotency_key, input_hash,
			 stop_reason, result_refs, world_rev, surface_op, decision_context, prev_event_hash, data)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			ev.RunID, ev.Seq, ev.Type, ms(ev.Time), ev.Trust, ev.Tool, ev.Technique, ev.IdempotencyKey,
			ev.InputHash, ev.StopReason, refsJSON, ev.WorldRev, ev.SurfaceOp, ev.DecisionContext,
			ev.PrevEventHash, ev.Data); err != nil {
			return err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE runs SET updated_at = ? WHERE id = ?`, ms(ev.Time), ev.RunID)
		return nil
	})
	return ev, err
}

func (s *Store) ListRunEvents(ctx context.Context, runID string, fromSeq int64, limit int) ([]RunEvent, error) {
	if fromSeq < 1 {
		fromSeq = 1
	}
	query := `SELECT run_id, seq, type, time, trust, tool, technique, idempotency_key, input_hash,
		stop_reason, result_refs, world_rev, surface_op, decision_context, prev_event_hash, data
		FROM run_events WHERE run_id = ? AND seq >= ? ORDER BY seq ASC`
	args := []any{strings.TrimSpace(runID), fromSeq}
	if limit > 0 {
		query += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunEvent
	for rows.Next() {
		var ev RunEvent
		var tMS int64
		var refsRaw string
		if err := rows.Scan(&ev.RunID, &ev.Seq, &ev.Type, &tMS, &ev.Trust, &ev.Tool, &ev.Technique,
			&ev.IdempotencyKey, &ev.InputHash, &ev.StopReason, &refsRaw, &ev.WorldRev, &ev.SurfaceOp,
			&ev.DecisionContext, &ev.PrevEventHash, &ev.Data); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(refsRaw), &ev.ResultRefs)
		ev.Time = fromMS(tMS)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// FindCompletedIdempotentToolResult checks whether a read_only/idempotent tool
// call with idempotencyKey already recorded a tool_result in this run.
func (s *Store) FindCompletedIdempotentToolResult(ctx context.Context, runID, idempotencyKey string) (RunEvent, bool, error) {
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if idempotencyKey == "" {
		return RunEvent{}, false, nil
	}
	var ev RunEvent
	var tMS int64
	var refsRaw string
	err := s.ReadDB().QueryRowContext(ctx, `SELECT run_id, seq, type, time, trust, tool, technique, idempotency_key, input_hash,
		stop_reason, result_refs, world_rev, surface_op, decision_context, prev_event_hash, data
		FROM run_events WHERE run_id = ? AND type = ? AND idempotency_key = ? ORDER BY seq DESC LIMIT 1`,
		strings.TrimSpace(runID), RunEventToolResult, idempotencyKey).
		Scan(&ev.RunID, &ev.Seq, &ev.Type, &tMS, &ev.Trust, &ev.Tool, &ev.Technique,
			&ev.IdempotencyKey, &ev.InputHash, &ev.StopReason, &refsRaw, &ev.WorldRev, &ev.SurfaceOp,
			&ev.DecisionContext, &ev.PrevEventHash, &ev.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return RunEvent{}, false, nil
	}
	if err != nil {
		return RunEvent{}, false, err
	}
	_ = json.Unmarshal([]byte(refsRaw), &ev.ResultRefs)
	ev.Time = fromMS(tMS)
	return ev, true, nil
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

	err = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO run_checkpoints
			(id, run_id, seq, surface_start_seq, summary_json, world_rev, pending_actions_json,
			 budget_usage_json, prompt_prefix_hash, size_bytes, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			cp.ID, cp.RunID, cp.Seq, cp.SurfaceStartSeq, cp.SummaryJSON, cp.WorldRev,
			string(pendingRaw), cp.BudgetUsageJSON, cp.PromptPrefixHash, cp.SizeBytes, ms(now)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE runs SET checkpoint_id = ?, world_rev = CASE WHEN ? > world_rev THEN ? ELSE world_rev END, updated_at = ? WHERE id = ?`,
			cp.ID, cp.WorldRev, cp.WorldRev, ms(now), cp.RunID); err != nil {
			return err
		}
		if keepMax > 0 {
			_, _ = tx.ExecContext(ctx, `DELETE FROM run_checkpoints WHERE run_id = ? AND id NOT IN (
				SELECT id FROM run_checkpoints WHERE run_id = ? ORDER BY seq DESC, created_at DESC LIMIT ?
			)`, cp.RunID, cp.RunID, keepMax)
		}
		return nil
	})
	return cp, err
}

// LatestValidCheckpoint scans checkpoints for runID newest-first, automatically
// falling back to the previous valid checkpoint if the newest row is corrupt or
// oversized, and reports whether a fallback occurred.
func (s *Store) LatestValidCheckpoint(ctx context.Context, runID string) (cp RunCheckpoint, fellBack bool, warnings []string, err error) {
	rows, qerr := s.ReadDB().QueryContext(ctx, `SELECT id, run_id, seq, surface_start_seq, summary_json, world_rev,
		pending_actions_json, budget_usage_json, prompt_prefix_hash, size_bytes, created_at
		FROM run_checkpoints WHERE run_id = ? ORDER BY seq DESC, created_at DESC`, strings.TrimSpace(runID))
	if qerr != nil {
		return RunCheckpoint{}, false, nil, qerr
	}
	defer rows.Close()

	checked := 0
	for rows.Next() {
		checked++
		var item RunCheckpoint
		var pendingRaw string
		var created int64
		if scanErr := rows.Scan(&item.ID, &item.RunID, &item.Seq, &item.SurfaceStartSeq, &item.SummaryJSON,
			&item.WorldRev, &pendingRaw, &item.BudgetUsageJSON, &item.PromptPrefixHash,
			&item.SizeBytes, &created); scanErr != nil {
			warnings = append(warnings, fmt.Sprintf("checkpoint scan failed: %v", scanErr))
			continue
		}
		if len(item.SummaryJSON) > MaxCheckpointSummaryBytes || !json.Valid([]byte(item.SummaryJSON)) {
			warnings = append(warnings, fmt.Sprintf("skipping corrupt/oversized checkpoint %s at seq %d", item.ID, item.Seq))
			continue
		}
		if pendingRaw != "" && pendingRaw != "[]" {
			if uerr := json.Unmarshal([]byte(pendingRaw), &item.PendingActions); uerr != nil {
				warnings = append(warnings, fmt.Sprintf("skipping checkpoint %s with corrupt pending_actions_json", item.ID))
				continue
			}
		}
		item.CreatedAt = fromMS(created)
		return item, checked > 1, warnings, nil
	}
	if err := rows.Err(); err != nil {
		return RunCheckpoint{}, false, warnings, err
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
