package platform

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// C2 action states (pwnterm-c2/1 broker state machine, schema v18).
//
// State transitions the future broker must enforce:
//
//	pending ──approval accepted──▶ accepted ──adapter reply──▶ completed
//	   │                               ├─timeout/EOF after send─▶ unknown_crash
//	   ├─operator denied/failed──────▶ failed
//	   └─stopped before send─────────▶ stopped
//
// unknown_crash means the request may have reached the C2 server: the broker
// must NEVER automatically resend it. Operators reconcile via task_output /
// provider UI. Retryable is recorded from the adapter envelope but does not
// authorize automatic retries for execute/stop.
const (
	C2ActionPending      = "pending"
	C2ActionAccepted     = "accepted"
	C2ActionUnknownCrash = "unknown_crash"
	C2ActionCompleted    = "completed"
	C2ActionStopped      = "stopped"
	C2ActionFailed       = "failed"
)

// C2ActionStatuses lists the valid c2_actions.status values.
func C2ActionStatuses() []string {
	return []string{C2ActionPending, C2ActionAccepted, C2ActionUnknownCrash, C2ActionCompleted, C2ActionStopped, C2ActionFailed}
}

// ValidC2ActionStatus reports whether status is part of the fixed state set.
func ValidC2ActionStatus(status string) bool {
	for _, s := range C2ActionStatuses() {
		if s == status {
			return true
		}
	}
	return false
}

// C2Action is one durable C2 broker action row. It intentionally stores no raw
// command text, C2 credentials or adapter secrets: CommandHash is the SHA-256
// of the canonicalized command and OutputSummary is a bounded, already-redacted
// summary written by the broker. Full artifacts are referenced by
// OutputArtifactID (SaveArtifact) and evidence by sourceTool "plugin:<id>".
type C2Action struct {
	ID               string     `json:"id"`
	TaskID           string     `json:"taskId"`
	PluginID         string     `json:"pluginId"`
	PluginVersion    string     `json:"pluginVersion,omitempty"`
	ActionID         string     `json:"actionId,omitempty"`
	Provider         string     `json:"provider,omitempty"`
	ProviderTaskID   string     `json:"providerTaskId,omitempty"`
	Operation        string     `json:"operation"`
	SessionID        string     `json:"sessionId,omitempty"`
	Target           string     `json:"target,omitempty"`
	CommandHash      string     `json:"commandHash,omitempty"`
	Status           string     `json:"status"`
	OutputArtifactID string     `json:"outputArtifactId,omitempty"`
	OutputSummary    string     `json:"outputSummary,omitempty"`
	Error            string     `json:"error,omitempty"`
	ErrorCode        string     `json:"errorCode,omitempty"`
	ApprovalID       string     `json:"approvalId,omitempty"`
	Retryable        bool       `json:"retryable"`
	AcceptedAt       *time.Time `json:"acceptedAt,omitempty"`
	CompletedAt      *time.Time `json:"completedAt,omitempty"`
	CreatedAt        time.Time  `json:"createdAt"`
	UpdatedAt        time.Time  `json:"updatedAt"`
}

// C2ActionUpdate is a patch for an existing c2_actions row. Nil fields are
// left untouched. Status transitions are validated for membership only; the
// broker owns the state-machine rules (see the state diagram above).
type C2ActionUpdate struct {
	ProviderTaskID   *string
	ActionID         *string
	Operation        *string
	SessionID        *string
	Target           *string
	CommandHash      *string
	Status           *string
	OutputArtifactID *string
	OutputSummary    *string
	Error            *string
	ErrorCode        *string
	ApprovalID       *string
	Retryable        *bool
	AcceptedAt       *time.Time
	CompletedAt      *time.Time
}

const c2ActionSelectColumns = `id, task_id, plugin_id, plugin_version, action_id, provider, provider_task_id,
	operation, session_id, target, command_hash, status, output_artifact_id, output_summary,
	error, error_code, approval_id, retryable, accepted_at, completed_at, created_at, updated_at`

func scanC2Action(sc scanner) (C2Action, error) {
	var a C2Action
	var retryable int
	var accepted, completed, created, updated int64
	if err := sc.Scan(&a.ID, &a.TaskID, &a.PluginID, &a.PluginVersion, &a.ActionID, &a.Provider, &a.ProviderTaskID,
		&a.Operation, &a.SessionID, &a.Target, &a.CommandHash, &a.Status, &a.OutputArtifactID, &a.OutputSummary,
		&a.Error, &a.ErrorCode, &a.ApprovalID, &retryable, &accepted, &completed, &created, &updated); err != nil {
		return C2Action{}, err
	}
	a.Retryable = retryable != 0
	a.AcceptedAt = fromMSPtr(accepted)
	a.CompletedAt = fromMSPtr(completed)
	a.CreatedAt = fromMS(created)
	a.UpdatedAt = fromMS(updated)
	return a, nil
}

// CreateC2Action inserts a new C2 action row. Status defaults to pending; ID
// defaults to a generated "c2a_…" id. An empty TaskID is rejected; a task ref
// (PWN-N) is resolved to the canonical task id.
func (s *Store) CreateC2Action(ctx context.Context, in C2Action) (C2Action, error) {
	if strings.TrimSpace(in.TaskID) == "" {
		return C2Action{}, fmt.Errorf("c2 action taskId is required")
	}
	task, err := s.GetTask(ctx, in.TaskID)
	if err != nil {
		return C2Action{}, fmt.Errorf("resolve c2 action task: %w", err)
	}
	in.TaskID = task.ID
	if strings.TrimSpace(in.ID) == "" {
		in.ID = NewID("c2a")
	}
	in.PluginID = strings.ToLower(strings.TrimSpace(in.PluginID))
	if in.Status == "" {
		in.Status = C2ActionPending
	}
	if !ValidC2ActionStatus(in.Status) {
		return C2Action{}, fmt.Errorf("invalid c2 action status %q", in.Status)
	}
	if len(in.OutputSummary) > 16*1024 {
		in.OutputSummary = in.OutputSummary[:16*1024]
	}
	if len(in.Error) > 4*1024 {
		in.Error = in.Error[:4*1024]
	}
	now := time.Now()
	in.CreatedAt, in.UpdatedAt = now, now
	if in.AcceptedAt == nil && in.Status == C2ActionAccepted {
		in.AcceptedAt = &now
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO c2_actions
		(id, task_id, plugin_id, plugin_version, action_id, provider, provider_task_id,
		 operation, session_id, target, command_hash, status, output_artifact_id, output_summary,
		 error, error_code, approval_id, retryable, accepted_at, completed_at, created_at, updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		in.ID, in.TaskID, in.PluginID, in.PluginVersion, in.ActionID, in.Provider, in.ProviderTaskID,
		in.Operation, in.SessionID, in.Target, in.CommandHash, in.Status, in.OutputArtifactID, in.OutputSummary,
		in.Error, in.ErrorCode, in.ApprovalID, boolInt(in.Retryable), msPtr(in.AcceptedAt), msPtr(in.CompletedAt),
		ms(in.CreatedAt), ms(in.UpdatedAt)); err != nil {
		return C2Action{}, fmt.Errorf("insert c2 action: %w", err)
	}
	return s.GetC2Action(ctx, in.ID)
}

// GetC2Action loads one c2_actions row by id.
func (s *Store) GetC2Action(ctx context.Context, id string) (C2Action, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+c2ActionSelectColumns+` FROM c2_actions WHERE id = ?`, strings.TrimSpace(id))
	action, err := scanC2Action(row)
	if errors.Is(err, sql.ErrNoRows) {
		return C2Action{}, ErrNotFound
	}
	if err != nil {
		return C2Action{}, err
	}
	return action, nil
}

// GetC2ActionByActionID finds an action by its broker action_id within a task
// (the idempotency key for a single approved execute/stop).
func (s *Store) GetC2ActionByActionID(ctx context.Context, taskID, actionID string) (C2Action, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+c2ActionSelectColumns+` FROM c2_actions WHERE task_id = ? AND action_id = ? ORDER BY created_at DESC LIMIT 1`,
		strings.TrimSpace(taskID), strings.TrimSpace(actionID))
	action, err := scanC2Action(row)
	if errors.Is(err, sql.ErrNoRows) {
		return C2Action{}, ErrNotFound
	}
	if err != nil {
		return C2Action{}, err
	}
	return action, nil
}

// UpdateC2Action patches one c2_actions row and returns the refreshed row.
func (s *Store) UpdateC2Action(ctx context.Context, id string, in C2ActionUpdate) (C2Action, error) {
	current, err := s.GetC2Action(ctx, id)
	if err != nil {
		return C2Action{}, err
	}
	sets := []string{"updated_at = ?"}
	args := []any{ms(time.Now())}
	if in.Status != nil {
		status := strings.TrimSpace(*in.Status)
		if !ValidC2ActionStatus(status) {
			return C2Action{}, fmt.Errorf("invalid c2 action status %q", status)
		}
		sets = append(sets, "status = ?")
		args = append(args, status)
	}
	for _, field := range []struct {
		col string
		val *string
	}{
		{"provider_task_id", in.ProviderTaskID},
		{"action_id", in.ActionID},
		{"operation", in.Operation},
		{"session_id", in.SessionID},
		{"target", in.Target},
		{"command_hash", in.CommandHash},
		{"output_artifact_id", in.OutputArtifactID},
		{"output_summary", in.OutputSummary},
		{"error", in.Error},
		{"error_code", in.ErrorCode},
		{"approval_id", in.ApprovalID},
	} {
		if field.val != nil {
			sets = append(sets, field.col+" = ?")
			args = append(args, strings.TrimSpace(*field.val))
		}
	}
	if in.Retryable != nil {
		sets = append(sets, "retryable = ?")
		args = append(args, boolInt(*in.Retryable))
	}
	if in.AcceptedAt != nil {
		sets = append(sets, "accepted_at = ?")
		args = append(args, ms(*in.AcceptedAt))
	}
	if in.CompletedAt != nil {
		sets = append(sets, "completed_at = ?")
		args = append(args, ms(*in.CompletedAt))
	}
	args = append(args, current.ID)
	if _, err := s.db.ExecContext(ctx, `UPDATE c2_actions SET `+strings.Join(sets, ", ")+` WHERE id = ?`, args...); err != nil {
		return C2Action{}, fmt.Errorf("update c2 action: %w", err)
	}
	return s.GetC2Action(ctx, current.ID)
}

// ListC2Actions returns the newest actions for a task (all tasks when taskID
// is empty).
func (s *Store) ListC2Actions(ctx context.Context, taskID string, limit int) ([]C2Action, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	query := `SELECT ` + c2ActionSelectColumns + ` FROM c2_actions`
	var args []any
	if strings.TrimSpace(taskID) != "" {
		task, err := s.GetTask(ctx, taskID)
		if err != nil {
			return nil, err
		}
		query += ` WHERE task_id = ?`
		args = append(args, task.ID)
	}
	query += ` ORDER BY created_at DESC, rowid DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]C2Action, 0)
	for rows.Next() {
		action, serr := scanC2Action(rows)
		if serr != nil {
			return nil, serr
		}
		out = append(out, action)
	}
	return out, rows.Err()
}
