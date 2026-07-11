package memory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// sqliteTaskRunManager persists the per-run observation timeline to SQLite so
// the "useful information recorded while a task runs" survives interruptions
// (stop, crash, restart) instead of living only in memory. It writes each
// observation atomically as it happens and keeps an in-memory cache — reused
// for digest building — that is transparently rehydrated from disk on a miss.
type sqliteTaskRunManager struct {
	db  *sql.DB
	mem *inMemoryTaskRunManager
}

func newSQLiteTaskRunManager(db *sql.DB, counter TokenCounter) *sqliteTaskRunManager {
	return &sqliteTaskRunManager{
		db:  db,
		mem: newTaskRunMemoryManager(counter),
	}
}

func (m *sqliteTaskRunManager) StartRun(ctx context.Context, req StartRunRequest) (TaskRun, error) {
	run, err := m.mem.StartRun(ctx, req)
	if err != nil {
		return TaskRun{}, err
	}
	if err := m.ensureSchema(ctx); err != nil {
		return run, nil // durability is best-effort; the in-memory run is still usable
	}
	_, _ = m.db.ExecContext(ctx, `INSERT OR REPLACE INTO task_runs(id, session_id, turn_id, goal, cwd, mode, started_at, updated_at, completed, final_answer) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 0, '')`,
		run.ID, run.SessionID, run.TurnID, run.Goal, run.Cwd, run.Mode, run.StartedAt, run.UpdatedAt)
	return run, nil
}

func (m *sqliteTaskRunManager) AddObservation(ctx context.Context, runID string, obs RunObservation) error {
	if err := m.ensureCached(ctx, runID); err != nil {
		return err
	}
	obs = normalizeObservation(obs)
	if err := m.mem.AddObservation(ctx, runID, obs); err != nil {
		return err
	}
	if err := m.ensureSchema(ctx); err != nil {
		return nil // keep the cached observation even if persistence is unavailable
	}
	// Redact secrets before they touch disk. The in-memory observation keeps the
	// raw text so the live run/digest can still use it; only the durable copy is
	// scrubbed so tool output never lands in SQLite in cleartext.
	toolInput := RedactSensitiveText(obs.ToolInput)
	text := RedactSensitiveText(obs.Text)
	_, _ = m.db.ExecContext(ctx, `INSERT INTO run_observations(run_id, session_id, type, role, tool_name, tool_input, text, target, severity, timestamp) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		runID, m.sessionForRun(runID), obs.Type, obs.Role, obs.ToolName, toolInput, text, obs.Target, obs.Severity, obs.Timestamp)
	_, _ = m.db.ExecContext(ctx, `UPDATE task_runs SET updated_at = ? WHERE id = ?`, obs.Timestamp, runID)
	if obs.Type == ObservationFinalAnswer {
		_, _ = m.db.ExecContext(ctx, `UPDATE task_runs SET final_answer = ? WHERE id = ?`, text, runID)
	}
	return nil
}

func (m *sqliteTaskRunManager) BuildDigest(ctx context.Context, runID string) (TaskRunDigest, error) {
	if err := m.ensureCached(ctx, runID); err != nil {
		return TaskRunDigest{}, err
	}
	return m.mem.BuildDigest(ctx, runID)
}

func (m *sqliteTaskRunManager) CompleteRun(ctx context.Context, runID string, finalAnswer string) error {
	if err := m.ensureCached(ctx, runID); err != nil {
		return err
	}
	if err := m.mem.CompleteRun(ctx, runID, finalAnswer); err != nil {
		return err
	}
	if err := m.ensureSchema(ctx); err != nil {
		return nil
	}
	now := time.Now().UnixMilli()
	if strings.TrimSpace(finalAnswer) != "" {
		_, _ = m.db.ExecContext(ctx, `INSERT INTO run_observations(run_id, session_id, type, role, tool_name, tool_input, text, target, severity, timestamp) VALUES(?, ?, ?, ?, '', '', ?, '', '', ?)`,
			runID, m.sessionForRun(runID), ObservationFinalAnswer, "assistant", RedactSensitiveText(compactObservationText(finalAnswer)), now)
		_, _ = m.db.ExecContext(ctx, `UPDATE task_runs SET final_answer = ? WHERE id = ?`, RedactSensitiveText(compactMemoryText(finalAnswer)), runID)
	}
	_, _ = m.db.ExecContext(ctx, `UPDATE task_runs SET completed = 1, updated_at = ? WHERE id = ?`, now, runID)
	return nil
}

// ensureCached rehydrates a run from disk when it is missing from the in-memory
// cache (for example after an app restart mid-task).
func (m *sqliteTaskRunManager) ensureCached(ctx context.Context, runID string) error {
	if strings.TrimSpace(runID) == "" {
		return fmt.Errorf("run id is required")
	}
	if m.mem.has(runID) {
		return nil
	}
	if err := m.ensureSchema(ctx); err != nil {
		return fmt.Errorf("task run not found")
	}
	run, finalAnswer, err := m.loadRun(ctx, runID)
	if err != nil {
		return fmt.Errorf("task run not found")
	}
	observations, err := m.loadObservations(ctx, runID)
	if err != nil {
		return fmt.Errorf("task run not found")
	}
	m.mem.hydrate(run, observations, finalAnswer)
	return nil
}

func (m *sqliteTaskRunManager) sessionForRun(runID string) string {
	run, _, err := m.loadRun(context.Background(), runID)
	if err != nil {
		return ""
	}
	return run.SessionID
}

func (m *sqliteTaskRunManager) loadRun(ctx context.Context, runID string) (TaskRun, string, error) {
	row := m.db.QueryRowContext(ctx, `SELECT id, session_id, turn_id, goal, cwd, mode, started_at, updated_at, completed, final_answer FROM task_runs WHERE id = ?`, runID)
	var run TaskRun
	var completed int
	var finalAnswer string
	if err := row.Scan(&run.ID, &run.SessionID, &run.TurnID, &run.Goal, &run.Cwd, &run.Mode, &run.StartedAt, &run.UpdatedAt, &completed, &finalAnswer); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return TaskRun{}, "", fmt.Errorf("task run not found")
		}
		return TaskRun{}, "", err
	}
	run.Completed = completed != 0
	return run, finalAnswer, nil
}

func (m *sqliteTaskRunManager) loadObservations(ctx context.Context, runID string) ([]RunObservation, error) {
	rows, err := m.db.QueryContext(ctx, `SELECT type, role, tool_name, tool_input, text, target, severity, timestamp FROM run_observations WHERE run_id = ? ORDER BY id ASC`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var observations []RunObservation
	for rows.Next() {
		var obs RunObservation
		if err := rows.Scan(&obs.Type, &obs.Role, &obs.ToolName, &obs.ToolInput, &obs.Text, &obs.Target, &obs.Severity, &obs.Timestamp); err != nil {
			return nil, err
		}
		observations = append(observations, obs)
	}
	return observations, rows.Err()
}

func (m *sqliteTaskRunManager) ensureSchema(ctx context.Context) error {
	if m == nil || m.db == nil {
		return fmt.Errorf("run state database is not configured")
	}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS task_runs (
			id TEXT PRIMARY KEY,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			goal TEXT NOT NULL DEFAULT '',
			cwd TEXT NOT NULL DEFAULT '',
			mode TEXT NOT NULL DEFAULT '',
			started_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			completed INTEGER NOT NULL DEFAULT 0,
			final_answer TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS run_observations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			run_id TEXT NOT NULL,
			session_id TEXT NOT NULL DEFAULT '',
			type TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT '',
			tool_name TEXT NOT NULL DEFAULT '',
			tool_input TEXT NOT NULL DEFAULT '',
			text TEXT NOT NULL DEFAULT '',
			target TEXT NOT NULL DEFAULT '',
			severity TEXT NOT NULL DEFAULT '',
			timestamp INTEGER NOT NULL,
			FOREIGN KEY(run_id) REFERENCES task_runs(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_run_observations_run ON run_observations(run_id, id)`,
	}
	for _, stmt := range stmts {
		if _, err := m.db.ExecContext(ctx, stmt); err != nil {
			return err
		}
	}
	return nil
}
