package platform

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// StoredSession mirrors runtime.SessionRecord without coupling platform to runtime.
type StoredSession struct {
	ID           string    `json:"id"`
	TaskID       string    `json:"taskId"`
	OwnerRunID   string    `json:"ownerRunId,omitempty"`
	Backend      string    `json:"backend"`
	TargetScope  string    `json:"targetScope"`
	Name         string    `json:"name"`
	Purpose      string    `json:"purpose,omitempty"`
	Command      string    `json:"command"`
	TmuxSession  string    `json:"tmuxSession,omitempty"`
	PID          int       `json:"pid,omitempty"`
	PGID         int       `json:"pgid,omitempty"`
	Rows         int       `json:"rows"`
	Cols         int       `json:"cols"`
	Status       string    `json:"status"`
	ExitCode     int       `json:"exitCode"`
	LastSeq      int64     `json:"lastSeq"`
	RuntimeID    string    `json:"runtimeId,omitempty"`
	ViaRuntimeID string    `json:"viaRuntimeId,omitempty"`
	LastSeen     time.Time `json:"lastSeen"`
	ExpiresAt    time.Time `json:"expiresAt,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
}

// StoredSessionChunk stores one coalesced PTY/pipe output chunk (`<ses_id>.cast` + `<ses_id>.chunks.jsonl`).
type StoredSessionChunk struct {
	SessionID    string    `json:"sessionId"`
	Seq          int64     `json:"seq"`
	StartOffset  int64     `json:"startOffset"`
	EndOffset    int64     `json:"endOffset"`
	RawBlobRef   string    `json:"rawBlobRef,omitempty"`
	RawText      string    `json:"rawText,omitempty"`
	SHA256       string    `json:"sha256"`
	StrippedText string    `json:"strippedText"`
	EventsJSON   string    `json:"eventsJson,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
}

// StoredListener stores one async callback/tunnel listener (`listeners`).
type StoredListener struct {
	ID           string    `json:"id"`
	TaskID       string    `json:"taskId"`
	RunID        string    `json:"runId,omitempty"`
	SessionID    string    `json:"sessionId,omitempty"`
	Protocol     string    `json:"protocol"`
	BindAddr     string    `json:"bindAddr"`
	Port         int       `json:"port"`
	PID          int       `json:"pid,omitempty"`
	Status       string    `json:"status"`
	EventsJSON   string    `json:"eventsJson,omitempty"`
	RuntimeID    string    `json:"runtimeId,omitempty"`
	ViaRuntimeID string    `json:"viaRuntimeId,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	ClosedAt     time.Time `json:"closedAt,omitempty"`
}

// =============================================================================
// Sessions, Monotonic Chunks & Listeners Persistence (SESS-04 / SESS-06)
// =============================================================================

func (s *Store) UpsertStoredSession(ctx context.Context, rec StoredSession) error {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return fmt.Errorf("session id is required")
	}
	if rec.Backend == "" {
		rec.Backend = "pipe"
	}
	if rec.TargetScope == "" {
		rec.TargetScope = "local"
	}
	if rec.Status == "" {
		rec.Status = "running"
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	if rec.LastSeen.IsZero() {
		rec.LastSeen = now
	}
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions
			(id, task_id, owner_run_id, backend, target_scope, name, purpose, command, tmux_session,
			 pid, pgid, rows, cols, status, exit_code, last_seq, runtime_id, via_runtime_id, last_seen, expires_at, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET
				task_id = CASE WHEN sessions.task_id = '' AND excluded.task_id != '' THEN excluded.task_id ELSE sessions.task_id END,
				owner_run_id = CASE WHEN excluded.owner_run_id != '' THEN excluded.owner_run_id ELSE sessions.owner_run_id END,
				tmux_session = CASE WHEN excluded.tmux_session != '' THEN excluded.tmux_session ELSE sessions.tmux_session END,
				pid = CASE WHEN excluded.pid > 0 THEN excluded.pid ELSE sessions.pid END,
				pgid = CASE WHEN excluded.pgid > 0 THEN excluded.pgid ELSE sessions.pgid END,
				rows = CASE WHEN excluded.rows > 0 THEN excluded.rows ELSE sessions.rows END,
				cols = CASE WHEN excluded.cols > 0 THEN excluded.cols ELSE sessions.cols END,
				status = excluded.status,
				exit_code = excluded.exit_code,
				last_seq = CASE WHEN excluded.last_seq > sessions.last_seq THEN excluded.last_seq ELSE sessions.last_seq END,
				runtime_id = CASE WHEN excluded.runtime_id != '' THEN excluded.runtime_id ELSE sessions.runtime_id END,
				via_runtime_id = CASE WHEN excluded.via_runtime_id != '' THEN excluded.via_runtime_id ELSE sessions.via_runtime_id END,
				last_seen = excluded.last_seen,
				expires_at = CASE WHEN excluded.expires_at > 0 THEN excluded.expires_at ELSE sessions.expires_at END`,
			rec.ID, strings.TrimSpace(rec.TaskID), rec.OwnerRunID, rec.Backend, rec.TargetScope,
			rec.Name, rec.Purpose, rec.Command, rec.TmuxSession, rec.PID, rec.PGID, rec.Rows, rec.Cols,
			rec.Status, rec.ExitCode, rec.LastSeq, rec.RuntimeID, rec.ViaRuntimeID,
			ms(rec.LastSeen), ms(rec.ExpiresAt), ms(rec.CreatedAt))
		return err
	})
	if err == nil && strings.TrimSpace(rec.TaskID) != "" {
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:       rec.TaskID,
			Kind:         "session_upserted",
			SessionID:    rec.ID,
			RuntimeID:    rec.RuntimeID,
			ViaRuntimeID: rec.ViaRuntimeID,
			Summary:      rec.Name,
		})
	}
	return err
}

func (s *Store) GetStoredSession(ctx context.Context, sessionID string) (StoredSession, error) {
	if s == nil || s.ReadDB() == nil {
		return StoredSession{}, ErrNotFound
	}
	if ctx == nil {
		ctx = context.Background()
	}
	row := s.ReadDB().QueryRowContext(ctx, `SELECT id, task_id, owner_run_id, backend, target_scope, name, purpose, command,
		tmux_session, pid, pgid, rows, cols, status, exit_code, last_seq, runtime_id, via_runtime_id,
		last_seen, expires_at, created_at
		FROM sessions WHERE id = ?`, strings.TrimSpace(sessionID))
	rec, err := scanStoredSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return StoredSession{}, ErrNotFound
	}
	return rec, err
}

func (s *Store) ListStoredSessions(ctx context.Context, taskID string) ([]StoredSession, error) {
	query := `SELECT id, task_id, owner_run_id, backend, target_scope, name, purpose, command,
		tmux_session, pid, pgid, rows, cols, status, exit_code, last_seq, runtime_id, via_runtime_id,
		last_seen, expires_at, created_at
		FROM sessions`
	var args []any
	if t := strings.TrimSpace(taskID); t != "" {
		query += ` WHERE task_id = ?`
		args = append(args, t)
	}
	query += ` ORDER BY created_at ASC`
	rows, err := s.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredSession
	for rows.Next() {
		rec, err := scanStoredSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

func scanStoredSession(sc scanner) (StoredSession, error) {
	var rec StoredSession
	var lastSeen, exp, created int64
	if err := sc.Scan(&rec.ID, &rec.TaskID, &rec.OwnerRunID, &rec.Backend, &rec.TargetScope,
		&rec.Name, &rec.Purpose, &rec.Command, &rec.TmuxSession, &rec.PID, &rec.PGID,
		&rec.Rows, &rec.Cols, &rec.Status, &rec.ExitCode, &rec.LastSeq, &rec.RuntimeID, &rec.ViaRuntimeID,
		&lastSeen, &exp, &created); err != nil {
		return StoredSession{}, err
	}
	rec.LastSeen, rec.ExpiresAt, rec.CreatedAt = fromMS(lastSeen), fromMS(exp), fromMS(created)
	return rec, nil
}

// asciinemaV2Header is line 1 of a standard asciinema v2 .cast recording.
type asciinemaV2Header struct {
	Version   int    `json:"version"`
	Width     int    `json:"width"`
	Height    int    `json:"height"`
	Timestamp int64  `json:"timestamp"`
	Title     string `json:"title,omitempty"`
	Command   string `json:"command,omitempty"`
}

func (s *Store) sessionWriteDir(ctx context.Context, taskID string) (string, error) {
	if t := strings.TrimSpace(taskID); t != "" {
		engDir, err := s.EnsureEngagementDir(ctx, t, "sessions")
		if err != nil {
			return "", err
		}
		return filepath.Join(engDir, "sessions"), nil
	}
	dir := s.GlobalSessionsDir()
	if dir == "" {
		return "", fmt.Errorf("store workspace root is unavailable")
	}
	if err := ensurePrivateDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (s *Store) sessionCastFilePathForTask(ctx context.Context, taskID, sessionID string) (string, error) {
	safeID, err := sanitizeStorageID(sessionID)
	if err != nil {
		return "", fmt.Errorf("invalid session_id: %w", err)
	}
	dir, err := s.sessionWriteDir(ctx, taskID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, safeID+".cast"), nil
}

func (s *Store) sessionChunksFilePath(ctx context.Context, taskID, sessionID string) (string, error) {
	safeID, err := sanitizeStorageID(sessionID)
	if err != nil {
		return "", fmt.Errorf("invalid session_id: %w", err)
	}
	dir, err := s.sessionWriteDir(ctx, taskID)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, safeID+".chunks.jsonl"), nil
}

// SessionCastFilePath resolves the standard asciinema v2 <ses_id>.cast path for
// sessionID so the Daemon Web API or CLI can stream/serve terminal recordings directly.
func (s *Store) SessionCastFilePath(ctx context.Context, sessionID string) (string, error) {
	safeID, err := sanitizeStorageID(sessionID)
	if err != nil {
		return "", fmt.Errorf("invalid session_id: %w", err)
	}
	fileName := safeID + ".cast"
	sess, serr := s.GetStoredSession(ctx, sessionID)
	if serr == nil {
		if t := strings.TrimSpace(sess.TaskID); t != "" {
			engDir, derr := s.EngagementDir(ctx, t)
			if derr != nil {
				return "", derr
			}
			primary := filepath.Join(engDir, "sessions", fileName)
			if _, stErr := os.Stat(primary); stErr == nil {
				return primary, nil
			}
			if gDir := s.GlobalSessionsDir(); gDir != "" {
				gp := filepath.Join(gDir, fileName)
				if _, stErr := os.Stat(gp); stErr == nil {
					return gp, nil
				}
			}
			return primary, nil
		}
		gDir := s.GlobalSessionsDir()
		if gDir == "" {
			return "", fmt.Errorf("store workspace root is unavailable")
		}
		return filepath.Join(gDir, fileName), nil
	}
	if !errors.Is(serr, ErrNotFound) {
		return "", serr
	}
	if existing, ferr := s.resolveExistingSessionFilePath(ctx, sessionID, ".cast"); ferr == nil && existing != "" {
		return existing, nil
	}
	return "", ErrNotFound
}

func (s *Store) resolveExistingSessionFilePath(ctx context.Context, sessionID, suffix string) (string, error) {
	safeID, err := sanitizeStorageID(sessionID)
	if err != nil {
		return "", fmt.Errorf("invalid session_id: %w", err)
	}
	fileName := safeID + suffix
	if sess, serr := s.GetStoredSession(ctx, sessionID); serr == nil {
		if t := strings.TrimSpace(sess.TaskID); t != "" {
			if engDir, derr := s.EngagementDir(ctx, t); derr == nil {
				p := filepath.Join(engDir, "sessions", fileName)
				if _, stErr := os.Stat(p); stErr == nil {
					return p, nil
				}
			}
		}
	}
	if gDir := s.GlobalSessionsDir(); gDir != "" {
		gp := filepath.Join(gDir, fileName)
		if _, stErr := os.Stat(gp); stErr == nil {
			return gp, nil
		}
	}
	if dirs, derr := s.ListEngagementDirs(); derr == nil {
		for _, d := range dirs {
			p := filepath.Join(d, "sessions", fileName)
			if _, stErr := os.Stat(p); stErr == nil {
				return p, nil
			}
		}
	}
	return "", nil
}

func (s *Store) adoptUnboundSessionFileUnlocked(targetPath string) error {
	if _, err := os.Stat(targetPath); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	gDir := s.GlobalSessionsDir()
	if gDir == "" {
		return nil
	}
	globalPath := filepath.Join(gDir, filepath.Base(targetPath))
	if filepath.Clean(globalPath) == filepath.Clean(targetPath) {
		return nil
	}
	gmu := s.lockForPath(globalPath)
	gmu.Lock()
	defer gmu.Unlock()
	return atomicAdoptFileUnlocked(globalPath, targetPath, true)
}

func appendAsciinemaCastUnlocked(castPath string, sess StoredSession, chunk StoredSessionChunk) error {
	if err := ensurePrivateDir(filepath.Dir(castPath)); err != nil {
		return err
	}
	info, statErr := os.Stat(castPath)
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	needHeader := errors.Is(statErr, os.ErrNotExist) || (info != nil && info.Size() == 0)

	sessionStart := sess.CreatedAt
	if sessionStart.IsZero() {
		sessionStart = chunk.CreatedAt
	}

	var buf bytes.Buffer
	if needHeader {
		width := sess.Cols
		if width <= 0 {
			width = 120
		}
		height := sess.Rows
		if height <= 0 {
			height = 36
		}
		hdr := asciinemaV2Header{
			Version:   2,
			Width:     width,
			Height:    height,
			Timestamp: sessionStart.Unix(),
			Title:     sess.Name,
			Command:   sess.Command,
		}
		hdrLine, err := json.Marshal(hdr)
		if err != nil {
			return err
		}
		buf.Write(hdrLine)
		buf.WriteByte('\n')
	}

	elapsed := chunk.CreatedAt.Sub(sessionStart).Seconds()
	if elapsed < 0 {
		elapsed = 0
	}
	outText := chunk.RawText
	if outText == "" {
		outText = chunk.StrippedText
	}
	var strBuf bytes.Buffer
	enc := json.NewEncoder(&strBuf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(outText); err != nil {
		return err
	}
	encodedText := strings.TrimRight(strBuf.String(), "\n")
	fmt.Fprintf(&buf, "[%.6f, \"o\", %s]\n", elapsed, encodedText)

	f, err := os.OpenFile(castPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(buf.Bytes())
	cerr := f.Close()
	_ = os.Chmod(castPath, 0o600)
	if werr != nil {
		return werr
	}
	return cerr
}

// AppendStoredSessionChunk assigns a strictly monotonic per-session seq (using
// max(lastChunkSeq, session.LastSeq)+1), appends the asciinema v2 frame to
// <ses_id>.cast and metadata to <ses_id>.chunks.jsonl, and updates sessions.last_seq.
func (s *Store) AppendStoredSessionChunk(ctx context.Context, chunk StoredSessionChunk) (int64, error) {
	chunk.SessionID = strings.TrimSpace(chunk.SessionID)
	if chunk.SessionID == "" {
		return 0, fmt.Errorf("session_id is required")
	}
	if chunk.EventsJSON == "" {
		chunk.EventsJSON = "[]"
	}
	now := time.Now().UTC()
	if chunk.CreatedAt.IsZero() {
		chunk.CreatedAt = now
	} else {
		chunk.CreatedAt = chunk.CreatedAt.UTC()
	}

	sess, serr := s.GetStoredSession(ctx, chunk.SessionID)
	if serr != nil && !errors.Is(serr, ErrNotFound) {
		return 0, serr
	}
	taskID := strings.TrimSpace(sess.TaskID)

	chunksPath, err := s.sessionChunksFilePath(ctx, taskID, chunk.SessionID)
	if err != nil {
		return 0, err
	}
	castPath, err := s.sessionCastFilePathForTask(ctx, taskID, chunk.SessionID)
	if err != nil {
		return 0, err
	}

	var assignedSeq int64
	if err := func() error {
		mu := s.lockForPath(chunksPath)
		mu.Lock()
		defer mu.Unlock()

		if taskID != "" {
			if err := s.adoptUnboundSessionFileUnlocked(chunksPath); err != nil {
				return err
			}
		}
		existing, err := readJSONLinesUnlocked[StoredSessionChunk](chunksPath)
		if err != nil {
			return err
		}
		var maxChunkSeq int64
		for _, c := range existing {
			if c.Seq > maxChunkSeq {
				maxChunkSeq = c.Seq
			}
		}
		base := maxChunkSeq
		if sess.LastSeq > base {
			base = sess.LastSeq
		}
		if chunk.Seq > base {
			assignedSeq = chunk.Seq
		} else {
			assignedSeq = base + 1
		}
		sidecar := chunk
		sidecar.Seq = assignedSeq
		sidecar.RawText = "" // omit rawText in .chunks.jsonl to avoid duplicating .cast
		return appendJSONLineUnlocked(chunksPath, sidecar)
	}(); err != nil {
		return 0, err
	}

	if err := func() error {
		mu := s.lockForPath(castPath)
		mu.Lock()
		defer mu.Unlock()

		if taskID != "" {
			if err := s.adoptUnboundSessionFileUnlocked(castPath); err != nil {
				return err
			}
		}
		return appendAsciinemaCastUnlocked(castPath, sess, chunk)
	}(); err != nil {
		return 0, err
	}

	if s.db != nil {
		_ = s.WithWriteTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE sessions SET
				last_seq = CASE WHEN ? > last_seq THEN ? ELSE last_seq END,
				last_seen = ?
				WHERE id = ?`,
				assignedSeq, assignedSeq, ms(now), chunk.SessionID)
			return err
		})
	}
	return assignedSeq, nil
}

func (s *Store) ReadStoredSessionChunks(ctx context.Context, sessionID string, afterSeq int64, limit int) ([]StoredSessionChunk, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return nil, nil
	}
	limit = clampLimit(limit, 200)
	chunksPath, err := s.resolveExistingSessionFilePath(ctx, sessionID, ".chunks.jsonl")
	if err != nil || chunksPath == "" {
		return nil, err
	}
	all, err := readJSONLines[StoredSessionChunk](s, chunksPath)
	if err != nil {
		return nil, err
	}
	out := make([]StoredSessionChunk, 0, len(all))
	for _, c := range all {
		if c.Seq > afterSeq {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s *Store) listenersFilePath(ctx context.Context, taskID string, ensure bool) (string, error) {
	if t := strings.TrimSpace(taskID); t != "" {
		var engDir string
		var err error
		if ensure {
			engDir, err = s.EnsureEngagementDir(ctx, t)
		} else {
			engDir, err = s.EngagementDir(ctx, t)
		}
		if err != nil {
			return "", err
		}
		return filepath.Join(engDir, "listeners.json"), nil
	}
	gDir := s.GlobalSessionsDir()
	if gDir == "" {
		return "", fmt.Errorf("store workspace root is unavailable")
	}
	if ensure {
		if err := ensurePrivateDir(gDir); err != nil {
			return "", err
		}
	}
	return filepath.Join(gDir, "listeners.json"), nil
}

func (s *Store) findExistingListenerFile(id string) string {
	if dirs, err := s.ListEngagementDirs(); err == nil {
		for _, d := range dirs {
			p := filepath.Join(d, "listeners.json")
			var items []StoredListener
			if ok, rerr := s.readJSONFile(p, &items); rerr == nil && ok {
				for _, it := range items {
					if it.ID == id {
						return p
					}
				}
			}
		}
	}
	if gDir := s.GlobalSessionsDir(); gDir != "" {
		gp := filepath.Join(gDir, "listeners.json")
		var items []StoredListener
		if ok, rerr := s.readJSONFile(gp, &items); rerr == nil && ok {
			for _, it := range items {
				if it.ID == id {
					return gp
				}
			}
		}
	}
	return ""
}

func (s *Store) UpsertStoredListener(ctx context.Context, rec StoredListener) error {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return fmt.Errorf("listener id is required")
	}
	rec.TaskID = strings.TrimSpace(rec.TaskID)
	if rec.EventsJSON == "" {
		rec.EventsJSON = "[]"
	}
	if rec.Status == "" {
		rec.Status = "open"
	}
	now := time.Now().UTC()

	var path string
	var err error
	if rec.TaskID == "" {
		if existingPath := s.findExistingListenerFile(rec.ID); existingPath != "" {
			path = existingPath
		}
	} else if gDir := s.GlobalSessionsDir(); gDir != "" {
		// If this listener was originally opened unbound in sessions/listeners.json,
		// adopt and remove the unbound copy so binding it to a task leaves no duplicate.
		globalListeners := filepath.Join(gDir, "listeners.json")
		if _, serr := os.Stat(globalListeners); serr == nil {
			var globalItems []StoredListener
			_ = s.updateJSONFile(globalListeners, &globalItems, func(exists bool) (any, error) {
				if !exists || len(globalItems) == 0 {
					return globalItems, nil
				}
				kept := make([]StoredListener, 0, len(globalItems))
				for _, prev := range globalItems {
					if prev.ID != rec.ID {
						kept = append(kept, prev)
						continue
					}
					if rec.RunID == "" {
						rec.RunID = prev.RunID
					}
					if rec.SessionID == "" {
						rec.SessionID = prev.SessionID
					}
					if rec.Protocol == "" {
						rec.Protocol = prev.Protocol
					}
					if rec.BindAddr == "" {
						rec.BindAddr = prev.BindAddr
					}
					if rec.Port <= 0 {
						rec.Port = prev.Port
					}
					if rec.PID <= 0 {
						rec.PID = prev.PID
					}
					if rec.RuntimeID == "" {
						rec.RuntimeID = prev.RuntimeID
					}
					if rec.ViaRuntimeID == "" {
						rec.ViaRuntimeID = prev.ViaRuntimeID
					}
					if rec.CreatedAt.IsZero() {
						rec.CreatedAt = prev.CreatedAt
					}
				}
				return kept, nil
			})
		}
	}
	if path == "" {
		path, err = s.listenersFilePath(ctx, rec.TaskID, true)
		if err != nil {
			return err
		}
	}

	var items []StoredListener
	err = s.updateJSONFile(path, &items, func(_ bool) (any, error) {
		found := false
		for i := range items {
			if items[i].ID != rec.ID {
				continue
			}
			cur := items[i]
			if rec.TaskID != "" {
				cur.TaskID = rec.TaskID
			}
			if rec.RunID != "" {
				cur.RunID = rec.RunID
			}
			if rec.SessionID != "" {
				cur.SessionID = rec.SessionID
			}
			if rec.Protocol != "" {
				cur.Protocol = rec.Protocol
			}
			if rec.BindAddr != "" {
				cur.BindAddr = rec.BindAddr
			}
			if rec.Port > 0 {
				cur.Port = rec.Port
			}
			if rec.PID > 0 {
				cur.PID = rec.PID
			}
			cur.Status = rec.Status
			cur.EventsJSON = rec.EventsJSON
			if rec.RuntimeID != "" {
				cur.RuntimeID = rec.RuntimeID
			}
			if rec.ViaRuntimeID != "" {
				cur.ViaRuntimeID = rec.ViaRuntimeID
			}
			if cur.CreatedAt.IsZero() {
				if !rec.CreatedAt.IsZero() {
					cur.CreatedAt = rec.CreatedAt.UTC()
				} else {
					cur.CreatedAt = now
				}
			}
			if !rec.ClosedAt.IsZero() {
				cur.ClosedAt = rec.ClosedAt.UTC()
			}
			items[i] = cur
			found = true
			break
		}
		if !found {
			if rec.CreatedAt.IsZero() {
				rec.CreatedAt = now
			} else {
				rec.CreatedAt = rec.CreatedAt.UTC()
			}
			if !rec.ClosedAt.IsZero() {
				rec.ClosedAt = rec.ClosedAt.UTC()
			}
			items = append(items, rec)
		}
		sort.SliceStable(items, func(i, j int) bool {
			if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
				return items[i].CreatedAt.Before(items[j].CreatedAt)
			}
			return items[i].ID < items[j].ID
		})
		return items, nil
	})
	if err == nil && strings.TrimSpace(rec.TaskID) != "" {
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:       rec.TaskID,
			Kind:         "listener_upserted",
			NodeID:       rec.ID,
			SessionID:    rec.SessionID,
			RuntimeID:    rec.RuntimeID,
			ViaRuntimeID: rec.ViaRuntimeID,
			Summary:      fmt.Sprintf("%s:%d", rec.Protocol, rec.Port),
		})
	}
	return err
}

func (s *Store) ListStoredListeners(ctx context.Context, taskID string) ([]StoredListener, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID != "" {
		path, err := s.listenersFilePath(ctx, taskID, false)
		if err != nil {
			return nil, err
		}
		var items []StoredListener
		ok, err := s.readJSONFile(path, &items)
		if err != nil || !ok || len(items) == 0 {
			return nil, err
		}
		sort.SliceStable(items, func(i, j int) bool {
			if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
				return items[i].CreatedAt.Before(items[j].CreatedAt)
			}
			return items[i].ID < items[j].ID
		})
		return items, nil
	}

	var paths []string
	dirs, err := s.ListEngagementDirs()
	if err != nil {
		return nil, err
	}
	for _, d := range dirs {
		paths = append(paths, filepath.Join(d, "listeners.json"))
	}
	if gDir := s.GlobalSessionsDir(); gDir != "" {
		paths = append(paths, filepath.Join(gDir, "listeners.json"))
	}

	seen := make(map[string]bool)
	var out []StoredListener
	for _, p := range paths {
		var items []StoredListener
		ok, rerr := s.readJSONFile(p, &items)
		if rerr != nil {
			return nil, rerr
		}
		if !ok {
			continue
		}
		for _, it := range items {
			if it.ID == "" || seen[it.ID] {
				continue
			}
			seen[it.ID] = true
			out = append(out, it)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// =============================================================================
// Directed Attack Path Graph & Bounded Path Search (WLD-03)
// =============================================================================

const (
	EdgeReaches       = "reaches"
	EdgeOwns          = "owns"
	EdgeHasCredential = "has_credential"
	EdgeTrusts        = "trusts"
	EdgeExploits      = "exploits"
	EdgeRequires      = "requires"
	EdgeAccessed      = "accessed"
)

// AttackEdge is a typed, evidence-backed directed edge in the attack graph.
//
// The persisted graph_edges.verified flag is only a legacy record-time hint and
// is NOT authoritative: QueryAttackPaths recomputes each hop's Verified state
// at read time from the referenced evidence and its trusted verification
// records (see verification_truth.go). A model-supplied verified=true or
// verified=1 flag, or evidence that is missing/foreign/unverified/contradicted,
// never makes a hop or path "fully verified".
type AttackEdge struct {
	ID         int64     `json:"id"`
	TaskID     string    `json:"taskId"`
	Src        string    `json:"src"`
	Dst        string    `json:"dst"`
	Rel        string    `json:"rel"`
	EvidenceID string    `json:"evidenceId,omitempty"`
	AttemptID  string    `json:"attemptId,omitempty"`
	Confidence float64   `json:"confidence"`
	Verified   bool      `json:"verified"`
	CreatedAt  time.Time `json:"createdAt"`
}

// AttackPath represents one discovered multi-hop path with overall verification
// state. FullyVerified, EvidenceGrade and UnverifiedGap are derived at query
// time from the task's current evidence/verification ledger, not from stored
// flags. EvidenceGrade is "evidence_backed" when every hop is verified and
// "possible" otherwise; FullyVerified is kept for compatibility.
type AttackPath struct {
	Hops          []AttackEdge `json:"hops"`
	FullyVerified bool         `json:"fullyVerified"`
	EvidenceGrade string       `json:"evidenceGrade"`
	MinConfidence float64      `json:"minConfidence"`
	UnverifiedGap string       `json:"unverifiedGap,omitempty"`
}

func (s *Store) RecordAttackEdge(ctx context.Context, edge AttackEdge) (AttackEdge, error) {
	edge.TaskID = strings.TrimSpace(edge.TaskID)
	edge.Src = strings.TrimSpace(edge.Src)
	edge.Dst = strings.TrimSpace(edge.Dst)
	edge.Rel = strings.TrimSpace(edge.Rel)
	if edge.TaskID == "" || edge.Src == "" || edge.Dst == "" || edge.Rel == "" {
		return AttackEdge{}, fmt.Errorf("attack edge task_id, src, dst, and rel are required")
	}
	if edge.Confidence <= 0 {
		edge.Confidence = 0.7
	}
	// An edge cannot claim Verified=true unless backed by an evidence_id. This
	// is only a record-time sanity check: QueryAttackPaths ignores the stored
	// flag and derives verification from the evidence ledger at read time.
	if edge.Verified && strings.TrimSpace(edge.EvidenceID) == "" {
		edge.Verified = false
	}
	now := time.Now().UTC()
	edge.CreatedAt = now
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO graph_edges
			(task_id, src, dst, rel, evidence_id, attempt_id, confidence, verified, created_at)
			VALUES(?,?,?,?,?,?,?,?,?)
			ON CONFLICT(task_id, src, dst, rel) DO UPDATE SET
				evidence_id = CASE WHEN excluded.evidence_id != '' THEN excluded.evidence_id ELSE graph_edges.evidence_id END,
				attempt_id = CASE WHEN excluded.attempt_id != '' THEN excluded.attempt_id ELSE graph_edges.attempt_id END,
				confidence = CASE WHEN excluded.confidence > graph_edges.confidence THEN excluded.confidence ELSE graph_edges.confidence END,
				verified = CASE WHEN excluded.verified = 1 THEN 1 ELSE graph_edges.verified END`,
			edge.TaskID, edge.Src, edge.Dst, edge.Rel, edge.EvidenceID, edge.AttemptID,
			edge.Confidence, boolInt(edge.Verified), ms(now))
		return err
	})
	if err == nil && edge.ID == 0 {
		// The insert uses ON CONFLICT, so LastInsertId is not reliable; resolve
		// the natural-key row id so callers (and edge-level evidence links that
		// reference target_id) get the persisted edge id.
		_ = s.ReadDB().QueryRowContext(ctx, `SELECT id FROM graph_edges
			WHERE task_id = ? AND src = ? AND dst = ? AND rel = ?`,
			edge.TaskID, edge.Src, edge.Dst, edge.Rel).Scan(&edge.ID)
	}
	if err == nil {
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:     edge.TaskID,
			Kind:       "attack_edge_recorded",
			Src:        edge.Src,
			Dst:        edge.Dst,
			Rel:        edge.Rel,
			EvidenceID: edge.EvidenceID,
			Summary:    fmt.Sprintf("%s -[%s]-> %s", edge.Src, edge.Rel, edge.Dst),
		})
	}
	return edge, err
}

func (s *Store) ListAttackEdges(ctx context.Context, taskID string) ([]AttackEdge, error) {
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT id, task_id, src, dst, rel, evidence_id, attempt_id, confidence, verified, created_at
		FROM graph_edges WHERE task_id = ? ORDER BY id ASC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AttackEdge
	for rows.Next() {
		var e AttackEdge
		var ver int
		var created int64
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Src, &e.Dst, &e.Rel, &e.EvidenceID,
			&e.AttemptID, &e.Confidence, &ver, &created); err != nil {
			return nil, err
		}
		e.Verified = ver != 0 && e.EvidenceID != ""
		e.CreatedAt = fromMS(created)
		out = append(out, e)
	}
	return out, rows.Err()
}

// QueryAttackPaths performs a cycle-safe bounded BFS from startNode (or all
// in-degree-0 entry nodes if startNode == "") to targetNode (or all reachable
// terminal/finding nodes if targetNode == ""), capping depth and result count.
func (s *Store) QueryAttackPaths(ctx context.Context, taskID, startNode, targetNode string, maxDepth, maxPaths int) ([]AttackPath, error) {
	if maxDepth <= 0 || maxDepth > 12 {
		maxDepth = 6
	}
	if maxPaths <= 0 || maxPaths > 50 {
		maxPaths = 15
	}
	edges, err := s.ListAttackEdges(ctx, taskID)
	if err != nil {
		return nil, err
	}
	if len(edges) == 0 {
		return nil, nil
	}
	// Dynamic evidence authority: ignore the static graph_edges.verified flag
	// and recompute hop verification from the same-task evidence referenced by
	// the hop plus its trusted verification records. This makes deletion,
	// contradiction, or cross-task evidence immediately downgrade paths.
	ledger, err := s.loadVerificationLedger(ctx, taskID)
	if err != nil {
		return nil, err
	}
	hopVerdicts := make(map[int64]EvidenceTruth, len(edges))
	for i := range edges {
		verdict := ledger.evidenceTruth(edges[i].EvidenceID)
		// Edge-level contradiction links only carry authority when the
		// contradicting evidence item is itself trusted-verified (for example an
		// operator-confirmed negative control). Untrusted contradiction links are
		// advisory and never downgrade a verified hop.
		if verdict.Verified {
			for _, contradictionID := range ledger.edgeContradictions[fmt.Sprintf("%d", edges[i].ID)] {
				ct := ledger.evidenceTruth(contradictionID)
				if !ct.Verified {
					continue
				}
				verdict = EvidenceTruth{
					EvidenceID: contradictionID, Exists: ct.Exists, Contradicted: true,
					VerifiedBy: ct.VerifiedBy, LastResult: ct.LastResult,
					Reason: fmt.Sprintf("edge contradicted by trusted-verified evidence %s", contradictionID),
				}
				break
			}
		}
		edges[i].Verified = verdict.Verified
		hopVerdicts[edges[i].ID] = verdict
	}

	adj := map[string][]AttackEdge{}
	inDeg := map[string]int{}
	nodes := map[string]bool{}
	for _, e := range edges {
		adj[e.Src] = append(adj[e.Src], e)
		inDeg[e.Dst]++
		nodes[e.Src] = true
		nodes[e.Dst] = true
	}

	var seeds []string
	startNode = strings.TrimSpace(startNode)
	targetNode = strings.TrimSpace(targetNode)
	if startNode != "" {
		seeds = []string{startNode}
	} else {
		for n := range nodes {
			if inDeg[n] == 0 {
				seeds = append(seeds, n)
			}
		}
		if len(seeds) == 0 {
			for _, e := range edges {
				seeds = []string{e.Src}
				break
			}
		}
	}

	type state struct {
		node    string
		visited map[string]bool
		hops    []AttackEdge
	}
	var queue []state
	for _, seed := range seeds {
		queue = append(queue, state{
			node:    seed,
			visited: map[string]bool{seed: true},
		})
	}

	var results []AttackPath
	for len(queue) > 0 && len(results) < maxPaths {
		cur := queue[0]
		queue = queue[1:]

		nextEdges := adj[cur.node]
		if len(cur.hops) > 0 && ((targetNode != "" && cur.node == targetNode) || (targetNode == "" && len(nextEdges) == 0)) {
			results = append(results, summarizeAttackPath(cur.hops, hopVerdicts))
			if targetNode != "" && cur.node == targetNode {
				continue
			}
		}
		if len(cur.hops) >= maxDepth {
			continue
		}
		for _, edge := range nextEdges {
			if cur.visited[edge.Dst] {
				continue
			}
			nextVis := make(map[string]bool, len(cur.visited)+1)
			for k, v := range cur.visited {
				nextVis[k] = v
			}
			nextVis[edge.Dst] = true
			nextHops := make([]AttackEdge, len(cur.hops)+1)
			copy(nextHops, cur.hops)
			nextHops[len(cur.hops)] = edge
			queue = append(queue, state{
				node:    edge.Dst,
				visited: nextVis,
				hops:    nextHops,
			})
		}
	}
	return results, nil
}

func summarizeAttackPath(hops []AttackEdge, verdicts map[int64]EvidenceTruth) AttackPath {
	p := AttackPath{
		Hops:          hops,
		FullyVerified: len(hops) > 0,
		MinConfidence: 1.0,
	}
	for _, h := range hops {
		if h.Confidence < p.MinConfidence {
			p.MinConfidence = h.Confidence
		}
		if !h.Verified {
			p.FullyVerified = false
			if p.UnverifiedGap == "" {
				reason := ""
				if verdict, ok := verdicts[h.ID]; ok {
					reason = strings.TrimSpace(verdict.Reason)
				}
				if reason != "" {
					p.UnverifiedGap = fmt.Sprintf("%s -[%s]-> %s (unverified: %s)", h.Src, h.Rel, h.Dst, reason)
				} else {
					p.UnverifiedGap = fmt.Sprintf("%s -[%s]-> %s (unverified)", h.Src, h.Rel, h.Dst)
				}
			}
		}
	}
	p.EvidenceGrade = evidenceGrade(p.FullyVerified)
	return p
}
