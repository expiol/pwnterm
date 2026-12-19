package platform

import (
	"context"
	"database/sql"
	"fmt"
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

// StoredSessionChunk stores one coalesced PTY/pipe output chunk (`session_chunks`).
type StoredSessionChunk struct {
	SessionID    string    `json:"sessionId"`
	Seq          int64     `json:"seq"`
	StartOffset  int64     `json:"startOffset"`
	EndOffset    int64     `json:"endOffset"`
	RawBlobRef   string    `json:"rawBlobRef,omitempty"`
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
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions
			(id, task_id, owner_run_id, backend, target_scope, name, purpose, command, tmux_session,
			 pid, pgid, rows, cols, status, exit_code, last_seq, runtime_id, via_runtime_id, last_seen, expires_at, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET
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
		var rec StoredSession
		var lastSeen, exp, created int64
		if err := rows.Scan(&rec.ID, &rec.TaskID, &rec.OwnerRunID, &rec.Backend, &rec.TargetScope,
			&rec.Name, &rec.Purpose, &rec.Command, &rec.TmuxSession, &rec.PID, &rec.PGID,
			&rec.Rows, &rec.Cols, &rec.Status, &rec.ExitCode, &rec.LastSeq, &rec.RuntimeID, &rec.ViaRuntimeID,
			&lastSeen, &exp, &created); err != nil {
			return nil, err
		}
		rec.LastSeen, rec.ExpiresAt, rec.CreatedAt = fromMS(lastSeen), fromMS(exp), fromMS(created)
		out = append(out, rec)
	}
	return out, rows.Err()
}

// AppendStoredSessionChunk assigns a strictly monotonic per-session seq (using
// MAX(seq)+1 + sessions.last_seq floor so pruned chunks never reuse seq values).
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
	}
	var assignedSeq int64
	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var maxChunkSeq, sessionLastSeq int64
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM session_chunks WHERE session_id = ?`, chunk.SessionID).Scan(&maxChunkSeq)
		_ = tx.QueryRowContext(ctx, `SELECT COALESCE(last_seq, 0) FROM sessions WHERE id = ?`, chunk.SessionID).Scan(&sessionLastSeq)
		base := maxChunkSeq
		if sessionLastSeq > base {
			base = sessionLastSeq
		}
		if chunk.Seq > base {
			assignedSeq = chunk.Seq
		} else {
			assignedSeq = base + 1
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO session_chunks
			(session_id, seq, start_offset, end_offset, raw_blob_ref, sha256, stripped_text, events_json, created_at)
			VALUES(?,?,?,?,?,?,?,?,?)`,
			chunk.SessionID, assignedSeq, chunk.StartOffset, chunk.EndOffset,
			chunk.RawBlobRef, chunk.SHA256, chunk.StrippedText, chunk.EventsJSON, ms(chunk.CreatedAt)); err != nil {
			return err
		}
		_, _ = tx.ExecContext(ctx, `UPDATE sessions SET last_seq = ?, last_seen = ? WHERE id = ?`,
			assignedSeq, ms(now), chunk.SessionID)
		return nil
	})
	return assignedSeq, err
}

func (s *Store) ReadStoredSessionChunks(ctx context.Context, sessionID string, afterSeq int64, limit int) ([]StoredSessionChunk, error) {
	limit = clampLimit(limit, 200)
	rows, err := s.ReadDB().QueryContext(ctx, `SELECT session_id, seq, start_offset, end_offset,
		raw_blob_ref, sha256, stripped_text, events_json, created_at
		FROM session_chunks WHERE session_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
		strings.TrimSpace(sessionID), afterSeq, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StoredSessionChunk
	for rows.Next() {
		var c StoredSessionChunk
		var created int64
		if err := rows.Scan(&c.SessionID, &c.Seq, &c.StartOffset, &c.EndOffset,
			&c.RawBlobRef, &c.SHA256, &c.StrippedText, &c.EventsJSON, &created); err != nil {
			return nil, err
		}
		c.CreatedAt = fromMS(created)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpsertStoredListener(ctx context.Context, rec StoredListener) error {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		return fmt.Errorf("listener id is required")
	}
	if rec.EventsJSON == "" {
		rec.EventsJSON = "[]"
	}
	if rec.Status == "" {
		rec.Status = "open"
	}
	now := time.Now().UTC()
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = now
	}
	return s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO listeners
			(id, task_id, run_id, session_id, protocol, bind_addr, port, pid, status, events_json, runtime_id, via_runtime_id, created_at, closed_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(id) DO UPDATE SET
				session_id = CASE WHEN excluded.session_id != '' THEN excluded.session_id ELSE listeners.session_id END,
				pid = CASE WHEN excluded.pid > 0 THEN excluded.pid ELSE listeners.pid END,
				status = excluded.status,
				events_json = excluded.events_json,
				runtime_id = CASE WHEN excluded.runtime_id != '' THEN excluded.runtime_id ELSE listeners.runtime_id END,
				via_runtime_id = CASE WHEN excluded.via_runtime_id != '' THEN excluded.via_runtime_id ELSE listeners.via_runtime_id END,
				closed_at = CASE WHEN excluded.closed_at > 0 THEN excluded.closed_at ELSE listeners.closed_at END`,
			rec.ID, strings.TrimSpace(rec.TaskID), rec.RunID, rec.SessionID, rec.Protocol,
			rec.BindAddr, rec.Port, rec.PID, rec.Status, rec.EventsJSON, rec.RuntimeID, rec.ViaRuntimeID,
			ms(rec.CreatedAt), ms(rec.ClosedAt))
		return err
	})
}

func (s *Store) ListStoredListeners(ctx context.Context, taskID string) ([]StoredListener, error) {
	query := `SELECT id, task_id, run_id, session_id, protocol, bind_addr, port, pid, status, events_json, runtime_id, via_runtime_id, created_at, closed_at
		FROM listeners`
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
	var out []StoredListener
	for rows.Next() {
		var l StoredListener
		var created, closed int64
		if err := rows.Scan(&l.ID, &l.TaskID, &l.RunID, &l.SessionID, &l.Protocol,
			&l.BindAddr, &l.Port, &l.PID, &l.Status, &l.EventsJSON, &l.RuntimeID, &l.ViaRuntimeID, &created, &closed); err != nil {
			return nil, err
		}
		l.CreatedAt, l.ClosedAt = fromMS(created), fromMS(closed)
		out = append(out, l)
	}
	return out, rows.Err()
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
