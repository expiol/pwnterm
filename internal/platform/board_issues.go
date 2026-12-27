package platform

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CanonicalBoardStatuses returns the 7 Multica-aligned Kanban columns in display order.
func CanonicalBoardStatuses() []string {
	return []string{
		BoardBacklog,
		BoardTodo,
		BoardInProgress,
		BoardInReview,
		BoardBlocked,
		BoardDone,
		BoardCancelled,
	}
}

// ValidBoardStatus reports whether s is one of the 7 canonical Kanban board columns.
func ValidBoardStatus(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case BoardBacklog, BoardTodo, BoardInProgress, BoardInReview, BoardBlocked, BoardDone, BoardCancelled:
		return true
	}
	return false
}

// NormalizeBoardStatus maps common aliases (Chinese/English/hyphenated) onto canonical Kanban statuses.
func NormalizeBoardStatus(s string) string {
	switch strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), "-", "_")) {
	case "backlog", "待规划", "候选":
		return BoardBacklog
	case "todo", "to_do", "queued", "待办", "排队":
		return BoardTodo
	case "in_progress", "inprogress", "running", "doing", "进行中":
		return BoardInProgress
	case "in_review", "inreview", "review", "待审", "审核中", "验收":
		return BoardInReview
	case "blocked", "paused", "waiting", "waiting_approval", "阻塞", "挂起", "暂停":
		return BoardBlocked
	case "done", "completed", "complete", "已完成", "完成":
		return BoardDone
	case "cancelled", "canceled", "stopped", "已取消", "停止":
		return BoardCancelled
	}
	return ""
}

// BoardStatusFromTaskStatus derives the Kanban column when legacy Task.Status changes.
func BoardStatusFromTaskStatus(taskStatus, currentBoardStatus string) string {
	cur := NormalizeBoardStatus(currentBoardStatus)
	switch strings.ToLower(strings.TrimSpace(taskStatus)) {
	case TaskQueued:
		if cur == BoardBacklog {
			return BoardBacklog
		}
		return BoardTodo
	case TaskRunning:
		return BoardInProgress
	case TaskPaused, TaskFailed:
		return BoardBlocked
	case TaskDone:
		if cur == BoardInReview {
			return BoardInReview
		}
		return BoardDone
	case TaskStopped:
		return BoardCancelled
	default:
		if cur != "" {
			return cur
		}
		return BoardTodo
	}
}

// TaskStatusFromBoardStatus derives the execution Task.Status when a Kanban card moves columns.
func TaskStatusFromBoardStatus(boardStatus string) string {
	switch NormalizeBoardStatus(boardStatus) {
	case BoardBacklog, BoardTodo:
		return TaskQueued
	case BoardInProgress:
		return TaskRunning
	case BoardBlocked:
		return TaskPaused
	case BoardInReview, BoardDone:
		return TaskDone
	case BoardCancelled:
		return TaskStopped
	default:
		return TaskQueued
	}
}

// NormalizeIssueKey normalizes "#12", "12", or "pwn-12" into "PWN-12" when it looks like an issue number/key.
func NormalizeIssueKey(ref string) (string, bool) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return "", false
	}
	if strings.HasPrefix(trimmed, "#") {
		if n, err := strconv.Atoi(strings.TrimPrefix(trimmed, "#")); err == nil && n > 0 {
			return fmt.Sprintf("PWN-%d", n), true
		}
	}
	upper := strings.ToUpper(trimmed)
	if strings.HasPrefix(upper, "PWN-") {
		if n, err := strconv.Atoi(strings.TrimPrefix(upper, "PWN-")); err == nil && n > 0 {
			return fmt.Sprintf("PWN-%d", n), true
		}
	}
	return "", false
}

// TaskComment is a Multica-style issue comment or milestone progress report attached to a PWN-N issue.
type TaskComment struct {
	ID         string         `json:"id"`
	TaskID     string         `json:"taskId"`
	IssueKey   string         `json:"issueKey,omitempty"`
	AuthorType string         `json:"authorType"` // agent | operator | system
	AuthorName string         `json:"authorName"`
	Kind       string         `json:"kind"` // comment | milestone | blocker | deliverable | steer
	Milestone  string         `json:"milestone,omitempty"`
	Body       string         `json:"body"`
	Metadata   map[string]any `json:"metadata,omitempty"`
	CreatedAt  time.Time      `json:"createdAt"`
	UpdatedAt  time.Time      `json:"updatedAt"`
}

// RuntimeNode represents one connected PwnTerm node (Coordinator, CLI runtime, or stateless Drone)
// registered with local /remote or pwnterm hub.
type RuntimeNode struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Hostname        string    `json:"hostname"`
	OSArch          string    `json:"osArch"`
	Version         string    `json:"version"`
	Cwd             string    `json:"cwd,omitempty"`
	Model           string    `json:"model,omitempty"`
	Status          string    `json:"status"` // online | busy | offline
	ActiveTaskID    string    `json:"activeTaskId,omitempty"`
	Capabilities    []string  `json:"capabilities,omitempty"`
	Role            string    `json:"role,omitempty"` // brain | recon | verify | relay | oob | worker
	Tags            []string  `json:"tags,omitempty"`
	EgressIP        string    `json:"egressIp,omitempty"`
	InternalCIDRs   []string  `json:"internalCidrs,omitempty"`
	Tools           []string  `json:"tools,omitempty"`
	Transport       string    `json:"transport,omitempty"` // local | ssh-stdio | ws
	SSHTarget       string    `json:"sshTarget,omitempty"`
	DefaultVia      string    `json:"defaultVia,omitempty"`
	ActiveSessions  int       `json:"activeSessions,omitempty"`
	ActiveListeners int       `json:"activeListeners,omitempty"`
	LatencyMS       int64     `json:"latencyMs,omitempty"`
	LastSeenAt      time.Time `json:"lastSeenAt"`
	CreatedAt       time.Time `json:"createdAt"`
}

// HubUser is an authenticated administrator/operator account on pwnterm hub.
type HubUser struct {
	ID        string    `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// HubRuntimeToken is a revocable credential allowing a remote CLI daemon to attach as a Runtime.
type HubRuntimeToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"tokenPrefix"`
	RuntimeID   string     `json:"runtimeId,omitempty"`
	Revoked     bool       `json:"revoked"`
	LastUsedAt  *time.Time `json:"lastUsedAt,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

// ValidateRuntimeID validates the stable runtime identifier exchanged by the
// Hub and a CLI runtime. Runtime IDs are used as Hub connection keys, WebSocket
// ownership keys and task attribution, so they must stay small and shell/URL
// friendly.
func ValidateRuntimeID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("runtime id is required")
	}
	if len(id) > 128 {
		return fmt.Errorf("runtime id is too long (max 128 characters)")
	}
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			continue
		}
		return fmt.Errorf("runtime id may only contain [A-Za-z0-9_.-]")
	}
	return nil
}

func foldTaskComments(lines []TaskComment, issueKey string) []TaskComment {
	if len(lines) == 0 {
		return nil
	}
	out := make([]TaskComment, 0, len(lines))
	idxByID := make(map[string]int, len(lines))
	for _, c := range lines {
		if issueKey != "" && c.IssueKey == "" {
			c.IssueKey = issueKey
		}
		if c.ID == "" {
			out = append(out, c)
			continue
		}
		if idx, ok := idxByID[c.ID]; ok {
			prev := &out[idx]
			if c.Body != "" {
				prev.Body = c.Body
			}
			if c.Kind != "" {
				prev.Kind = c.Kind
			}
			prev.Milestone = c.Milestone
			if c.Metadata != nil {
				prev.Metadata = c.Metadata
			}
			if !c.UpdatedAt.IsZero() {
				prev.UpdatedAt = c.UpdatedAt
			}
			if issueKey != "" {
				prev.IssueKey = issueKey
			}
			continue
		}
		idxByID[c.ID] = len(out)
		out = append(out, c)
	}
	return out
}

// AddTaskComment appends a comment or milestone report onto a task's timeline (<engDir>/comments.jsonl).
func (s *Store) AddTaskComment(ctx context.Context, c TaskComment) (TaskComment, error) {
	task, err := s.GetTask(ctx, c.TaskID)
	if err != nil {
		return TaskComment{}, err
	}
	c.TaskID = task.ID
	c.IssueKey = task.IssueKey
	c.Body = strings.TrimSpace(c.Body)
	if c.Body == "" {
		return TaskComment{}, fmt.Errorf("comment body is required")
	}
	if strings.TrimSpace(c.ID) == "" {
		c.ID = NewID("cmt")
	}
	if strings.TrimSpace(c.AuthorType) == "" {
		c.AuthorType = "agent"
	}
	if strings.TrimSpace(c.AuthorName) == "" {
		c.AuthorName = "pwnterm"
	}
	if strings.TrimSpace(c.Kind) == "" {
		c.Kind = "comment"
	}
	now := time.Now()
	if c.CreatedAt.IsZero() {
		c.CreatedAt = now
	}
	c.UpdatedAt = now

	engDir, err := s.EnsureEngagementDir(ctx, task.ID)
	if err != nil {
		return TaskComment{}, err
	}
	commentsPath := filepath.Join(engDir, "comments.jsonl")
	mu := s.lockForPath(commentsPath)
	mu.Lock()
	existingLines, rerr := readJSONLinesUnlocked[TaskComment](commentsPath)
	if rerr != nil {
		mu.Unlock()
		return TaskComment{}, rerr
	}
	folded := foldTaskComments(existingLines, task.IssueKey)
	found := false
	for _, prev := range folded {
		if prev.ID == c.ID {
			c.CreatedAt = prev.CreatedAt
			found = true
			break
		}
	}
	totalComments := len(folded)
	if !found {
		totalComments++
	}
	werr := appendJSONLineUnlocked(commentsPath, c)
	mu.Unlock()
	if werr != nil {
		return TaskComment{}, werr
	}

	_, _ = s.db.ExecContext(ctx, `UPDATE tasks SET comment_count = ?, updated_at = ? WHERE id = ?`, totalComments, ms(now), c.TaskID)
	return c, nil
}

// ListTaskComments returns comments and milestone reports for a task in chronological order.
func (s *Store) ListTaskComments(ctx context.Context, taskRef string, limit int) ([]TaskComment, error) {
	task, err := s.GetTask(ctx, taskRef)
	if err != nil {
		return nil, err
	}
	limit = clampLimit(limit, 500)
	engDir, err := s.EngagementDir(ctx, task.ID)
	if err != nil {
		return nil, err
	}
	lines, err := readJSONLines[TaskComment](s, filepath.Join(engDir, "comments.jsonl"))
	if err != nil {
		return nil, err
	}
	out := foldTaskComments(lines, task.IssueKey)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListSubTasks returns direct child issues of parentTaskID ordered by Kanban position / issue number.
func (s *Store) ListSubTasks(ctx context.Context, parentRef string) ([]Task, error) {
	parent, err := s.GetTask(ctx, parentRef)
	if err != nil {
		return nil, err
	}
	return s.ListTasks(ctx, TaskFilter{ParentID: parent.ID, Limit: 200})
}

const runtimeSelectColumns = `id, name, hostname, os_arch, version, cwd, model, status, active_task_id,
		capabilities_json, role, tags_json, egress_ip, internal_cidrs_json, tools_json, transport,
		ssh_target, default_via, active_sessions, active_listeners, latency_ms, last_seen_at, created_at`

// UpsertRuntime registers or refreshes a connected CLI or Drone runtime node.
func (s *Store) UpsertRuntime(ctx context.Context, rt RuntimeNode) (RuntimeNode, error) {
	rt.ID = strings.TrimSpace(rt.ID)
	if rt.ID == "" {
		rt.ID = NewID("rt")
	}
	if strings.TrimSpace(rt.Name) == "" {
		rt.Name = rt.Hostname
		if rt.Name == "" {
			rt.Name = rt.ID
		}
	}
	if strings.TrimSpace(rt.Status) == "" {
		rt.Status = "online"
	}
	if strings.TrimSpace(rt.Role) == "" {
		rt.Role = "worker"
	}
	if strings.TrimSpace(rt.Transport) == "" {
		rt.Transport = "ws"
	}
	now := time.Now()
	if rt.CreatedAt.IsZero() {
		rt.CreatedAt = now
	}
	if rt.LastSeenAt.IsZero() {
		rt.LastSeenAt = now
	}
	capsJSON, _ := marshalStrings(rt.Capabilities)
	tagsJSON, _ := marshalStrings(rt.Tags)
	cidrsJSON, _ := marshalStrings(rt.InternalCIDRs)
	toolsJSON, _ := marshalStrings(rt.Tools)
	_, err := s.db.ExecContext(ctx, `INSERT INTO runtimes
		(id, name, hostname, os_arch, version, cwd, model, status, active_task_id, capabilities_json,
		 role, tags_json, egress_ip, internal_cidrs_json, tools_json, transport, ssh_target, default_via,
		 active_sessions, active_listeners, latency_ms, last_seen_at, created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE runtimes.hostname END,
			os_arch = CASE WHEN excluded.os_arch != '' THEN excluded.os_arch ELSE runtimes.os_arch END,
			version = CASE WHEN excluded.version != '' THEN excluded.version ELSE runtimes.version END,
			cwd = CASE WHEN excluded.cwd != '' THEN excluded.cwd ELSE runtimes.cwd END,
			model = CASE WHEN excluded.model != '' THEN excluded.model ELSE runtimes.model END,
			status = excluded.status,
			active_task_id = excluded.active_task_id,
			capabilities_json = CASE WHEN excluded.capabilities_json != '[]' THEN excluded.capabilities_json ELSE runtimes.capabilities_json END,
			role = CASE WHEN excluded.role != '' AND excluded.role != 'worker' THEN excluded.role ELSE runtimes.role END,
			tags_json = CASE WHEN excluded.tags_json != '[]' THEN excluded.tags_json ELSE runtimes.tags_json END,
			egress_ip = CASE WHEN excluded.egress_ip != '' THEN excluded.egress_ip ELSE runtimes.egress_ip END,
			internal_cidrs_json = CASE WHEN excluded.internal_cidrs_json != '[]' THEN excluded.internal_cidrs_json ELSE runtimes.internal_cidrs_json END,
			tools_json = CASE WHEN excluded.tools_json != '[]' THEN excluded.tools_json ELSE runtimes.tools_json END,
			transport = CASE WHEN excluded.transport != '' THEN excluded.transport ELSE runtimes.transport END,
			ssh_target = CASE WHEN excluded.ssh_target != '' THEN excluded.ssh_target ELSE runtimes.ssh_target END,
			default_via = CASE WHEN excluded.default_via != '' THEN excluded.default_via ELSE runtimes.default_via END,
			active_sessions = excluded.active_sessions,
			active_listeners = excluded.active_listeners,
			latency_ms = CASE WHEN excluded.latency_ms > 0 THEN excluded.latency_ms ELSE runtimes.latency_ms END,
			last_seen_at = excluded.last_seen_at`,
		rt.ID, rt.Name, rt.Hostname, rt.OSArch, rt.Version, rt.Cwd, rt.Model, rt.Status, rt.ActiveTaskID,
		capsJSON, rt.Role, tagsJSON, rt.EgressIP, cidrsJSON, toolsJSON, rt.Transport, rt.SSHTarget, rt.DefaultVia,
		rt.ActiveSessions, rt.ActiveListeners, rt.LatencyMS, ms(rt.LastSeenAt), ms(rt.CreatedAt))
	if err != nil {
		return RuntimeNode{}, err
	}
	return s.GetRuntime(ctx, rt.ID)
}

// GetRuntime loads a runtime node by ID.
func (s *Store) GetRuntime(ctx context.Context, id string) (RuntimeNode, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+runtimeSelectColumns+`
		FROM runtimes WHERE id = ?`, strings.TrimSpace(id))
	rt, err := scanRuntimeNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return RuntimeNode{}, ErrNotFound
	}
	return rt, err
}

// ListRuntimes lists all known runtime nodes ordered by online status and last heartbeat.
func (s *Store) ListRuntimes(ctx context.Context) ([]RuntimeNode, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+runtimeSelectColumns+`
		FROM runtimes ORDER BY CASE WHEN status = 'online' OR status = 'busy' THEN 0 ELSE 1 END, last_seen_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RuntimeNode
	for rows.Next() {
		rt, err := scanRuntimeNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rt)
	}
	return out, rows.Err()
}

// SetRuntimeStatus updates a runtime's liveness status and active task pointer.
func (s *Store) SetRuntimeStatus(ctx context.Context, id, status, activeTaskID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE runtimes SET status = ?, active_task_id = ?, last_seen_at = ? WHERE id = ?`,
		strings.TrimSpace(status), strings.TrimSpace(activeTaskID), ms(time.Now()), strings.TrimSpace(id))
	return err
}

// SetRuntimeDefaultVia updates a runtime's default relay node reference (or clears it when via == "").
func (s *Store) SetRuntimeDefaultVia(ctx context.Context, id, via string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE runtimes SET default_via = ? WHERE id = ?`,
		strings.TrimSpace(via), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetRuntimeRole updates a runtime's explicit role designation.
func (s *Store) SetRuntimeRole(ctx context.Context, id, role string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE runtimes SET role = ? WHERE id = ?`,
		strings.TrimSpace(role), strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteRuntime removes a runtime node record and revokes any bound runtime tokens.
func (s *Store) DeleteRuntime(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("runtime id is required")
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE hub_runtime_tokens SET revoked = 1 WHERE runtime_id = ?`, id)
	_, _ = s.db.ExecContext(ctx, `UPDATE runtimes SET default_via = '' WHERE default_via = ?`, id)
	res, err := s.db.ExecContext(ctx, `DELETE FROM runtimes WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func foldRelayAuditRecords(lines []RelayAuditRecord) []RelayAuditRecord {
	if len(lines) == 0 {
		return nil
	}
	out := make([]RelayAuditRecord, 0, len(lines))
	idxByID := make(map[string]int, len(lines))
	for _, r := range lines {
		if r.ID == "" {
			out = append(out, r)
			continue
		}
		if idx, ok := idxByID[r.ID]; ok {
			prev := &out[idx]
			if r.TaskID != "" {
				prev.TaskID = r.TaskID
			}
			if r.SrcRuntimeID != "" {
				prev.SrcRuntimeID = r.SrcRuntimeID
			}
			if r.ViaRuntimeID != "" {
				prev.ViaRuntimeID = r.ViaRuntimeID
			}
			if r.Target != "" {
				prev.Target = r.Target
			}
			if r.RoEHash != "" {
				prev.RoEHash = r.RoEHash
			}
			if r.Outcome != "" {
				prev.Outcome = r.Outcome
			}
			if r.Reason != "" {
				prev.Reason = r.Reason
			}
			prev.BytesTX = r.BytesTX
			prev.BytesRX = r.BytesRX
			prev.DurationMS = r.DurationMS
			if prev.CreatedAt.IsZero() && !r.CreatedAt.IsZero() {
				prev.CreatedAt = r.CreatedAt
			}
			continue
		}
		idxByID[r.ID] = len(out)
		out = append(out, r)
	}
	return out
}

// RecordRelayAudit appends or updates a cross-node relay audit entry in
// <WorkspaceLogsDir()>/relay_audit.jsonl and (when task-bound) <engDir>/relay_audit.jsonl.
func (s *Store) RecordRelayAudit(ctx context.Context, rec RelayAuditRecord) (RelayAuditRecord, error) {
	rec.ID = strings.TrimSpace(rec.ID)
	if rec.ID == "" {
		rec.ID = NewID("rly")
	}
	rec.TaskID = strings.TrimSpace(rec.TaskID)
	if rec.TaskID != "" {
		resolvedID, _ := s.resolveEngagementTask(ctx, rec.TaskID)
		rec.TaskID = resolvedID
	}
	rec.SrcRuntimeID = strings.TrimSpace(rec.SrcRuntimeID)
	rec.ViaRuntimeID = strings.TrimSpace(rec.ViaRuntimeID)
	rec.Target = strings.TrimSpace(rec.Target)
	rec.RoEHash = strings.TrimSpace(rec.RoEHash)
	rec.Outcome = strings.TrimSpace(rec.Outcome)
	if rec.Outcome == "" {
		rec.Outcome = "allowed"
	}
	rec.Reason = strings.TrimSpace(rec.Reason)
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now()
	}

	globalPath := filepath.Join(s.WorkspaceLogsDir(), "relay_audit.jsonl")
	mu := s.lockForPath(globalPath)
	mu.Lock()
	if existingLines, rerr := readJSONLinesUnlocked[RelayAuditRecord](globalPath); rerr == nil {
		for _, prev := range foldRelayAuditRecords(existingLines) {
			if prev.ID == rec.ID {
				merged := foldRelayAuditRecords([]RelayAuditRecord{prev, rec})
				if len(merged) == 1 {
					rec = merged[0]
				}
				break
			}
		}
	}
	err := appendJSONLineUnlocked(globalPath, rec)
	mu.Unlock()
	if err != nil {
		return RelayAuditRecord{}, err
	}

	if rec.TaskID != "" {
		engDir, derr := s.EnsureEngagementDir(ctx, rec.TaskID)
		if derr != nil {
			return RelayAuditRecord{}, derr
		}
		if err := s.appendJSONLine(filepath.Join(engDir, "relay_audit.jsonl"), rec); err != nil {
			return RelayAuditRecord{}, err
		}
		_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
			TaskID:       rec.TaskID,
			Kind:         "relay_audit_recorded",
			RuntimeID:    rec.SrcRuntimeID,
			ViaRuntimeID: rec.ViaRuntimeID,
			Summary:      rec.Outcome + " -> " + rec.Target,
		})
	}
	return rec, nil
}

// ListRelayAudit lists cross-node relay audit records filtered by taskID and/or viaRuntimeID.
func (s *Store) ListRelayAudit(ctx context.Context, taskID, viaRuntimeID string, limit int) ([]RelayAuditRecord, error) {
	limit = clampLimit(limit, 200)
	tid := strings.TrimSpace(taskID)
	var path string
	if tid != "" {
		if tk, err := s.GetTask(ctx, tid); err == nil {
			tid = tk.ID
		} else {
			resolvedID, _ := s.resolveEngagementTask(ctx, tid)
			tid = resolvedID
		}
		engDir, err := s.EngagementDir(ctx, tid)
		if err != nil {
			return nil, err
		}
		path = filepath.Join(engDir, "relay_audit.jsonl")
	} else {
		path = filepath.Join(s.WorkspaceLogsDir(), "relay_audit.jsonl")
	}

	lines, err := readJSONLines[RelayAuditRecord](s, path)
	if err != nil {
		return nil, err
	}
	folded := foldRelayAuditRecords(lines)
	via := strings.TrimSpace(viaRuntimeID)
	out := make([]RelayAuditRecord, 0, len(folded))
	for _, r := range folded {
		if tid != "" && r.TaskID != "" && r.TaskID != tid {
			continue
		}
		if via != "" && r.ViaRuntimeID != via && r.SrcRuntimeID != via {
			continue
		}
		out = append(out, r)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func scanRuntimeNode(sc scanner) (RuntimeNode, error) {
	var rt RuntimeNode
	var capsRaw, tagsRaw, cidrsRaw, toolsRaw string
	var lastSeen, created int64
	if err := sc.Scan(&rt.ID, &rt.Name, &rt.Hostname, &rt.OSArch, &rt.Version, &rt.Cwd, &rt.Model,
		&rt.Status, &rt.ActiveTaskID, &capsRaw, &rt.Role, &tagsRaw, &rt.EgressIP, &cidrsRaw, &toolsRaw,
		&rt.Transport, &rt.SSHTarget, &rt.DefaultVia, &rt.ActiveSessions, &rt.ActiveListeners,
		&rt.LatencyMS, &lastSeen, &created); err != nil {
		return RuntimeNode{}, err
	}
	_ = json.Unmarshal([]byte(capsRaw), &rt.Capabilities)
	_ = json.Unmarshal([]byte(tagsRaw), &rt.Tags)
	_ = json.Unmarshal([]byte(cidrsRaw), &rt.InternalCIDRs)
	_ = json.Unmarshal([]byte(toolsRaw), &rt.Tools)
	rt.LastSeenAt = fromMS(lastSeen)
	rt.CreatedAt = fromMS(created)
	return rt, nil
}

// =============================================================================
// Hub SaaS Admin Accounts & Runtime Pairing Tokens
// =============================================================================

const passwordIterations = 120000

func hashPasswordPBKDF2(password string, salt []byte) string {
	dk := pbkdf2SHA256([]byte(password), salt, passwordIterations, 32)
	return fmt.Sprintf("pbkdf2$%d$%s$%s", passwordIterations, hex.EncodeToString(salt), hex.EncodeToString(dk))
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		mac := hmac.New(sha256.New, key)
		mac.Write(data)
		return mac.Sum(nil)
	}
	numBlocks := (keyLen + sha256.Size - 1) / sha256.Size
	out := make([]byte, 0, numBlocks*sha256.Size)
	for block := 1; block <= numBlocks; block++ {
		var buf [4]byte
		buf[0] = byte(block >> 24)
		buf[1] = byte(block >> 16)
		buf[2] = byte(block >> 8)
		buf[3] = byte(block)
		in := make([]byte, len(salt)+4)
		copy(in, salt)
		copy(in[len(salt):], buf[:])
		u := prf(password, in)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iter; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

func verifyPasswordPBKDF2(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 {
		return false
	}
	salt, err := hex.DecodeString(parts[2])
	if err != nil || len(salt) < 8 {
		return false
	}
	want, err := hex.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// UpsertHubUser creates or updates a Hub operator account with PBKDF2-HMAC-SHA256 password hashing.
func (s *Store) UpsertHubUser(ctx context.Context, username, password, role string) (HubUser, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" || len(password) < 8 {
		return HubUser{}, fmt.Errorf("username is required and password must be at least 8 characters")
	}
	if strings.TrimSpace(role) == "" {
		role = "admin"
	}
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return HubUser{}, err
	}
	pwHash := hashPasswordPBKDF2(password, salt[:])
	now := time.Now()
	id := NewID("usr")
	_, err := s.db.ExecContext(ctx, `INSERT INTO hub_users (id, username, password_hash, role, created_at, updated_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(username) DO UPDATE SET
			password_hash = excluded.password_hash,
			role = excluded.role,
			updated_at = excluded.updated_at`,
		id, username, pwHash, role, ms(now), ms(now))
	if err != nil {
		return HubUser{}, err
	}
	var u HubUser
	var created, updated int64
	if err := s.db.QueryRowContext(ctx, `SELECT id, username, role, created_at, updated_at FROM hub_users WHERE username = ?`, username).
		Scan(&u.ID, &u.Username, &u.Role, &created, &updated); err != nil {
		return HubUser{}, err
	}
	u.CreatedAt, u.UpdatedAt = fromMS(created), fromMS(updated)
	return u, nil
}

// VerifyHubUserPassword authenticates a username + password against hub_users.
func (s *Store) VerifyHubUserPassword(ctx context.Context, username, password string) (HubUser, bool) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" || password == "" {
		return HubUser{}, false
	}
	var u HubUser
	var pwHash string
	var created, updated int64
	err := s.db.QueryRowContext(ctx, `SELECT id, username, password_hash, role, created_at, updated_at FROM hub_users WHERE username = ?`, username).
		Scan(&u.ID, &u.Username, &pwHash, &u.Role, &created, &updated)
	if err != nil {
		return HubUser{}, false
	}
	if !verifyPasswordPBKDF2(password, pwHash) {
		return HubUser{}, false
	}
	u.CreatedAt, u.UpdatedAt = fromMS(created), fromMS(updated)
	return u, true
}

// CountHubUsers reports how many user accounts are configured on this Hub.
func (s *Store) CountHubUsers(ctx context.Context) int {
	var n int
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hub_users`).Scan(&n)
	return n
}

// CreateHubRuntimeToken mints a revocable runtime connection token ("pwn_rt_<48hex>").
// Only its SHA-256 hash is stored in SQLite; the plaintext secret is returned once.
func (s *Store) CreateHubRuntimeToken(ctx context.Context, name, runtimeID string) (HubRuntimeToken, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "cli-runtime"
	}
	runtimeID = strings.TrimSpace(runtimeID)
	if runtimeID != "" {
		if err := ValidateRuntimeID(runtimeID); err != nil {
			return HubRuntimeToken{}, "", err
		}
	}
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return HubRuntimeToken{}, "", err
	}
	plain := "pwn_rt_" + hex.EncodeToString(raw[:])
	sum := sha256.Sum256([]byte(plain))
	hashHex := hex.EncodeToString(sum[:])
	prefix := plain[:15]
	now := time.Now()
	tok := HubRuntimeToken{
		ID:          NewID("rtk"),
		Name:        name,
		TokenPrefix: prefix,
		RuntimeID:   runtimeID,
		CreatedAt:   now,
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return HubRuntimeToken{}, "", err
	}
	defer func() { _ = tx.Rollback() }()
	if runtimeID != "" {
		var active int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM hub_runtime_tokens WHERE runtime_id = ? AND revoked = 0`, runtimeID).Scan(&active); err != nil {
			return HubRuntimeToken{}, "", err
		}
		if active > 0 {
			return HubRuntimeToken{}, "", fmt.Errorf("runtime %q already has an active token", runtimeID)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO hub_runtime_tokens
		(id, name, token_prefix, token_hash, runtime_id, revoked, last_used_at, created_at)
		VALUES(?,?,?,?,?,0,0,?)`,
		tok.ID, tok.Name, tok.TokenPrefix, hashHex, tok.RuntimeID, ms(now)); err != nil {
		return HubRuntimeToken{}, "", err
	}
	if err := tx.Commit(); err != nil {
		return HubRuntimeToken{}, "", err
	}
	return tok, plain, nil
}

// BindHubRuntimeTokenRuntimeID binds an existing, previously unbound runtime
// token to the first runtime identity that uses it. New tokens are bound at
// creation by the Hub; this method covers legacy tokens and prevents a token
// that has been used once from later switching to another runtime ID.
func (s *Store) BindHubRuntimeTokenRuntimeID(ctx context.Context, tokenID, runtimeID string) error {
	tokenID = strings.TrimSpace(tokenID)
	runtimeID = strings.TrimSpace(runtimeID)
	if tokenID == "" {
		return fmt.Errorf("runtime token id is required")
	}
	if err := ValidateRuntimeID(runtimeID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var current string
	var revoked int
	err = tx.QueryRowContext(ctx, `SELECT runtime_id, revoked FROM hub_runtime_tokens WHERE id = ?`, tokenID).Scan(&current, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if revoked != 0 {
		return fmt.Errorf("runtime token is revoked")
	}
	current = strings.TrimSpace(current)
	if current != "" && current != runtimeID {
		return fmt.Errorf("runtime token is already bound to %q", current)
	}
	var active int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(1) FROM hub_runtime_tokens WHERE runtime_id = ? AND revoked = 0 AND id <> ?`, runtimeID, tokenID).Scan(&active); err != nil {
		return err
	}
	if active > 0 {
		return fmt.Errorf("runtime %q already has an active token", runtimeID)
	}
	if current == runtimeID {
		return nil
	}
	res, err := tx.ExecContext(ctx, `UPDATE hub_runtime_tokens SET runtime_id = ? WHERE id = ? AND revoked = 0 AND runtime_id = ''`, runtimeID, tokenID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return fmt.Errorf("runtime token binding changed concurrently")
	}
	return tx.Commit()
}

// VerifyHubRuntimeToken checks an incoming pwn_rt_... bearer token and stamps last_used_at.
func (s *Store) VerifyHubRuntimeToken(ctx context.Context, plain string) (HubRuntimeToken, bool) {
	plain = strings.TrimSpace(plain)
	if !strings.HasPrefix(plain, "pwn_rt_") {
		return HubRuntimeToken{}, false
	}
	sum := sha256.Sum256([]byte(plain))
	hashHex := hex.EncodeToString(sum[:])
	var tok HubRuntimeToken
	var revoked int
	var lastUsed, created int64
	err := s.db.QueryRowContext(ctx, `SELECT id, name, token_prefix, runtime_id, revoked, last_used_at, created_at
		FROM hub_runtime_tokens WHERE token_hash = ?`, hashHex).
		Scan(&tok.ID, &tok.Name, &tok.TokenPrefix, &tok.RuntimeID, &revoked, &lastUsed, &created)
	if err != nil || revoked != 0 {
		return HubRuntimeToken{}, false
	}
	now := time.Now()
	_, _ = s.db.ExecContext(ctx, `UPDATE hub_runtime_tokens SET last_used_at = ? WHERE id = ?`, ms(now), tok.ID)
	tok.LastUsedAt = &now
	tok.CreatedAt = fromMS(created)
	return tok, true
}

// ListHubRuntimeTokens lists all runtime tokens (excluding hashes).
func (s *Store) ListHubRuntimeTokens(ctx context.Context) ([]HubRuntimeToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, token_prefix, runtime_id, revoked, last_used_at, created_at
		FROM hub_runtime_tokens ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HubRuntimeToken
	for rows.Next() {
		var tok HubRuntimeToken
		var revoked int
		var lastUsed, created int64
		if err := rows.Scan(&tok.ID, &tok.Name, &tok.TokenPrefix, &tok.RuntimeID, &revoked, &lastUsed, &created); err != nil {
			return nil, err
		}
		tok.Revoked = revoked != 0
		tok.LastUsedAt = fromMSPtr(lastUsed)
		tok.CreatedAt = fromMS(created)
		out = append(out, tok)
	}
	return out, rows.Err()
}

// RevokeHubRuntimeToken marks a runtime token revoked so active/future connections fail closed.
func (s *Store) RevokeHubRuntimeToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE hub_runtime_tokens SET revoked = 1 WHERE id = ?`, strings.TrimSpace(id))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ListArtifacts returns cold-stored raw tool output artifacts for a task (or all tasks when taskID == "").
func (s *Store) ListArtifacts(ctx context.Context, taskID string, limit int) ([]Artifact, error) {
	limit = clampLimit(limit, 200)
	query := `SELECT id, task_id, hypothesis_id, tool_name, kind, blob_path, sha256, byte_size, distilled_summary, runtime_id, via_runtime_id, created_at FROM artifacts`
	var args []any
	if tid := strings.TrimSpace(taskID); tid != "" {
		if tk, err := s.GetTask(ctx, tid); err == nil {
			tid = tk.ID
		}
		query += ` WHERE task_id = ?`
		args = append(args, tid)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Artifact
	for rows.Next() {
		var a Artifact
		var created int64
		if err := rows.Scan(&a.ID, &a.TaskID, &a.HypothesisID, &a.ToolName, &a.Kind, &a.BlobPath, &a.SHA256, &a.ByteSize, &a.DistilledSummary, &a.RuntimeID, &a.ViaRuntimeID, &created); err != nil {
			return nil, err
		}
		a.CreatedAt = fromMS(created)
		out = append(out, a)
	}
	return out, rows.Err()
}

// TaskSyncBundle carries one engagement's complete security state (task, comments,
// assets, findings, evidence, hypotheses, and redacted HTTP traffic) from a CLI
// runtime up to a remote pwnterm hub so the cloud board always displays full
// attack-surface and evidence details even after the CLI disconnects.
type TaskSyncBundle struct {
	Task       Task          `json:"task"`
	Comments   []TaskComment `json:"comments,omitempty"`
	Assets     []Asset       `json:"assets,omitempty"`
	Findings   []Finding     `json:"findings,omitempty"`
	Evidence   []Evidence    `json:"evidence,omitempty"`
	Hypotheses []Hypothesis  `json:"hypotheses,omitempty"`
	Traffic    []Traffic     `json:"traffic,omitempty"`
}

// ExportTaskSyncBundle snapshots a task and its security evidence for Hub synchronization.
func (s *Store) ExportTaskSyncBundle(ctx context.Context, taskRef string) (TaskSyncBundle, error) {
	task, err := s.GetTask(ctx, taskRef)
	if err != nil {
		return TaskSyncBundle{}, err
	}
	cmts, _ := s.ListTaskComments(ctx, task.ID, 300)
	asts, _ := s.ListAssets(ctx, task.ID, "", 500)
	fnds, _ := s.ListFindings(ctx, FindingFilter{TaskID: task.ID, Limit: 300})
	evds, _ := s.ListEvidence(ctx, task.ID, "", 300)
	hyps, _ := s.ListHypotheses(ctx, task.ID, "all", 300)
	trf, _ := s.ListTraffic(ctx, TrafficFilter{TaskID: task.ID, Limit: 120})
	return TaskSyncBundle{
		Task:       task,
		Comments:   cmts,
		Assets:     asts,
		Findings:   fnds,
		Evidence:   evds,
		Hypotheses: hyps,
		Traffic:    trf,
	}, nil
}

// ImportTaskSyncBundle idempotently upserts a TaskSyncBundle received from a connected CLI Runtime.
func (s *Store) ImportTaskSyncBundle(ctx context.Context, b TaskSyncBundle) (Task, error) {
	t := b.Task
	if strings.TrimSpace(t.ID) == "" {
		return Task{}, fmt.Errorf("bundle task ID is required")
	}
	existing, err := s.GetTask(ctx, t.ID)
	if errors.Is(err, ErrNotFound) {
		// Check if another task already owns t.IssueKey on this Hub; if so, allocate next hub key cleanly.
		expNum, expKey := t.IssueNumber, t.IssueKey
		if expKey != "" {
			if other, oerr := s.GetTask(ctx, expKey); oerr == nil && other.ID != t.ID {
				expNum, expKey = 0, ""
			}
		}
		existing, err = s.CreateTask(ctx, CreateTaskInput{
			Name:                t.Name,
			Goal:                t.Goal,
			Description:         t.Description,
			Scope:               t.Scope,
			ScopePolicy:         &t.ScopePolicy,
			Budget:              &t.Budget,
			Category:            t.Category,
			Priority:            t.Priority,
			BoardStatus:         t.BoardStatus,
			ParentID:            t.ParentID,
			AssigneeRuntime:     t.AssigneeRuntime,
			ExplicitID:          t.ID,
			ExplicitIssueNumber: expNum,
			ExplicitIssueKey:    expKey,
		})
		if err != nil {
			return Task{}, err
		}
	} else if err != nil {
		return Task{}, err
	} else {
		scopeCp := t.Scope
		polCp := t.ScopePolicy
		nameCp := t.Name
		goalCp := t.Goal
		descCp := t.Description
		rtCp := t.AssigneeRuntime
		upd := UpdateTaskInput{
			Name:            &nameCp,
			Goal:            &goalCp,
			Description:     &descCp,
			Scope:           &scopeCp,
			ScopePolicy:     &polCp,
			AssigneeRuntime: &rtCp,
		}
		if bsCp := NormalizeBoardStatus(t.BoardStatus); bsCp != "" {
			upd.BoardStatus = &bsCp
		}
		if stCp := strings.TrimSpace(t.Status); ValidTaskStatus(stCp) {
			upd.Status = &stCp
		}
		if updated, uerr := s.UpdateTask(ctx, existing.ID, upd); uerr == nil {
			existing = updated
		}
	}

	for _, c := range b.Comments {
		c.TaskID = existing.ID
		_, _ = s.AddTaskComment(ctx, c)
	}
	for _, a := range b.Assets {
		a.TaskID = existing.ID
		_, _ = s.UpsertAsset(ctx, a)
	}
	for _, f := range b.Findings {
		f.TaskID = existing.ID
		if _, gerr := s.GetFinding(ctx, f.ID); errors.Is(gerr, ErrNotFound) {
			_, _ = s.CreateFinding(ctx, f)
		} else if gerr == nil {
			_, _ = s.UpdateFinding(ctx, f)
		}
	}
	for _, ev := range b.Evidence {
		ev.TaskID = existing.ID
		ev.ID = strings.TrimSpace(ev.ID)
		if ev.ID == "" {
			ev.ID = NewID("evd")
		}
		if err := ValidateEvidenceID(ev.ID); err != nil {
			return Task{}, err
		}
		cat := NormalizeEvidenceCategory(ev.Category)
		if cat == "" {
			cat = EvidenceCategorySurfaceProof
		}
		_, _ = s.db.ExecContext(ctx, `INSERT OR IGNORE INTO evidence
			(id, task_id, finding_id, session_id, kind, category, title, claim, repro_cmd, content, meta_json, path, sha256, size, runtime_id, via_runtime_id, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			ev.ID, ev.TaskID, ev.FindingID, ev.SessionID, ev.Kind, cat, ev.Title, ev.Claim, ev.ReproCmd, ev.Content, marshalEvidenceMeta(ev.Meta), ev.Path, ev.SHA256, ev.Size, ev.RuntimeID, ev.ViaRuntimeID, ms(ev.CreatedAt))
		_ = s.SyncEvidenceDocument(ctx, existing.ID, ev.ID)
	}
	for _, h := range b.Hypotheses {
		h.TaskID = existing.ID
		if _, gerr := s.GetHypothesis(ctx, h.ID); errors.Is(gerr, ErrNotFound) {
			_, _ = s.CreateHypothesis(ctx, h)
		} else if gerr == nil {
			_, _ = s.UpdateHypothesis(ctx, h)
		}
	}
	for _, tr := range b.Traffic {
		tr.TaskID = existing.ID
		if strings.TrimSpace(tr.ID) == "" {
			tr.ID = NewID("trf")
		}
		if tr.Method == "" {
			tr.Method = "GET"
		}
		if tr.CreatedAt.IsZero() {
			tr.CreatedAt = time.Now()
		}
		tr = RedactTraffic(tr)
		if tr.Host == "" {
			tr.Host = hostFromURL(tr.URL)
		}
		reqBinary := isBinaryPayload(tr.RequestBody)
		respBinary := isBinaryPayload(tr.ResponseBody)
		tr.IsBinary = tr.IsBinary || reqBinary || respBinary

		res, ierr := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO traffic
			(id, task_id, method, url, host, path, status_code, request_headers, request_body, response_headers, response_body, is_binary, duration_ms, source, proxy_profile, identity_role, runtime_id, via_runtime_id, created_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			tr.ID, tr.TaskID, tr.Method, tr.URL, tr.Host, tr.Path, tr.StatusCode,
			tr.RequestHeaders, tr.RequestBody, tr.ResponseHeaders, tr.ResponseBody, boolInt(tr.IsBinary), tr.DurationMS, tr.Source, tr.ProxyProfile, tr.IdentityRole, tr.RuntimeID, tr.ViaRuntimeID, ms(tr.CreatedAt))
		inserted := false
		if ierr == nil && res != nil {
			if n, _ := res.RowsAffected(); n > 0 {
				inserted = true
			}
		}
		if !tr.IsBinary && (inserted || s.recordBelongsToTask(ctx, "traffic", tr.ID, tr.TaskID)) {
			var ftsCount int
			_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_fts WHERE traffic_id = ?`, tr.ID).Scan(&ftsCount)
			if ftsCount == 0 {
				ftsReqBody := truncateUTF8Bytes(tr.RequestBody, TrafficInlineMaxBytes)
				ftsRespBody := truncateUTF8Bytes(tr.ResponseBody, TrafficInlineMaxBytes)
				_, _ = s.db.ExecContext(ctx, `INSERT INTO traffic_fts
					(traffic_id, task_id, url, request_headers, request_body, response_headers, response_body)
					VALUES(?,?,?,?,?,?,?)`,
					tr.ID, tr.TaskID, tr.URL, tr.RequestHeaders, ftsReqBody, tr.ResponseHeaders, ftsRespBody)
			}
		}
		if inserted && !tr.IsBinary && strings.TrimSpace(tr.TaskID) != "" {
			trimmedResp := strings.TrimSpace(tr.ResponseBody)
			if strings.HasPrefix(trimmedResp, "{") || strings.HasPrefix(trimmedResp, "[") {
				if objs := ExtractResourceIDsFromJSON(tr.URL, trimmedResp); len(objs) > 0 {
					_, _ = s.UpsertResourceObjects(ctx, tr.TaskID, tr.IdentityRole, "", tr.URL, tr.ID, objs)
				}
			}
		}
	}
	return s.GetTask(ctx, existing.ID)
}

// TaskAssignedToRuntime loads a task and verifies that it is assigned to the
// given runtime. Use this before accepting write-side sync operations from a
// runtime connection (comments, bundles, etc.).
func (s *Store) TaskAssignedToRuntime(ctx context.Context, taskRef, runtimeID string) (Task, error) {
	taskRef = strings.TrimSpace(taskRef)
	runtimeID = strings.TrimSpace(runtimeID)
	if taskRef == "" {
		return Task{}, fmt.Errorf("task id is required")
	}
	if runtimeID == "" {
		return Task{}, fmt.Errorf("runtime id is required")
	}
	task, err := s.GetTask(ctx, taskRef)
	if err != nil {
		return Task{}, err
	}
	if strings.TrimSpace(task.AssigneeRuntime) != runtimeID {
		return Task{}, fmt.Errorf("task %s is not assigned to runtime %s", task.IssueKey, runtimeID)
	}
	return task, nil
}

// AddTaskCommentForRuntime appends a runtime-authored comment only when the
// target task is assigned to that runtime.
func (s *Store) AddTaskCommentForRuntime(ctx context.Context, runtimeID string, c TaskComment) (TaskComment, error) {
	if _, err := s.TaskAssignedToRuntime(ctx, c.TaskID, runtimeID); err != nil {
		return TaskComment{}, err
	}
	return s.AddTaskComment(ctx, c)
}

// ImportTaskSyncBundleForRuntime applies a TaskSyncBundle received from an
// authenticated runtime connection. It enforces task ownership and rejects
// nested records that belong to another task, so a compromised runtime cannot
// overwrite unrelated issues/findings/comments by reusing their IDs.
func (s *Store) ImportTaskSyncBundleForRuntime(ctx context.Context, runtimeID string, b TaskSyncBundle) (Task, error) {
	runtimeID = strings.TrimSpace(runtimeID)
	if err := ValidateRuntimeID(runtimeID); err != nil {
		return Task{}, err
	}
	taskID := strings.TrimSpace(b.Task.ID)
	if taskID == "" {
		return Task{}, fmt.Errorf("bundle task ID is required")
	}

	existing, err := s.GetTask(ctx, taskID)
	switch {
	case errors.Is(err, ErrNotFound):
		if owner := strings.TrimSpace(b.Task.AssigneeRuntime); owner != "" && owner != runtimeID {
			return Task{}, fmt.Errorf("runtime %s cannot create a task assigned to %s", runtimeID, owner)
		}
		b.Task.AssigneeRuntime = runtimeID
	case err != nil:
		return Task{}, err
	default:
		if strings.TrimSpace(existing.AssigneeRuntime) != runtimeID {
			return Task{}, fmt.Errorf("task %s is not assigned to runtime %s", existing.IssueKey, runtimeID)
		}
		b.Task.AssigneeRuntime = runtimeID
	}

	if parentID := strings.TrimSpace(b.Task.ParentID); parentID != "" {
		parent, perr := s.GetTask(ctx, parentID)
		if perr == nil && strings.TrimSpace(parent.AssigneeRuntime) != runtimeID {
			return Task{}, fmt.Errorf("parent task %s is not assigned to runtime %s", parent.IssueKey, runtimeID)
		}
		if perr != nil && !errors.Is(perr, ErrNotFound) {
			return Task{}, perr
		}
	}

	for _, f := range b.Findings {
		if strings.TrimSpace(f.ID) == "" {
			continue
		}
		if !s.recordBelongsToTask(ctx, "findings", f.ID, taskID) {
			return Task{}, fmt.Errorf("finding %s is not part of task %s", f.ID, taskID)
		}
	}
	for _, ev := range b.Evidence {
		id := strings.TrimSpace(ev.ID)
		if id == "" {
			continue
		}
		if err := ValidateEvidenceID(id); err != nil {
			return Task{}, err
		}
		if !s.recordBelongsToTask(ctx, "evidence", id, taskID) {
			return Task{}, fmt.Errorf("evidence %s is not part of task %s", id, taskID)
		}
	}
	for _, h := range b.Hypotheses {
		if strings.TrimSpace(h.ID) == "" {
			continue
		}
		if !s.recordBelongsToTask(ctx, "hypotheses", h.ID, taskID) {
			return Task{}, fmt.Errorf("hypothesis %s is not part of task %s", h.ID, taskID)
		}
	}
	for _, c := range b.Comments {
		if strings.TrimSpace(c.ID) == "" {
			continue
		}
		if strings.TrimSpace(c.TaskID) != "" && strings.TrimSpace(c.TaskID) != taskID {
			return Task{}, fmt.Errorf("comment %s is not part of task %s", c.ID, taskID)
		}
		if !s.commentBelongsToTask(ctx, c.ID, taskID) {
			return Task{}, fmt.Errorf("comment %s is not part of task %s", c.ID, taskID)
		}
	}
	return s.ImportTaskSyncBundle(ctx, b)
}

func (s *Store) commentBelongsToTask(_ context.Context, commentID, taskID string) bool {
	commentID = strings.TrimSpace(commentID)
	taskID = strings.TrimSpace(taskID)
	if commentID == "" {
		return true
	}
	dirs, err := s.ListEngagementDirs()
	if err != nil {
		return false
	}
	for _, dir := range dirs {
		lines, rerr := readJSONLines[TaskComment](s, filepath.Join(dir, "comments.jsonl"))
		if rerr != nil {
			return false
		}
		for _, item := range lines {
			if item.ID == commentID && strings.TrimSpace(item.TaskID) != "" && strings.TrimSpace(item.TaskID) != taskID {
				return false
			}
		}
	}
	return true
}

// recordBelongsToTask returns true when a record ID does not exist yet or
// exists under taskID. It is used by runtime sync validation to prevent
// cross-task ID collisions from mutating another issue's nested records.
func (s *Store) recordBelongsToTask(ctx context.Context, table, recordID, taskID string) bool {
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT task_id FROM `+table+` WHERE id = ?`, strings.TrimSpace(recordID)).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return true
	}
	if err != nil {
		return false
	}
	return owner == taskID
}
