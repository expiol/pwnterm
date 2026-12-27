package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// EngagementManifestSchemaVersion identifies the per-engagement manifest document.
const EngagementManifestSchemaVersion = "pwnterm.engagement/1"

// EngagementManifest is stored at <engDir>/engagement.json (mode 0600) and holds
// low-cardinality per-engagement operational state retired from SQLite in v22.
type EngagementManifest struct {
	SchemaVersion string            `json:"schemaVersion"` // "pwnterm.engagement/1"
	TaskID        string            `json:"taskId"`
	IssueKey      string            `json:"issueKey,omitempty"`
	Objective     *Objective        `json:"objective,omitempty"`
	MemoryNotes   []MemoryNote      `json:"memoryNotes,omitempty"`
	CleanupItems  []CleanupItem     `json:"cleanupItems,omitempty"`
	SteeringInbox []SteeringMessage `json:"steeringInbox,omitempty"`
	Payloads      []PayloadRecord   `json:"payloads,omitempty"`
	UpdatedAt     time.Time         `json:"updatedAt"`
}

func (s *Store) resolveEngagementTask(ctx context.Context, taskRef string) (string, string) {
	ref := strings.TrimSpace(taskRef)
	if ref == "" {
		return "", ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if qdb := s.ReadDB(); qdb != nil {
		var id, issueKey string
		query := `SELECT id, issue_key FROM tasks WHERE id = ? LIMIT 1`
		arg := ref
		if normKey, ok := NormalizeIssueKey(ref); ok {
			query = `SELECT id, issue_key FROM tasks WHERE issue_key = ? LIMIT 1`
			arg = normKey
		}
		if err := qdb.QueryRowContext(ctx, query, arg).Scan(&id, &issueKey); err == nil {
			_, _ = s.cacheEngagementSlug(id, issueKey)
			return id, issueKey
		}
		if err := qdb.QueryRowContext(ctx, `SELECT id, issue_key FROM tasks WHERE UPPER(issue_key) = UPPER(?) LIMIT 1`, ref).Scan(&id, &issueKey); err == nil {
			_, _ = s.cacheEngagementSlug(id, issueKey)
			return id, issueKey
		}
	}
	return ref, ""
}

func (s *Store) initEngagementManifest(ctx context.Context, taskID, issueKey string) error {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil
	}
	_, _ = s.cacheEngagementSlug(taskID, issueKey)
	dir, err := s.EnsureEngagementDir(ctx, taskID)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "engagement.json")
	var manifest EngagementManifest
	return s.updateJSONFile(path, &manifest, func(_ bool) (any, error) {
		manifest.SchemaVersion = EngagementManifestSchemaVersion
		if manifest.TaskID == "" {
			manifest.TaskID = taskID
		}
		if issueKey != "" {
			manifest.IssueKey = issueKey
		}
		if manifest.UpdatedAt.IsZero() {
			manifest.UpdatedAt = time.Now().UTC()
		}
		return &manifest, nil
	})
}

func (s *Store) readEngagementManifest(ctx context.Context, taskRef string) (EngagementManifest, bool, error) {
	taskID, _ := s.resolveEngagementTask(ctx, taskRef)
	if taskID == "" {
		return EngagementManifest{}, false, fmt.Errorf("task_id is required")
	}
	dir, err := s.EngagementDir(ctx, taskID)
	if err != nil {
		return EngagementManifest{}, false, err
	}
	var manifest EngagementManifest
	ok, err := s.readJSONFile(filepath.Join(dir, "engagement.json"), &manifest)
	return manifest, ok, err
}

func (s *Store) updateEngagementManifest(ctx context.Context, taskRef string, mutate func(m *EngagementManifest) error) (EngagementManifest, error) {
	taskID, issueKey := s.resolveEngagementTask(ctx, taskRef)
	if taskID == "" {
		return EngagementManifest{}, fmt.Errorf("task_id is required")
	}
	dir, err := s.EnsureEngagementDir(ctx, taskID)
	if err != nil {
		return EngagementManifest{}, err
	}
	path := filepath.Join(dir, "engagement.json")
	var manifest EngagementManifest
	err = s.updateJSONFile(path, &manifest, func(_ bool) (any, error) {
		manifest.SchemaVersion = EngagementManifestSchemaVersion
		if manifest.TaskID == "" {
			manifest.TaskID = taskID
		}
		if issueKey != "" {
			manifest.IssueKey = issueKey
		}
		if err := mutate(&manifest); err != nil {
			return nil, err
		}
		manifest.UpdatedAt = time.Now().UTC()
		return &manifest, nil
	})
	return manifest, err
}

// UpsertObjective creates or updates the task's structured engagement objective in engagement.json.
func (s *Store) UpsertObjective(ctx context.Context, obj Objective) (Objective, error) {
	obj.TaskID = strings.TrimSpace(obj.TaskID)
	obj.Statement = strings.TrimSpace(obj.Statement)
	if obj.TaskID == "" || obj.Statement == "" {
		return Objective{}, fmt.Errorf("objective task_id and statement are required")
	}
	taskID, _ := s.resolveEngagementTask(ctx, obj.TaskID)
	obj.TaskID = taskID
	now := time.Now().UTC()

	var saved Objective
	_, err := s.updateEngagementManifest(ctx, taskID, func(m *EngagementManifest) error {
		if m.Objective != nil {
			cur := *m.Objective
			cur.Statement = obj.Statement
			if obj.AuthorizationRef != "" {
				cur.AuthorizationRef = obj.AuthorizationRef
			}
			if obj.RoEVersionID != "" {
				cur.RoEVersionID = obj.RoEVersionID
			}
			cur.UpdatedAt = now
			m.Objective = &cur
			saved = cur
			return nil
		}
		if obj.ID == "" {
			obj.ID = NewID("obj")
		}
		if obj.CreatedAt.IsZero() {
			obj.CreatedAt = now
		}
		obj.UpdatedAt = now
		cp := obj
		m.Objective = &cp
		saved = cp
		return nil
	})
	return saved, err
}

// GetObjective loads the task's engagement objective from engagement.json.
func (s *Store) GetObjective(ctx context.Context, taskID string) (Objective, error) {
	if strings.TrimSpace(taskID) == "" {
		return Objective{}, ErrNotFound
	}
	m, ok, err := s.readEngagementManifest(ctx, taskID)
	if err != nil {
		return Objective{}, err
	}
	if !ok || m.Objective == nil {
		return Objective{}, ErrNotFound
	}
	return *m.Objective, nil
}

// SaveMemoryNote persists a cross-day durable hint in engagement.json.
func (s *Store) SaveMemoryNote(ctx context.Context, note MemoryNote) (MemoryNote, error) {
	note.TaskID = strings.TrimSpace(note.TaskID)
	note.Text = strings.TrimSpace(note.Text)
	if note.TaskID == "" || note.Text == "" {
		return MemoryNote{}, fmt.Errorf("memory note task_id and text are required")
	}
	taskID, _ := s.resolveEngagementTask(ctx, note.TaskID)
	note.TaskID = taskID
	if note.ID == "" {
		note.ID = NewID("mem")
	}
	if note.Kind == "" {
		note.Kind = "fact"
	}
	if note.Importance <= 0 {
		note.Importance = 1
	}
	if note.CreatedAt.IsZero() {
		note.CreatedAt = time.Now().UTC()
	}
	_, err := s.updateEngagementManifest(ctx, taskID, func(m *EngagementManifest) error {
		for i := range m.MemoryNotes {
			if m.MemoryNotes[i].ID == note.ID {
				m.MemoryNotes[i] = note
				return nil
			}
		}
		m.MemoryNotes = append(m.MemoryNotes, note)
		return nil
	})
	return note, err
}

// ListActiveMemoryNotes returns non-expired memory notes sorted by Importance DESC, CreatedAt DESC.
func (s *Store) ListActiveMemoryNotes(ctx context.Context, taskID, kind string, now time.Time, limit int) ([]MemoryNote, error) {
	limit = clampLimit(limit, 50)
	if strings.TrimSpace(taskID) == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	m, ok, err := s.readEngagementManifest(ctx, taskID)
	if err != nil || !ok {
		return nil, err
	}
	wantKind := strings.TrimSpace(kind)
	out := make([]MemoryNote, 0, len(m.MemoryNotes))
	for _, n := range m.MemoryNotes {
		if !n.ExpiresAt.IsZero() && !n.ExpiresAt.After(now) {
			continue
		}
		if wantKind != "" && wantKind != "all" && n.Kind != wantKind {
			continue
		}
		out = append(out, n)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Importance != out[j].Importance {
			return out[i].Importance > out[j].Importance
		}
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// AddCleanupItem upserts an operational artifact requiring post-engagement cleanup in engagement.json.
func (s *Store) AddCleanupItem(ctx context.Context, item CleanupItem) (CleanupItem, error) {
	item.TaskID = strings.TrimSpace(item.TaskID)
	item.Target = strings.TrimSpace(item.Target)
	if item.TaskID == "" || item.Target == "" {
		return CleanupItem{}, fmt.Errorf("cleanup task_id and target are required")
	}
	taskID, _ := s.resolveEngagementTask(ctx, item.TaskID)
	item.TaskID = taskID
	if item.ID == "" {
		item.ID = NewID("cln")
	}
	if item.Kind == "" {
		item.Kind = "file"
	}
	if item.Status == "" {
		item.Status = "open"
	}
	now := time.Now().UTC()
	item.UpdatedAt = now

	_, err := s.updateEngagementManifest(ctx, taskID, func(m *EngagementManifest) error {
		for i := range m.CleanupItems {
			if m.CleanupItems[i].ID == item.ID {
				if item.CreatedAt.IsZero() {
					item.CreatedAt = m.CleanupItems[i].CreatedAt
				}
				m.CleanupItems[i] = item
				return nil
			}
		}
		if item.CreatedAt.IsZero() {
			item.CreatedAt = now
		}
		m.CleanupItems = append(m.CleanupItems, item)
		return nil
	})
	return item, err
}

// ListCleanupItems returns cleanup items for a task filtered by optional status, ordered by CreatedAt ASC.
func (s *Store) ListCleanupItems(ctx context.Context, taskID, status string) ([]CleanupItem, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, nil
	}
	m, ok, err := s.readEngagementManifest(ctx, taskID)
	if err != nil || !ok {
		return nil, err
	}
	wantStatus := strings.TrimSpace(status)
	out := make([]CleanupItem, 0, len(m.CleanupItems))
	for _, c := range m.CleanupItems {
		if wantStatus != "" && wantStatus != "all" && c.Status != wantStatus {
			continue
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

// PushSteering appends a new mid-flight operator instruction for a task into engagement.json.
func (s *Store) PushSteering(ctx context.Context, taskID, source, author, instruction string) (SteeringMessage, error) {
	taskID = strings.TrimSpace(taskID)
	instruction = strings.TrimSpace(instruction)
	if taskID == "" || instruction == "" {
		return SteeringMessage{}, fmt.Errorf("steering task_id and instruction are required")
	}
	resolvedID, _ := s.resolveEngagementTask(ctx, taskID)
	taskID = resolvedID
	if source == "" {
		source = "cli"
	}
	trimmedAuthor := strings.TrimSpace(author)
	now := time.Now()
	var msg SteeringMessage
	_, err := s.updateEngagementManifest(ctx, taskID, func(m *EngagementManifest) error {
		var maxSeq int64
		for _, item := range m.SteeringInbox {
			if item.Seq > maxSeq {
				maxSeq = item.Seq
			}
		}
		msg = SteeringMessage{
			Seq:         maxSeq + 1,
			TaskID:      taskID,
			Source:      source,
			Author:      trimmedAuthor,
			Instruction: instruction,
			CreatedAt:   now,
		}
		m.SteeringInbox = append(m.SteeringInbox, msg)
		return nil
	})
	return msg, err
}

// ConsumePendingSteering atomically fetches and marks unconsumed steering instructions in Seq ASC order.
func (s *Store) ConsumePendingSteering(ctx context.Context, taskID string) ([]SteeringMessage, error) {
	if strings.TrimSpace(taskID) == "" {
		return nil, nil
	}
	resolvedID, _ := s.resolveEngagementTask(ctx, taskID)
	dir, err := s.EngagementDir(ctx, resolvedID)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "engagement.json")
	if _, serr := os.Stat(path); errors.Is(serr, os.ErrNotExist) {
		return nil, nil
	}

	var out []SteeringMessage
	var manifest EngagementManifest
	err = s.updateJSONFile(path, &manifest, func(exists bool) (any, error) {
		if !exists {
			return &manifest, nil
		}
		now := time.Now()
		for i := range manifest.SteeringInbox {
			if manifest.SteeringInbox[i].ConsumedAt == nil || manifest.SteeringInbox[i].ConsumedAt.IsZero() {
				t := now
				manifest.SteeringInbox[i].ConsumedAt = &t
				out = append(out, manifest.SteeringInbox[i])
			}
		}
		if len(out) > 0 {
			manifest.UpdatedAt = now.UTC()
		}
		if manifest.SchemaVersion == "" {
			manifest.SchemaVersion = EngagementManifestSchemaVersion
		}
		if manifest.TaskID == "" {
			manifest.TaskID = resolvedID
		}
		return &manifest, nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Seq < out[j].Seq
	})
	return out, nil
}

// PendingSteeringCount counts unconsumed steering items in engagement.json.
func (s *Store) PendingSteeringCount(ctx context.Context, taskID string) (int, error) {
	if strings.TrimSpace(taskID) == "" {
		return 0, nil
	}
	m, ok, err := s.readEngagementManifest(ctx, taskID)
	if err != nil || !ok {
		return 0, err
	}
	count := 0
	for _, item := range m.SteeringInbox {
		if item.ConsumedAt == nil || item.ConsumedAt.IsZero() {
			count++
		}
	}
	return count, nil
}

// SavePayload writes raw payload bytes to CAS blob storage and deduplicates by SHA256 in engagement.json.
func (s *Store) SavePayload(ctx context.Context, taskID, kind string, raw []byte, notes string) (PayloadRecord, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return PayloadRecord{}, fmt.Errorf("payload task_id is required")
	}
	resolvedID, _ := s.resolveEngagementTask(ctx, taskID)
	taskID = resolvedID
	if kind == "" {
		kind = "generic"
	}
	blobRef, shaHex, err := s.PutBlob(ctx, raw)
	if err != nil {
		return PayloadRecord{}, err
	}
	preview := truncateRunes(string(raw), 200)
	now := time.Now().UTC()

	var saved PayloadRecord
	_, err = s.updateEngagementManifest(ctx, taskID, func(m *EngagementManifest) error {
		for i := range m.Payloads {
			if m.Payloads[i].SHA256 == shaHex {
				if notes != "" {
					m.Payloads[i].Notes = notes
				}
				saved = m.Payloads[i]
				return nil
			}
		}
		saved = PayloadRecord{
			ID:        NewID("pay"),
			TaskID:    taskID,
			Kind:      kind,
			SHA256:    shaHex,
			BlobRef:   blobRef,
			Preview:   preview,
			Notes:     notes,
			CreatedAt: now,
		}
		m.Payloads = append(m.Payloads, saved)
		return nil
	})
	return saved, err
}
