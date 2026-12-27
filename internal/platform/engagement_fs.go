package platform

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// =============================================================================
// Codex-Style Hybrid Engagement Filesystem Layer (v22+)
//
// Layout under <workspaceRoot> (filepath.Dir(store.path), e.g. ~/.pwnterm):
//   engagements/<IssueKeyOrTaskID>/
//     engagement.json                   - task snapshot, objective, memory_notes, cleanup_items, steering_inbox, payloads
//     sessions/
//       run_<runID>.events.jsonl        - append-only hash-chained RunEvent rollout
//       run_<runID>.checkpoints.jsonl   - safe-point RunCheckpoint stream
//       <sessionID>.cast                - standard asciinema v2 terminal recording
//       <sessionID>.chunks.jsonl        - seq-indexed sanitized session chunk metadata
//       worker_traces.jsonl             - bounded (<=2000) redacted subagent/worker tool trace log
//     evidence/
//       <evdID>.json                    - self-contained Graph-Native Evidence packet (pwnterm.evidence/1)
//     reports/
//       index.json                      - report metadata index
//       <reportID>.{md,html,csv}        - generated report payloads
//     comments.jsonl                    - task issue comments & milestones
//     activities.jsonl                  - per-task activity stream
//     attempts.jsonl                    - probe attempt ledger
//     detections.jsonl                  - WAF / IDS / rate-limit signals
//     retests.jsonl                     - proof capsule & finding retests
//     relay_audit.jsonl                 - per-task multi-hop relay audit entries
//     listeners.json                    - callback listener records
//     topology.jsonl                    - append-only topology mutation events (pwnterm.topology-event/1)
//     topology.json                     - materialized 4-zone Attack & Network Topology Snapshot (pwnterm.topology/1)
//   config/
//     llm_profiles.json                 - global daemon LLM profiles (0600)
//     capture_rules.json                - global passive capture host rules (0600)
//     notify_channels.json              - global webhook / Feishu notify channels (0600)
//   logs/
//     notify_deliveries.jsonl           - global notification delivery log (0600)
//     global_activities.jsonl           - unbound workspace activity log (0600)
//     relay_audit.jsonl                 - workspace-wide relay audit feed (0600)
//   runs/
//     run_<runID>.events.jsonl          - unbound chat run events (when task_id == "")
//     run_<runID>.checkpoints.jsonl
//   sessions/
//     <sessionID>.cast                  - unbound terminal sessions (when task_id == "")
//     <sessionID>.chunks.jsonl
// =============================================================================

const maxJSONLineScannerBytes = 8 * 1024 * 1024 // 8 MiB per JSONL line ceiling

var safeEngagementSlugRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)

// fsState holds in-process locks, taskID -> engagement directory slug cache,
// and tombstoned deleted task refs for one Store instance.
type fsState struct {
	slugMu       sync.RWMutex
	slugByTaskID map[string]string
	deletedTasks map[string]bool

	pathLocksMu sync.Mutex
	pathLocks   map[string]*sync.Mutex
}

func newFSState() *fsState {
	return &fsState{
		slugByTaskID: make(map[string]string),
		deletedTasks: make(map[string]bool),
		pathLocks:    make(map[string]*sync.Mutex),
	}
}

// ValidateEvidenceID strictly validates an evidence identifier so it can never
// traverse directories or inject Zip-Slip entries in evidence/<id>.json.
func ValidateEvidenceID(id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("evidence id is required")
	}
	if !isSafePathSegment(id) || !safeEngagementSlugRE.MatchString(id) || strings.Contains(id, "..") {
		return fmt.Errorf("invalid evidence id %q: must match [A-Za-z0-9][A-Za-z0-9_.-]{0,95}", id)
	}
	return nil
}

func (s *Store) ensureFSState() *fsState {
	s.fsInitOnce.Do(func() {
		if s.fs == nil {
			s.fs = newFSState()
		}
	})
	return s.fs
}

func (s *Store) lockForPath(path string) *sync.Mutex {
	st := s.ensureFSState()
	clean := filepath.Clean(path)
	st.pathLocksMu.Lock()
	mu, ok := st.pathLocks[clean]
	if !ok {
		mu = &sync.Mutex{}
		st.pathLocks[clean] = mu
	}
	st.pathLocksMu.Unlock()
	return mu
}

// WorkspaceRoot returns the private directory containing platform.db.
func (s *Store) WorkspaceRoot() string {
	if s == nil || strings.TrimSpace(s.path) == "" {
		return ""
	}
	return filepath.Dir(s.path)
}

// EngagementsRoot returns <workspaceRoot>/engagements.
func (s *Store) EngagementsRoot() string {
	root := s.WorkspaceRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "engagements")
}

// WorkspaceConfigDir returns <workspaceRoot>/config.
func (s *Store) WorkspaceConfigDir() string {
	root := s.WorkspaceRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "config")
}

// WorkspaceLogsDir returns <workspaceRoot>/logs.
func (s *Store) WorkspaceLogsDir() string {
	root := s.WorkspaceRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "logs")
}

// GlobalRunsDir returns <workspaceRoot>/runs (for unbound runs with empty task_id).
func (s *Store) GlobalRunsDir() string {
	root := s.WorkspaceRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "runs")
}

// GlobalSessionsDir returns <workspaceRoot>/sessions (for unbound sessions with empty task_id).
func (s *Store) GlobalSessionsDir() string {
	root := s.WorkspaceRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "sessions")
}

func sanitizeEngagementSlug(issueKey, taskID string) (string, error) {
	for _, cand := range []string{strings.TrimSpace(issueKey), strings.TrimSpace(taskID)} {
		if cand != "" && safeEngagementSlugRE.MatchString(cand) && !strings.Contains(cand, "..") {
			return cand, nil
		}
	}
	if raw := strings.TrimSpace(taskID); raw != "" {
		if norm, err := sanitizeStorageID(raw); err == nil && safeEngagementSlugRE.MatchString(norm) && !strings.Contains(norm, "..") {
			return norm, nil
		}
	}
	return "", fmt.Errorf("cannot derive safe engagement directory slug from issueKey=%q taskID=%q", issueKey, taskID)
}

func (s *Store) cacheEngagementSlug(taskID, issueKey string) (string, error) {
	taskID = strings.TrimSpace(taskID)
	slug, err := sanitizeEngagementSlug(issueKey, taskID)
	if err != nil {
		return "", err
	}
	if taskID != "" {
		st := s.ensureFSState()
		st.slugMu.Lock()
		delete(st.deletedTasks, taskID)
		if k := strings.ToUpper(strings.TrimSpace(issueKey)); k != "" {
			delete(st.deletedTasks, k)
		}
		st.slugByTaskID[taskID] = slug
		st.slugMu.Unlock()
	}
	return slug, nil
}

func (s *Store) isTaskTombstoned(ref string) bool {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return false
	}
	st := s.ensureFSState()
	st.slugMu.RLock()
	deleted := st.deletedTasks[ref] || st.deletedTasks[strings.ToUpper(ref)]
	st.slugMu.RUnlock()
	return deleted
}

// EngagementSlug resolves the canonical directory name (preferring IssueKey
// such as "PWN-1", falling back to taskID) for taskID.
func (s *Store) EngagementSlug(ctx context.Context, taskID string) (string, error) {
	ref := strings.TrimSpace(taskID)
	if ref == "" {
		return "", fmt.Errorf("task_id is required for engagement directory")
	}
	st := s.ensureFSState()
	st.slugMu.RLock()
	cached, ok := st.slugByTaskID[ref]
	st.slugMu.RUnlock()
	if ok && cached != "" {
		return cached, nil
	}

	if ctx == nil {
		ctx = context.Background()
	}
	qdb := s.ReadDB()
	if qdb != nil {
		var id, issueKey string
		err := qdb.QueryRowContext(ctx, `SELECT id, issue_key FROM tasks WHERE id = ? OR UPPER(issue_key) = UPPER(?) LIMIT 1`, ref, ref).
			Scan(&id, &issueKey)
		if err == nil {
			return s.cacheEngagementSlug(id, issueKey)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
	}
	// If task row was not found (e.g. unit test seeding records with a synthetic task_id,
	// or read-only List* checking a deleted task's non-existent folder), fall back safely
	// to the validated ref itself without caching permanently.
	return sanitizeEngagementSlug("", ref)
}

// EngagementDir returns the absolute path <workspaceRoot>/engagements/<slug>
// without creating directories on disk.
func (s *Store) EngagementDir(ctx context.Context, taskID string) (string, error) {
	root := s.EngagementsRoot()
	if root == "" {
		return "", fmt.Errorf("store workspace root is unavailable")
	}
	slug, err := s.EngagementSlug(ctx, taskID)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(root, slug)
	// Defense-in-depth containment check against EngagementsRoot.
	rel, rerr := filepath.Rel(root, dir)
	if rerr != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("engagement directory %q escapes engagements root", dir)
	}
	return dir, nil
}

// EnsureEngagementDir creates <workspaceRoot>/engagements/<slug> (mode 0700)
// and any requested subpaths (e.g. "sessions", "evidence", "reports").
// Refuses with ErrNotFound if taskID was deleted so late in-flight goroutines
// never resurrect zombie engagement directories.
func (s *Store) EnsureEngagementDir(ctx context.Context, taskID string, subdirs ...string) (string, error) {
	dir, err := s.EngagementDir(ctx, taskID)
	if err != nil {
		return "", err
	}
	if s.isTaskTombstoned(taskID) {
		return "", ErrNotFound
	}
	if err := ensurePrivateDir(dir); err != nil {
		return "", err
	}
	for _, sub := range subdirs {
		sub = strings.TrimSpace(sub)
		if sub == "" {
			continue
		}
		if err := ensurePrivateDir(filepath.Join(dir, sub)); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// RemoveEngagementDir removes the engagement folder for (taskID, issueKey) on
// DeleteTask and evicts the slug cache entry.
func (s *Store) RemoveEngagementDir(taskID, issueKey string) {
	if s == nil {
		return
	}
	root := s.EngagementsRoot()
	if root == "" {
		return
	}
	st := s.ensureFSState()
	st.slugMu.Lock()
	tid := strings.TrimSpace(taskID)
	if tid != "" {
		st.deletedTasks[tid] = true
	}
	if ik := strings.ToUpper(strings.TrimSpace(issueKey)); ik != "" {
		st.deletedTasks[ik] = true
	}
	cached := st.slugByTaskID[tid]
	delete(st.slugByTaskID, tid)
	st.slugMu.Unlock()

	candidates := []string{cached}
	if slug, err := sanitizeEngagementSlug(issueKey, taskID); err == nil {
		candidates = append(candidates, slug)
	}
	if slug, err := sanitizeEngagementSlug("", taskID); err == nil {
		candidates = append(candidates, slug)
	}
	seen := map[string]bool{}
	for _, slug := range candidates {
		if slug == "" || seen[slug] {
			continue
		}
		seen[slug] = true
		target := filepath.Join(root, slug)
		if rel, err := filepath.Rel(root, target); err == nil && rel != "." && !strings.HasPrefix(rel, "..") {
			_ = os.RemoveAll(target)
		}
	}
}

// ListEngagementDirs returns all existing engagement subdirectories sorted by
// directory name (used for cross-engagement fan-in queries when taskID == "").
func (s *Store) ListEngagementDirs() ([]string, error) {
	root := s.EngagementsRoot()
	if root == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if safeEngagementSlugRE.MatchString(name) {
			out = append(out, filepath.Join(root, name))
		}
	}
	return out, nil
}

// atomicAdoptFileUnlocked atomically copies globalPath to targetPath (0600) via
// a synced temp file + rename before unlinking globalPath so a mid-write crash
// or concurrent reader can never observe a truncated targetPath.
func atomicAdoptFileUnlocked(globalPath, targetPath string, ensureTrailingNewline bool) error {
	data, err := os.ReadFile(globalPath)
	if errors.Is(err, os.ErrNotExist) || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err != nil {
		return err
	}
	targetDir := filepath.Dir(targetPath)
	if err := ensurePrivateDir(targetDir); err != nil {
		return err
	}
	if ensureTrailingNewline && len(data) > 0 && data[len(data)-1] != '\n' {
		data = append(data, '\n')
	}
	tmp, err := os.CreateTemp(targetDir, ".tmp-adopt-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return err
	}
	cleanupTmp = false
	_ = os.Chmod(targetPath, 0o600)
	_ = os.Remove(globalPath)
	return nil
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)
	return nil
}

// writeAtomicJSON marshals v as indented JSON and atomically writes it to path
// with 0600 permissions under path-level locking.
func (s *Store) writeAtomicJSON(path string, v any) error {
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()
	return writeAtomicJSONUnlocked(path, v)
}

func writeAtomicJSONUnlocked(path string, v any) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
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
	if _, err := tmp.Write(data); err != nil {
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

// readJSONFile reads a JSON document from path under path-level locking.
// Returns (false, nil) if the file does not exist.
func (s *Store) readJSONFile(path string, dst any) (bool, error) {
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()
	return readJSONFileUnlocked(path, dst)
}

func readJSONFileUnlocked(path string, dst any) (bool, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return false, nil
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return false, err
	}
	return true, nil
}

// updateJSONFile performs an atomic read-modify-write on a JSON document under
// a single per-path mutex so concurrent writers never clobber updates.
func (s *Store) updateJSONFile(path string, loadDst any, mutate func(exists bool) (any, error)) error {
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()

	exists := false
	if loadDst != nil {
		ok, err := readJSONFileUnlocked(path, loadDst)
		if err != nil {
			return err
		}
		exists = ok
	}
	nextVal, err := mutate(exists)
	if err != nil {
		return err
	}
	return writeAtomicJSONUnlocked(path, nextVal)
}

// appendJSONLine marshals v as compact single-line NDJSON and appends it to
// path with 0600 permissions under path-level locking.
func (s *Store) appendJSONLine(path string, v any) error {
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()
	return appendJSONLineUnlocked(path, v)
}

func appendJSONLineUnlocked(path string, v any) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	line, err := json.Marshal(v)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	cerr := f.Close()
	_ = os.Chmod(path, 0o600)
	if werr != nil {
		return werr
	}
	return cerr
}

// appendRawBytes appends raw pre-formatted bytes (such as asciinema .cast lines)
// under path-level locking with 0600 permissions.
func (s *Store) appendRawBytes(path string, raw []byte) error {
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(raw)
	cerr := f.Close()
	_ = os.Chmod(path, 0o600)
	if werr != nil {
		return werr
	}
	return cerr
}

// readJSONLines reads all valid NDJSON lines of type T from path under
// path-level locking. Missing files return (nil, nil). A truncated final line
// (e.g. from sudden power loss) without a trailing newline is skipped safely.
func readJSONLines[T any](s *Store, path string) ([]T, error) {
	if s != nil {
		mu := s.lockForPath(path)
		mu.Lock()
		defer mu.Unlock()
	}
	return readJSONLinesUnlocked[T](path)
}

func readJSONLinesUnlocked[T any](path string) ([]T, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, nil
	}
	endsWithNewline := len(data) > 0 && data[len(data)-1] == '\n'
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), maxJSONLineScannerBytes)

	var rawLines [][]byte
	for scanner.Scan() {
		b := bytes.TrimSpace(scanner.Bytes())
		if len(b) == 0 {
			continue
		}
		copied := make([]byte, len(b))
		copy(copied, b)
		rawLines = append(rawLines, copied)
	}
	if serr := scanner.Err(); serr != nil {
		return nil, serr
	}

	out := make([]T, 0, len(rawLines))
	for i, line := range rawLines {
		var item T
		if uerr := json.Unmarshal(line, &item); uerr != nil {
			// Tolerate an incomplete final line only if the file did not end cleanly with '\n'.
			if i == len(rawLines)-1 && !endsWithNewline {
				continue
			}
			return nil, fmt.Errorf("decode %s line %d: %w", filepath.Base(path), i+1, uerr)
		}
		out = append(out, item)
	}
	return out, nil
}

// appendAndBoundJSONLine appends item to path and, when the line count exceeds
// maxKeep + slack, atomically compacts the file down to the newest maxKeep lines.
func appendAndBoundJSONLine[T any](s *Store, path string, item T, maxKeep int) error {
	mu := s.lockForPath(path)
	mu.Lock()
	defer mu.Unlock()

	if err := appendJSONLineUnlocked(path, item); err != nil {
		return err
	}
	if maxKeep <= 0 {
		return nil
	}
	items, err := readJSONLinesUnlocked[T](path)
	if err != nil || len(items) <= maxKeep+64 {
		return err
	}
	kept := items[len(items)-maxKeep:]
	return rewriteJSONLinesUnlocked(path, kept)
}

func rewriteJSONLinesUnlocked[T any](path string, items []T) error {
	if err := ensurePrivateDir(filepath.Dir(path)); err != nil {
		return err
	}
	var buf bytes.Buffer
	for _, it := range items {
		line, err := json.Marshal(it)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-jsonl-*")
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
	if _, err := tmp.Write(buf.Bytes()); err != nil {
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
