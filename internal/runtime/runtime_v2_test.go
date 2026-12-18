package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/sanitize"
)

type fakePersistence struct {
	mu        sync.Mutex
	events    []string
	blobs     map[string][]byte
	blobSHA   map[string]string
	sessions  map[string]SessionRecord
	chunks    map[string][]ChunkRecord
	listeners map[string]ListenerRecord
	failBlob  error
}

func newFakePersistence() *fakePersistence {
	return &fakePersistence{
		blobs:     make(map[string][]byte),
		blobSHA:   make(map[string]string),
		sessions:  make(map[string]SessionRecord),
		chunks:    make(map[string][]ChunkRecord),
		listeners: make(map[string]ListenerRecord),
	}
}

func (f *fakePersistence) PutBlob(_ context.Context, raw []byte) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failBlob != nil {
		return "", "", f.failBlob
	}
	sum := sha256.Sum256(raw)
	sha := hex.EncodeToString(sum[:])
	ref := "blob_" + sha[:16]
	cp := append([]byte(nil), raw...)
	f.blobs[ref] = cp
	f.blobSHA[ref] = sha
	f.events = append(f.events, "PutBlob:"+ref)
	return ref, sha, nil
}

func (f *fakePersistence) UpsertSessionRecord(_ context.Context, rec SessionRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[rec.ID] = rec
	f.events = append(f.events, "UpsertSession:"+rec.ID+":"+rec.Status)
	return nil
}

func (f *fakePersistence) ListSessionRecords(_ context.Context, taskID string) ([]SessionRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]SessionRecord, 0, len(f.sessions))
	for _, rec := range f.sessions {
		if taskID != "" && rec.TaskID != taskID {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (f *fakePersistence) AppendSessionChunkRecord(_ context.Context, ch ChunkRecord) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, fmt.Sprintf("AppendChunk:%s:%d", ch.SessionID, ch.Seq))
	for _, existing := range f.chunks[ch.SessionID] {
		if existing.Seq == ch.Seq {
			return 0, fmt.Errorf("duplicate seq %d", ch.Seq)
		}
	}
	f.chunks[ch.SessionID] = append(f.chunks[ch.SessionID], ch)
	return ch.Seq, nil
}

func (f *fakePersistence) ReadSessionChunkRecords(_ context.Context, sessionID string, afterSeq int64, limit int) ([]ChunkRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	all := append([]ChunkRecord(nil), f.chunks[sessionID]...)
	sort.Slice(all, func(i, j int) bool { return all[i].Seq < all[j].Seq })
	out := make([]ChunkRecord, 0)
	for _, ch := range all {
		if ch.Seq > afterSeq {
			out = append(out, ch)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (f *fakePersistence) UpsertListenerRecord(_ context.Context, rec ListenerRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listeners[rec.ID] = rec
	f.events = append(f.events, "UpsertListener:"+rec.ID+":"+rec.Status)
	return nil
}

func (f *fakePersistence) ListListenerRecords(_ context.Context, taskID string) ([]ListenerRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ListenerRecord, 0, len(f.listeners))
	for _, rec := range f.listeners {
		if taskID != "" && rec.TaskID != taskID {
			continue
		}
		out = append(out, rec)
	}
	return out, nil
}

func (f *fakePersistence) chunksFor(sessionID string) []ChunkRecord {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := append([]ChunkRecord(nil), f.chunks[sessionID]...)
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

func (f *fakePersistence) eventsSnapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func TestPersistenceChunkingCursorAndBatching(t *testing.T) {
	fp := newFakePersistence()
	m := NewSessionManager(nil)
	m.SetPersistence(fp)
	defer m.CloseAll()
	ctx := context.Background()

	info, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-chunk",
		Name:    "cat",
		Command: "cat",
		Backend: BackendPipe,
	})
	if err != nil {
		t.Fatalf("open session: %v", err)
	}

	// OSC 52 split across two Send/chunk boundaries must still be stripped by
	// the stateful sanitizer shared by the chunker.
	send1, err := m.Send(ctx, "task-chunk", info.ID, "\x1b]52;c;", false, 80*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send osc prefix: %v", err)
	}
	if strings.Contains(send1.Text, "52;c") {
		t.Fatalf("osc prefix leaked: %q", send1.Text)
	}
	send2, err := m.Send(ctx, "task-chunk", info.ID, "TOPSECRET\x07VISIBLE\n", false, 250*time.Millisecond, 16)
	if err != nil {
		t.Fatalf("send osc rest: %v", err)
	}
	if !strings.Contains(send2.Text, "VISIBLE") {
		t.Fatalf("second send text = %q, want VISIBLE", send2.Text)
	}
	if strings.Contains(send2.Text, "TOPSECRET") {
		t.Fatalf("OSC 52 payload leaked across chunk boundary: %q", send2.Text)
	}

	// Verify persistence ordering: PutBlob before AppendChunk, monotonic seq,
	// contiguous raw byte offsets, and CAS SHA integrity.
	chunks := fp.chunksFor(info.ID)
	if len(chunks) == 0 {
		t.Fatal("no chunks persisted")
	}
	events := fp.eventsSnapshot()
	firstPut, firstAppend := -1, -1
	for i, ev := range events {
		if strings.HasPrefix(ev, "PutBlob:") && firstPut < 0 {
			firstPut = i
		}
		if strings.HasPrefix(ev, "AppendChunk:"+info.ID+":") && firstAppend < 0 {
			firstAppend = i
		}
	}
	if firstPut < 0 || firstAppend < 0 || firstPut > firstAppend {
		t.Fatalf("expected PutBlob before AppendChunk, events=%v", events)
	}
	var prevSeq int64
	var prevEnd int64
	for _, ch := range chunks {
		if ch.Seq != prevSeq+1 {
			t.Fatalf("non-monotonic seq: got %d after %d", ch.Seq, prevSeq)
		}
		prevSeq = ch.Seq
		if ch.StartOffset != prevEnd {
			t.Fatalf("chunk %d start offset %d, want %d", ch.Seq, ch.StartOffset, prevEnd)
		}
		prevEnd = ch.EndOffset
		if ch.RawBlobRef == "" {
			t.Fatalf("chunk %d missing raw blob ref", ch.Seq)
		}
		fp.mu.Lock()
		blob := append([]byte(nil), fp.blobs[ch.RawBlobRef]...)
		fp.mu.Unlock()
		sum := sha256.Sum256(blob)
		if hex.EncodeToString(sum[:]) != ch.SHA256 {
			t.Fatalf("chunk %d sha mismatch", ch.Seq)
		}
		if int64(len(blob)) != ch.EndOffset-ch.StartOffset {
			t.Fatalf("chunk %d blob len %d != offset span %d", ch.Seq, len(blob), ch.EndOffset-ch.StartOffset)
		}
		if strings.Contains(ch.StrippedText, "TOPSECRET") {
			t.Fatalf("chunk %d stripped text leaked OSC payload: %q", ch.Seq, ch.StrippedText)
		}
	}

	// Read from cursor 0 replays all chunks exactly once; subsequent cursor
	// reads do not duplicate or skip records.
	all, err := m.Read(ctx, "task-chunk", info.ID, 0, 100, 0)
	if err != nil {
		t.Fatalf("read all: %v", err)
	}
	if !strings.Contains(all.Text, "VISIBLE") {
		t.Fatalf("replayed text = %q, want VISIBLE", all.Text)
	}
	if all.Cursor != prevSeq {
		t.Fatalf("read all cursor = %d, want %d", all.Cursor, prevSeq)
	}
	none, err := m.Read(ctx, "task-chunk", info.ID, all.Cursor, 100, 0)
	if err != nil {
		t.Fatalf("read after cursor: %v", err)
	}
	if none.Cursor != all.Cursor || none.Text != "" {
		t.Fatalf("re-read after cursor = %+v, want empty at cursor %d", none, all.Cursor)
	}

	// High-throughput output must be chopped into <=32KiB chunks.
	big, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-chunk",
		Name:    "big",
		Command: "yes ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 | head -c 70000",
		Backend: BackendPipe,
	})
	if err != nil {
		t.Fatalf("open big: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		snap := sessionByID(m.List("task-chunk"), big.ID)
		if snap != nil && !snap.Running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("big session did not exit: %+v", snap)
		}
		time.Sleep(25 * time.Millisecond)
	}
	bigChunks := fp.chunksFor(big.ID)
	if len(bigChunks) < 2 {
		t.Fatalf("expected multiple chunks for 70KB output, got %d", len(bigChunks))
	}
	for _, ch := range bigChunks {
		if int64(len(ch.StrippedText)) > SessionChunkMaxBytes {
			t.Fatalf("chunk %d stripped len %d exceeds %d", ch.Seq, len(ch.StrippedText), SessionChunkMaxBytes)
		}
		if ch.EndOffset-ch.StartOffset > SessionChunkMaxBytes {
			t.Fatalf("chunk %d raw span %d exceeds %d", ch.Seq, ch.EndOffset-ch.StartOffset, SessionChunkMaxBytes)
		}
	}
	var total int
	for _, ch := range bigChunks {
		total += len(ch.StrippedText)
	}
	if total != 70000 {
		t.Fatalf("concatenated big output = %d bytes, want 70000", total)
	}
}

func sessionByID(list []SessionInfo, id string) *SessionInfo {
	for i := range list {
		if list[i].ID == id {
			return &list[i]
		}
	}
	return nil
}

func TestReconcileMarksMissingSessionsDead(t *testing.T) {
	fp := newFakePersistence()
	ctx := context.Background()
	now := time.Now().Add(-time.Minute)
	_ = fp.UpsertSessionRecord(ctx, SessionRecord{ID: "ses_pipe_dead", TaskID: "t1", Backend: "pipe", Status: SessionStatusRunning, CreatedAt: now, LastSeen: now})
	_ = fp.UpsertSessionRecord(ctx, SessionRecord{ID: "ses_tmux_dead", TaskID: "t1", Backend: "tmux", TmuxSession: "pwnterm-ghost-ses_missing", Status: SessionStatusRunning, CreatedAt: now, LastSeen: now})
	_ = fp.UpsertSessionRecord(ctx, SessionRecord{ID: "ses_closed", TaskID: "t1", Backend: "pipe", Status: SessionStatusClosed, CreatedAt: now, LastSeen: now})
	_ = fp.UpsertListenerRecord(ctx, ListenerRecord{ID: "lst_old", TaskID: "t1", Protocol: "tcp", BindAddr: "127.0.0.1:1", Status: "open", CreatedAt: now})

	m := NewSessionManager(nil)
	m.SetPersistence(fp)
	defer m.CloseAll()
	if err := m.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	recs, _ := fp.ListSessionRecords(ctx, "t1")
	byID := map[string]SessionRecord{}
	for _, r := range recs {
		byID[r.ID] = r
	}
	if byID["ses_pipe_dead"].Status != SessionStatusDead {
		t.Fatalf("pipe record status = %q, want dead", byID["ses_pipe_dead"].Status)
	}
	if byID["ses_tmux_dead"].Status != SessionStatusDead {
		t.Fatalf("missing tmux record status = %q, want dead", byID["ses_tmux_dead"].Status)
	}
	if byID["ses_closed"].Status != SessionStatusClosed {
		t.Fatalf("closed record changed to %q", byID["ses_closed"].Status)
	}
	lrecs, _ := fp.ListListenerRecords(ctx, "t1")
	if len(lrecs) != 1 || lrecs[0].Status != "closed" {
		t.Fatalf("listener record not reconciled closed: %+v", lrecs)
	}
}

func TestQuotaAndOperatorTakeover(t *testing.T) {
	m := NewSessionManager(nil)
	defer m.CloseAll()
	m.SetLimits(SessionLimits{MaxSessionsPerTask: 1, MaxSessionsTotal: 2})
	ctx := context.Background()

	a, err := m.OpenSession(ctx, OpenOptions{TaskID: "task-q", Command: "cat", Backend: BackendPipe})
	if err != nil {
		t.Fatalf("open a: %v", err)
	}
	if _, err := m.OpenSession(ctx, OpenOptions{TaskID: "task-q", Command: "cat", Backend: BackendPipe}); err == nil {
		t.Fatal("per-task quota did not reject second session")
	}
	b, err := m.OpenSession(ctx, OpenOptions{TaskID: "task-other", Command: "cat", Backend: BackendPipe})
	if err != nil {
		t.Fatalf("open b other task: %v", err)
	}
	if _, err := m.OpenSession(ctx, OpenOptions{TaskID: "task-third", Command: "cat", Backend: BackendPipe}); err == nil {
		t.Fatal("global quota did not reject third session")
	}
	_ = b

	// Operator takeover blocks model sends, and hands control back cleanly.
	if err := m.SetOperatorTakeover("task-q", a.ID, true); err != nil {
		t.Fatalf("set takeover: %v", err)
	}
	if _, err := m.Send(ctx, "task-q", a.ID, "echo X", true, 50*time.Millisecond, 4); !errors.Is(err, ErrOperatorTakeover) {
		t.Fatalf("Send during takeover err = %v, want ErrOperatorTakeover", err)
	}
	snap := sessionByID(m.List("task-q"), a.ID)
	if snap == nil || snap.Status != SessionStatusTakeover || !snap.Takeover || !snap.Running {
		t.Fatalf("takeover snapshot = %+v", snap)
	}
	if err := m.SetOperatorTakeover("task-q", a.ID, false); err != nil {
		t.Fatalf("clear takeover: %v", err)
	}
	if _, err := m.Send(ctx, "task-q", a.ID, "echo AFTER_TAKEOVER", true, 150*time.Millisecond, 8); err != nil {
		t.Fatalf("Send after takeover: %v", err)
	}
}

func TestIdleTimeoutClosesSession(t *testing.T) {
	m := NewSessionManager(nil)
	m.SetLimits(SessionLimits{MaxSessionsPerTask: 8, MaxSessionsTotal: 8, IdleTimeout: 120 * time.Millisecond})
	defer m.CloseAll()
	ctx := context.Background()
	info, err := m.OpenSession(ctx, OpenOptions{TaskID: "task-idle", Command: "cat", Backend: BackendPipe})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if sessionByID(m.List("task-idle"), info.ID) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("idle session not cleaned up: %+v", m.List("task-idle"))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestPipeBackendProcessGroupCleanup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix process groups")
	}
	m := NewSessionManager(nil)
	defer m.CloseAll()
	ctx := context.Background()
	pidFile := t.TempDir() + "/pid"
	info, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-kill",
		Command: "echo $$ > " + pidFile + "; exec sleep 30",
		Backend: BackendPipe,
	})
	if err != nil {
		t.Fatalf("open pipe: %v", err)
	}
	pid := waitForPIDFile(t, pidFile)
	if !processAlive(pid) {
		t.Fatalf("child pid %d not alive", pid)
	}
	if err := m.Close("task-kill", info.ID); err != nil {
		t.Fatalf("close: %v", err)
	}
	waitForProcessDeath(t, pid, 2*time.Second)
}

func waitForPIDFile(t *testing.T, path string) int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if b, err := os.ReadFile(path); err == nil {
			if pid, err := parsePID(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				return pid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid file %s not written", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func parsePID(s string) (int, error) {
	var pid int
	_, err := fmt.Sscanf(s, "%d", &pid)
	return pid, err
}

func waitForProcessDeath(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("process %d still alive after %s", pid, timeout)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestSanitizePackageUsedInRuntime(t *testing.T) {
	// Smoke check that runtime sanitized output matches shared sanitizer.
	if got := sanitize.StripTerminalControls([]byte("\x1b]0;title\x07hello")); got != "hello" {
		t.Fatalf("sanitize = %q", got)
	}
}

func TestArchitectureOnlyRuntimeImportsCreackPTY(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, statErr := os.Stat(root + "/go.mod"); statErr == nil {
			break
		}
		parent := root[:strings.LastIndex(root, string(os.PathSeparator))]
		if parent == root || parent == "" {
			t.Fatal("go.mod not found")
		}
		root = parent
	}
	cmd := exec.Command("go", "list", "-f", `{{.ImportPath}}|{{join .Imports " "}}`, "./...")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list failed: %v\n%s", err, out)
	}
	module := "github.com/expiol/pwnterm"
	runtimePkg := module + "/internal/runtime"
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		pkg, imports := parts[0], parts[1]
		if pkg == runtimePkg {
			continue
		}
		for _, imp := range strings.Fields(imports) {
			if imp == "github.com/creack/pty" || strings.HasPrefix(imp, "github.com/creack/pty/") {
				t.Fatalf("package %s directly imports %s; creack/pty must remain isolated inside internal/runtime", pkg, imp)
			}
		}
	}
	// internal/sanitize must remain stdlib-only.
	cmd2 := exec.Command("go", "list", "-f", `{{join .Imports "\n"}}`, "./internal/sanitize")
	cmd2.Dir = root
	out2, err := cmd2.CombinedOutput()
	if err != nil {
		t.Fatalf("go list sanitize failed: %v\n%s", err, out2)
	}
	for _, imp := range strings.Fields(strings.TrimSpace(string(out2))) {
		if strings.Contains(imp, ".") {
			t.Fatalf("internal/sanitize has non-stdlib dependency %q", imp)
		}
	}
}
