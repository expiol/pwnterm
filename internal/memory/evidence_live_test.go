package memory

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestRecordToolEvidenceIsAtomicIdempotentAndNotifies(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID

	var mu sync.Mutex
	var observed []EvidenceEntry
	service.SetEvidenceObserver(func(entry EvidenceEntry) {
		mu.Lock()
		observed = append(observed, entry)
		mu.Unlock()
	})

	toolInput := "nuclei -u https://demo.internal"
	content := "[CVE-2021-1234] [critical] matched at https://demo.internal/admin"

	entry, ok, err := service.RecordToolEvidence(sessionID, "turn-1", "nuclei", toolInput, content, false)
	if err != nil {
		t.Fatalf("RecordToolEvidence() error = %v", err)
	}
	if !ok || entry.ID == "" {
		t.Fatalf("first record should be saved, got ok=%v entry=%#v", ok, entry)
	}

	// Same finding again: must be an idempotent no-op (no second row, no event).
	_, ok, err = service.RecordToolEvidence(sessionID, "turn-1", "nuclei", toolInput, content, false)
	if err != nil {
		t.Fatalf("RecordToolEvidence(repeat) error = %v", err)
	}
	if ok {
		t.Fatal("duplicate finding should not be saved a second time")
	}

	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("evidence rows = %d, want 1 (atomic dedup)", len(items))
	}

	mu.Lock()
	count := len(observed)
	mu.Unlock()
	if count != 1 {
		t.Fatalf("observer notified %d times, want exactly 1", count)
	}
}

func TestLiveEvidenceDeduplicatesAgainstBatchExtraction(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID

	// Persist one identical entry twice via the store: the second is ignored.
	entry := EvidenceEntry{
		ID:        "id-1",
		SessionID: sessionID,
		Title:     "httpx HTTP 200",
		Evidence:  "https://demo.internal/admin returned 200 with directory listing",
		Severity:  "medium",
		Target:    "https://demo.internal",
		Path:      "/admin",
		Timestamp: 1,
	}
	inserted, err := service.insertEvidenceEntry(context.Background(), entry)
	if err != nil || !inserted {
		t.Fatalf("first insert = (%v, %v), want (true, nil)", inserted, err)
	}
	duplicate := entry
	duplicate.ID = "id-2" // different id, same identity (target/path/evidence)
	inserted, err = service.insertEvidenceEntry(context.Background(), duplicate)
	if err != nil {
		t.Fatalf("second insert error = %v", err)
	}
	if inserted {
		t.Fatal("identical-identity entry should be ignored by the unique index")
	}

	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 1 {
		t.Fatalf("evidence rows = %d, want 1", len(items))
	}
}

func TestDeleteSessionPurgesPersistedRunState(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "memory.db")

	first, err := NewService(ServiceConfig{Path: path, Settings: DefaultSettings()})
	if err != nil {
		t.Fatalf("NewService(first) error = %v", err)
	}
	sessionID := first.StartSession().ID
	run, err := first.StartTaskRun(ctx, StartRunRequest{SessionID: sessionID, TurnID: "turn-1", Goal: "scope"})
	if err != nil {
		t.Fatalf("StartTaskRun() error = %v", err)
	}
	if err := first.AddRunObservation(ctx, run.ID, RunObservation{Type: ObservationToolResult, ToolName: "nuclei", Text: "[critical] matched"}); err != nil {
		t.Fatalf("AddRunObservation() error = %v", err)
	}
	if err := first.DeleteSession(sessionID); err != nil {
		t.Fatalf("DeleteSession() error = %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	// A fresh service (empty cache) must not be able to rebuild the run: its
	// persisted rows should have been purged with the session.
	second, err := NewService(ServiceConfig{Path: path, Settings: DefaultSettings()})
	if err != nil {
		t.Fatalf("NewService(second) error = %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })
	if _, err := second.BuildRunDigest(ctx, run.ID); err == nil {
		t.Fatal("BuildRunDigest() succeeded after session deletion; run state was not purged")
	}
}

func TestRunObservationsSurviveServiceRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "memory.db")

	first, err := NewService(ServiceConfig{Path: path, Settings: DefaultSettings()})
	if err != nil {
		t.Fatalf("NewService(first) error = %v", err)
	}
	sessionID := first.StartSession().ID
	run, err := first.StartTaskRun(ctx, StartRunRequest{SessionID: sessionID, TurnID: "turn-1", Goal: "verify exposure"})
	if err != nil {
		t.Fatalf("StartTaskRun() error = %v", err)
	}
	if err := first.AddRunObservation(ctx, run.ID, RunObservation{
		Type:     ObservationToolResult,
		Role:     "tool",
		ToolName: "nuclei",
		Text:     "[CVE-2021-1234] [critical] matched at https://demo.internal/admin",
	}); err != nil {
		t.Fatalf("AddRunObservation() error = %v", err)
	}
	// Simulate a crash/restart before the end-of-run digest is built.
	if err := first.Close(); err != nil {
		t.Fatalf("Close(first) error = %v", err)
	}

	second, err := NewService(ServiceConfig{Path: path, Settings: DefaultSettings()})
	if err != nil {
		t.Fatalf("NewService(second) error = %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })

	digest, err := second.BuildRunDigest(ctx, run.ID)
	if err != nil {
		t.Fatalf("BuildRunDigest() after restart error = %v", err)
	}
	if len(digest.Findings) == 0 {
		t.Fatalf("digest.Findings empty after restart; observations were not persisted: %#v", digest)
	}
	joined := strings.ToLower(strings.Join(digest.Findings, " "))
	if !strings.Contains(joined, "cve-2021-1234") {
		t.Fatalf("recovered findings missing the CVE: %#v", digest.Findings)
	}
	if digest.Goal != "verify exposure" {
		t.Fatalf("recovered goal = %q, want the persisted goal", digest.Goal)
	}
}
