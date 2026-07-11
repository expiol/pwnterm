package memory

import (
	"context"
	"slices"
	"testing"
)

type recordingVectorStore struct {
	deletedMemories  []string
	deletedSummaries []string
	deleteErr        error
}

func (s *recordingVectorStore) UpsertMemory(context.Context, string, []float32) error  { return nil }
func (s *recordingVectorStore) UpsertSummary(context.Context, string, []float32) error { return nil }
func (s *recordingVectorStore) SearchMemories(context.Context, []float32, int) ([]VectorHit, error) {
	return nil, nil
}
func (s *recordingVectorStore) DeleteMemory(_ context.Context, id string) error {
	s.deletedMemories = append(s.deletedMemories, id)
	return s.deleteErr
}
func (s *recordingVectorStore) DeleteSummary(_ context.Context, id string) error {
	s.deletedSummaries = append(s.deletedSummaries, id)
	return s.deleteErr
}
func (s *recordingVectorStore) Available() bool { return true }

func ftsRowCount(t *testing.T, s *Service, memoryID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM memory_fts WHERE memory_id = ?`, memoryID).Scan(&n); err != nil {
		t.Fatalf("count memory_fts: %v", err)
	}
	return n
}

func vecRowCount(t *testing.T, s *Service, memoryID string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM memory_vec WHERE memory_id = ?`, memoryID).Scan(&n); err != nil {
		t.Fatalf("count memory_vec: %v", err)
	}
	return n
}

func TestDeleteMemoryPurgesSearchIndex(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	session := service.StartSession().ID

	stored, err := service.UpsertMemory(ctx, Entry{
		Category:        "tooling",
		Text:            "Use nuclei templates for authorized web checks in this session",
		Confidence:      0.8,
		SourceSessionID: session,
	}, "batch-del")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	if ftsRowCount(t, service, stored.ID) == 0 {
		t.Fatal("expected an FTS index row after upsert")
	}
	if vecRowCount(t, service, stored.ID) == 0 {
		t.Fatal("expected a vector index row after upsert")
	}

	if err := service.DeleteMemory(stored.ID); err != nil {
		t.Fatalf("DeleteMemory() error = %v", err)
	}
	if got := ftsRowCount(t, service, stored.ID); got != 0 {
		t.Fatalf("FTS rows after delete = %d, want 0", got)
	}
	if got := vecRowCount(t, service, stored.ID); got != 0 {
		t.Fatalf("vector rows after delete = %d, want 0", got)
	}
}

func TestClearProjectMemoriesPurgesSearchIndex(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	session := service.StartSession().ID
	projectRoot := t.TempDir()

	stored, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeProject,
		Category:        MemoryEnvironmentFact,
		Text:            "Project pins nuclei templates to a vetted revision",
		Confidence:      0.85,
		SourceSessionID: session,
		Cwd:             projectRoot,
	}, "batch-project")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	if ftsRowCount(t, service, stored.ID) == 0 || vecRowCount(t, service, stored.ID) == 0 {
		t.Fatal("expected FTS and vector index rows after upsert")
	}

	if err := service.ClearProjectMemories("", projectRoot); err != nil {
		t.Fatalf("ClearProjectMemories() error = %v", err)
	}
	if got := ftsRowCount(t, service, stored.ID); got != 0 {
		t.Fatalf("FTS rows after clear = %d, want 0", got)
	}
	if got := vecRowCount(t, service, stored.ID); got != 0 {
		t.Fatalf("vector rows after clear = %d, want 0", got)
	}
}

func TestClearHistoryPurgesExternalMemoryAndSummaryVectors(t *testing.T) {
	service := newServiceForTest(t)
	store := &recordingVectorStore{}
	service.vectorStore = store
	ctx := context.Background()
	session := service.StartSession().ID

	stored, err := service.UpsertMemory(ctx, Entry{
		Category:        "tooling",
		Text:            "sensitive durable memory",
		Confidence:      0.8,
		SourceSessionID: session,
	}, "batch-clear")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}
	if err := service.SaveCompactSummary(ctx, session, "sensitive compact summary", 100, 20); err != nil {
		t.Fatalf("SaveCompactSummary() error = %v", err)
	}
	var summaryID string
	if err := service.db.QueryRow(`SELECT id FROM session_summaries WHERE session_id = ?`, session).Scan(&summaryID); err != nil {
		t.Fatalf("query summary id: %v", err)
	}

	if err := service.ClearHistory(); err != nil {
		t.Fatalf("ClearHistory() error = %v", err)
	}
	if !slices.Contains(store.deletedMemories, stored.ID) {
		t.Fatalf("deleted memories = %v, want %s", store.deletedMemories, stored.ID)
	}
	if !slices.Contains(store.deletedSummaries, summaryID) {
		t.Fatalf("deleted summaries = %v, want %s", store.deletedSummaries, summaryID)
	}
}

func TestClearHistoryKeepsSourceIDsWhenExternalVectorDeleteFails(t *testing.T) {
	service := newServiceForTest(t)
	store := &recordingVectorStore{deleteErr: context.DeadlineExceeded}
	service.vectorStore = store
	ctx := context.Background()
	session := service.StartSession().ID
	stored, err := service.UpsertMemory(ctx, Entry{
		Category:        "tooling",
		Text:            "retryable sensitive memory",
		Confidence:      0.8,
		SourceSessionID: session,
	}, "batch-retry")
	if err != nil {
		t.Fatalf("UpsertMemory() error = %v", err)
	}

	if err := service.ClearHistory(); err == nil {
		t.Fatal("ClearHistory() should report external vector deletion failure")
	}
	var count int
	if err := service.db.QueryRow(`SELECT COUNT(*) FROM memories WHERE id = ?`, stored.ID).Scan(&count); err != nil {
		t.Fatalf("count retained memory: %v", err)
	}
	if count != 1 {
		t.Fatalf("retained memory rows = %d, want 1 for retry", count)
	}

	store.deleteErr = nil
	if err := service.ClearHistory(); err != nil {
		t.Fatalf("ClearHistory() retry error = %v", err)
	}
}

func TestSupersedeRetiresOldMemory(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	session := service.StartSession().ID

	old, err := service.UpsertMemory(ctx, Entry{
		Category:        "tooling",
		Text:            "Target admin panel is at /old-admin",
		Confidence:      0.8,
		SourceSessionID: session,
	}, "batch-old")
	if err != nil {
		t.Fatalf("UpsertMemory(old) error = %v", err)
	}

	// A supersede action must retire the old memory (soft-delete + deindex).
	result := service.applyMemoryWriteActions(ctx, MemoryExtractionRequest{SessionID: session, MaxActions: 4}, MemoryExtractionResult{
		Actions: []MemoryWriteAction{{
			Action:       "supersede",
			Category:     MemoryTaskDecision,
			Text:         "Target admin panel actually lives at /new-admin after the migration",
			Confidence:   0.82,
			SupersedesID: old.ID,
		}},
	})
	if len(result.Accepted) != 1 {
		t.Fatalf("accepted = %d, want 1 (rejected: %+v)", len(result.Accepted), result.Rejected)
	}

	if got := ftsRowCount(t, service, old.ID); got != 0 {
		t.Fatalf("superseded FTS rows = %d, want 0", got)
	}
	if got := vecRowCount(t, service, old.ID); got != 0 {
		t.Fatalf("superseded vector rows = %d, want 0", got)
	}
	memories, err := service.ListMemories()
	if err != nil {
		t.Fatalf("ListMemories() error = %v", err)
	}
	for _, m := range memories {
		if m.ID == old.ID {
			t.Fatal("superseded memory is still listed")
		}
	}
}
