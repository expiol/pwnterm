package memory

import (
	"context"
	"testing"
)

// TestSearchVectorExcludesOtherSessionScope proves scope filtering happens
// before the top-k cut: two sessions hold an identically-worded (thus
// identically-embedded) session-scoped memory, and a session-A search must
// surface only session A's memory, never session B's.
func TestSearchVectorExcludesOtherSessionScope(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	sessionA := service.StartSession().ID
	sessionB := service.StartSession().ID

	const text = "shared recon note: enumerate acme corp subdomains and open ports"
	mA, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeSession,
		Category:        "tooling",
		Text:            text,
		Confidence:      0.8,
		SourceSessionID: sessionA,
	}, "batch-a")
	if err != nil {
		t.Fatalf("UpsertMemory(A) error = %v", err)
	}
	mB, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeSession,
		Category:        "tooling",
		Text:            text,
		Confidence:      0.8,
		SourceSessionID: sessionB,
	}, "batch-b")
	if err != nil {
		t.Fatalf("UpsertMemory(B) error = %v", err)
	}

	hits, err := service.indexer.SearchVector(ctx, sessionA, text, 10, "")
	if err != nil {
		t.Fatalf("SearchVector error = %v", err)
	}

	var sawA, sawB bool
	for _, h := range hits {
		switch h.Entry.ID {
		case mA.ID:
			sawA = true
		case mB.ID:
			sawB = true
		}
	}
	if sawB {
		t.Fatalf("session A vector search leaked session B's scoped memory %s", mB.ID)
	}
	if !sawA {
		t.Fatalf("session A vector search missing its own memory %s (hits=%d)", mA.ID, len(hits))
	}
}

// TestSearchVectorExcludesOtherProjectCwd proves project-scoped memories from a
// different project cwd do not occupy top-k slots: two identically-worded
// project memories in different cwds, and a search scoped to one cwd must
// surface only that project's memory.
func TestSearchVectorExcludesOtherProjectCwd(t *testing.T) {
	service := newServiceForTest(t)
	ctx := context.Background()
	sessionID := service.StartSession().ID

	const text = "project note: acme staging uses nginx with default credentials"
	mA, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeProject,
		Category:        "tooling",
		Text:            text,
		Confidence:      0.8,
		SourceSessionID: sessionID,
		Cwd:             "/work/proj-a",
	}, "batch-a")
	if err != nil {
		t.Fatalf("UpsertMemory(A) error = %v", err)
	}
	mB, err := service.UpsertMemory(ctx, Entry{
		Scope:           MemoryScopeProject,
		Category:        "tooling",
		Text:            text,
		Confidence:      0.8,
		SourceSessionID: sessionID,
		Cwd:             "/work/proj-b",
	}, "batch-b")
	if err != nil {
		t.Fatalf("UpsertMemory(B) error = %v", err)
	}

	hits, err := service.indexer.SearchVector(ctx, sessionID, text, 10, "/work/proj-a")
	if err != nil {
		t.Fatalf("SearchVector error = %v", err)
	}
	var sawA, sawB bool
	for _, h := range hits {
		switch h.Entry.ID {
		case mA.ID:
			sawA = true
		case mB.ID:
			sawB = true
		}
	}
	if sawB {
		t.Fatalf("cwd /work/proj-a search leaked other-project memory %s", mB.ID)
	}
	if !sawA {
		t.Fatalf("cwd /work/proj-a search missing its own project memory %s (hits=%d)", mA.ID, len(hits))
	}
}
