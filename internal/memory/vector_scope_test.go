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

	hits, err := service.indexer.SearchVector(ctx, sessionA, text, 10)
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
