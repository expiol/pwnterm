package memory

import (
	"context"
	"testing"
)

// TestPruneRetentionCapsAppendOnlyTables verifies that the append-only
// telemetry/audit tables are trimmed to their most recent rows, bounding
// otherwise-unbounded growth while keeping the newest history.
func TestPruneRetentionCapsAppendOnlyTables(t *testing.T) {
	svc, err := NewService(ServiceConfig{Path: ":memory:"})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	defer svc.Close()

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := svc.db.ExecContext(ctx, `INSERT INTO usage_events(session_id, timestamp) VALUES(?, ?)`, "s", int64(i)); err != nil {
			t.Fatalf("insert usage_events: %v", err)
		}
		if _, err := svc.db.ExecContext(ctx, `INSERT INTO memory_audit(action, created_at) VALUES(?, ?)`, "add", int64(i)); err != nil {
			t.Fatalf("insert memory_audit: %v", err)
		}
	}

	if err := pruneRetentionWithCaps(ctx, svc.db, 2, 3); err != nil {
		t.Fatalf("pruneRetentionWithCaps: %v", err)
	}

	var usageCount, auditCount int
	if err := svc.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_events`).Scan(&usageCount); err != nil {
		t.Fatalf("count usage_events: %v", err)
	}
	if err := svc.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM memory_audit`).Scan(&auditCount); err != nil {
		t.Fatalf("count memory_audit: %v", err)
	}
	if usageCount != 2 {
		t.Errorf("usage_events count = %d, want 2", usageCount)
	}
	if auditCount != 3 {
		t.Errorf("memory_audit count = %d, want 3", auditCount)
	}

	// The most recent rows (largest timestamp) must be the ones retained.
	var maxTs int64
	if err := svc.db.QueryRowContext(ctx, `SELECT MAX(timestamp) FROM usage_events`).Scan(&maxTs); err != nil {
		t.Fatalf("max timestamp: %v", err)
	}
	if maxTs != 4 {
		t.Errorf("kept newest usage timestamp = %d, want 4", maxTs)
	}

	// A cap larger than the row count is a no-op.
	if err := pruneRetentionWithCaps(ctx, svc.db, 1000, 1000); err != nil {
		t.Fatalf("pruneRetentionWithCaps (large cap): %v", err)
	}
	if err := svc.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM usage_events`).Scan(&usageCount); err != nil {
		t.Fatalf("recount usage_events: %v", err)
	}
	if usageCount != 2 {
		t.Errorf("usage_events count after no-op prune = %d, want 2", usageCount)
	}
}
