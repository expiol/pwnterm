package platform

import (
	"context"
	"path/filepath"
	"testing"
)

// TestProxyProfileMigrationAddsColumnsAndKeepsLegacyRows verifies migration v14
// is additive: a pre-v3.2 database (simulated by dropping the new columns and
// the v14 migration row) re-opens cleanly, old task/traffic rows read back with
// empty proxy bindings, and the new columns are writable afterwards.
func TestProxyProfileMigrationAddsColumnsAndKeepsLegacyRows(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "legacy proxy task", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if _, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1/", Host: "127.0.0.1", StatusCode: 200, Source: "tool"}); err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}
	for _, stmt := range []string{
		`ALTER TABLE tasks DROP COLUMN default_proxy_profile`,
		`ALTER TABLE tasks DROP COLUMN allowed_proxy_profiles_json`,
		`ALTER TABLE traffic DROP COLUMN proxy_profile`,
		`DELETE FROM platform_migrations WHERE version = 14`,
	} {
		if _, err := store.DB().ExecContext(ctx, stmt); err != nil {
			_ = store.Close()
			t.Fatalf("simulate legacy schema (%s): %v", stmt, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close legacy store: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen legacy DB (migration 14): %v", err)
	}
	defer reopened.Close()

	legacyTask, err := reopened.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("GetTask after migration: %v", err)
	}
	if legacyTask.DefaultProxyProfile != "" || len(legacyTask.AllowedProxyProfiles) != 0 {
		t.Fatalf("legacy task proxy binding not empty: %+v", legacyTask)
	}
	// Defaults must not override the global /proxy route for old rows.
	rows, err := reopened.ListTraffic(ctx, TrafficFilter{TaskID: task.ID})
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListTraffic after migration: rows=%d err=%v", len(rows), err)
	}
	if rows[0].ProxyProfile != "" {
		t.Fatalf("legacy traffic proxyProfile = %q, want empty", rows[0].ProxyProfile)
	}

	// The migrated columns are writable through the normal APIs.
	def := "burp"
	allowed := []string{"burp", "us-exit"}
	updated, err := reopened.UpdateTask(ctx, task.ID, UpdateTaskInput{DefaultProxyProfile: &def, AllowedProxyProfiles: &allowed})
	if err != nil {
		t.Fatalf("UpdateTask proxy binding after migration: %v", err)
	}
	if updated.DefaultProxyProfile != "burp" || len(updated.AllowedProxyProfiles) != 2 {
		t.Fatalf("updated proxy binding = %+v", updated)
	}
	tr, err := reopened.AddTraffic(ctx, Traffic{TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1/", Host: "127.0.0.1", StatusCode: 200, Source: "tool", ProxyProfile: "burp"})
	if err != nil {
		t.Fatalf("AddTraffic with proxy profile: %v", err)
	}
	got, err := reopened.GetTraffic(ctx, tr.ID)
	if err != nil || got.ProxyProfile != "burp" {
		t.Fatalf("GetTraffic proxyProfile = %q err=%v, want burp", got.ProxyProfile, err)
	}
}
