package platform

import (
	"context"
	"testing"
)

// TestImportTaskSyncBundlePreservesTrafficAttribution guards the cross-board
// sync INSERT: a v15 traffic row must keep both its egress proxy profile
// attribution (v14) and its identity role attribution (v15). Dropping
// proxy_profile here silently lost egress attribution on the Hub board.
func TestImportTaskSyncBundlePreservesTrafficAttribution(t *testing.T) {
	ctx := context.Background()
	source := newTestStore(t)
	task, err := source.CreateTask(ctx, CreateTaskInput{Goal: "board sync attribution"})
	if err != nil {
		t.Fatal(err)
	}
	saved, err := source.AddTraffic(ctx, Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "http://127.0.0.1:8080/api/v1/invoices/1001",
		Host:         "127.0.0.1:8080",
		Path:         "/api/v1/invoices/1001",
		StatusCode:   200,
		Source:       "oracle:bola-diff",
		ProxyProfile: "burp-local",
		IdentityRole: "analyst",
	})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}
	bundle, err := source.ExportTaskSyncBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportTaskSyncBundle: %v", err)
	}
	if len(bundle.Traffic) != 1 {
		t.Fatalf("exported traffic = %d, want 1", len(bundle.Traffic))
	}
	if bundle.Traffic[0].ProxyProfile != "burp-local" || bundle.Traffic[0].IdentityRole != "analyst" {
		t.Fatalf("exported traffic lost attribution: %+v", bundle.Traffic[0])
	}

	hub := newTestStore(t)
	imported, err := hub.ImportTaskSyncBundle(ctx, bundle)
	if err != nil {
		t.Fatalf("ImportTaskSyncBundle: %v", err)
	}
	rows, err := hub.ListTraffic(ctx, TrafficFilter{TaskID: imported.ID, Limit: 10})
	if err != nil {
		t.Fatalf("ListTraffic on hub: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("imported traffic rows = %d, want 1", len(rows))
	}
	got := rows[0]
	if got.ID != saved.ID || got.ProxyProfile != "burp-local" || got.IdentityRole != "analyst" {
		t.Fatalf("imported traffic attribution wrong: %+v (want proxy_profile=burp-local identity_role=analyst)", got)
	}
	if got.Source != "oracle:bola-diff" || got.Path != "/api/v1/invoices/1001" || got.Method != "GET" {
		t.Fatalf("imported traffic fields wrong: %+v", got)
	}

	// A round-trip coverage computation on the Hub still sees the identity role
	// (and only the identity roles that were imported in the bundle).
	if _, err := hub.UpsertIdentity(ctx, Identity{TaskID: imported.ID, RoleName: "analyst", Kind: "bearer"}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	if _, err := hub.UpsertAsset(ctx, Asset{TaskID: imported.ID, Type: AssetEndpoint, Value: "GET /api/v1/invoices/{id}"}); err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	coverage, err := hub.EndpointRoleCoverage(ctx, imported.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Total != 2 || coverage.Tested != 1 {
		t.Fatalf("imported role attribution did not survive coverage: %+v", coverage)
	}
}
