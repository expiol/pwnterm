package platform

import (
	"context"
	"strings"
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

func TestImportTaskSyncBundleRedactsIndexesFTSAndExtractsResourceIDs(t *testing.T) {
	ctx := context.Background()
	hub := newTestStore(t)

	bundle := TaskSyncBundle{
		Task: Task{
			ID:    "tsk_sync_hardening_1",
			Name:  "Synced runtime engagement",
			Goal:  "Verify synced traffic redaction, FTS5 indexing, and ID extraction",
			Scope: []string{"127.0.0.1"},
		},
		Traffic: []Traffic{
			{
				ID:              "trf_sync_json_1",
				TaskID:          "tsk_sync_hardening_1",
				Method:          "GET",
				URL:             "http://127.0.0.1:8080/api/v1/projects?api_key=SYNC_URL_SECRET_111&page=1",
				Path:            "/api/v1/projects",
				StatusCode:      200,
				RequestHeaders:  "Host: 127.0.0.1:8080\nAuthorization: Bearer SYNC_HDR_BEARER_222\nCookie: sid=SYNC_COOKIE_333",
				ResponseHeaders: "Content-Type: application/json\nSet-Cookie: sid=SYNC_SETCOOKIE_444; HttpOnly",
				ResponseBody:    `{"marker":"SYNC_FTS_SEARCH_NEEDLE_9988","projects":[{"id":"proj_sync_701","owner_id":"usr_sync_42"}]}`,
				IdentityRole:    "alice",
			},
			{
				ID:              "trf_sync_bin_1",
				TaskID:          "tsk_sync_hardening_1",
				Method:          "GET",
				URL:             "http://127.0.0.1:8080/download/raw.bin",
				Path:            "/download/raw.bin",
				StatusCode:      200,
				ResponseHeaders: "Content-Type: application/octet-stream",
				ResponseBody:    "\x89PNG\x00\x00SYNC_BINARY_NO_FTS_555",
			},
		},
	}

	imported, err := hub.ImportTaskSyncBundle(ctx, bundle)
	if err != nil {
		t.Fatalf("ImportTaskSyncBundle 1: %v", err)
	}
	// Re-import the exact same bundle to verify FTS5 indexing is idempotent (no duplicate rows).
	if _, err := hub.ImportTaskSyncBundle(ctx, bundle); err != nil {
		t.Fatalf("ImportTaskSyncBundle 2: %v", err)
	}

	got, err := hub.GetTraffic(ctx, "trf_sync_json_1")
	if err != nil {
		t.Fatalf("GetTraffic synced row: %v", err)
	}
	for _, secret := range []string{"SYNC_URL_SECRET_111", "SYNC_HDR_BEARER_222", "SYNC_COOKIE_333", "SYNC_SETCOOKIE_444"} {
		if strings.Contains(got.URL, secret) || strings.Contains(got.RequestHeaders, secret) || strings.Contains(got.ResponseHeaders, secret) {
			t.Fatalf("synced traffic leaked secret %q: %+v", secret, got)
		}
	}
	if got.Host != "127.0.0.1:8080" {
		t.Fatalf("synced traffic Host = %q, want 127.0.0.1:8080", got.Host)
	}

	// FTS5 trigram search finds the synced non-binary JSON traffic without duplicate rows,
	// and never matches redacted secrets or binary bodies.
	hits, err := hub.ListTraffic(ctx, TrafficFilter{TaskID: imported.ID, Query: "SYNC_FTS_SEARCH_NEEDLE_9988"})
	if err != nil || len(hits) != 1 || hits[0].ID != "trf_sync_json_1" {
		t.Fatalf("FTS5 search on synced traffic = %+v (err=%v), want [trf_sync_json_1]", hits, err)
	}
	var ftsCount int
	if err := hub.ReadDB().QueryRowContext(ctx, `SELECT COUNT(*) FROM traffic_fts WHERE traffic_id = ?`, "trf_sync_json_1").Scan(&ftsCount); err != nil {
		t.Fatalf("count traffic_fts: %v", err)
	}
	if ftsCount != 1 {
		t.Fatalf("traffic_fts row count = %d, want 1", ftsCount)
	}
	secretHits, err := hub.ListTraffic(ctx, TrafficFilter{TaskID: imported.ID, Query: "SYNC_HDR_BEARER_222"})
	if err != nil || len(secretHits) != 0 {
		t.Fatalf("redacted bearer token must not match in FTS5: %+v (err=%v)", secretHits, err)
	}
	binHits, err := hub.ListTraffic(ctx, TrafficFilter{TaskID: imported.ID, Query: "SYNC_BINARY_NO_FTS_555"})
	if err != nil || len(binHits) != 0 {
		t.Fatalf("binary synced traffic must not be indexed in traffic_fts: %+v (err=%v)", binHits, err)
	}

	// Verify ExtractResourceIDsFromJSON ran on the newly inserted synced traffic row.
	objs, err := hub.ListResourceObjects(ctx, imported.ID, "alice", "", 20)
	if err != nil {
		t.Fatalf("ListResourceObjects: %v", err)
	}
	if len(objs) != 2 {
		t.Fatalf("extracted resource objects from synced traffic = %d (%+v), want 2", len(objs), objs)
	}
}
