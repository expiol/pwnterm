package daemon

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/orchestrator"
	"github.com/expiol/pwnterm/internal/platform"
)

func TestDaemonTopologyEvidenceAndSessionCastEndpoints(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	tmp := t.TempDir()
	store, err := platform.Open(filepath.Join(tmp, "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	svc := platform.NewService(store)
	sched := orchestrator.New(orchestrator.Config{Cwd: tmp, Platform: svc})

	const token = "ap_topology_test_secret_token_123456"
	srv, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		AuthToken:  token,
		Platform:   svc,
		Scheduler:  sched,
	})
	if err != nil {
		t.Fatalf("new daemon server: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	defer func() { _ = srv.Shutdown(context.Background()) }()

	// Seed multi-zone task data (PWN-1).
	if _, err := store.UpsertRuntime(ctx, platform.RuntimeNode{
		ID:            "rt_relay_dmz",
		Name:          "dmz-jumpbox",
		Role:          "relay",
		Transport:     "ssh-stdio",
		Status:        "online",
		InternalCIDRs: []string{"10.24.0.0/24"},
	}); err != nil {
		t.Fatalf("UpsertRuntime: %v", err)
	}

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:                 "Daemon Topology API Test",
		Goal:                 "Test Web topology, evidence packet, and session cast endpoints",
		Scope:                []string{"portal.acme.com", "10.24.0.0/24"},
		BoardStatus:          platform.BoardInProgress,
		DefaultProxyProfile:  "mitm-corp",
		AllowedProxyProfiles: []string{"mitm-corp"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	portalAsset, err := store.UpsertAsset(ctx, platform.Asset{
		TaskID:     task.ID,
		Type:       platform.AssetDomain,
		Value:      "portal.acme.com",
		RootDomain: "acme.com",
		IP:         "203.0.113.42",
	})
	if err != nil {
		t.Fatalf("UpsertAsset external: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, platform.Asset{
		TaskID:       task.ID,
		Type:         platform.AssetService,
		Value:        "10.24.0.8:6379",
		IP:           "10.24.0.8",
		Port:         6379,
		Service:      "redis",
		ViaRuntimeID: "rt_relay_dmz",
	}); err != nil {
		t.Fatalf("UpsertAsset internal: %v", err)
	}

	tr, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID:          task.ID,
		Method:          "GET",
		URL:             "https://portal.acme.com/api/admin/config?api_key=RAW_QUERY_SECRET_777",
		Host:            "portal.acme.com",
		Path:            "/api/admin/config",
		StatusCode:      200,
		RequestHeaders:  "Authorization: Bearer RAW_AUTH_SECRET_888\nCookie: sid=RAW_COOKIE_SECRET_999",
		ResponseHeaders: "Content-Type: application/json",
		ResponseBody:    `{"env":"prod","redis":"10.24.0.8:6379"}`,
		ProxyProfile:    "mitm-corp",
		IdentityRole:    "auditor",
	})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}

	fnd, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:   task.ID,
		AssetID:  portalAsset.ID,
		Title:    "Admin config exposed to auditor role",
		Severity: platform.SeverityHigh,
		Target:   "portal.acme.com",
		URL:      "https://portal.acme.com/api/admin/config",
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	evIn := platform.BuildTrafficEvidence(tr, platform.EvidenceCategoryFindingProof, "Auditor read admin config", "Broken function-level authorization", "10.24.0.8:6379")
	evIn.FindingID = fnd.ID
	ev, err := store.AddEvidence(ctx, evIn)
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: ev.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "manual_replay",
		Result:     "verified",
		Details:    "Confirmed reproducible via mitm-corp",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}

	// Create an engagement session + write its asciinema v2 .cast recording.
	const sesID = "ses_pivot_redis"
	if err := store.UpsertStoredSession(ctx, platform.StoredSession{
		ID:           sesID,
		TaskID:       task.ID,
		Backend:      "pty",
		TargetScope:  "10.24.0.8:6379",
		Name:         "redis-tunnel",
		Command:      "redis-cli -h 10.24.0.8 -p 6379",
		Status:       "running",
		ViaRuntimeID: "rt_relay_dmz",
	}); err != nil {
		t.Fatalf("UpsertStoredSession: %v", err)
	}
	engDir, err := store.EnsureEngagementDir(ctx, task.ID, "sessions")
	if err != nil {
		t.Fatalf("EnsureEngagementDir: %v", err)
	}
	castContent := "{\"version\":2,\"width\":120,\"height\":36}\n[0.12,\"o\",\"10.24.0.8:6379> PONG\\r\\n\"]\n"
	if err := os.WriteFile(filepath.Join(engDir, "sessions", sesID+".cast"), []byte(castContent), 0o600); err != nil {
		t.Fatalf("write cast file: %v", err)
	}

	base := srv.URL()
	client := &http.Client{}

	doAuthGet := func(path string) (*http.Response, []byte) {
		t.Helper()
		req, rerr := http.NewRequest(http.MethodGet, base+path, nil)
		if rerr != nil {
			t.Fatalf("new request %s: %v", path, rerr)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, derr := client.Do(req)
		if derr != nil {
			t.Fatalf("GET %s: %v", path, derr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	// 1. Unauthenticated requests must be rejected with 401.
	for _, p := range []string{
		"/api/v1/topology",
		"/api/v1/tasks/" + task.IssueKey + "/topology",
		"/api/v1/evidence/" + ev.ID,
		"/api/v1/sessions/" + sesID + "/cast",
	} {
		resp, err := client.Get(base + p)
		if err != nil {
			t.Fatalf("unauth GET %s: %v", p, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for unauthenticated GET %s, got %d", p, resp.StatusCode)
		}
	}

	// 2. GET /api/v1/topology and GET /api/v1/tasks/PWN-1/topology return the 4-zone snapshot.
	for _, p := range []string{"/api/v1/topology", "/api/v1/topology?task_id=" + task.IssueKey, "/api/v1/tasks/" + task.IssueKey + "/topology"} {
		resp, body := doAuthGet(p)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", p, resp.StatusCode, string(body))
		}
		var snap platform.TopologySnapshot
		if err := json.Unmarshal(body, &snap); err != nil {
			t.Fatalf("decode TopologySnapshot from %s: %v", p, err)
		}
		if snap.SchemaVersion != platform.TopologySchemaVersion || snap.TaskID != task.ID || len(snap.Zones) != 4 {
			t.Fatalf("unexpected TopologySnapshot from %s: %+v", p, snap)
		}
		if snap.Summary.ExternalHosts != 1 || snap.Summary.InternalHosts != 1 || snap.Summary.VerifiedFindings != 1 {
			t.Fatalf("unexpected topology summary from %s: %+v", p, snap.Summary)
		}
	}

	// 3. GET /api/v1/evidence/{id} returns redacted GraphEvidenceDocument.
	evResp, evBody := doAuthGet("/api/v1/evidence/" + ev.ID)
	if evResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/evidence/%s status=%d body=%s", ev.ID, evResp.StatusCode, string(evBody))
	}
	for _, leaked := range []string{"RAW_QUERY_SECRET_777", "RAW_AUTH_SECRET_888", "RAW_COOKIE_SECRET_999"} {
		if strings.Contains(string(evBody), leaked) {
			t.Fatalf("GET /api/v1/evidence/%s leaked credential %q", ev.ID, leaked)
		}
	}
	var doc platform.GraphEvidenceDocument
	if err := json.Unmarshal(evBody, &doc); err != nil {
		t.Fatalf("decode GraphEvidenceDocument: %v", err)
	}
	if doc.SchemaVersion != platform.GraphEvidenceSchemaVersion || doc.ID != ev.ID {
		t.Fatalf("unexpected document header: %+v", doc)
	}
	if doc.Graph.ProxyProfile != "mitm-corp" || doc.Graph.IdentityRole != "auditor" || doc.Graph.TargetAssetID != portalAsset.ID {
		t.Fatalf("unexpected evidence graph anchor: %+v", doc.Graph)
	}
	if !doc.Verification.Truth.Verified {
		t.Fatalf("expected operator-verified truth, got %+v", doc.Verification.Truth)
	}

	// 4. GET /api/v1/sessions/{id}/cast streams asciicast recording and returns 404 when missing.
	castResp, castBody := doAuthGet("/api/v1/sessions/" + sesID + "/cast")
	if castResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/sessions/%s/cast status=%d body=%s", sesID, castResp.StatusCode, string(castBody))
	}
	if ct := castResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-asciicast") {
		t.Fatalf("Content-Type = %q, want application/x-asciicast; charset=utf-8", ct)
	}
	if string(castBody) != castContent {
		t.Fatalf("cast body mismatch:\ngot:  %q\nwant: %q", string(castBody), castContent)
	}

	missingResp, _ := doAuthGet("/api/v1/sessions/ses_no_recording/cast")
	if missingResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for missing session cast, got %d", missingResp.StatusCode)
	}
	traversalResp, _ := doAuthGet("/api/v1/sessions/..%2Fengagement.json/cast")
	if traversalResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for traversal session id, got %d", traversalResp.StatusCode)
	}

	// 4b. GET /api/v1/evidence/{id}/media serves raster images (PNG) safely and rejects SVG/HTML (415) or unauth (401).
	pngBytes := []byte{
		0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n',
		0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
		0x00, 0x00, 0x00, 0x0a, 'I', 'D', 'A', 'T',
		0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01,
		0x0d, 0x0a, 0x2d, 0xb4,
		0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xae, 0x42, 0x60, 0x82,
	}
	pngRef, pngSHA, err := store.PutBlob(ctx, pngBytes)
	if err != nil {
		t.Fatalf("PutBlob png: %v", err)
	}
	shotEv, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:     task.ID,
		Kind:       platform.EvidenceScreenshot,
		Category:   "surface_proof",
		Title:      "Browser screenshot: Portal Home",
		Claim:      "viewport https://portal.acme.test/ screenshot",
		Host:       "portal.acme.test",
		SourceTool: "browser",
		SHA256:     pngSHA,
		BlobRef:    pngRef,
		Size:       int64(len(pngBytes)),
	})
	if err != nil {
		t.Fatalf("RecordEvidence screenshot: %v", err)
	}
	unauthMedia, err := http.Get("http://" + srv.Addr() + "/api/v1/evidence/" + shotEv.ID + "/media")
	if err != nil {
		t.Fatalf("unauth GET media: %v", err)
	}
	_ = unauthMedia.Body.Close()
	if unauthMedia.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth media status = %d, want 401", unauthMedia.StatusCode)
	}
	mediaResp, mediaBody := doAuthGet("/api/v1/evidence/" + shotEv.ID + "/media")
	if mediaResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/evidence/%s/media status=%d body=%s", shotEv.ID, mediaResp.StatusCode, string(mediaBody))
	}
	if ct := mediaResp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("media Content-Type = %q, want image/png", ct)
	}
	if mediaResp.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(mediaResp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("missing security headers on media response: %+v", mediaResp.Header)
	}
	if string(mediaBody) != string(pngBytes) {
		t.Fatalf("media PNG bytes mismatch: len=%d want=%d", len(mediaBody), len(pngBytes))
	}

	svgBytes := []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)
	svgRef, svgSHA, err := store.PutBlob(ctx, svgBytes)
	if err != nil {
		t.Fatalf("PutBlob svg: %v", err)
	}
	svgEv, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:  task.ID,
		Kind:    platform.EvidenceScreenshot,
		Title:   "Malicious SVG disguised as screenshot",
		SHA256:  svgSHA,
		BlobRef: svgRef,
		Size:    int64(len(svgBytes)),
	})
	if err != nil {
		t.Fatalf("RecordEvidence svg: %v", err)
	}
	svgResp, _ := doAuthGet("/api/v1/evidence/" + svgEv.ID + "/media")
	if svgResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("SVG media status = %d, want 415 UnsupportedMediaType", svgResp.StatusCode)
	}

	// 5. Daemon bundle export endpoint includes topology.json & evidence/<id>.json and passes VerifyBundle.
	bundleResp, bundleBytes := doAuthGet("/api/v1/tasks/" + task.IssueKey + "/report?format=bundle")
	if bundleResp.StatusCode != http.StatusOK {
		t.Fatalf("GET bundle status=%d body=%s", bundleResp.StatusCode, string(bundleBytes))
	}
	zipPath := filepath.Join(tmp, "daemon-export.zip")
	if err := os.WriteFile(zipPath, bundleBytes, 0o600); err != nil {
		t.Fatalf("write exported bundle: %v", err)
	}
	rep, err := platform.VerifyBundle(zipPath)
	if err != nil || !rep.Valid {
		t.Fatalf("VerifyBundle on daemon bundle failed: err=%v rep=%+v", err, rep)
	}
}
