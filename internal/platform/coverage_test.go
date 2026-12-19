package platform

import (
	"context"
	"testing"
)

func TestTaskCoverage(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "coverage"})
	if err != nil {
		t.Fatal(err)
	}
	assets := []Asset{
		{TaskID: task.ID, Type: AssetDomain, Value: "example.com"},
		{TaskID: task.ID, Type: AssetURL, Value: "https://a.example.com/login", URL: "https://a.example.com/login"},
		{TaskID: task.ID, Type: AssetDomain, Value: "api.example.com"},
		{TaskID: task.ID, Type: AssetIP, Value: "10.0.0.1", IP: "10.0.0.1"},
		{TaskID: task.ID, Type: AssetDomain, Value: "orphan.example.org"},
		// Endpoint assets belong to EndpointRoleCoverage, not host coverage: the
		// host inventory (and therefore Total) must stay unchanged.
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/me"},
	}
	for _, asset := range assets {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.AddTraffic(ctx, Traffic{TaskID: task.ID, Method: "GET", URL: "https://a.example.com/login", Host: "a.example.com"}); err != nil {
		t.Fatal(err)
	}
	verifiedFinding, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "auth bypass", Severity: "high", Target: "api.example.com", Status: FindingConfirmed})
	if err != nil {
		t.Fatal(err)
	}
	verifiedEvidence, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, FindingID: verifiedFinding.ID, Kind: EvidenceHTTP,
		Title: "auth bypass proof", Content: "HTTP/1.1 200 OK", SourceTool: "http_request", Trust: TrustTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: verifiedEvidence.ID, VerifiedBy: "operator",
		Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	// Candidate-only URLs must NOT count as tested: both an untrusted evidence
	// item and a pure model-text claim on untested assets are excluded.
	candidateFinding, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "possible SSRF", Severity: "medium", Target: "orphan.example.org", Status: FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, FindingID: candidateFinding.ID, Kind: EvidenceNote,
		Title: "model claim", Content: "SSRF might exist", SourceTool: "agent", Trust: TrustAgent,
	}); err != nil {
		t.Fatal(err)
	}

	coverage, err := store.TaskCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("coverage: %v", err)
	}
	// example.com is covered through the child host; a.example.com by traffic;
	// api.example.com by a verified finding; the IP and orphan stay untested
	// (the orphan's candidate-only finding does not count).
	if coverage.Total != 5 || coverage.Tested != 3 || coverage.Untested != 2 {
		t.Fatalf("coverage wrong: %+v", coverage)
	}
	if coverage.Ratio < 0.59 || coverage.Ratio > 0.61 {
		t.Fatalf("ratio wrong: %f", coverage.Ratio)
	}
	untested := map[string]bool{}
	for _, asset := range coverage.UntestedAssets {
		untested[asset.Value] = true
	}
	if !untested["10.0.0.1"] || !untested["orphan.example.org"] || untested["example.com"] {
		t.Fatalf("untested set wrong: %+v", untested)
	}

	// Empty task reports zero coverage without error.
	empty, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "empty"})
	coverage, err = store.TaskCoverage(ctx, empty.ID)
	if err != nil || coverage.Total != 0 || coverage.Ratio != 0 {
		t.Fatalf("empty coverage: %+v %v", coverage, err)
	}
}

func TestCoverageHostNormalization(t *testing.T) {
	if got := normalizeCoverageHost("HTTPS://API.Example.com:8443/x"); got != "api.example.com" {
		t.Fatalf("url normalize = %q", got)
	}
	if got := normalizeCoverageHost("api.example.com:443"); got != "api.example.com" {
		t.Fatalf("host:port normalize = %q", got)
	}
	if got := assetHost(Asset{Value: "*.example.com"}); got != "*.example.com" {
		t.Fatalf("wildcard asset host = %q", got)
	}
}

// kestrelEndpointAssets mirrors what sync_recon's openapi_json import writes for
// the Kestrel lab's 9 documented GET paths.
func kestrelEndpointAssets(taskID string) []Asset {
	paths := []string{
		"/api/v1/me",
		"/api/v1/public/config",
		"/api/v1/public/status",
		"/api/v1/invoices",
		"/api/v1/invoices/{id}",
		"/api/v1/admin/users",
		"/api/v1/admin/health",
		"/api/v1/reports/export",
		"/api/v1/backup/users.json",
	}
	assets := make([]Asset, 0, len(paths))
	for _, path := range paths {
		assets = append(assets, Asset{
			TaskID: taskID, Type: AssetEndpoint, Value: "GET " + path,
			Tags: []string{"openapi", "method:GET"},
		})
	}
	return assets
}

func seedCoverageTraffic(t *testing.T, store *Store, taskID, method, url, path, role string, status int) Traffic {
	t.Helper()
	tr, err := store.AddTraffic(context.Background(), Traffic{
		TaskID: taskID, Method: method, URL: url, Path: path, StatusCode: status, IdentityRole: role,
	})
	if err != nil {
		t.Fatalf("add traffic %s %s (%s): %v", method, path, role, err)
	}
	return tr
}

func TestEndpointRoleCoverageKestrelMatrix(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "endpoint x role coverage"})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "analyst"} {
		if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: role, Kind: "bearer"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, asset := range kestrelEndpointAssets(task.ID) {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}

	// One concrete request per documented path, for all 3 roles = 9 paths x 3
	// roles = 27 tested cells. Template paths are exercised with concrete ids.
	concrete := map[string]string{
		"/api/v1/me":                "/api/v1/me",
		"/api/v1/public/config":     "/api/v1/public/config",
		"/api/v1/public/status":     "/api/v1/public/status",
		"/api/v1/invoices":          "/api/v1/invoices",
		"/api/v1/invoices/{id}":     "/api/v1/invoices/1001",
		"/api/v1/admin/users":       "/api/v1/admin/users",
		"/api/v1/admin/health":      "/api/v1/admin/health",
		"/api/v1/reports/export":    "/api/v1/reports/export",
		"/api/v1/backup/users.json": "/api/v1/backup/users.json",
	}
	for _, path := range concrete {
		for _, role := range []string{"admin", "analyst", "unauth"} {
			seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080"+path, path, role, 200)
		}
	}

	// Decoy / noise / NC / docs traffic must not add denominator cells. The NC
	// under /api/v1/invoices/... structurally matches the invoice template, but
	// it does not create any new endpoint.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/internal/purge", "/api/v1/internal/purge", "admin", 451)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/decoy/report", "/api/v1/decoy/report", "unauth", 200)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/backup/nc-0123456789abcdef", "/api/v1/backup/nc-0123456789abcdef", "unauth", 200)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/openapi.json", "/openapi.json", "unauth", 200)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/invoices/nc-0123456789abcdef", "/api/v1/invoices/nc-0123456789abcdef", "analyst", 404)

	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Endpoints != 9 || len(coverage.Roles) != 3 {
		t.Fatalf("denominator endpoints=%d roles=%v, want 9 endpoints / 3 roles", coverage.Endpoints, coverage.Roles)
	}
	if coverage.Total != 27 || coverage.Authorized != 27 || coverage.Tested != 27 ||
		coverage.Untested != 0 || coverage.Blocked != 0 || coverage.Excluded != 0 {
		t.Fatalf("9x3=27 tested coverage wrong: %+v", coverage)
	}
	if coverage.Ratio != 1 {
		t.Fatalf("ratio = %v, want 1", coverage.Ratio)
	}
	if len(coverage.Cells) != 27 || len(coverage.TestedCells) != 27 || len(coverage.UntestedCells) != 0 {
		t.Fatalf("cell lists wrong: cells=%d tested=%d untested=%d", len(coverage.Cells), len(coverage.TestedCells), len(coverage.UntestedCells))
	}
	for _, role := range coverage.ByRole {
		if role.Total != 9 || role.Tested != 9 || role.Ratio != 1 {
			t.Fatalf("role roll-up wrong for %s: %+v", role.Role, role)
		}
	}
	if len(coverage.ByMethod) != 1 || coverage.ByMethod[0].Method != "GET" ||
		coverage.ByMethod[0].Endpoints != 9 || coverage.ByMethod[0].Total != 27 || coverage.ByMethod[0].Tested != 27 {
		t.Fatalf("method roll-up wrong: %+v", coverage.ByMethod)
	}
	if coverage.TrafficScanned != 32 || coverage.UnmatchedTraffic != 4 || coverage.UnattributedTraffic != 0 {
		t.Fatalf("traffic accounting wrong: scanned=%d unmatched=%d unattributed=%d",
			coverage.TrafficScanned, coverage.UnmatchedTraffic, coverage.UnattributedTraffic)
	}
	// The DB still only holds the 9 endpoint assets; unknown paths never became
	// assets or cells.
	assets, err := store.ListAssets(ctx, task.ID, "", 100)
	if err != nil || len(assets) != 9 {
		t.Fatalf("assets after coverage = %d (err %v), want 9", len(assets), err)
	}
}

func TestEndpointRoleCoverageMethodMismatchAndMissingRole(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "method mismatch"})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "analyst"} {
		if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: role, Kind: "bearer"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, asset := range []Asset{
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/me"},
		{TaskID: task.ID, Type: AssetEndpoint, Value: "POST /api/v1/admin/users"},
	} {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	// admin GET /me -> the only tested cell so far.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/me", "/api/v1/me", "admin", 200)
	// POST on a GET-only endpoint must not complete any cell.
	seedCoverageTraffic(t, store, task.ID, "POST", "http://127.0.0.1:8080/api/v1/me", "/api/v1/me", "admin", 405)
	// GET on a POST-only endpoint must not complete any cell.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/admin/users", "/api/v1/admin/users", "analyst", 405)
	// unauth POST /admin/users -> tested.
	seedCoverageTraffic(t, store, task.ID, "POST", "http://127.0.0.1:8080/api/v1/admin/users", "/api/v1/admin/users", "unauth", 401)
	// Empty identity_role is unattributed: it must not complete "all roles".
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/me", "/api/v1/me", "", 200)
	// Unknown role (no registered identity) is unattributed too.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/me", "/api/v1/me", "ghost", 200)

	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Total != 6 || coverage.Authorized != 6 || coverage.Tested != 2 || coverage.Untested != 4 ||
		coverage.Blocked != 0 || coverage.Excluded != 0 {
		t.Fatalf("method-mismatch coverage wrong: %+v", coverage)
	}
	if coverage.UnmatchedTraffic != 2 || coverage.UnattributedTraffic != 2 {
		t.Fatalf("unmatched=%d unattributed=%d, want 2/2", coverage.UnmatchedTraffic, coverage.UnattributedTraffic)
	}
	byRole := map[string]RoleCoverage{}
	for _, rc := range coverage.ByRole {
		byRole[rc.Role] = rc
	}
	if byRole["admin"].Tested != 1 || byRole["admin"].Untested != 1 ||
		byRole["analyst"].Tested != 0 || byRole["analyst"].Untested != 2 ||
		byRole["unauth"].Tested != 1 || byRole["unauth"].Untested != 1 {
		t.Fatalf("role roll-up wrong: %+v", byRole)
	}
	byMethod := map[string]MethodCoverage{}
	for _, mc := range coverage.ByMethod {
		byMethod[mc.Method] = mc
	}
	if byMethod["GET"].Endpoints != 1 || byMethod["GET"].Total != 3 || byMethod["GET"].Tested != 1 ||
		byMethod["POST"].Endpoints != 1 || byMethod["POST"].Total != 3 || byMethod["POST"].Tested != 1 {
		t.Fatalf("method roll-up wrong: %+v", byMethod)
	}
	// Empty/unknown roles must not appear as roles.
	for _, role := range coverage.Roles {
		if role == "" || role == "ghost" {
			t.Fatalf("unregistered role leaked into role set: %v", coverage.Roles)
		}
	}
}

func TestEndpointRoleCoverageCandidateOnlyFindingsDoNotCount(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "candidate-only"})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "analyst"} {
		if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: role, Kind: "bearer"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, asset := range kestrelEndpointAssets(task.ID) {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	// Candidate finding (model text + untrusted evidence) pointing at a
	// documented endpoint must NOT mark any endpoint x role cell tested.
	candidate, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "possible BOLA", Severity: "high", Status: FindingCandidate,
		Target: "127.0.0.1", URL: "http://127.0.0.1:8080/api/v1/invoices/1001",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, FindingID: candidate.ID, Kind: EvidenceNote, Title: "model claim",
		Content: "BOLA might exist", SourceTool: "agent", Trust: TrustAgent,
	}); err != nil {
		t.Fatal(err)
	}
	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Total != 27 || coverage.Tested != 0 || coverage.Untested != 27 {
		t.Fatalf("candidate-only findings inflated endpoint coverage: %+v", coverage)
	}
	if len(coverage.TestedCells) != 0 {
		t.Fatalf("candidate-only finding filled tested cells: %+v", coverage.TestedCells)
	}
	// A verified finding without matching traffic still does not count: only
	// recorded traffic attributes endpoint x role coverage.
	verified, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "confirmed BOLA", Severity: "high", Status: FindingConfirmed,
		Target: "127.0.0.1", URL: "http://127.0.0.1:8080/api/v1/invoices/1001",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, FindingID: verified.ID, Kind: EvidenceHTTP, Title: "proof",
		Content: "HTTP/1.1 200 OK", SourceTool: "http_request", Trust: TrustTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	coverage, err = store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage after verified finding: %v", err)
	}
	if coverage.Tested != 0 || coverage.Total != 27 {
		t.Fatalf("findings (even verified) must not replace traffic attribution: %+v", coverage)
	}
}

func TestEndpointRoleCoverageExcludedBlockedAndRateLimited(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "excluded blocked"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: "admin", Kind: "bearer"}); err != nil {
		t.Fatal(err)
	}
	assets := []Asset{
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/excluded", Tags: []string{"openapi", "excluded"}},
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/blocked", Tags: []string{"openapi", "blocked"}},
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/clean", Tags: []string{"openapi"}},
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/limited", Tags: []string{"openapi"}},
	}
	for _, asset := range assets {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	// Excluded endpoint traffic must not turn it into a tested cell.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/excluded", "/api/v1/excluded", "admin", 200)
	// Every matching row is HTTP 429 -> blocked (rate-limited), not tested.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/limited", "/api/v1/limited", "admin", 429)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/limited", "/api/v1/limited", "unauth", 200)

	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Endpoints != 4 || coverage.Total != 8 || coverage.Excluded != 2 || coverage.Authorized != 6 {
		t.Fatalf("denominator accounting wrong: %+v", coverage)
	}
	if coverage.Tested != 1 || coverage.Blocked != 3 || coverage.Untested != 2 {
		t.Fatalf("status accounting wrong: %+v", coverage)
	}
	if len(coverage.ExcludedCells) != 2 || len(coverage.BlockedCells) != 3 || len(coverage.UntestedCells) != 2 || len(coverage.TestedCells) != 1 {
		t.Fatalf("cell lists wrong: excluded=%d blocked=%d untested=%d tested=%d",
			len(coverage.ExcludedCells), len(coverage.BlockedCells), len(coverage.UntestedCells), len(coverage.TestedCells))
	}
	if coverage.Authorized != coverage.Tested+coverage.Untested+coverage.Blocked {
		t.Fatalf("authorized invariant broken: %+v", coverage)
	}
	if coverage.Ratio < 0.166 || coverage.Ratio > 0.167 {
		t.Fatalf("ratio = %v, want 1/6", coverage.Ratio)
	}
	statuses := map[string]string{}
	for _, cell := range coverage.Cells {
		statuses[cell.Endpoint+"|"+cell.Role] = cell.Status
	}
	want := map[string]string{
		"GET /api/v1/excluded|admin":  EndpointCellExcluded,
		"GET /api/v1/excluded|unauth": EndpointCellExcluded,
		"GET /api/v1/blocked|admin":   EndpointCellBlocked,
		"GET /api/v1/blocked|unauth":  EndpointCellBlocked,
		"GET /api/v1/clean|admin":     EndpointCellUntested,
		"GET /api/v1/clean|unauth":    EndpointCellUntested,
		"GET /api/v1/limited|admin":   EndpointCellBlocked,
		"GET /api/v1/limited|unauth":  EndpointCellTested,
	}
	for key, status := range want {
		if statuses[key] != status {
			t.Fatalf("cell %s status = %q, want %q (all: %v)", key, statuses[key], status, statuses)
		}
	}
	// Excluded cells are not "authorized"; allowed traffic for an excluded
	// endpoint is still accounted as matched traffic, not unattributed.
	if coverage.UnattributedTraffic != 0 {
		t.Fatalf("unattributed traffic = %d, want 0", coverage.UnattributedTraffic)
	}
}

func TestEndpointRoleCoverageTemplateMatching(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "template matching"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertIdentity(ctx, Identity{TaskID: task.ID, RoleName: "admin", Kind: "bearer"}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []Asset{
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/invoices"},
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/invoices/{id}"},
		{TaskID: task.ID, Type: AssetEndpoint, Value: "GET /api/v1/invoices/{id}/items"},
	} {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	// Query string + trailing slash normalize to the documented templates; the
	// shortest matching template wins (literal /invoices vs {id}).
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/invoices?limit=5", "", "admin", 200)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/invoices/1001/", "", "admin", 200)
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/invoices/1001/items", "", "admin", 200)
	// /api/v1/invoices/1001/extra has no 3-segment template match.
	seedCoverageTraffic(t, store, task.ID, "GET", "http://127.0.0.1:8080/api/v1/invoices/1001/items/extra", "", "admin", 404)

	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Endpoints != 3 || coverage.Total != 6 || coverage.Tested != 3 || coverage.Untested != 3 {
		t.Fatalf("template coverage wrong: %+v", coverage)
	}
	if coverage.UnmatchedTraffic != 1 {
		t.Fatalf("unmatched traffic = %d, want 1", coverage.UnmatchedTraffic)
	}
	tested := map[string]bool{}
	for _, cell := range coverage.TestedCells {
		tested[cell.Path] = true
	}
	for _, path := range []string{"/api/v1/invoices", "/api/v1/invoices/{id}", "/api/v1/invoices/{id}/items"} {
		if !tested[path] {
			t.Fatalf("template %s not marked tested: %v", path, tested)
		}
	}
	// Empty task: zero endpoints, zero ratio, no error.
	empty, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "empty endpoints"})
	emptyCoverage, err := store.EndpointRoleCoverage(ctx, empty.ID)
	if err != nil || emptyCoverage.Total != 0 || emptyCoverage.Ratio != 0 || len(emptyCoverage.Roles) != 1 || emptyCoverage.Roles[0] != EndpointRoleUnauth {
		t.Fatalf("empty coverage = %+v, err=%v", emptyCoverage, err)
	}
}

func TestEndpointSpecsFromAssetLenientFallbacks(t *testing.T) {
	// Canonical importer form.
	specs := endpointSpecsFromAsset(Asset{Type: AssetEndpoint, Value: "GET /api/v1/invoices/{id}", Tags: []string{"openapi"}})
	if len(specs) != 1 || specs[0].method != "GET" || specs[0].path != "/api/v1/invoices/{id}" {
		t.Fatalf("canonical spec parse wrong: %+v", specs)
	}
	// Bare path + multiple method tags, e.g. manually seeded asset.
	specs = endpointSpecsFromAsset(Asset{Type: AssetEndpoint, Value: "/api/v1/orders", Tags: []string{"method:GET", "method:post"}})
	if len(specs) != 2 || specs[0].method != "GET" || specs[1].method != "POST" {
		t.Fatalf("tag method parse wrong: %+v", specs)
	}
	// URL value and anonymous role alias.
	specs = endpointSpecsFromAsset(Asset{Type: AssetEndpoint, Value: "https://api.example.com/api/v1/x?debug=1"})
	if len(specs) != 1 || specs[0].method != "GET" || specs[0].path != "/api/v1/x" {
		t.Fatalf("URL value parse wrong: %+v", specs)
	}
	if got := canonicalEndpointRole("Anonymous"); got != EndpointRoleUnauth {
		t.Fatalf("anonymous alias = %q", got)
	}
	if got := canonicalEndpointRole(" ADMIN "); got != "admin" {
		t.Fatalf("role canonicalization = %q", got)
	}
}
