package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func kestrelSpecFromLab(t *testing.T, lab *kestrelLab) string {
	t.Helper()
	resp, err := lab.client.Get(lab.baseURL + "/openapi.json")
	if err != nil {
		t.Fatalf("GET /openapi.json: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /openapi.json: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /openapi.json status=%d body=%s", resp.StatusCode, raw)
	}
	return string(raw)
}

func endpointAssetByValue(t *testing.T, assets []platform.Asset, value string) platform.Asset {
	t.Helper()
	for _, asset := range assets {
		if asset.Value == value {
			return asset
		}
	}
	t.Fatalf("endpoint asset %q not found among %d assets", value, len(assets))
	return platform.Asset{}
}

func hasTag(asset platform.Asset, want string) bool {
	for _, tag := range asset.Tags {
		if tag == want {
			return true
		}
	}
	return false
}

// TestSyncReconOpenAPIJSONImportKestrel seeds the exact 9-path Kestrel spec
// from kestrel_lab.openapi_spec() and checks the coverage denominator is
// 9 endpoints x 3 roles = 27 with zero tested cells: importing documentation
// never records traffic or marks anything tested.
func TestSyncReconOpenAPIJSONImportKestrel(t *testing.T) {
	ctx := context.Background()
	lab := startKestrelLab(t)
	spec := kestrelSpecFromLab(t, lab)

	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "openapi import", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"admin", "analyst"} {
		if _, err := store.UpsertIdentity(ctx, platform.Identity{TaskID: task.ID, RoleName: role, Kind: "bearer"}); err != nil {
			t.Fatal(err)
		}
	}
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))

	// Inline JSON via the dedicated openapi_json input (format is implied).
	out := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"openapi_json": spec})
	if !strings.Contains(out, "format=openapi_json") || !strings.Contains(out, "parsed=9") ||
		!strings.Contains(out, "assets=9") || !strings.Contains(out, "errors=0") {
		t.Fatalf("openapi import output = %q", out)
	}

	assets, err := store.ListAssets(ctx, task.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 9 {
		t.Fatalf("assets after openapi import = %d, want 9: %+v", len(assets), assets)
	}
	wantPaths := []string{
		"/api/v1/me", "/api/v1/public/config", "/api/v1/public/status",
		"/api/v1/invoices", "/api/v1/invoices/{id}",
		"/api/v1/admin/users", "/api/v1/admin/health", "/api/v1/reports/export",
		"/api/v1/backup/users.json",
	}
	gotValues := make([]string, 0, len(assets))
	for _, path := range wantPaths {
		asset := endpointAssetByValue(t, assets, "GET "+path)
		gotValues = append(gotValues, asset.Value)
		if asset.Type != platform.AssetEndpoint {
			t.Fatalf("asset %q type = %q, want endpoint", asset.Value, asset.Type)
		}
		if asset.Source != "sync_recon:openapi_json" {
			t.Fatalf("asset %q source = %q", asset.Value, asset.Source)
		}
		// Kestrel's spec defines bearerAuth in components but does not declare a
		// global "security" requirement, so the honest metadata is security:none
		// (the importer never guesses auth requirements from scheme definitions).
		if !hasTag(asset, "openapi") || !hasTag(asset, "method:GET") || !hasTag(asset, "security:none") {
			t.Fatalf("asset %q tags missing openapi/method/security metadata: %v", asset.Value, asset.Tags)
		}
		if strings.TrimSpace(asset.Title) == "" {
			t.Fatalf("asset %q has no summary title", asset.Value)
		}
		// Kestrel's server URL is relative ("/"), so no concrete host is invented.
		if asset.URL != "" {
			t.Fatalf("relative-server spec must not invent a URL for %q: %q", asset.Value, asset.URL)
		}
	}
	sort.Strings(gotValues)
	if len(gotValues) != 9 {
		t.Fatalf("seeded endpoints = %d, want 9", len(gotValues))
	}

	// No traffic, no findings, no evidence were created by the import.
	traffic, err := store.ListTrafficAll(ctx, task.ID, 100)
	if err != nil || len(traffic) != 0 {
		t.Fatalf("openapi import must not record traffic: %d rows (err %v)", len(traffic), err)
	}
	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if coverage.Endpoints != 9 || coverage.Total != 27 || coverage.Authorized != 27 ||
		coverage.Tested != 0 || coverage.Untested != 27 || len(coverage.Roles) != 3 {
		t.Fatalf("Kestrel openapi denominator wrong: %+v", coverage)
	}
	if coverage.TrafficScanned != 0 || coverage.UnmatchedTraffic != 0 || coverage.UnattributedTraffic != 0 {
		t.Fatalf("import must not create traffic accounting: %+v", coverage)
	}

	// Re-import from a local file path and from format=openapi_json content:
	// all three source shapes are idempotent and keep exactly 9 assets.
	specPath := filepath.Join(t.TempDir(), "kestrel-openapi.json")
	if err := os.WriteFile(specPath, []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	out = mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"openapi_json": specPath})
	if !strings.Contains(out, "format=openapi_json") || !strings.Contains(out, "assets=9") {
		t.Fatalf("openapi file import output = %q", out)
	}
	out = mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"format": "auto", "content": spec})
	if !strings.Contains(out, "format=openapi_json") || !strings.Contains(out, "assets=9") {
		t.Fatalf("openapi auto-detect import output = %q", out)
	}
	assetsAgain, _ := store.ListAssets(ctx, task.ID, "", 100)
	if len(assetsAgain) != 9 {
		t.Fatalf("re-import duplicated endpoint assets: %d", len(assetsAgain))
	}
	coverage, _ = store.EndpointRoleCoverage(ctx, task.ID)
	if coverage.Total != 27 || coverage.Tested != 0 {
		t.Fatalf("re-import changed coverage: %+v", coverage)
	}
}

const miniOpenAPISpec = `{
  "openapi": "3.0.3",
  "info": {"title": "Mini API", "version": "2.0.0"},
  "servers": [{"url": "https://api.example.com/v1"}],
  "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
  "security": [{"bearerAuth": []}],
  "paths": {
    "/users": {
      "get": {"summary": "List users", "operationId": "listUsers"},
      "post": {"summary": "Create user", "operationId": "createUser", "security": []}
    },
    "/orders/{id}": {
      "get": {"summary": "Order detail", "x-pwnterm-excluded": true}
    },
    "/admin": {
      "get": {"summary": "Admin panel", "deprecated": true, "x-pwnterm-blocked": true}
    },
    "/legacy": {
      "x-pwnterm-excluded": true,
      "get": {"summary": "Legacy read"},
      "post": {"summary": "Legacy write"}
    },
    "/broken-ref": {"$ref": "#/components/pathItems/Broken"},
    "no-leading-slash": {"get": {"summary": "Bad path"}},
    "/empty-op": {"get": null}
  }
}`

// TestSyncReconOpenAPIJSONMetadataServerBaseAndExtensions covers base-path
// joining, absolute-server URLs, security tags, excluded/blocked/deprecated
// extensions, skipped non-operation entries and the coverage roll-up.
func TestSyncReconOpenAPIJSONMetadataServerBaseAndExtensions(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "openapi metadata"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertIdentity(ctx, platform.Identity{TaskID: task.ID, RoleName: "admin", Kind: "bearer"}); err != nil {
		t.Fatal(err)
	}
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))

	out := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"openapi_json": miniOpenAPISpec})
	if !strings.Contains(out, "format=openapi_json") || !strings.Contains(out, "parsed=6") ||
		!strings.Contains(out, "assets=6") || !strings.Contains(out, "skipped=3") {
		t.Fatalf("mini openapi import output = %q", out)
	}
	assets, err := store.ListAssets(ctx, task.ID, "", 100)
	if err != nil || len(assets) != 6 {
		t.Fatalf("assets = %d (err %v), want 6", len(assets), err)
	}

	usersGet := endpointAssetByValue(t, assets, "GET /v1/users")
	if usersGet.URL != "https://api.example.com/v1/users" || usersGet.RootDomain != "api.example.com" ||
		usersGet.Protocol != "https" || usersGet.Service != "Mini API" || usersGet.Version != "2.0.0" {
		t.Fatalf("server base/url metadata wrong: %+v", usersGet)
	}
	if !hasTag(usersGet, "security:bearerAuth") || !hasTag(usersGet, "method:GET") || !hasTag(usersGet, "openapi") {
		t.Fatalf("top-level security tag wrong: %v", usersGet.Tags)
	}
	usersPost := endpointAssetByValue(t, assets, "POST /v1/users")
	if !hasTag(usersPost, "security:none") || hasTag(usersPost, "security:bearerAuth") {
		t.Fatalf("operation security: [] override wrong: %v", usersPost.Tags)
	}
	orderGet := endpointAssetByValue(t, assets, "GET /v1/orders/{id}")
	if !hasTag(orderGet, "excluded") {
		t.Fatalf("x-pwnterm-excluded operation not tagged excluded: %v", orderGet.Tags)
	}
	adminGet := endpointAssetByValue(t, assets, "GET /v1/admin")
	if !hasTag(adminGet, "blocked") || !hasTag(adminGet, "deprecated") {
		t.Fatalf("blocked/deprecated tags wrong: %v", adminGet.Tags)
	}
	legacyGet := endpointAssetByValue(t, assets, "GET /v1/legacy")
	legacyPost := endpointAssetByValue(t, assets, "POST /v1/legacy")
	if !hasTag(legacyGet, "excluded") || !hasTag(legacyPost, "excluded") {
		t.Fatalf("path-level x-pwnterm-excluded not inherited: %v / %v", legacyGet.Tags, legacyPost.Tags)
	}
	if legacyGet.URL != "https://api.example.com/v1/legacy" || legacyPost.URL != "https://api.example.com/v1/legacy" {
		t.Fatalf("base path not joined for legacy endpoints: %q / %q", legacyGet.URL, legacyPost.URL)
	}
	// $ref / invalid / null operations must not become endpoint assets.
	for _, asset := range assets {
		if strings.Contains(asset.Value, "broken-ref") || strings.Contains(asset.Value, "no-leading-slash") || strings.Contains(asset.Value, "empty-op") {
			t.Fatalf("non-operation path became an endpoint asset: %+v", asset)
		}
	}

	coverage, err := store.EndpointRoleCoverage(ctx, task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	// 6 endpoints x (admin, unauth) = 12 cells; /orders/{id} (2) + /legacy (4)
	// excluded -> 6 authorized; /admin (2) blocked; rest untested.
	if coverage.Endpoints != 6 || coverage.Total != 12 || coverage.Excluded != 6 || coverage.Authorized != 6 ||
		coverage.Blocked != 2 || coverage.Untested != 4 || coverage.Tested != 0 {
		t.Fatalf("metadata coverage roll-up wrong: %+v", coverage)
	}
	byRole := map[string]platform.RoleCoverage{}
	for _, rc := range coverage.ByRole {
		byRole[rc.Role] = rc
	}
	if byRole["admin"].Total != 6 || byRole["admin"].Excluded != 3 || byRole["admin"].Blocked != 1 ||
		byRole["admin"].Untested != 2 || byRole["admin"].Tested != 0 {
		t.Fatalf("admin roll-up wrong: %+v", byRole["admin"])
	}
	byMethod := map[string]platform.MethodCoverage{}
	for _, mc := range coverage.ByMethod {
		byMethod[mc.Method] = mc
	}
	if byMethod["GET"].Endpoints != 4 || byMethod["POST"].Endpoints != 2 {
		t.Fatalf("method endpoint roll-up wrong: %+v", byMethod)
	}
}

func TestSyncReconOpenAPIJSONSwagger2BasePath(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, _ := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "swagger 2"})
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))
	spec := `{"swagger":"2.0","info":{"title":"Legacy API","version":"1.0"},"basePath":"/api","paths":{"/pets":{"get":{"summary":"List pets"}}}}`
	out := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"openapi_json": spec})
	if !strings.Contains(out, "format=openapi_json") || !strings.Contains(out, "parsed=1") {
		t.Fatalf("swagger 2 import output = %q", out)
	}
	assets, err := store.ListAssets(ctx, task.ID, "", 100)
	if err != nil || len(assets) != 1 {
		t.Fatalf("swagger assets = %d (err %v), want 1", len(assets), err)
	}
	asset := assets[0]
	if asset.Value != "GET /api/pets" || asset.URL != "" || asset.RootDomain != "" {
		t.Fatalf("swagger 2 basePath asset wrong: %+v", asset)
	}
	if !hasTag(asset, "security:none") || !hasTag(asset, "openapi") {
		t.Fatalf("swagger 2 security tag wrong: %v", asset.Tags)
	}
}

func TestSyncReconOpenAPIJSONURLFetchAndScopeGuard(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "openapi url", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))

	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.URL.Path != "/openapi.json" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, miniOpenAPISpec)
	}))
	defer srv.Close()

	out := mustInvokeV2Tool(t, tools[toolSyncRecon], map[string]any{"openapi_json": srv.URL + "/openapi.json"})
	if !strings.Contains(out, "format=openapi_json") || !strings.Contains(out, "parsed=6") {
		t.Fatalf("openapi URL import output = %q", out)
	}
	if requests != 1 {
		t.Fatalf("spec URL fetched %d times, want 1", requests)
	}
	assets, _ := store.ListAssets(ctx, task.ID, "", 100)
	if len(assets) != 6 {
		t.Fatalf("assets from URL import = %d, want 6", len(assets))
	}
	// Fetching the spec over HTTP must not be recorded as traffic.
	if traffic, _ := store.ListTrafficAll(ctx, task.ID, 100); len(traffic) != 0 {
		t.Fatalf("openapi URL fetch must not record traffic: %d rows", len(traffic))
	}

	// Out-of-scope URL is refused before any network access.
	requests = 0
	if _, err := tools[toolSyncRecon].Call(ctx, json.RawMessage(`{"openapi_json":"https://example.com/openapi.json"}`), nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("out-of-scope openapi URL should be refused, got %v", err)
	}
	if requests != 0 {
		t.Fatalf("out-of-scope URL still hit the server: %d requests", requests)
	}
	// A task without any scope refuses URL fetching too.
	bare, _ := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "no scope"})
	bareTools := v2ToolMap(NewWorldV2Tools(store, func() string { return bare.ID }, nil))
	if _, err := bareTools[toolSyncRecon].Call(ctx, json.RawMessage(`{"openapi_json":"`+srv.URL+`/openapi.json"}`), nil, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no authorized scope") {
		t.Fatalf("unscoped task URL fetch should be refused, got %v", err)
	}
}

func TestSyncReconOpenAPIJSONInputErrors(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, _ := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "openapi errors"})
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))
	tool := tools[toolSyncRecon]

	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"not json", map[string]any{"openapi_json": "{not-json"}, "not valid JSON"},
		{"missing version", map[string]any{"openapi_json": `{"paths":{"/a":{"get":{}}}}`}, "missing openapi/swagger"},
		{"missing paths", map[string]any{"openapi_json": `{"openapi":"3.0.3","info":{"title":"x"}}`}, "missing paths"},
		{"empty paths", map[string]any{"openapi_json": `{"openapi":"3.0.3","paths":{}}`}, "no documented paths"},
		{"conflicting format", map[string]any{"openapi_json": miniOpenAPISpec, "format": "httpx_json"}, "implies format=openapi_json"},
		{"combined source", map[string]any{"openapi_json": miniOpenAPISpec, "content": "{}"}, "cannot be combined"},
		{"missing file", map[string]any{"openapi_json": filepath.Join(t.TempDir(), "nope.json")}, "read openapi_json file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload, _ := json.Marshal(tc.args)
			_, err := tool.Call(ctx, payload, nil, nil, nil, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
	// Rejected imports must not leave assets behind.
	if assets, _ := store.ListAssets(ctx, task.ID, "", 100); len(assets) != 0 {
		t.Fatalf("failed openapi imports created assets: %+v", assets)
	}
}
