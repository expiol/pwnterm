package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func newPlatformTestStore(t *testing.T) *platform.Service {
	t.Helper()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return platform.NewService(store)
}

func TestReportFindingToolWritesWorkspace(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "assess example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-1"); err != nil {
		t.Fatal(err)
	}

	var report types.Tool
	for _, candidate := range NewPlatformTools(service, "session-1") {
		if candidate.Name() == toolReportFinding {
			report = candidate
		}
	}
	if report == nil {
		t.Fatal("report_finding tool not registered")
	}

	input, _ := json.Marshal(map[string]any{
		"title": "SQL 注入", "severity": "critical", "target": "api.example.com",
		"reproduction": "id=1' OR 1=1--", "remediation": "参数化查询",
	})
	result, err := report.Call(ctx, input, &types.ToolContext{ToolUseId: "tu-1"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("call tool: %v", err)
	}
	if result.ToolUseID != "tu-1" {
		t.Fatalf("tool use id mismatch: %+v", result)
	}

	findings, err := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID})
	if err != nil || len(findings) != 1 {
		t.Fatalf("finding not recorded: %d %v", len(findings), err)
	}
	if findings[0].Severity != platform.SeverityCritical || findings[0].Tool != "api.example.com" {
		t.Fatalf("unexpected finding: %+v", findings[0])
	}
	graph, err := service.Store().GetGraph(ctx, task.ID)
	if err != nil || len(graph.Nodes) != 2 || len(graph.Edges) != 1 {
		t.Fatalf("graph not linked: %+v %v", graph, err)
	}
	activity, _ := service.Store().ListActivity(ctx, task.ID, 0, 10)
	if len(activity) != 1 || activity[0].Kind != platform.ActivityFinding {
		t.Fatalf("activity not recorded: %+v", activity)
	}
}

func TestPlatformToolsRequireTaskContext(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	tools := NewPlatformTools(service, "unbound-session")
	var report types.Tool
	for _, candidate := range tools {
		if candidate.Name() == toolReportFinding {
			report = candidate
		}
	}
	input, _ := json.Marshal(map[string]any{"title": "x", "severity": "low"})
	if _, err := report.Call(ctx, input, &types.ToolContext{}, nil, nil, nil); err == nil {
		t.Fatal("unbound session should fail without an explicit task_id")
	}

	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "g"})
	if err != nil {
		t.Fatal(err)
	}
	input, _ = json.Marshal(map[string]any{"task_id": task.ID, "title": "x", "severity": "low"})
	if _, err := report.Call(ctx, input, &types.ToolContext{}, nil, nil, nil); err != nil {
		t.Fatalf("explicit task_id should work: %v", err)
	}
}

func TestInsertAssetsToolDeduplicates(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "g"})

	var assetTool types.Tool
	for _, candidate := range NewPlatformTools(service, "") {
		if candidate.Name() == toolInsertAssets {
			assetTool = candidate
		}
	}
	payload, _ := json.Marshal(map[string]any{
		"task_id": task.ID,
		"assets": []map[string]any{
			{"type": "domain", "value": "www.example.com"},
			{"type": "domain", "value": "www.example.com", "title": "WWW"},
		},
	})
	if _, err := assetTool.Call(ctx, payload, &types.ToolContext{}, nil, nil, nil); err != nil {
		t.Fatalf("insert assets: %v", err)
	}
	assets, err := service.Store().ListAssets(ctx, task.ID, "", 10)
	if err != nil || len(assets) != 1 {
		t.Fatalf("assets should dedupe: %d %v", len(assets), err)
	}
	if assets[0].Title != "WWW" {
		t.Fatalf("second upsert should refresh the title: %+v", assets[0])
	}
}

func TestGoalMetToolFinishesTask(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "finish me", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-g"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().SetTaskStatus(ctx, task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}
	// Zero-criteria completion is only allowed with trusted-verified evidence.
	// Seed one operator-verified evidence item before calling goal_met.
	evidence, err := service.Store().AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, Kind: platform.EvidenceHTTP, Title: "verified probe response",
		Content: `{"status":200,"proof":"all external surfaces verified"}`,
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidence.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}

	var goalTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-g") {
		if candidate.Name() == toolGoalMet {
			goalTool = candidate
		}
	}
	if goalTool == nil {
		t.Fatal("goal_met not registered")
	}
	payload, _ := json.Marshal(map[string]any{"summary": "all external surfaces verified"})
	if _, err := goalTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-g"}, nil, nil, nil); err != nil {
		t.Fatalf("goal_met: %v", err)
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != platform.TaskDone || updated.AutoRun {
		t.Fatalf("task should be done with auto-run off: %+v", updated)
	}
	if updated.CompletedAt == nil {
		t.Fatal("completed_at should be set")
	}
	activity, _ := service.Store().ListActivity(ctx, task.ID, 0, 10)
	if len(activity) != 1 || activity[0].Kind != platform.ActivityTask {
		t.Fatalf("completion activity missing: %+v", activity)
	}
}

func TestGoalMetToolBlockedByUnverifiedCriteriaUntilEvidenceLinked(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "verify with evidence", AutoRun: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-gate"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().SetTaskStatus(ctx, task.ID, platform.TaskRunning); err != nil {
		t.Fatal(err)
	}

	var goalTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-gate") {
		if candidate.Name() == toolGoalMet {
			goalTool = candidate
		}
	}
	if goalTool == nil {
		t.Fatal("goal_met not registered")
	}
	world := map[string]types.Tool{}
	for _, candidate := range NewWorldV2Tools(service.Store(), func() string { return task.ID }, nil) {
		world[candidate.Name()] = candidate
	}

	setObjective, _ := json.Marshal(map[string]any{
		"action":    "set_objective",
		"statement": "Demonstrate the vulnerability",
		"criteria": []map[string]any{
			{"id": "crt_gate", "statement": "Confirm exploit with reproducible evidence", "required": true, "status": "unmet"},
		},
	})
	if _, err := world[toolManageCriteria].Call(ctx, setObjective, &types.ToolContext{ToolUseId: "tu-set"}, nil, nil, nil); err != nil {
		t.Fatalf("set_objective: %v", err)
	}

	goalPayload, _ := json.Marshal(map[string]any{"summary": "done without evidence"})
	if _, err := goalTool.Call(ctx, goalPayload, &types.ToolContext{ToolUseId: "tu-goal-blocked"}, nil, nil, nil); err == nil {
		t.Fatal("goal_met succeeded with an unverified required criterion")
	} else if !strings.Contains(err.Error(), "goal_met blocked by unverified criteria") || !strings.Contains(err.Error(), "crt_gate") {
		t.Fatalf("unexpected goal_met block error: %v", err)
	}
	still, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if still.Status == platform.TaskDone {
		t.Fatalf("blocked goal_met must not mark task done: %+v", still)
	}

	evidencePayload, _ := json.Marshal(map[string]any{
		"title":       "Exploit response",
		"kind":        "http",
		"host":        "api.example.com",
		"source_tool": "http_request",
		"content":     `{"proof":"reproducible"}`,
	})
	evResult, err := world[toolRecordEvidence].Call(ctx, evidencePayload, &types.ToolContext{ToolUseId: "tu-ev"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("record_evidence: %v", err)
	}
	evidenceID := fieldValue(t, fmt.Sprint(evResult.Output), "evidence_id")
	if evidenceID == "" {
		t.Fatalf("missing evidence id in %v", evResult)
	}

	verifyPayload, _ := json.Marshal(map[string]any{
		"action":       "upsert_criterion",
		"criterion_id": "crt_gate",
		"status":       "verified",
		"evidence_ids": []string{evidenceID},
	})
	// Model-authored text evidence must not self-verify the criterion: only a
	// trusted deterministic_rule/operator verification can do that.
	if _, err := world[toolManageCriteria].Call(ctx, verifyPayload, &types.ToolContext{ToolUseId: "tu-self-verify"}, nil, nil, nil); err == nil {
		t.Fatal("criterion was marked verified using untrusted model-authored text evidence")
	} else if !strings.Contains(err.Error(), "deterministic_rule or operator") {
		t.Fatalf("unexpected self-verify rejection: %v", err)
	}
	// The operator verifies the evidence out-of-band (CLI `pwnterm evidence verify`).
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evidenceID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("operator verify evidence: %v", err)
	}
	if _, err := world[toolManageCriteria].Call(ctx, verifyPayload, &types.ToolContext{ToolUseId: "tu-verify"}, nil, nil, nil); err != nil {
		t.Fatalf("verify criterion with evidence: %v", err)
	}

	if _, err := goalTool.Call(ctx, goalPayload, &types.ToolContext{ToolUseId: "tu-goal-ok"}, nil, nil, nil); err != nil {
		t.Fatalf("goal_met after criteria verified: %v", err)
	}
	updated, err := service.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Status != platform.TaskDone || updated.AutoRun {
		t.Fatalf("task should be done with auto-run off after gate passes: %+v", updated)
	}
}

func TestHTTPRequestToolEnforcesScopeAndRecordsTraffic(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Labs", "yes")
		_, _ = io.WriteString(w, "in-scope body")
	}))
	defer target.Close()

	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "http", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-http"); err != nil {
		t.Fatal(err)
	}
	tools := map[string]types.Tool{}
	for _, candidate := range NewPlatformTools(service, "session-http") {
		tools[candidate.Name()] = candidate
	}
	httpTool := tools[toolHTTPRequest]
	if httpTool == nil {
		t.Fatal("http_request not registered")
	}
	payload, _ := json.Marshal(map[string]any{"url": target.URL + "/probe", "headers": map[string]string{"X-Test": "1"}})
	result, err := httpTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-h"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("http_request: %v", err)
	}
	output := fmt.Sprint(result.Output)
	if !strings.Contains(output, "HTTP 200") || !strings.Contains(output, "in-scope body") || !strings.Contains(output, "traffic trf_") {
		t.Fatalf("unexpected output: %s", output)
	}
	traffic, err := service.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(traffic) != 1 {
		t.Fatalf("traffic = %d, %v", len(traffic), err)
	}
	if traffic[0].Source != "tool" || traffic[0].StatusCode != 200 || traffic[0].RequestBody != "" {
		t.Fatalf("recorded exchange wrong: %+v", traffic[0])
	}
	if !strings.Contains(traffic[0].ResponseHeaders, "X-Labs: yes") {
		t.Fatalf("response headers not recorded: %+v", traffic[0])
	}

	// Out-of-scope targets are refused before any request is made.
	blocked, _ := json.Marshal(map[string]any{"url": "https://example.com/"})
	if _, err := httpTool.Call(ctx, blocked, &types.ToolContext{}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("out-of-scope request should be refused, got %v", err)
	}

	// A task without scope refuses everything until scope is added.
	bare, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "no scope"})
	if err := service.Store().SetTaskSession(ctx, bare.ID, "session-bare"); err != nil {
		t.Fatal(err)
	}
	bareTools := map[string]types.Tool{}
	for _, candidate := range NewPlatformTools(service, "session-bare") {
		bareTools[candidate.Name()] = candidate
	}
	if _, err := bareTools[toolHTTPRequest].Call(ctx, payload, &types.ToolContext{}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "no authorized scope") {
		t.Fatalf("unscoped task should be refused, got %v", err)
	}
}

func TestAddTaskScopeTool(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "scope", Scope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-scope"); err != nil {
		t.Fatal(err)
	}
	var scopeTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-scope") {
		if candidate.Name() == toolAddTaskScope {
			scopeTool = candidate
		}
	}
	if scopeTool == nil {
		t.Fatal("add_task_scope not registered")
	}

	// Already-covered target is a no-op.
	covered, _ := json.Marshal(map[string]any{"target": "api.example.com"})
	if _, err := scopeTool.Call(ctx, covered, &types.ToolContext{}, nil, nil, nil); err != nil {
		t.Fatalf("covered target: %v", err)
	}
	updated, _ := service.Store().GetTask(ctx, task.ID)
	if len(updated.Scope) != 1 {
		t.Fatalf("covered target should not be duplicated: %v", updated.Scope)
	}

	// Denied expansion leaves the scope untouched.
	deny := func(context.Context, string, json.RawMessage) (*types.PermissionDecision, error) {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorDeny}, nil
	}
	expand, _ := json.Marshal(map[string]any{"target": "10.0.0.0/24", "reason": "internal pivot"})
	if _, err := scopeTool.Call(ctx, expand, &types.ToolContext{}, deny, nil, nil); err == nil {
		t.Fatal("denied expansion should fail")
	}
	updated, _ = service.Store().GetTask(ctx, task.ID)
	if len(updated.Scope) != 1 {
		t.Fatalf("denied expansion mutated scope: %v", updated.Scope)
	}

	// Approved expansion persists and is recorded.
	allow := func(context.Context, string, json.RawMessage) (*types.PermissionDecision, error) {
		return &types.PermissionDecision{Behavior: types.PermissionBehaviorAllow}, nil
	}
	if _, err := scopeTool.Call(ctx, expand, &types.ToolContext{}, allow, nil, nil); err != nil {
		t.Fatalf("approved expansion: %v", err)
	}
	updated, _ = service.Store().GetTask(ctx, task.ID)
	if len(updated.Scope) != 2 || updated.Scope[1] != "10.0.0.0/24" {
		t.Fatalf("scope not expanded: %v", updated.Scope)
	}
	activity, _ := service.Store().ListActivity(ctx, task.ID, 0, 10)
	found := false
	for _, item := range activity {
		if strings.Contains(item.Title, "新增授权范围") {
			found = true
		}
	}
	if !found {
		t.Fatalf("scope activity missing: %+v", activity)
	}
}

func TestRecordRetestTool(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "retest", Scope: []string{"example.com"}})
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-retest"); err != nil {
		t.Fatal(err)
	}
	finding, err := service.Store().CreateFinding(ctx, platform.Finding{TaskID: task.ID, Title: "SQLi", Severity: "high", Target: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var retestTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-retest") {
		if candidate.Name() == toolRecordRetest {
			retestTool = candidate
		}
	}
	if retestTool == nil {
		t.Fatal("record_retest not registered")
	}
	payload, _ := json.Marshal(map[string]any{"finding_id": finding.ID, "result": "fixed", "note": "patched"})
	if _, err := retestTool.Call(ctx, payload, &types.ToolContext{}, nil, nil, nil); err != nil {
		t.Fatalf("record_retest: %v", err)
	}
	updated, _ := service.Store().GetFinding(ctx, finding.ID)
	if updated.Status != platform.FindingFixed || updated.RetestCount != 1 {
		t.Fatalf("finding not updated: %+v", updated)
	}

	// A finding from another task must be rejected.
	other, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "other"})
	otherFinding, _ := service.Store().CreateFinding(ctx, platform.Finding{TaskID: other.ID, Title: "other", Severity: "low"})
	badPayload, _ := json.Marshal(map[string]any{"finding_id": otherFinding.ID, "result": "fixed"})
	if _, err := retestTool.Call(ctx, badPayload, &types.ToolContext{}, nil, nil, nil); err == nil {
		t.Fatal("cross-task retest should fail")
	}
}

func TestUntestedAssetsTool(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "coverage"})
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-cov"); err != nil {
		t.Fatal(err)
	}
	tested, _ := service.Store().UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: "url", Value: "https://a.example.com", URL: "https://a.example.com"})
	pending, _ := service.Store().UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: "domain", Value: "b.example.com"})
	if _, err := service.Store().AddTraffic(ctx, platform.Traffic{TaskID: task.ID, Method: "GET", URL: tested.URL, Host: "a.example.com"}); err != nil {
		t.Fatal(err)
	}
	var tool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-cov") {
		if candidate.Name() == toolUntestedAssets {
			tool = candidate
		}
	}
	if tool == nil {
		t.Fatal("list_untested_assets not registered")
	}
	result, err := tool.Call(ctx, json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "tu-c"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	output := fmt.Sprint(result.Output)
	if !strings.Contains(output, "Coverage: 1/2") || !strings.Contains(output, pending.Value) {
		t.Fatalf("unexpected coverage output: %s", output)
	}
	if strings.Contains(output, tested.URL) {
		t.Fatalf("tested asset should not be listed as untested: %s", output)
	}
}

func TestUntestedAssetsToolReportsEndpointRoleCoverage(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, _ := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "endpoint role coverage"})
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-endpoint-cov"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().UpsertIdentity(ctx, platform.Identity{TaskID: task.ID, RoleName: "admin", Kind: "bearer"}); err != nil {
		t.Fatal(err)
	}
	for _, asset := range []platform.Asset{
		{TaskID: task.ID, Type: platform.AssetEndpoint, Value: "GET /api/v1/me", Tags: []string{"openapi"}},
		{TaskID: task.ID, Type: platform.AssetEndpoint, Value: "GET /api/v1/admin/users", Tags: []string{"openapi", "blocked"}},
		{TaskID: task.ID, Type: platform.AssetEndpoint, Value: "GET /api/v1/legacy", Tags: []string{"openapi", "excluded"}},
	} {
		if _, err := service.Store().UpsertAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.Store().AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "http://127.0.0.1:8080/api/v1/me", Path: "/api/v1/me",
		StatusCode: 200, IdentityRole: "admin",
	}); err != nil {
		t.Fatal(err)
	}

	var tool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-endpoint-cov") {
		if candidate.Name() == toolUntestedAssets {
			tool = candidate
		}
	}
	if tool == nil {
		t.Fatal("list_untested_assets not registered")
	}
	result, err := tool.Call(ctx, json.RawMessage(`{}`), &types.ToolContext{ToolUseId: "tu-c"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	output := fmt.Sprint(result.Output)
	if !strings.Contains(output, "Endpoint×role coverage: 1/4 authorized cells tested (25%), 1 untested, 2 blocked, 2 excluded; roles=admin,unauth.") {
		t.Fatalf("endpoint role summary missing/wrong: %s", output)
	}
	for _, want := range []string{
		"- GET /api/v1/me [role=unauth]\n",
		"- GET /api/v1/admin/users [role=admin] — blocked",
		"- GET /api/v1/legacy [role=admin] — excluded",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("endpoint role output missing %q: %s", want, output)
		}
	}
	if strings.Contains(output, "- GET /api/v1/me [role=admin]") {
		t.Fatalf("tested endpoint cell must not be listed as untested: %s", output)
	}
	// The excluded/blocked endpoint assets are path-level and must not leak
	// into the host-level asset coverage above.
	if !strings.Contains(output, "Coverage: 0/0 assets touched") {
		t.Fatalf("endpoint assets leaked into host asset coverage: %s", output)
	}
}

func TestHTTPRequestToolRedactsSecretsAndChecksRedirectScope(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://example.com/outside", http.StatusFound)
			return
		}
		w.Header().Set("Set-Cookie", "session=topsecret; Path=/; HttpOnly")
		w.Header().Set("X-Test", "ok")
		_, _ = io.WriteString(w, "ok")
	}))
	defer target.Close()

	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "http-redact", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-redact"); err != nil {
		t.Fatal(err)
	}
	var httpTool types.Tool
	for _, candidate := range NewPlatformTools(service, "session-redact") {
		if candidate.Name() == toolHTTPRequest {
			httpTool = candidate
		}
	}
	if httpTool == nil {
		t.Fatal("http_request not registered")
	}
	payload, _ := json.Marshal(map[string]any{
		"url":     target.URL + "/probe?token=supersecret&ok=1",
		"headers": map[string]string{"Authorization": "Bearer sk-secret", "X-Test": "1"},
	})
	result, err := httpTool.Call(ctx, payload, &types.ToolContext{ToolUseId: "tu-redact"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("http_request: %v", err)
	}
	output := fmt.Sprint(result.Output)
	if strings.Contains(output, "topsecret") || !strings.Contains(output, "session=<redacted>") {
		t.Fatalf("response header not redacted in output: %s", output)
	}
	traffic, err := service.Store().ListTraffic(ctx, platform.TrafficFilter{TaskID: task.ID})
	if err != nil || len(traffic) != 1 {
		t.Fatalf("traffic = %d, %v", len(traffic), err)
	}
	if strings.Contains(traffic[0].URL, "supersecret") || !strings.Contains(traffic[0].URL, "ok=1") {
		t.Fatalf("query token not redacted: %+v", traffic[0])
	}
	if strings.Contains(traffic[0].RequestHeaders, "sk-secret") || !strings.Contains(traffic[0].RequestHeaders, "Bearer <redacted>") {
		t.Fatalf("request Authorization not redacted: %+v", traffic[0])
	}
	if strings.Contains(traffic[0].ResponseHeaders, "topsecret") || !strings.Contains(traffic[0].ResponseHeaders, "session=<redacted>") {
		t.Fatalf("response Set-Cookie not redacted: %+v", traffic[0])
	}

	redirectPayload, _ := json.Marshal(map[string]any{
		"url":              target.URL + "/redirect",
		"follow_redirects": true,
	})
	if _, err := httpTool.Call(ctx, redirectPayload, &types.ToolContext{}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("off-scope redirect should fail, got %v", err)
	}
}

func TestPlatformReadToolsAreReadOnlyAndParallelSafe(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "readonly", Scope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = service.Store().SetTaskSession(ctx, task.ID, "session-ro")
	for _, candidate := range NewPlatformTools(service, "session-ro") {
		switch candidate.Name() {
		case toolListFindings, toolListAssets, toolUntestedAssets:
			if !candidate.IsReadOnly(nil) || !candidate.IsConcurrencySafe(nil) {
				t.Fatalf("%s should be read-only and concurrency safe", candidate.Name())
			}
		case toolReportFinding, toolInsertAssets:
			if candidate.IsReadOnly(nil) || candidate.IsConcurrencySafe(nil) {
				t.Fatalf("%s should remain a write tool", candidate.Name())
			}
		}
	}
}
