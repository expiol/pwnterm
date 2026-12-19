package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

// TestSyncReconRegistersPendingTargets: real sync_recon ingestion (httpx JSONL)
// runs through the store.UpsertAsset target-gate hook, so newly discovered
// wildcard-scope subdomains are registered as pending operator approvals.
func TestSyncReconRegistersPendingTargets(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "sync recon target gate", Scope: []string{"*.acme.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	tm := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))
	httpx := strings.Join([]string{
		`{"input":"api.acme.test","url":"https://api.acme.test:443/v1","host":"api.acme.test","ip":"10.0.0.11","port":443,"scheme":"https","status_code":200,"title":"Acme API"}`,
		`{"input":"portal.acme.test","url":"https://portal.acme.test","host":"portal.acme.test","ip":"10.0.0.12","port":443,"scheme":"https","status_code":302,"title":"Portal"}`,
	}, "\n")
	out := mustInvokeV2Tool(t, tm[toolSyncRecon], map[string]any{"format": "httpx_json", "content": httpx})
	if !strings.Contains(out, "parsed=2") {
		t.Fatalf("httpx sync output = %q", out)
	}
	rows, err := store.ListTargetApprovals(ctx, task.ID)
	if err != nil {
		t.Fatalf("ListTargetApprovals: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("target approvals = %+v, want 2 pending hosts", rows)
	}
	for _, row := range rows {
		if row.State != platform.TargetStatePending || row.Source != platform.TargetSourceDiscovery {
			t.Fatalf("sync_recon target row = %+v, want pending/discovery", row)
		}
		if row.Host != "api.acme.test" && row.Host != "portal.acme.test" {
			t.Fatalf("unexpected target host %q", row.Host)
		}
		blocked, _, berr := store.TargetGateBlocksHypothesis(ctx, task.ID, "https://"+row.Host+"/")
		if berr != nil || !blocked {
			t.Fatalf("discovered host %s not blocked by target gate (blocked=%v err=%v)", row.Host, blocked, berr)
		}
	}

	// An exact include scope still auto-approves the enumerated host: sync_recon
	// registers it approved with source=scope_include.
	exactTask, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "sync recon exact", Scope: []string{"api.acme.test"}})
	if err != nil {
		t.Fatalf("CreateTask exact: %v", err)
	}
	exactTools := v2ToolMap(NewWorldV2Tools(store, func() string { return exactTask.ID }, nil))
	mustInvokeV2Tool(t, exactTools[toolSyncRecon], map[string]any{"format": "httpx_json", "content": httpx})
	row, err := store.GetTargetApproval(ctx, exactTask.ID, "api.acme.test")
	if err != nil || row.State != platform.TargetStateApproved || row.Source != platform.TargetSourceScopeInclude {
		t.Fatalf("exact-scope sync_recon target = %+v (err %v), want approved/scope_include", row, err)
	}
}

// TestHypothesisToolsExposeDependenciesReadinessAndGrade checks propose_hypothesis
// depends_on (schema + call), list_hypotheses depends_on/ready/evidence/blockers,
// immutability of depends_on via update_hypothesis, and the evidence grade.
func TestHypothesisToolsExposeDependenciesReadinessAndGrade(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "hypothesis tool visibility", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	set := &platformToolset{service: svc, sessionID: "sess_p1_tools", boundTaskID: task.ID}
	tm := v2ToolMap(NewWorkbenchTools(set, nil))
	propose := tm[toolProposeHypothesis]
	update := tm[toolUpdateHypothesis]
	list := tm[toolListHypotheses]
	if propose == nil || update == nil || list == nil {
		t.Fatalf("workbench hypothesis tools missing: %v", sortedToolNames(tm))
	}
	if _, ok := propose.InputSchema().Properties["depends_on"]; !ok {
		t.Fatalf("propose_hypothesis schema missing depends_on")
	}
	if _, ok := update.InputSchema().Properties["depends_on"]; ok {
		t.Fatalf("update_hypothesis schema must not accept depends_on (immutable)")
	}

	rootOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "root investigation", "target_value": "http://127.0.0.1/", "priority": 10,
	})
	rootID := fieldValue(t, rootOut, "id")
	if rootID == "" {
		t.Fatalf("propose root output has no id: %q", rootOut)
	}
	childOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "child investigation", "target_value": "http://127.0.0.1/admin", "priority": 90,
		"depends_on": []string{rootID},
	})
	childID := fieldValue(t, childOut, "id")
	if childID == "" || childID == rootID {
		t.Fatalf("propose child output = %q", childOut)
	}

	// list_hypotheses shows the dependency, not-ready state, grade and blocker.
	listOut := mustInvokeV2Tool(t, list, map[string]any{})
	for _, want := range []string{
		"id=" + childID,
		"depends_on=[" + rootID + "]",
		"ready=false",
		"evidence=possible",
		"blockers: dependency " + rootID + " is pending",
	} {
		if !strings.Contains(listOut, want) {
			t.Fatalf("list_hypotheses output missing %q:\n%s", want, listOut)
		}
	}

	// Invalid dependency is rejected with a clear error.
	raw, _ := json.Marshal(map[string]any{"title": "bad dep", "depends_on": []string{"hyp_missing_p1"}})
	if _, cerr := invokeV2Tool(t, propose, map[string]any{"title": "bad dep", "depends_on": []string{"hyp_missing_p1"}}); cerr == nil || !strings.Contains(cerr.Error(), "dependency") {
		t.Fatalf("propose invalid dependency error = %v (raw=%s), want dependency error", cerr, raw)
	}

	// The root is marked verified by the model: child still not ready and its
	// blocker explains the missing trusted evidence (grade=possible).
	mustInvokeV2Tool(t, update, map[string]any{
		"hypothesis_id": rootID, "status": "verified", "conclusion": "model claim only",
	})
	listOut = mustInvokeV2Tool(t, list, map[string]any{})
	if !strings.Contains(listOut, "ready=false") || !strings.Contains(listOut, "no trusted evidence") ||
		!strings.Contains(listOut, "evidence=possible") {
		t.Fatalf("list after model-only verified root =\n%s", listOut)
	}

	// Adding depends_on through update_hypothesis cannot change the stored list.
	mustInvokeV2Tool(t, update, map[string]any{
		"hypothesis_id": childID, "status": "pending", "depends_on": []string{},
	})
	storedChild, err := store.GetHypothesis(ctx, childID)
	if err != nil || len(storedChild.DependsOn) != 1 || storedChild.DependsOn[0] != rootID {
		t.Fatalf("update_hypothesis changed depends_on: %+v (err %v)", storedChild.DependsOn, err)
	}

	// Operator-verified evidence linked to the root: root becomes evidence_backed
	// and the child becomes ready.
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, Kind: platform.EvidenceHTTP, Title: "root proof",
		Content: "HTTP/1.1 200 OK\nproof", SourceTool: "http_request", Host: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, platform.EvidenceLink{
		EvidenceID: ev.ID, TargetKind: "hypothesis", TargetID: rootID, Relation: "supports", CreatedBy: "agent",
	}); err != nil {
		t.Fatalf("LinkEvidence: %v", err)
	}
	if _, err := svc.RecordTrustedEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: platform.VerifierOperator,
		Method: "operator_cli", Result: "verified", Details: "operator verified root proof",
	}); err != nil {
		t.Fatalf("RecordTrustedEvidenceVerification: %v", err)
	}
	listOut = mustInvokeV2Tool(t, list, map[string]any{})
	if !strings.Contains(listOut, "evidence=evidence_backed") || !strings.Contains(listOut, "ready=true") {
		t.Fatalf("list after trusted root evidence =\n%s", listOut)
	}
	if strings.Contains(listOut, "blockers: dependency "+rootID) {
		t.Fatalf("ready child still reports a dependency blocker:\n%s", listOut)
	}
	// Filter by status keeps the derived fields.
	pendingOut := mustInvokeV2Tool(t, list, map[string]any{"status": "pending"})
	if !strings.Contains(pendingOut, "id="+childID) || !strings.Contains(pendingOut, "depends_on=["+rootID+"]") || !strings.Contains(pendingOut, "ready=true") {
		t.Fatalf("status-filtered list_hypotheses =\n%s", pendingOut)
	}
}

// TestConfigureEngagementFallbackRejectsTargetGateMutation: the headless
// fallback has no way to obtain the interactive-only operator confirmation, so
// it must reject target_gate_enabled instead of silently applying it.
func TestConfigureEngagementFallbackRejectsTargetGateMutation(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "fallback target gate", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	set := &platformToolset{service: svc, sessionID: "sess_p1_fallback", boundTaskID: task.ID}
	tool := NewConfigureEngagementTool(nil, set)
	if tool == nil {
		t.Fatal("NewConfigureEngagementTool fallback returned nil")
	}
	raw := json.RawMessage(`{"action":"start_or_update","target_gate_enabled":false}`)
	if _, cerr := tool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu_p1"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "interactive operator confirmation") {
		t.Fatalf("fallback target_gate_enabled error = %v, want interactive-confirmation rejection", cerr)
	}
	fresh, _ := store.GetTask(ctx, task.ID)
	if !fresh.TargetGateEnabled {
		t.Fatalf("fallback silently disabled the target gate")
	}
}
