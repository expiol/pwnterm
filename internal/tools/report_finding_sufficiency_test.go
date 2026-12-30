package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestReportFindingQuoteAndControlSufficiency(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "finding sufficiency", Scope: []string{"api.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	session := "session-sufficiency"
	if err := store.SetTaskSession(ctx, task.ID, session); err != nil {
		t.Fatal(err)
	}
	world := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))
	supportTraffic, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://api.example.test/admin", Host: "api.example.test",
		StatusCode: 200, ResponseBody: `{"admin":true}`, Source: "egress_proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	controlTraffic, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://api.example.test/admin", Host: "api.example.test",
		StatusCode: 401, ResponseBody: `{"error":"unauthorized"}`, Source: "egress_proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	recOut := mustInvokeV2Tool(t, world[toolRecordEvidence], map[string]any{"traffic_id": supportTraffic.ID, "title": "admin proof"})
	supportEvidenceID := fieldValue(t, recOut, "evidence_id")
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: supportEvidenceID, VerifiedBy: platform.VerifierOperator,
		Method: "test_operator", Result: "verified", Details: "operator reviewed proof",
	}); err != nil {
		t.Fatal(err)
	}
	service := platform.NewService(store)
	reportTool := findPlatformTool(t, service, session, toolReportFinding)
	payload := map[string]any{
		"title": "BOLA: admin object readable", "severity": "high", "target": "api.example.test",
		"claim_type": "authz", "quote": `"admin":true`, "control_request": "unauthenticated baseline",
		"control_evidence_ids": []string{controlTraffic.ID}, "evidence_ids": []string{supportEvidenceID},
	}
	raw, _ := json.Marshal(payload)
	res, err := reportTool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu-suff"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("report_finding: %v", err)
	}
	out := fmt.Sprint(res.Output)
	if !strings.Contains(out, "Verified finding recorded") || !strings.Contains(out, "proofLevel=quote_and_control") {
		t.Fatalf("authz sufficiency output = %s", out)
	}

	// A mismatched quote is rejected before a finding is created.
	bad := map[string]any{
		"title": "bad quote", "severity": "high", "target": "api.example.test",
		"claim_type": "other", "quote": "NOT_IN_EVIDENCE", "evidence_ids": []string{supportEvidenceID},
	}
	raw, _ = json.Marshal(bad)
	if _, err := reportTool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu-bad-quote"}, nil, nil, nil); err == nil {
		t.Fatal("report_finding accepted a quote that is not in bound evidence")
	}

	// High/critical authz without control evidence stays a candidate.
	missingControl := map[string]any{
		"title": "authz without control", "severity": "high", "target": "api.example.test",
		"claim_type": "authz", "quote": `"admin":true`, "evidence_ids": []string{supportEvidenceID},
	}
	raw, _ = json.Marshal(missingControl)
	res, err = reportTool.Call(ctx, raw, &types.ToolContext{ToolUseId: "tu-no-control"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("report_finding missing control: %v", err)
	}
	if out := fmt.Sprint(res.Output); !strings.Contains(out, "Candidate finding recorded") || !strings.Contains(strings.ToLower(out), "control") {
		t.Fatalf("missing control output = %s", out)
	}
}
