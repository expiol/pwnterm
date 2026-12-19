package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func evidenceByID(t *testing.T, store *platform.Store, taskID, evidenceID string) platform.Evidence {
	t.Helper()
	items, err := store.ListEvidence(context.Background(), taskID, "", 200)
	if err != nil {
		t.Fatalf("ListEvidence: %v", err)
	}
	for _, ev := range items {
		if ev.ID == evidenceID {
			return ev
		}
	}
	t.Fatalf("evidence %s not found in %d rows", evidenceID, len(items))
	return platform.Evidence{}
}

// TestRecordEvidenceTrustClassification covers requirement A: only real
// traffic_id/artifact_id captures are TrustTarget; pure model-authored text is
// TrustAgent and must never promote a finding (even when passed as evd_ to
// report_finding). It also asserts no agent tool exposes operator verification.
func TestRecordEvidenceTrustClassification(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "evidence trust", Scope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	world := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))

	// 1. Pure model text -> TrustAgent.
	textOut := mustInvokeV2Tool(t, world[toolRecordEvidence], map[string]any{
		"title": "Model wrote this", "kind": "http", "host": "api.example.com",
		"source_tool": "http_request", "content": "HTTP/1.1 200 OK\n{\"admin\":true}",
	})
	textEvID := fieldValue(t, textOut, "evidence_id")
	textEv := evidenceByID(t, store, task.ID, textEvID)
	if textEv.Trust != platform.TrustAgent {
		t.Fatalf("pure model text evidence trust = %q, want %q", textEv.Trust, platform.TrustAgent)
	}

	// 2. Real traffic snapshot -> TrustTarget.
	tr, err := store.AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://api.example.com/admin", Host: "api.example.com",
		StatusCode: 200, ResponseBody: `{"admin":true}`, Source: "egress_proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	trOut := mustInvokeV2Tool(t, world[toolRecordEvidence], map[string]any{"traffic_id": tr.ID, "title": "captured admin"})
	trEv := evidenceByID(t, store, task.ID, fieldValue(t, trOut, "evidence_id"))
	if trEv.Trust != platform.TrustTarget {
		t.Fatalf("traffic evidence trust = %q, want %q", trEv.Trust, platform.TrustTarget)
	}

	// 3. Real artifact -> TrustTarget.
	art, err := store.SaveArtifact(ctx, platform.Artifact{TaskID: task.ID, ToolName: "browser", Kind: "raw_output"}, []byte("raw captured artifact bytes"))
	if err != nil {
		t.Fatal(err)
	}
	artOut := mustInvokeV2Tool(t, world[toolRecordEvidence], map[string]any{"artifact_id": art.ID, "title": "artifact proof"})
	artEv := evidenceByID(t, store, task.ID, fieldValue(t, artOut, "evidence_id"))
	if artEv.Trust != platform.TrustTarget || artEv.ArtifactID != art.ID {
		t.Fatalf("artifact evidence = %+v, want TrustTarget bound to artifact", artEv)
	}

	// 4. report_finding using the model-text evd_ must stay a candidate: the
	// old TrustTarget bypass (model text -> evd_ -> verified) is closed.
	session := "session-trust"
	if err := store.SetTaskSession(ctx, task.ID, session); err != nil {
		t.Fatal(err)
	}
	service := platform.NewService(store)
	reportTool := findPlatformTool(t, service, session, toolReportFinding)
	out, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "Admin panel via model text", "severity": "high", "target": "api.example.com",
		"evidence_ids": []string{textEvID},
	})
	if !strings.Contains(out, "Candidate finding recorded") || strings.Contains(strings.ToLower(out), "verified finding recorded") {
		t.Fatalf("model-text evd_ must not verify a finding: %s", out)
	}
	findings, err := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %+v (err %v), want 1", findings, err)
	}
	if findings[0].Status != platform.FindingCandidate {
		t.Fatalf("finding status = %q, want candidate", findings[0].Status)
	}
	truth, err := store.EvaluateFindingVerification(ctx, findings[0])
	if err != nil || truth.Verified || truth.Level != platform.VerificationCandidate {
		t.Fatalf("model-text evidence must not verify finding: %+v (err %v)", truth, err)
	}

	// 5. No agent-facing tool can record an operator/deterministic verification.
	for _, tool := range append(NewPlatformTools(service, session), NewWorldV2Tools(store, func() string { return task.ID }, nil)...) {
		name := strings.ToLower(tool.Name())
		if strings.Contains(name, "verify") || strings.Contains(name, "verification") {
			t.Fatalf("agent tool %q exposes verification authority", tool.Name())
		}
	}
}
