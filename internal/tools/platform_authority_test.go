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

func findPlatformTool(t *testing.T, service *platform.Service, sessionID, name string) types.Tool {
	t.Helper()
	for _, candidate := range NewPlatformTools(service, sessionID) {
		if candidate.Name() == name {
			return candidate
		}
	}
	t.Fatalf("platform tool %s not registered", name)
	return nil
}

func callReportFinding(t *testing.T, tool types.Tool, payload map[string]any) (string, *types.ToolResult) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	result, err := tool.Call(context.Background(), raw, &types.ToolContext{ToolUseId: "tu-authority"}, nil, nil, nil)
	if err != nil {
		t.Fatalf("report_finding call failed: %v", err)
	}
	return fmt.Sprint(result.Output), result
}

// TestReportFindingToolDoesNotMintEvidenceFromInlineText is the P0-0
// regression: model-authored inline Request/Response/Reproduction must never
// become TrustTarget evidence, and the finding must be an unverified candidate
// that is reported only in the appendix.
func TestReportFindingToolDoesNotMintEvidenceFromInlineText(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "authority", Scope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-authority"); err != nil {
		t.Fatal(err)
	}
	var events []platform.NotifyEvent
	service.SetNotifyHook(func(ev platform.NotifyEvent) {
		events = append(events, ev)
	})
	reportTool := findPlatformTool(t, service, "session-authority", toolReportFinding)

	output, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "Admin panel exposed", "severity": "high", "target": "example.com",
		"url":          "https://example.com/admin",
		"description":  "Model says the admin panel is exposed.",
		"impact":       "Full administrative access.",
		"reproduction": "curl -s https://example.com/admin",
		"request":      "GET /admin HTTP/1.1\nHost: example.com",
		"response":     "HTTP/1.1 200 OK\n\nWelcome admin",
		"evidence":     "HTTP 200", // unknown field: must not be treated as evidence
		"evidence_ids": []string{"trf_missing", "evd_missing", "not-a-real-id"},
	})
	if strings.Contains(strings.ToLower(output), "verified finding recorded") {
		t.Fatalf("model-only finding must not be reported as verified: %s", output)
	}
	if !strings.Contains(output, "Candidate finding recorded") || !strings.Contains(output, "UNVERIFIED") {
		t.Fatalf("output should truthfully label the candidate: %s", output)
	}
	if !strings.Contains(output, "ignored non-evidence refs") {
		t.Fatalf("unknown evidence refs should be reported as ignored: %s", output)
	}

	// No evidence may be minted from inline text.
	evidence, err := service.Store().ListEvidence(ctx, task.ID, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(evidence) != 0 {
		t.Fatalf("report_finding minted %d evidence row(s) from model-authored text: %+v", len(evidence), evidence)
	}

	findings, err := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %d (err %v), want 1", len(findings), err)
	}
	finding := findings[0]
	if finding.Status != platform.FindingCandidate {
		t.Fatalf("new finding status = %q, want %q (candidate)", finding.Status, platform.FindingCandidate)
	}
	// Inline data is kept as untrusted narrative fields on the finding.
	if finding.Request == "" || finding.Response == "" || finding.Reproduction == "" {
		t.Fatalf("inline finding fields should be preserved as untrusted narrative: %+v", finding)
	}
	truth, err := service.Store().EvaluateFindingVerification(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}
	if truth.Verified || truth.Level != platform.VerificationCandidate {
		t.Fatalf("model-only finding must be an unverified candidate: %+v", truth)
	}

	// Notification wording must not present the candidate as confirmed.
	sawFindingEvent := false
	for _, ev := range events {
		if ev.Kind != platform.NotifyEventFinding {
			continue
		}
		sawFindingEvent = true
		if strings.Contains(ev.Title, "发现 [") && !strings.Contains(ev.Title, "候选发现") {
			t.Fatalf("candidate notification title claims a confirmed finding: %q", ev.Title)
		}
		if !strings.Contains(ev.Text, "candidate") {
			t.Fatalf("candidate notification text should say candidate: %q", ev.Text)
		}
	}
	if !sawFindingEvent {
		t.Fatal("finding notification event not emitted")
	}
	comments, err := service.Store().ListTaskComments(ctx, task.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	sawCandidateMilestone := false
	for _, c := range comments {
		if c.Milestone == "finding_confirmed" {
			t.Fatalf("candidate finding posted a finding_confirmed milestone comment: %s", c.Body)
		}
		if c.Milestone == "finding_candidate" {
			sawCandidateMilestone = true
			if !strings.Contains(c.Body, "未验证候选") || !strings.Contains(c.Body, "不是已确认漏洞") {
				t.Fatalf("candidate comment should clearly state it is unverified: %s", c.Body)
			}
		}
	}
	if !sawCandidateMilestone {
		t.Fatalf("candidate finding did not post a finding_candidate milestone: %+v", comments)
	}

	// Report: candidate appears only in the appendix, never in the verified section.
	report, err := service.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport: %v", err)
	}
	// FindingCount is verified-only: a candidate appears in the appendix and
	// must not be reported as a formal finding.
	if report.FindingCount != 0 {
		t.Fatalf("FindingCount = %d, want 0 (candidates are appendix-only)", report.FindingCount)
	}
	if counts, cerr := service.Store().FindingCounts(ctx, task.ID); cerr != nil || counts.Verified != 0 || counts.Candidates != 1 {
		t.Fatalf("FindingCounts = %+v (err %v), want verified=0 candidates=1", counts, cerr)
	}
	appendixAt := strings.Index(report.Content, "附录：未验证候选")
	if appendixAt < 0 {
		t.Fatalf("markdown report missing the unverified-candidate appendix:\n%s", report.Content)
	}
	if strings.Contains(report.Content[:appendixAt], "Admin panel exposed") {
		t.Fatalf("candidate appeared in the verified findings section:\n%s", report.Content[:appendixAt])
	}
	if !strings.Contains(report.Content[appendixAt:], "Admin panel exposed") {
		t.Fatalf("candidate missing from the appendix:\n%s", report.Content[appendixAt:])
	}
}

// TestReportFindingToolEvidenceAuthority covers the other half of P0-0:
// real traffic evidence still supports a finding, real evidence alone leaves it
// a candidate, LLM verifier_agent claims never promote, and deterministic /
// operator verification promotes to confirmed + verified.
func TestReportFindingToolEvidenceAuthority(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "evidence authority", Scope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-evidence"); err != nil {
		t.Fatal(err)
	}
	reportTool := findPlatformTool(t, service, "session-evidence", toolReportFinding)

	tr1, err := service.Store().AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://example.com/admin", Host: "example.com",
		StatusCode: 200, ResponseBody: "Welcome admin", Source: "tool",
	})
	if err != nil {
		t.Fatal(err)
	}
	// First report with a real trf_ ref: real evidence is created and linked,
	// but without trusted verification the finding is still a candidate.
	out1, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "Admin panel via real traffic", "severity": "high", "target": "example.com",
		"evidence_ids": []string{tr1.ID},
	})
	if !strings.Contains(out1, "Candidate finding recorded") {
		t.Fatalf("real-evidence-only finding should still be a candidate: %s", out1)
	}
	evidence, err := service.Store().ListEvidence(ctx, task.ID, "", 50)
	if err != nil || len(evidence) != 1 {
		t.Fatalf("traffic evidence = %d (err %v), want 1", len(evidence), err)
	}
	ev := evidence[0]
	if ev.Trust != platform.TrustTarget || ev.Kind != platform.EvidenceHTTP {
		t.Fatalf("real traffic evidence should be trusted-target HTTP evidence: %+v", ev)
	}
	findings, _ := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if len(findings) != 1 || findings[0].Status != platform.FindingCandidate {
		t.Fatalf("first finding should be a candidate: %+v", findings)
	}
	firstFinding := findings[0]
	truth, _ := service.Store().EvaluateFindingVerification(ctx, firstFinding)
	if truth.Verified || len(truth.UnverifiedEvidenceIDs) != 1 || truth.UnverifiedEvidenceIDs[0] != ev.ID {
		t.Fatalf("real evidence without trusted verification should be unverified: %+v", truth)
	}

	// An LLM verifier_agent "verified" result must not promote the finding.
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "verifier_agent", Method: "llm_review", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	truth, _ = service.Store().EvaluateFindingVerification(ctx, firstFinding)
	if truth.Verified {
		t.Fatalf("verifier_agent must not verify evidence: %+v", truth)
	}
	// A separate finding backed only by an LLM-"verified" evidence piece must
	// stay a candidate as well.
	trLLM, err := service.Store().AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://example.com/llm", Host: "example.com",
		StatusCode: 200, ResponseBody: "llm claim", Source: "tool",
	})
	if err != nil {
		t.Fatal(err)
	}
	outAgent, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "LLM-verified claim", "severity": "medium", "target": "example.com",
		"evidence_ids": []string{trLLM.ID},
	})
	if !strings.Contains(outAgent, "Candidate finding recorded") {
		t.Fatalf("verifier_agent-only evidence should yield a candidate: %s", outAgent)
	}
	evidence, _ = service.Store().ListEvidence(ctx, task.ID, "", 50)
	var evLLM platform.Evidence
	for _, item := range evidence {
		if item.Meta != nil && item.Meta.HTTP != nil && item.Meta.HTTP.TrafficID == trLLM.ID {
			evLLM = item
		}
	}
	if evLLM.ID == "" {
		t.Fatalf("LLM-claim traffic evidence not found: %+v", evidence)
	}
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: evLLM.ID, VerifiedBy: "verifier_agent", Method: "llm_review", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	truth, _ = service.Store().EvaluateFindingVerification(ctx, firstFinding)
	if truth.Verified {
		t.Fatalf("verifier_agent must not verify evidence: %+v", truth)
	}

	// A deterministic built-in oracle result promotes the evidence.
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "deterministic_rule", Method: platform.OracleMethod(platform.OracleBolaDiff), Result: "verified",
		Details: `{"oracleId":"bola-diff","version":1,"verdict":"vulnerable"}`,
	}); err != nil {
		t.Fatal(err)
	}
	truth, _ = service.Store().EvaluateFindingVerification(ctx, firstFinding)
	if !truth.Verified || truth.Level != platform.VerificationVerified {
		t.Fatalf("deterministic_rule verification should verify findings backed by the evidence: %+v", truth)
	}
	// Re-reporting against the verified evidence now yields a confirmed + verified finding.
	out2, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "Oracle-verified admin panel", "severity": "high", "target": "example.com",
		"evidence_ids": []string{ev.ID},
	})
	if !strings.Contains(out2, "Verified finding recorded") {
		t.Fatalf("finding backed by verified evidence should be reported as verified: %s", out2)
	}
	findings, _ = service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	var oracleFinding *platform.Finding
	for i := range findings {
		if findings[i].Title == "Oracle-verified admin panel" {
			oracleFinding = &findings[i]
		}
	}
	if oracleFinding == nil {
		t.Fatalf("oracle-verified finding not recorded: %+v", findings)
	}
	if oracleFinding.Status != platform.FindingConfirmed {
		t.Fatalf("verified finding status = %q, want confirmed", oracleFinding.Status)
	}

	// An unverified real-traffic finding stays in the candidate appendix.
	tr2, err := service.Store().AddTraffic(ctx, platform.Traffic{
		TaskID: task.ID, Method: "GET", URL: "https://example.com/other", Host: "example.com",
		StatusCode: 200, ResponseBody: "other", Source: "tool",
	})
	if err != nil {
		t.Fatal(err)
	}
	out3, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "Unverified other claim", "severity": "low", "target": "example.com",
		"evidence_ids": []string{tr2.ID},
	})
	if !strings.Contains(out3, "Candidate finding recorded") {
		t.Fatalf("unverified traffic finding should be a candidate: %s", out3)
	}

	report, err := service.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport: %v", err)
	}
	appendixAt := strings.Index(report.Content, "附录：未验证候选")
	if appendixAt < 0 {
		t.Fatalf("report missing candidate appendix")
	}
	verifiedSection, appendix := report.Content[:appendixAt], report.Content[appendixAt:]
	if !strings.Contains(verifiedSection, "Oracle-verified admin panel") || !strings.Contains(verifiedSection, "Admin panel via real traffic") {
		t.Fatalf("verified finding missing from formal findings section:\n%s", verifiedSection)
	}
	if strings.Contains(verifiedSection, "Unverified other claim") || strings.Contains(verifiedSection, "LLM-verified claim") {
		t.Fatalf("candidates leaked into the verified findings section:\n%s", verifiedSection)
	}
	if !strings.Contains(appendix, "Unverified other claim") || !strings.Contains(appendix, "LLM-verified claim") ||
		strings.Contains(appendix, "Oracle-verified admin panel") || strings.Contains(appendix, "Admin panel via real traffic") {
		t.Fatalf("candidate appendix wrong:\n%s", appendix)
	}
	// firstFinding and the oracle finding both link the deterministic-verified
	// evidence -> 2 verified; LLM-claim and other claim -> 2 candidates.
	if report.FindingCount != 2 {
		t.Fatalf("FindingCount = %d, want 2 (verified only; 2 candidates are appendix-only)", report.FindingCount)
	}
	if counts, cerr := service.Store().FindingCounts(ctx, task.ID); cerr != nil || counts.Verified != 2 || counts.Candidates != 2 || counts.Total != 4 {
		t.Fatalf("FindingCounts = %+v (err %v), want verified=2 candidates=2 total=4", counts, cerr)
	}
}

// TestReportFindingToolArtifactEvidenceStaysCandidateUntilVerified ensures real
// artifacts are still usable as finding support (they become real evidence)
// without bypassing the verification gate.
func TestReportFindingToolArtifactEvidenceStaysCandidateUntilVerified(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "artifact evidence", Scope: []string{"example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, "session-artifact"); err != nil {
		t.Fatal(err)
	}
	reportTool := findPlatformTool(t, service, "session-artifact", toolReportFinding)

	artifact, err := service.Store().SaveArtifact(ctx, platform.Artifact{
		TaskID: task.ID, ToolName: "browser", Kind: "browser_screenshot",
	}, []byte("screenshot-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := callReportFinding(t, reportTool, map[string]any{
		"title": "Artifact-backed claim", "severity": "medium", "target": "example.com",
		"artifact_ids": []string{artifact.ID},
	})
	if !strings.Contains(out, "Candidate finding recorded") {
		t.Fatalf("artifact-backed finding without trusted verification should be a candidate: %s", out)
	}
	evidence, err := service.Store().ListEvidence(ctx, task.ID, "", 50)
	if err != nil || len(evidence) != 1 {
		t.Fatalf("artifact evidence = %d (err %v), want 1", len(evidence), err)
	}
	ev := evidence[0]
	if ev.ArtifactID != artifact.ID || ev.SHA256 != artifact.SHA256 {
		t.Fatalf("artifact evidence not bound to the real artifact: %+v", ev)
	}
	findings, _ := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	truth, _ := service.Store().EvaluateFindingVerification(ctx, findings[0])
	if truth.Verified || len(truth.UnverifiedEvidenceIDs) != 1 || truth.UnverifiedEvidenceIDs[0] != ev.ID {
		t.Fatalf("artifact evidence without trusted verification should be unverified: %+v", truth)
	}
	// Operator verification promotes both the evidence and the linked finding.
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual_review", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	truth, _ = service.Store().EvaluateFindingVerification(ctx, findings[0])
	if !truth.Verified || truth.Level != platform.VerificationVerified {
		t.Fatalf("operator-verified artifact evidence should verify the finding: %+v", truth)
	}
}
