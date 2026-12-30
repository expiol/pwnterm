package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func newReportFindingNextStepTask(t *testing.T, session string) (*platform.Service, platform.Task) {
	t.Helper()
	service := newPlatformTestStore(t)
	ctx := context.Background()
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "candidate next steps",
		Scope: []string{"api.example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Store().SetTaskSession(ctx, task.ID, session); err != nil {
		t.Fatal(err)
	}
	return service, task
}

// A candidate without real evidence must be told to bind a real exchange first
// (or capture one), and must never be nudged toward inline narrative as proof.
func TestReportFindingCandidateWithoutEvidenceSuggestsBindingRealTraffic(t *testing.T) {
	ctx := context.Background()
	service, task := newReportFindingNextStepTask(t, "session-next-step-none")
	reportTool := findPlatformTool(t, service, "session-next-step-none", toolReportFinding)

	out, _ := callReportFinding(t, reportTool, map[string]any{
		"title":        "Reflected XSS in q",
		"severity":     "medium",
		"target":       "api.example.test",
		"url":          "https://api.example.test/search?q=1",
		"claim_type":   "injection",
		"reproduction": "inline narrative only",
	})
	if !strings.Contains(out, "Candidate finding recorded") {
		t.Fatalf("expected candidate output, got: %s", out)
	}
	for _, want := range []string{
		"record_evidence traffic_id=trf_...",
		"raw_http_request",
		"run_oracle",
		"inline request/response/reproduction narrative is not evidence",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("candidate without evidence output missing %q: %s", want, out)
		}
	}

	findings, err := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("ListFindings: len=%d err=%v", len(findings), err)
	}
	if findings[0].Status != platform.FindingCandidate {
		t.Fatalf("next-step hint must not promote the finding: status=%s", findings[0].Status)
	}
	links, err := service.Store().ListEvidenceLinksForTarget(ctx, "finding", findings[0].ID)
	if err != nil {
		t.Fatalf("ListEvidenceLinks: %v", err)
	}
	if len(links) != 0 {
		t.Fatalf("next-step hint must not auto-bind evidence: %+v", links)
	}
}

// A candidate that already has real evidence must be pointed at run_oracle with
// the finding id and recorded URL, without auto-promoting it.
func TestReportFindingCandidateWithRealEvidenceSuggestsRunOracle(t *testing.T) {
	ctx := context.Background()
	service, task := newReportFindingNextStepTask(t, "session-next-step-evidence")
	tr, err := service.Store().AddTraffic(ctx, platform.Traffic{
		TaskID:       task.ID,
		Method:       "GET",
		URL:          "https://api.example.test/api/items/42",
		Host:         "api.example.test",
		StatusCode:   200,
		ResponseBody: `{"id":42,"owner":"alice"}`,
		Source:       "egress_proxy",
	})
	if err != nil {
		t.Fatal(err)
	}
	reportTool := findPlatformTool(t, service, "session-next-step-evidence", toolReportFinding)

	out, _ := callReportFinding(t, reportTool, map[string]any{
		"title":        "BOLA: attacker reads alice item",
		"severity":     "high",
		"target":       "api.example.test",
		"url":          tr.URL,
		"claim_type":   "authz",
		"evidence_ids": []string{tr.ID},
	})
	if !strings.Contains(out, "Candidate finding recorded") {
		t.Fatalf("expected candidate output, got: %s", out)
	}
	if !strings.Contains(out, "run_oracle") {
		t.Fatalf("candidate with real evidence must suggest run_oracle: %s", out)
	}
	if !strings.Contains(out, "deterministic_rule/operator") || !strings.Contains(out, "confirmed") {
		t.Fatalf("next step must explain what can promote a candidate: %s", out)
	}
	if strings.Contains(out, "Recorded traffic that may support this finding") {
		t.Fatalf("bound real evidence should suppress the traffic binding hint: %s", out)
	}

	findings, err := service.Store().ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("ListFindings: len=%d err=%v", len(findings), err)
	}
	finding := findings[0]
	if !strings.Contains(out, finding.ID) {
		t.Fatalf("next step must include the finding id %s: %s", finding.ID, out)
	}
	if !strings.Contains(out, tr.URL) {
		t.Fatalf("next step must include the finding URL %s: %s", tr.URL, out)
	}
	if finding.Status != platform.FindingCandidate {
		t.Fatalf("next-step hint must not promote the finding: status=%s", finding.Status)
	}
}

// Verified output must not gain candidate-only next steps.
func TestReportFindingVerifiedOutputHasNoCandidateNextSteps(t *testing.T) {
	ctx := context.Background()
	service, task := newReportFindingNextStepTask(t, "session-next-step-verified")
	ev, err := service.Store().AddEvidence(ctx, platform.Evidence{
		TaskID:  task.ID,
		Title:   "operator proof",
		Content: `{"admin":true}`,
		Trust:   platform.TrustTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Store().RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: ev.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "test_operator",
		Result:     "verified",
		Details:    "operator reviewed proof",
	}); err != nil {
		t.Fatal(err)
	}
	reportTool := findPlatformTool(t, service, "session-next-step-verified", toolReportFinding)

	out, _ := callReportFinding(t, reportTool, map[string]any{
		"title":        "Verified access control issue",
		"severity":     "medium",
		"target":       "api.example.test",
		"url":          "https://api.example.test/admin",
		"claim_type":   "other",
		"evidence_ids": []string{ev.ID},
	})
	if !strings.Contains(out, "Verified finding recorded") {
		t.Fatalf("expected verified output, got: %s", out)
	}
	for _, unwanted := range []string{
		"Next step:",
		"run_oracle",
		"record_evidence traffic_id=trf_...",
	} {
		if strings.Contains(out, unwanted) {
			t.Fatalf("verified output must not contain candidate next step %q: %s", unwanted, out)
		}
	}
}
