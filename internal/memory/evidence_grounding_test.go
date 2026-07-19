package memory

import (
	"context"
	"strings"
	"testing"
)

type recordingEvidenceAgent struct {
	calls  int
	result EvidenceExtractionResult
}

func (a *recordingEvidenceAgent) ProposeEvidence(context.Context, EvidenceExtractionRequest) (EvidenceExtractionResult, error) {
	a.calls++
	return a.result, nil
}

func TestGenerateEvidenceFromRunRequiresGroundedFindings(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	agent := &recordingEvidenceAgent{result: EvidenceExtractionResult{Items: []EvidenceProposal{{
		Title:      "Greeting misclassified as evidence",
		Evidence:   "漏洞影响与可利用性评估",
		Source:     "agent_summary",
		Confidence: 0.9,
	}}}}
	service.evidenceAgent = agent

	result, err := service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest: TaskRunDigest{
			SessionID:   sessionID,
			TurnID:      "turn-greeting",
			FinalAnswer: "你好。我是 AutoPentest Go，可以协助进行漏洞影响与可利用性评估。",
		},
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if agent.calls != 0 {
		t.Fatalf("evidence agent calls = %d, want 0 without grounded findings", agent.calls)
	}
	if len(result.Accepted) != 0 || len(result.Items) != 0 {
		t.Fatalf("result = %#v, want no evidence without grounded findings", result)
	}
	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("stored evidence = %#v, want none", items)
	}
}

func TestGenerateEvidenceFromRunHonorsEmptyAgentCuration(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	agent := &recordingEvidenceAgent{}
	service.evidenceAgent = agent

	result, err := service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest: TaskRunDigest{
			SessionID: sessionID,
			TurnID:    "turn-empty-curation",
			Findings:  []string{"Bash: [medium] scanner transcript matched https://example.test/behat.yml.dist"},
		},
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if agent.calls != 1 {
		t.Fatalf("evidence agent calls = %d, want 1", agent.calls)
	}
	if len(result.Items) != 0 || len(result.Accepted) != 0 {
		t.Fatalf("result = %#v, want empty Agent curation to suppress local fallback", result)
	}
	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("stored evidence = %#v, want no raw fallback after Agent returned empty", items)
	}
}

func TestRetainableToolResultBecomesGroundedFinding(t *testing.T) {
	ctx := context.Background()
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	run, err := service.StartTaskRun(ctx, StartRunRequest{
		SessionID: sessionID,
		TurnID:    "turn-auth",
		Goal:      "verify API authentication",
	})
	if err != nil {
		t.Fatalf("StartTaskRun() error = %v", err)
	}
	if err := service.AddRunObservation(ctx, run.ID, RunObservation{
		Type:      ObservationToolResult,
		Role:      "tool",
		ToolName:  "Bash",
		ToolInput: `curl -sS https://router.test/cgi-bin/luci/api/status`,
		Text:      "https://router.test/cgi-bin/luci/api/status returned 401 Invalid token and requires authentication",
	}); err != nil {
		t.Fatalf("AddRunObservation() error = %v", err)
	}

	digest, err := service.BuildRunDigest(ctx, run.ID)
	if err != nil {
		t.Fatalf("BuildRunDigest() error = %v", err)
	}
	if len(digest.Findings) != 1 || !strings.Contains(digest.Findings[0], "Invalid token") {
		t.Fatalf("digest findings = %#v, want retained authentication fact", digest.Findings)
	}

	service.evidenceAgent = nil
	result, err := service.GenerateEvidenceFromRun(ctx, EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest:    digest,
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if len(result.Accepted) != 1 || !strings.Contains(result.Accepted[0].Evidence, "Invalid token") {
		t.Fatalf("accepted evidence = %#v, want grounded authentication fact", result.Accepted)
	}
}

func TestGenerateEvidenceFromRunRejectsFinalAnswerSource(t *testing.T) {
	service := newServiceForTest(t)
	sessionID := service.StartSession().ID
	service.evidenceAgent = &recordingEvidenceAgent{result: EvidenceExtractionResult{Items: []EvidenceProposal{{
		Title:      "Assessment summary",
		Evidence:   "CVE-2026-0001 matched at https://demo.test",
		Source:     "final_answer",
		Confidence: 0.9,
	}}}}

	result, err := service.GenerateEvidenceFromRun(context.Background(), EvidenceExtractionRequest{
		SessionID: sessionID,
		Digest: TaskRunDigest{
			SessionID: sessionID,
			TurnID:    "turn-source",
			Findings:  []string{"CVE-2026-0001 matched at https://demo.test"},
		},
	})
	if err != nil {
		t.Fatalf("GenerateEvidenceFromRun() error = %v", err)
	}
	if len(result.Accepted) != 0 || len(result.Rejected) != 1 {
		t.Fatalf("result = %#v, want final_answer source rejected", result)
	}
	if !strings.Contains(result.Rejected[0].Reason, "source") {
		t.Fatalf("rejection reason = %q, want unsupported source", result.Rejected[0].Reason)
	}
	items, err := service.ListEvidence(sessionID)
	if err != nil {
		t.Fatalf("ListEvidence() error = %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("stored evidence = %#v, want none", items)
	}
}
