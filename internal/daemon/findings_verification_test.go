package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

type apiFindingVerificationView struct {
	ID           string                       `json:"id"`
	Title        string                       `json:"title"`
	Status       string                       `json:"status"`
	Verified     bool                         `json:"verified"`
	Verification platform.FindingVerification `json:"verification"`
}

type apiFindingVerificationSummary struct {
	Verified   int `json:"verified"`
	Candidates int `json:"candidates"`
	Total      int `json:"total"`
}

// TestFindingsAndBoardExposeVerificationTruth covers requirement F: the daemon
// finding list and task board return derived verification truth alongside the
// raw finding so consumers can distinguish candidate vs verified, and task
// stats count verified findings only.
func TestFindingsAndBoardExposeVerificationTruth(t *testing.T) {
	srv, store, client, tok := newHardeningServer(t, nil)
	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "API truth", Name: "API Truth"})
	if err != nil {
		t.Fatal(err)
	}

	verifiedFinding, err := store.CreateFinding(ctx, platform.Finding{
		TaskID: task.ID, Title: "Verified API finding", Severity: platform.SeverityHigh, Status: platform.FindingConfirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifiedEv, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, FindingID: verifiedFinding.ID, Kind: platform.EvidenceHTTP,
		Title: "verified proof", Content: "HTTP/1.1 200 OK\n{\"proof\":true}", SourceTool: "http_request", Trust: platform.TrustTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: verifiedEv.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}

	candidateFinding, err := store.CreateFinding(ctx, platform.Finding{
		TaskID: task.ID, Title: "Candidate API finding", Severity: platform.SeverityCritical, Status: platform.FindingCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	candidateEv, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: task.ID, FindingID: candidateFinding.ID, Kind: platform.EvidenceNote,
		Title: "model claim", Content: "claim without trusted verification", SourceTool: "agent", Trust: platform.TrustAgent,
	})
	if err != nil {
		t.Fatal(err)
	}
	// A verifier_agent row is advisory only: the candidate must remain candidate.
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: task.ID, EvidenceID: candidateEv.ID, VerifiedBy: "verifier_agent", Method: "llm_review", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}

	auth := map[string]string{"Authorization": "Bearer " + tok}
	resp, raw := doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/findings?task_id="+task.ID, "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/findings = %d (%s)", resp.StatusCode, raw)
	}
	var listed struct {
		Items   []apiFindingVerificationView  `json:"items"`
		Summary apiFindingVerificationSummary `json:"findingVerificationSummary"`
	}
	if err := json.Unmarshal([]byte(raw), &listed); err != nil {
		t.Fatalf("decode findings response: %v\n%s", err, raw)
	}
	if len(listed.Items) != 2 {
		t.Fatalf("findings items = %d, want 2: %s", len(listed.Items), raw)
	}
	byID := map[string]apiFindingVerificationView{}
	for _, item := range listed.Items {
		byID[item.ID] = item
	}
	if got := byID[verifiedFinding.ID]; !got.Verified || got.Verification.Level != platform.VerificationVerified {
		t.Fatalf("verified finding lacks derived verification state: %+v", got)
	}
	if got := byID[candidateFinding.ID]; got.Verified || got.Verification.Level != platform.VerificationCandidate {
		t.Fatalf("candidate finding must not be reported as verified: %+v", got)
	}
	if listed.Summary.Verified != 1 || listed.Summary.Candidates != 1 || listed.Summary.Total != 2 {
		t.Fatalf("findings verification summary = %+v, want 1 verified / 1 candidate / 2 total", listed.Summary)
	}

	// Board (task detail) response must expose the same derived state.
	resp, raw = doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/tasks/"+task.ID, "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/tasks/%s = %d (%s)", task.ID, resp.StatusCode, raw)
	}
	var board struct {
		Task     platform.Task                 `json:"task"`
		Findings []apiFindingVerificationView  `json:"findings"`
		Summary  apiFindingVerificationSummary `json:"findingVerificationSummary"`
	}
	if err := json.Unmarshal([]byte(raw), &board); err != nil {
		t.Fatalf("decode board response: %v\n%s", err, raw)
	}
	if len(board.Findings) != 2 {
		t.Fatalf("board findings = %d, want 2: %s", len(board.Findings), raw)
	}
	boardByID := map[string]apiFindingVerificationView{}
	for _, item := range board.Findings {
		boardByID[item.ID] = item
	}
	if got := boardByID[verifiedFinding.ID]; !got.Verified || got.Verification.Level != platform.VerificationVerified {
		t.Fatalf("board verified finding lacks derived state: %+v", got)
	}
	if got := boardByID[candidateFinding.ID]; got.Verified || got.Verification.Level != platform.VerificationCandidate {
		t.Fatalf("board candidate finding must not be verified: %+v", got)
	}
	if board.Summary.Verified != 1 || board.Summary.Candidates != 1 {
		t.Fatalf("board summary = %+v", board.Summary)
	}
	// TaskStats counts verified findings only: one verified (high), the critical
	// candidate must not alarm as Critical.
	if board.Task.Stats.Findings != 1 || board.Task.Stats.High != 1 || board.Task.Stats.Critical != 0 {
		t.Fatalf("task stats should count verified findings only: %+v", board.Task.Stats)
	}

	// The board listing and dashboard expose the same verified-only counters.
	resp, raw = doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/board", "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/board = %d (%s)", resp.StatusCode, raw)
	}
	var boardList struct {
		Tasks     []platform.Task         `json:"tasks"`
		Dashboard platform.DashboardStats `json:"dashboard"`
	}
	if err := json.Unmarshal([]byte(raw), &boardList); err != nil {
		t.Fatalf("decode board list: %v\n%s", err, raw)
	}
	if len(boardList.Tasks) != 1 {
		t.Fatalf("board tasks = %d, want 1", len(boardList.Tasks))
	}
	if stats := boardList.Tasks[0].Stats; stats.Findings != 1 || stats.High != 1 || stats.Critical != 0 {
		t.Fatalf("board task card stats should be verified-only: %+v", stats)
	}
	if boardList.Dashboard.Findings != 1 || boardList.Dashboard.High != 1 || boardList.Dashboard.Critical != 0 {
		t.Fatalf("dashboard counters should be verified-only: %+v", boardList.Dashboard)
	}

	// Report JSON: findingCount is verified-only; candidate/total counts are
	// additive top-level fields so the wording is coherent for API consumers.
	resp, raw = doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/tasks/"+task.ID+"/report?format=markdown", "", auth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST report = %d (%s)", resp.StatusCode, raw)
	}
	var reportJSON struct {
		FindingCount          int `json:"findingCount"`
		VerifiedFindingCount  int `json:"verifiedFindingCount"`
		CandidateFindingCount int `json:"candidateFindingCount"`
		TotalFindingCount     int `json:"totalFindingCount"`
	}
	if err := json.Unmarshal([]byte(raw), &reportJSON); err != nil {
		t.Fatalf("decode report JSON: %v\n%s", err, raw)
	}
	if reportJSON.FindingCount != 1 || reportJSON.VerifiedFindingCount != 1 ||
		reportJSON.CandidateFindingCount != 1 || reportJSON.TotalFindingCount != 2 {
		t.Fatalf("report JSON counts wrong: %+v", reportJSON)
	}
}
