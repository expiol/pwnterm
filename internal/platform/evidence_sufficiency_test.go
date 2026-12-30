package platform

import (
	"context"
	"strings"
	"testing"
)

func addTrustedEvidence(t *testing.T, store *Store, taskID, content string) Evidence {
	t.Helper()
	ev, err := store.AddEvidence(context.Background(), Evidence{
		TaskID: taskID, Kind: EvidenceHTTP, Title: "evidence", Content: content,
		SourceTool: "http_request", Host: "api.example.test", Trust: TrustTarget,
	})
	if err != nil {
		t.Fatal(err)
	}
	return ev
}

func TestFindingSufficiencyQuoteControlAndContradiction(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "evidence sufficiency"})
	if err != nil {
		t.Fatal(err)
	}
	support := addTrustedEvidence(t, store, task.ID, "QUOTE_OK")
	verifyEvidence(t, store, task.ID, support.ID, VerifierOperator, "verified")
	control := addTrustedEvidence(t, store, task.ID, "CONTROL_403")

	authz := Finding{
		TaskID: task.ID, Title: "authz", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeAuthz, Quote: "QUOTE_OK", ControlRequest: "unauth baseline",
		ControlEvidenceIDs: []string{control.ID},
	}
	authz, err = store.CreateFinding(ctx, authz)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, authz.ID, support.ID)
	truth, err := store.EvaluateFindingVerification(ctx, authz)
	if err != nil {
		t.Fatal(err)
	}
	if !truth.Verified || !truth.QuoteVerified || !truth.ControlVerified || truth.ProofLevel != ProofLevelQuoteAndControl {
		t.Fatalf("authz sufficiency truth = %+v", truth)
	}

	missingControl := Finding{
		TaskID: task.ID, Title: "authz missing control", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeAuthz, Quote: "QUOTE_OK",
	}
	missingControl, err = store.CreateFinding(ctx, missingControl)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, missingControl.ID, support.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, missingControl)
	if truth.Verified || !strings.Contains(truth.Reason, "control") {
		t.Fatalf("missing control truth = %+v", truth)
	}

	badQuote := Finding{
		TaskID: task.ID, Title: "bad quote", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeOther, Quote: "NOT_IN_EVIDENCE",
	}
	badQuote, err = store.CreateFinding(ctx, badQuote)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, badQuote.ID, support.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, badQuote)
	if truth.Verified || !strings.Contains(truth.Reason, "quote") {
		t.Fatalf("bad quote truth = %+v", truth)
	}

	contradicted := addTrustedEvidence(t, store, task.ID, "CONTRADICTION")
	verifyEvidence(t, store, task.ID, contradicted.ID, VerifierOperator, "contradicted")
	strict := Finding{
		TaskID: task.ID, Title: "strict contradiction", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeOther,
	}
	strict, err = store.CreateFinding(ctx, strict)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, strict.ID, support.ID)
	linkFindingEvidence(t, store, strict.ID, contradicted.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, strict)
	if truth.Verified || !strings.Contains(truth.Reason, "contradict") {
		t.Fatalf("strict contradiction truth = %+v", truth)
	}

	legacy := Finding{
		TaskID: task.ID, Title: "legacy per evidence", Severity: SeverityHigh, Status: FindingCandidate,
	}
	legacy, err = store.CreateFinding(ctx, legacy)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, legacy.ID, support.ID)
	linkFindingEvidence(t, store, legacy.ID, contradicted.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, legacy)
	if !truth.Verified {
		t.Fatalf("legacy per-evidence truth = %+v", truth)
	}
}
