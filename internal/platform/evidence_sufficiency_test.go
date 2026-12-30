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
		ClaimType: ClaimTypeOther, Quote: "QUOTE_OK",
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
	var oerr error
	strict, oerr = store.SetFindingContradictionOverride(ctx, strict.ID, "operator", "manual review confirmed the proof", "override test", true)
	if oerr != nil {
		t.Fatal(oerr)
	}
	truth, _ = store.EvaluateFindingVerification(ctx, strict)
	if !truth.Verified || !truth.ContradictionOverride || truth.ContradictionOverrideBy != "operator" {
		t.Fatalf("operator override truth = %+v", truth)
	}
	strict, oerr = store.SetFindingContradictionOverride(ctx, strict.ID, "operator", "", "", false)
	if oerr != nil {
		t.Fatal(oerr)
	}
	truth, _ = store.EvaluateFindingVerification(ctx, strict)
	if truth.Verified || truth.ContradictionOverride {
		t.Fatalf("cleared override truth = %+v", truth)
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

	summary, err := store.EvidenceSufficiencySummary(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalFindings != 5 || summary.Verified != 2 || summary.Candidates != 3 {
		t.Fatalf("summary totals = %+v", summary)
	}
	if summary.QuoteVerified != 3 || summary.ControlVerified != 1 {
		t.Fatalf("summary quote/control = %+v", summary)
	}
	if summary.AuthzFindings != 2 || summary.AuthzVerified != 1 || summary.AuthzVerifiedWithControl != 1 {
		t.Fatalf("summary authz = %+v", summary)
	}
	if summary.VerifiedWithoutQuote != 1 || summary.VerifiedWithoutControl != 1 {
		t.Fatalf("summary verified gaps = %+v", summary)
	}
	if summary.ProofLevels[ProofLevelQuoteAndControl] != 1 || summary.ProofLevels[ProofLevelSingleEvidence] != 1 || summary.ProofLevels[ProofLevelNone] != 3 {
		t.Fatalf("summary proof levels = %+v", summary.ProofLevels)
	}
	for _, item := range []struct {
		id      string
		verdict string
	}{
		{authz.ID, AdjudicationTruePositive},
		{legacy.ID, AdjudicationTruePositiveExtra},
		{missingControl.ID, AdjudicationUnsupported},
		{badQuote.ID, AdjudicationFalsePositive},
		{strict.ID, AdjudicationWeak},
	} {
		if _, err := store.SetFindingAdjudication(ctx, item.id, item.verdict, "operator", "test adjudication", "", false); err != nil {
			t.Fatal(err)
		}
	}
	summary, err = store.EvidenceSufficiencySummary(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Adjudicated != 5 || summary.SupportedFindings != 2 || summary.UnsupportedWithQuote != 1 {
		t.Fatalf("adjudication summary = %+v", summary)
	}
	if summary.ESR != 40.0 || summary.UBQ != 20.0 {
		t.Fatalf("ESR/UBQ = %.1f/%.1f, want 40.0/20.0", summary.ESR, summary.UBQ)
	}
	topRun, err := store.CreateRun(ctx, Run{
		TaskID: task.ID, Kind: RunKindMain,
		UsageJSON: `{"total_cost_usd":0.10,"total_cost_cny":0.70,"usage":{"input_tokens":100,"output_tokens":20,"prompt_tokens":100}}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateRun(ctx, Run{
		TaskID: task.ID, Kind: RunKindWorker, ParentRunID: topRun.ID,
		UsageJSON: `{"total_cost_usd":9.0,"total_cost_cny":63.0,"usage":{"input_tokens":9000,"output_tokens":900,"prompt_tokens":9000}}`,
	}); err != nil {
		t.Fatal(err)
	}
	summary, err = store.EvidenceSufficiencySummary(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.TotalTokens != 120 || summary.TotalCostUSD != 0.10 || summary.TotalCostCNY != 0.70 {
		t.Fatalf("cost summary = %+v", summary)
	}
	if summary.CostToVerifiedUSD != 0.05 || summary.CostToVerifiedCNY != 0.35 || summary.TokensToVerified != 60 {
		t.Fatalf("cost-to-verified = %+v", summary)
	}
}

func TestHighSeverityQuoteRequirementAndOracleExemption(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "quote policy"})
	if err != nil {
		t.Fatal(err)
	}
	support := addTrustedEvidence(t, store, task.ID, "PROOF_LITERAL")
	verifyEvidence(t, store, task.ID, support.ID, VerifierOperator, "verified")

	noQuote := Finding{
		TaskID: task.ID, Title: "high without quote", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeOther,
	}
	noQuote, err = store.CreateFinding(ctx, noQuote)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, noQuote.ID, support.ID)
	truth, _ := store.EvaluateFindingVerification(ctx, noQuote)
	if truth.Verified || !strings.Contains(truth.Reason, "quote") {
		t.Fatalf("high without quote truth = %+v", truth)
	}

	withQuote := Finding{
		TaskID: task.ID, Title: "high with quote", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeOther, Quote: "PROOF_LITERAL",
	}
	withQuote, err = store.CreateFinding(ctx, withQuote)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, withQuote.ID, support.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, withQuote)
	if !truth.Verified || !truth.QuoteVerified {
		t.Fatalf("high with quote truth = %+v", truth)
	}

	oracleEvidence := addTrustedEvidence(t, store, task.ID, "ORACLE_PROOF")
	verifyEvidence(t, store, task.ID, oracleEvidence.ID, VerifierDeterministicRule, "verified")
	oracleFinding := Finding{
		TaskID: task.ID, Title: "oracle verified high", Severity: SeverityHigh, Status: FindingCandidate,
		ClaimType: ClaimTypeOther,
	}
	oracleFinding, err = store.CreateFinding(ctx, oracleFinding)
	if err != nil {
		t.Fatal(err)
	}
	linkFindingEvidence(t, store, oracleFinding.ID, oracleEvidence.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, oracleFinding)
	if !truth.Verified {
		t.Fatalf("deterministic oracle should exempt quote requirement: %+v", truth)
	}
}
