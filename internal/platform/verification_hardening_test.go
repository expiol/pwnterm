package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func rawEvidenceStatus(t *testing.T, store *Store, evidenceID string) string {
	t.Helper()
	var status string
	if err := store.ReadDB().QueryRowContext(context.Background(),
		`SELECT verification_status FROM evidence WHERE id = ?`, evidenceID).Scan(&status); err != nil {
		t.Fatalf("read verification_status(%s): %v", evidenceID, err)
	}
	return status
}

// TestFindingVerificationIsPerEvidence: a trusted contradiction on one
// supporting evidence item must not veto another independently verified item,
// and an untrusted contradiction must never lock out a trusted verification.
func TestFindingVerificationIsPerEvidence(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "per evidence"})
	if err != nil {
		t.Fatal(err)
	}
	finding, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "BOLA", Severity: SeverityHigh, Status: FindingCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	e1 := addAuthorityEvidence(t, store, task.ID, "contradicted item")
	e2 := addAuthorityEvidence(t, store, task.ID, "independently verified item")
	linkFindingEvidence(t, store, finding.ID, e1.ID)
	linkFindingEvidence(t, store, finding.ID, e2.ID)

	// e1: untrusted contradiction first, then trusted verified -> e1 verified.
	verifyEvidence(t, store, task.ID, e1.ID, "verifier_agent", "contradicted")
	verifyEvidence(t, store, task.ID, e1.ID, "operator", "verified")
	// e2: trusted contradiction -> e2 not verified.
	verifyEvidence(t, store, task.ID, e2.ID, "deterministic_rule", "contradicted")

	truth, err := store.EvaluateFindingVerification(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}
	if !truth.Verified || truth.Level != VerificationVerified {
		t.Fatalf("one independently verified evidence item must verify the finding despite another contradicted item: %+v", truth)
	}
	if len(truth.VerifiedEvidenceIDs) != 1 || truth.VerifiedEvidenceIDs[0] != e1.ID {
		t.Fatalf("verified evidence ids wrong: %+v", truth.VerifiedEvidenceIDs)
	}
	if len(truth.ContradictedEvidenceIDs) != 1 || truth.ContradictedEvidenceIDs[0] != e2.ID {
		t.Fatalf("contradicted evidence ids wrong: %+v", truth.ContradictedEvidenceIDs)
	}
	if !strings.Contains(truth.Reason, "contradicted") {
		t.Fatalf("finding reason should still surface the other contradicted evidence: %q", truth.Reason)
	}

	// Now contradict e1 too (trusted). With no verified item left, the finding
	// downgrades to candidate even though e2's contradiction was earlier.
	verifyEvidence(t, store, task.ID, e1.ID, "operator", "contradicted")
	truth, _ = store.EvaluateFindingVerification(ctx, finding)
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("no verified evidence left -> candidate: %+v", truth)
	}
	// An untrusted verifier_agent "verified" row cannot clear either trusted
	// contradiction; a later trusted operator verified row can.
	verifyEvidence(t, store, task.ID, e1.ID, "verifier_agent", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, finding)
	if truth.Verified {
		t.Fatalf("untrusted verifier must not clear trusted contradictions: %+v", truth)
	}
	verifyEvidence(t, store, task.ID, e1.ID, "operator", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, finding)
	if !truth.Verified {
		t.Fatalf("later trusted operator verification should promote: %+v", truth)
	}
}

// TestRecordEvidenceVerificationTaskScopingAndAuthority covers cross-task
// write-through protection and the rule that untrusted rows are records only.
func TestRecordEvidenceVerificationTaskScopingAndAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	taskA, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "task A"})
	taskB, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "task B"})
	evA := addAuthorityEvidence(t, store, taskA.ID, "A proof")
	evB := addAuthorityEvidence(t, store, taskB.ID, "B proof")
	critA, err := store.UpsertCriterion(ctx, Criterion{ID: "crt_a", TaskID: taskA.ID, Statement: "A criterion", Required: true, Status: CriterionUnmet}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertCriterion(ctx, Criterion{ID: "crt_b", TaskID: taskB.ID, Statement: "B criterion", Required: true, Status: CriterionUnmet}, "test"); err != nil {
		t.Fatal(err)
	}

	// Foreign evidence: rejected, no row, no status change.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: evA.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err == nil {
		t.Fatal("cross-task evidence verification was accepted")
	}
	if got := rawEvidenceStatus(t, store, evA.ID); got != "unverified" {
		t.Fatalf("foreign write changed evidence status to %q", got)
	}
	// Foreign criterion: rejected and criterion not demoted.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: evB.ID, CriterionID: critA.ID, VerifiedBy: "operator", Method: "manual", Result: "contradicted",
	}); err == nil {
		t.Fatal("cross-task criterion verification was accepted")
	}
	gotCrit, _ := store.GetCriterion(ctx, critA.ID)
	if gotCrit.Status != CriterionUnmet {
		t.Fatalf("foreign write changed criterion status to %q", gotCrit.Status)
	}
	// Unknown evidence: rejected.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: "evd_missing", VerifiedBy: "operator", Result: "verified",
	}); err == nil {
		t.Fatal("verification for missing evidence was accepted")
	}
	// Verification with neither evidence nor criterion is rejected.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, VerifiedBy: "verifier_agent", Result: "verified",
	}); err == nil {
		t.Fatal("verification without evidence_id or criterion_id was accepted")
	}

	// verifier_agent "verified" is recorded but does not change the authoritative
	// status column and does not verify the evidence/finding.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: evB.ID, VerifiedBy: "verifier_agent", Method: "llm_review", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	if got := rawEvidenceStatus(t, store, evB.ID); got != "unverified" {
		t.Fatalf("verifier_agent changed evidence status to %q", got)
	}
	truth := func() EvidenceTruth {
		ledger, lerr := store.loadVerificationLedger(ctx, taskB.ID)
		if lerr != nil {
			t.Fatal(lerr)
		}
		return ledger.evidenceTruth(evB.ID)
	}
	if st := truth(); st.Verified {
		t.Fatalf("verifier_agent row must not verify evidence: %+v", st)
	}
	// Trusted operator verification updates the status column and state.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: evB.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatal(err)
	}
	if got := rawEvidenceStatus(t, store, evB.ID); got != "verified" {
		t.Fatalf("operator verification status = %q, want verified", got)
	}
	// Untrusted contradiction after trusted verified: status and authority stay
	// verified; the contradiction is advisory.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: evB.ID, VerifiedBy: "verifier_agent", Method: "llm_review", Result: "contradicted",
	}); err != nil {
		t.Fatal(err)
	}
	if got := rawEvidenceStatus(t, store, evB.ID); got != "verified" {
		t.Fatalf("verifier_agent contradiction changed authoritative status to %q", got)
	}
	if st := truth(); !st.Verified || !st.AdvisoryContradiction {
		t.Fatalf("trusted state should stay verified with advisory note: %+v", st)
	}
	// Trusted contradiction updates status and state.
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: taskB.ID, EvidenceID: evB.ID, VerifiedBy: "deterministic_rule", Method: OracleMethod(OracleUnauthExposure), Result: "contradicted",
		Details: oracleDecisionDetails(OracleUnauthExposure, OracleVerdictInsufficient),
	}); err != nil {
		t.Fatal(err)
	}
	if got := rawEvidenceStatus(t, store, evB.ID); got != "contradicted" {
		t.Fatalf("trusted contradiction status = %q, want contradicted", got)
	}
	if st := truth(); st.Verified || !st.Contradicted {
		t.Fatalf("trusted contradiction should block evidence: %+v", st)
	}
	// Task A evidence was never touched by task B operations.
	if got := rawEvidenceStatus(t, store, evA.ID); got != "unverified" {
		t.Fatalf("task A evidence status unexpectedly %q", got)
	}
}

// TestOperatorVerificationPromotesAndDemotesFindings covers the operator-facing
// service path used by `pwnterm evidence verify`: status stays coherent with the
// read-time ledger and the operator cannot be replaced by an untrusted caller.
func TestOperatorVerificationPromotesAndDemotesFindings(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)
	task, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "operator verify"})
	finding, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Operator-reviewed BOLA", Severity: SeverityHigh, Status: FindingCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	ev := addAuthorityEvidence(t, store, task.ID, "operator proof")
	linkFindingEvidence(t, store, finding.ID, ev.ID)

	// An untrusted authority cannot use the trusted service entry point.
	if _, err := service.RecordTrustedEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "verifier_agent", Method: "llm", Result: "verified",
	}); err == nil {
		t.Fatal("trusted verification entry point accepted verifier_agent")
	}
	// Foreign task/evidence is rejected before recording anything.
	other, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "other"})
	if _, err := service.VerifyEvidenceAsOperator(ctx, other.ID, ev.ID, "verified", "wrong task"); err == nil {
		t.Fatal("operator verify accepted evidence from another task")
	}
	if _, err := service.VerifyEvidenceAsOperator(ctx, task.ID, ev.ID, "bogus", "bad result"); err == nil {
		t.Fatal("operator verify accepted an unsupported result")
	}

	outcome, err := service.VerifyEvidenceAsOperator(ctx, task.ID, ev.ID, "verified", "reviewed captured proof")
	if err != nil {
		t.Fatalf("VerifyEvidenceAsOperator: %v", err)
	}
	if outcome.Verification.VerifiedBy != VerifierOperator || outcome.Verification.Result != "verified" || outcome.Verification.Method != "operator_cli" {
		t.Fatalf("recorded verification wrong: %+v", outcome.Verification)
	}
	if len(outcome.Findings) != 1 || outcome.Findings[0].PreviousStatus != FindingCandidate || outcome.Findings[0].Status != FindingConfirmed {
		t.Fatalf("finding status transition wrong: %+v", outcome.Findings)
	}
	updated, _ := store.GetFinding(ctx, finding.ID)
	if updated.Status != FindingConfirmed {
		t.Fatalf("finding status = %q, want confirmed after operator verification", updated.Status)
	}
	truth, _ := store.EvaluateFindingVerification(ctx, updated)
	if !truth.Verified {
		t.Fatalf("finding truth should be verified after operator verification: %+v", truth)
	}

	// Operator contradiction demotes the linked finding back to candidate.
	outcome, err = service.VerifyEvidenceAsOperator(ctx, task.ID, ev.ID, "contradicted", "negative control disproves it")
	if err != nil {
		t.Fatalf("operator contradiction: %v", err)
	}
	if len(outcome.Findings) != 1 || outcome.Findings[0].PreviousStatus != FindingConfirmed || outcome.Findings[0].Status != FindingCandidate {
		t.Fatalf("contradiction transition wrong: %+v", outcome.Findings)
	}
	updated, _ = store.GetFinding(ctx, finding.ID)
	if updated.Status != FindingCandidate {
		t.Fatalf("finding status = %q, want candidate after contradiction", updated.Status)
	}

	// Add an independent verified evidence item; re-verifying it keeps the
	// finding verified/confirmed even though the first item stays contradicted.
	ev2 := addAuthorityEvidence(t, store, task.ID, "second independent proof")
	linkFindingEvidence(t, store, finding.ID, ev2.ID)
	if _, err := service.VerifyEvidenceAsOperator(ctx, task.ID, ev2.ID, "verified", "second independent proof confirmed"); err != nil {
		t.Fatalf("operator verify second evidence: %v", err)
	}
	updated, _ = store.GetFinding(ctx, finding.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, updated)
	if !truth.Verified || updated.Status != FindingConfirmed {
		t.Fatalf("independent verified evidence should restore verified/confirmed: status=%q truth=%+v", updated.Status, truth)
	}
	if len(truth.ContradictedEvidenceIDs) != 1 {
		t.Fatalf("contradicted evidence should remain reported: %+v", truth)
	}
	// The operator path records an activity event for audit.
	acts, _ := store.ListActivity(ctx, task.ID, 0, 20)
	sawVerifyActivity := false
	for _, a := range acts {
		if a.Kind == ActivityFinding && strings.Contains(a.Title, "Evidence verification") {
			sawVerifyActivity = true
		}
	}
	if !sawVerifyActivity {
		t.Fatalf("operator verification activity not recorded: %+v", acts)
	}
}

// TestGoalGateRequiresTrustedVerification: criteria/no-criteria gates are
// evidence-authority based; model-authored text cannot self-verify.
func TestGoalGateRequiresTrustedVerification(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)

	// 1. No criteria: model text evidence alone must not allow verified.
	noCrit, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "no criteria"})
	textEv := addAuthorityEvidence(t, store, noCrit.ID, "model text only")
	gate, err := store.EvaluateGoalGate(ctx, noCrit.ID)
	if err != nil {
		t.Fatal(err)
	}
	if gate.Allowed {
		t.Fatalf("no-criteria gate allowed using untrusted model text evidence: %+v", gate)
	}
	if len(gate.Blockers) == 0 || !strings.Contains(gate.Blockers[0], "trusted-verified") {
		t.Fatalf("blocker should explain trusted verification requirement: %+v", gate.Blockers)
	}
	// Untrusted verifier_agent row still does not allow.
	verifyEvidence(t, store, noCrit.ID, textEv.ID, "verifier_agent", "verified")
	if gate, _ = store.EvaluateGoalGate(ctx, noCrit.ID); gate.Allowed {
		t.Fatalf("untrusted verifier_agent must not satisfy no-criteria gate: %+v", gate)
	}
	// Trusted operator verification allows.
	verifyEvidence(t, store, noCrit.ID, textEv.ID, "operator", "verified")
	if gate, _ = store.EvaluateGoalGate(ctx, noCrit.ID); !gate.Allowed || gate.RecommendedStatus != ResultSubtypeVerified {
		t.Fatalf("operator-verified evidence should allow no-criteria gate: %+v", gate)
	}

	// 2. Criteria: UpsertCriterion verified requires trusted evidence.
	task, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "criteria gate"})
	criterion, _ := store.UpsertCriterion(ctx, Criterion{
		ID: "crt_trusted", TaskID: task.ID, Statement: "Trusted proof required", Required: true, Status: CriterionUnmet,
	}, "test")
	modelEv := addAuthorityEvidence(t, store, task.ID, "model text evidence")
	criterion.Status = CriterionVerified
	criterion.EvidenceIDs = []string{modelEv.ID}
	if _, err := store.UpsertCriterion(ctx, criterion, "model"); !errors.Is(err, ErrCriterionUnverified) {
		t.Fatalf("UpsertCriterion verified with untrusted evidence err = %v, want ErrCriterionUnverified", err)
	}
	// Directly force the legacy status column to simulate old data/direct DB
	// write: the read-time gate must still refuse to count it as verified.
	if _, err := store.DB().ExecContext(ctx, `UPDATE criteria SET status = ? WHERE id = ?`, CriterionVerified, criterion.ID); err != nil {
		t.Fatal(err)
	}
	link := EvidenceLink{EvidenceID: modelEv.ID, TargetKind: "criterion", TargetID: criterion.ID, Relation: EvidenceRelSupports, CreatedBy: "test"}
	if err := store.LinkEvidence(ctx, link); err != nil {
		t.Fatal(err)
	}
	gate, _ = store.EvaluateGoalGate(ctx, task.ID)
	if gate.Allowed || gate.VerifiedRequired != 0 || len(gate.Remaining) != 1 {
		t.Fatalf("read-time gate counted untrusted criterion as verified: %+v", gate)
	}
	if !strings.Contains(strings.Join(gate.Blockers, " "), "deterministic_rule or operator") {
		t.Fatalf("read-time gate blocker should mention trusted authority: %+v", gate.Blockers)
	}
	// Untrusted verifier_agent cannot promote it; trusted operator can.
	verifyEvidence(t, store, task.ID, modelEv.ID, "verifier_agent", "verified")
	if gate, _ = store.EvaluateGoalGate(ctx, task.ID); gate.Allowed {
		t.Fatalf("verifier_agent must not satisfy criteria gate: %+v", gate)
	}
	verifyEvidence(t, store, task.ID, modelEv.ID, "operator", "verified")
	if gate, _ = store.EvaluateGoalGate(ctx, task.ID); !gate.Allowed || gate.VerifiedRequired != 1 {
		t.Fatalf("operator-verified evidence should satisfy criteria gate: %+v", gate)
	}
	// An untrusted verifier_agent contradiction does not demote or block.
	verifyEvidence(t, store, task.ID, modelEv.ID, "verifier_agent", "contradicted")
	if gate, _ = store.EvaluateGoalGate(ctx, task.ID); !gate.Allowed {
		t.Fatalf("untrusted contradiction must not block a trusted-verified criterion: %+v", gate)
	}
	// A trusted contradiction demotes the criterion and blocks the gate.
	contradiction, err := service.RecordTrustedEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: modelEv.ID, VerifiedBy: "deterministic_rule",
		Method: OracleMethod(OracleUnauthExposure), Result: "contradicted",
		Details: oracleDecisionDetails(OracleUnauthExposure, OracleVerdictInsufficient),
	})
	if err != nil {
		t.Fatalf("trusted contradiction: %v", err)
	}
	if len(contradiction.Criteria) != 1 || contradiction.Criteria[0].Status != CriterionPartial {
		t.Fatalf("trusted contradiction should demote the linked criterion: %+v", contradiction.Criteria)
	}
	demoted, _ := store.GetCriterion(ctx, criterion.ID)
	if demoted.Status == CriterionVerified {
		t.Fatalf("trusted contradiction should demote criterion, got %q", demoted.Status)
	}
	if gate, _ = store.EvaluateGoalGate(ctx, task.ID); gate.Allowed {
		t.Fatalf("trusted contradiction should block criteria gate: %+v", gate)
	}
}

// TestAttackPathEdgeContradictionAuthority: an edge-level contradicts link only
// downgrades a verified hop when the contradicting evidence is itself trusted.
func TestAttackPathEdgeContradictionAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "edge contradiction"})
	hopEv := addAuthorityEvidence(t, store, task.ID, "hop proof")
	verifyEvidence(t, store, task.ID, hopEv.ID, "operator", "verified")
	edge, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:entry", Dst: "svc:admin", Rel: EdgeReaches,
		EvidenceID: hopEv.ID, Confidence: 0.9, Verified: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	paths, err := store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if err != nil || len(paths) != 1 || !paths[0].FullyVerified {
		t.Fatalf("precondition: hop should be fully verified: %+v (err %v)", paths, err)
	}
	linkEdgeContradiction := func(evidenceID string) {
		t.Helper()
		if err := store.LinkEvidence(ctx, EvidenceLink{
			EvidenceID: evidenceID, TargetKind: "edge", TargetID: fmt.Sprintf("%d", edge.ID),
			Relation: EvidenceRelContradicts, CreatedBy: "test",
		}); err != nil {
			t.Fatalf("link edge contradiction: %v", err)
		}
	}
	// Untrusted contradicting evidence: advisory only, hop stays verified.
	untrustedEv := addAuthorityEvidence(t, store, task.ID, "untrusted negative control")
	linkEdgeContradiction(untrustedEv.ID)
	paths, _ = store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if len(paths) != 1 || !paths[0].FullyVerified {
		t.Fatalf("untrusted edge contradiction must not downgrade a verified hop: %+v", paths)
	}
	// Trusted-verified contradicting evidence: blocks the hop.
	trustedEv := addAuthorityEvidence(t, store, task.ID, "trusted negative control")
	verifyEvidence(t, store, task.ID, trustedEv.ID, "deterministic_rule", "verified")
	linkEdgeContradiction(trustedEv.ID)
	paths, _ = store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if len(paths) != 1 || paths[0].FullyVerified || paths[0].Hops[0].Verified {
		t.Fatalf("trusted-verified edge contradiction must downgrade the hop: %+v", paths)
	}
	if !strings.Contains(paths[0].UnverifiedGap, "contradicted by trusted-verified evidence "+trustedEv.ID) {
		t.Fatalf("gap should name the trusted contradiction: %q", paths[0].UnverifiedGap)
	}
}

// TestVerifyFindingsProjection is the API-level projection used by daemon
// /api/v1/findings and task board: every finding carries verified + verification.
func TestVerifyFindingsProjection(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "projection"})
	verified := createFindingWithEvidence(t, store, task.ID, "Verified", FindingConfirmed)
	verifyEvidence(t, store, task.ID, verified.evidence.ID, "operator", "verified")
	candidate, err := store.CreateFinding(ctx, Finding{TaskID: task.ID, Title: "Candidate", Severity: SeverityHigh, Status: FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}
	findings, _ := store.ListFindings(ctx, FindingFilter{TaskID: task.ID, Limit: 10})
	views, err := store.VerifyFindings(ctx, findings)
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]VerifiedFinding{}
	for _, v := range views {
		byID[v.ID] = v
	}
	if v := byID[verified.finding.ID]; !v.Verified || v.Verification.Level != VerificationVerified {
		t.Fatalf("verified finding projection wrong: %+v", v)
	}
	if v := byID[candidate.ID]; v.Verified || v.Verification.Level != VerificationCandidate {
		t.Fatalf("candidate finding projection wrong: %+v", v)
	}
	summary := SummarizeFindingVerifications(views)
	if summary.Verified != 1 || summary.Candidates != 1 || summary.Total != 2 {
		t.Fatalf("summary wrong: %+v", summary)
	}
}

func TestAddEvidenceDefaultsToUntrusted(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, _ := store.CreateTask(ctx, CreateTaskInput{Goal: "trust default"})
	ev, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, Title: "unclassified", Content: "model text"})
	if err != nil {
		t.Fatal(err)
	}
	if ev.Trust != TrustUntrusted {
		t.Fatalf("AddEvidence default trust = %q, want %q", ev.Trust, TrustUntrusted)
	}
	targeted, err := store.AddEvidence(ctx, Evidence{TaskID: task.ID, Title: "captured", Content: "HTTP/1.1 200 OK", Trust: TrustTarget})
	if err != nil {
		t.Fatal(err)
	}
	if targeted.Trust != TrustTarget {
		t.Fatalf("explicit TrustTarget lost: %q", targeted.Trust)
	}
}
