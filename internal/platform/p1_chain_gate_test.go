package platform

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// P1-A helpers
// ---------------------------------------------------------------------------

func p1Task(t *testing.T, store *Store, scope ...string) Task {
	t.Helper()
	task, err := store.CreateTask(context.Background(), CreateTaskInput{Goal: "P1 test " + strings.Join(scope, ","), Scope: scope})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	return task
}

func p1Hyp(t *testing.T, store *Store, taskID, title string, deps ...string) Hypothesis {
	t.Helper()
	h, err := store.CreateHypothesis(context.Background(), Hypothesis{TaskID: taskID, Title: title, DependsOn: deps})
	if err != nil {
		t.Fatalf("CreateHypothesis(%s): %v", title, err)
	}
	return h
}

func p1HypPriority(t *testing.T, store *Store, taskID, title string, priority int, deps ...string) Hypothesis {
	t.Helper()
	h, err := store.CreateHypothesis(context.Background(), Hypothesis{TaskID: taskID, Title: title, Priority: priority, DependsOn: deps})
	if err != nil {
		t.Fatalf("CreateHypothesis(%s): %v", title, err)
	}
	return h
}

// p1SetHypStatus loads the hypothesis fresh and applies a status/conclusion.
func p1SetHypStatus(t *testing.T, store *Store, hypID, status, conclusion string) Hypothesis {
	t.Helper()
	ctx := context.Background()
	h, err := store.GetHypothesis(ctx, hypID)
	if err != nil {
		t.Fatalf("GetHypothesis: %v", err)
	}
	h.Status = status
	if conclusion != "" {
		h.Conclusion = conclusion
	}
	updated, err := store.UpdateHypothesis(ctx, h)
	if err != nil {
		t.Fatalf("UpdateHypothesis: %v", err)
	}
	return updated
}

// p1LinkEvidence adds a task-owned evidence item and links it to a hypothesis.
func p1LinkEvidence(t *testing.T, store *Store, taskID, hypID, relation, title string) Evidence {
	t.Helper()
	ctx := context.Background()
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID: taskID, Kind: EvidenceHTTP, Title: title,
		Content:    "HTTP/1.1 200 OK\n{\"proof\":\"" + title + "\"}",
		SourceTool: "http_request", Host: "api.example.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: ev.ID, TargetKind: "hypothesis", TargetID: hypID,
		Relation: relation, CreatedBy: "agent",
	}); err != nil {
		t.Fatalf("LinkEvidence: %v", err)
	}
	return ev
}

// p1VerifyEvidence records a raw verification ledger row (operator or
// verifier_agent; deterministic_rule needs an oracle receipt and is covered by
// the existing verification tests).
func p1VerifyEvidence(t *testing.T, store *Store, taskID, evidenceID, verifiedBy, result string) {
	t.Helper()
	if _, err := store.RecordEvidenceVerification(context.Background(), EvidenceVerification{
		TaskID: taskID, EvidenceID: evidenceID, VerifiedBy: verifiedBy,
		Method: "p1_test_" + verifiedBy, Result: result, Details: "p1 test verification",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification(%s/%s): %v", verifiedBy, result, err)
	}
}

// p1BackHypothesis marks a hypothesis verified AND backs it with one operator
// verified supporting evidence item. Returns the evidence.
func p1BackHypothesis(t *testing.T, store *Store, taskID, hypID, title string) Evidence {
	t.Helper()
	ev := p1LinkEvidence(t, store, taskID, hypID, "supports", title)
	p1VerifyEvidence(t, store, taskID, ev.ID, VerifierOperator, "verified")
	h := p1SetHypStatus(t, store, hypID, HypothesisVerified, "verified in test")
	if !strings.EqualFold(h.Status, HypothesisVerified) {
		t.Fatalf("hypothesis %s not verified after back: %s", hypID, h.Status)
	}
	return ev
}

func TestMigrationV16AddsPrerequisitesAndTargetGate(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "platform.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "legacy v15 task", Scope: []string{"*.example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	if !task.TargetGateEnabled {
		t.Fatalf("new task TargetGateEnabled = false, want default true")
	}
	hyp, err := store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "legacy hypothesis"})
	if err != nil {
		t.Fatalf("CreateHypothesis: %v", err)
	}
	if len(hyp.DependsOn) != 0 {
		t.Fatalf("new hypothesis depends_on = %v, want empty", hyp.DependsOn)
	}
	// Simulate a pre-v16 database: remove v16 objects and its migration row.
	for _, stmt := range []string{
		`ALTER TABLE hypotheses DROP COLUMN depends_on_json`,
		`ALTER TABLE tasks DROP COLUMN target_gate_enabled`,
		`DROP TABLE target_approvals`,
		`DELETE FROM platform_migrations WHERE version = 16`,
	} {
		if _, err := store.DB().ExecContext(ctx, stmt); err != nil {
			_ = store.Close()
			t.Fatalf("simulate legacy v15 schema (%s): %v", stmt, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close legacy store: %v", err)
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen legacy DB (migration 16): %v", err)
	}
	defer reopened.Close()

	legacyTask, err := reopened.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("GetTask after migration: %v", err)
	}
	if !legacyTask.TargetGateEnabled {
		t.Fatalf("migrated legacy task TargetGateEnabled = false, want default true")
	}
	legacyHyp, err := reopened.GetHypothesis(ctx, hyp.ID)
	if err != nil || len(legacyHyp.DependsOn) != 0 {
		t.Fatalf("legacy hypothesis after migration = %+v (err %v), want empty depends_on", legacyHyp.DependsOn, err)
	}

	// The migrated columns/table are writable through the normal APIs.
	child, err := reopened.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "dependent", DependsOn: []string{hyp.ID}})
	if err != nil || len(child.DependsOn) != 1 || child.DependsOn[0] != hyp.ID {
		t.Fatalf("CreateHypothesis with depends_on after migration = %+v (err %v)", child.DependsOn, err)
	}
	if _, err := reopened.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "api.example.test"}); err != nil {
		t.Fatalf("UpsertAsset after migration: %v", err)
	}
	row, err := reopened.GetTargetApproval(ctx, task.ID, "api.example.test")
	if err != nil || row.State != TargetStatePending {
		t.Fatalf("target_approvals row after migration = %+v (err %v), want pending", row, err)
	}
	off := false
	updated, err := reopened.UpdateTask(ctx, task.ID, UpdateTaskInput{TargetGateEnabled: &off})
	if err != nil || updated.TargetGateEnabled {
		t.Fatalf("UpdateTask target_gate_enabled=false = %+v (err %v)", updated.TargetGateEnabled, err)
	}
	on := true
	updated, err = reopened.UpdateTask(ctx, task.ID, UpdateTaskInput{TargetGateEnabled: &on})
	if err != nil || !updated.TargetGateEnabled {
		t.Fatalf("UpdateTask target_gate_enabled=true = %+v (err %v)", updated.TargetGateEnabled, err)
	}
}

func TestCreateHypothesisDependencyValidation(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")
	other := p1Task(t, store, "*.other.test")

	root := p1Hyp(t, store, task.ID, "root hypothesis")
	// dedupe + empty entries dropped
	child, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID: task.ID, Title: "child", DependsOn: []string{root.ID, root.ID, "   "},
	})
	if err != nil {
		t.Fatalf("CreateHypothesis child: %v", err)
	}
	if len(child.DependsOn) != 1 || child.DependsOn[0] != root.ID {
		t.Fatalf("deduped depends_on = %v, want [%s]", child.DependsOn, root.ID)
	}

	// self dependency
	_, err = store.CreateHypothesis(ctx, Hypothesis{ID: "hyp_self_p1", TaskID: task.ID, Title: "self", DependsOn: []string{"hyp_self_p1"}})
	if !errors.Is(err, ErrHypothesisDependency) || !strings.Contains(strings.ToLower(err.Error()), "itself") {
		t.Fatalf("self dependency error = %v, want ErrHypothesisDependency/itself", err)
	}

	// missing dependency
	_, err = store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "missing dep", DependsOn: []string{"hyp_does_not_exist"}})
	if !errors.Is(err, ErrHypothesisDependency) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("missing dependency error = %v, want ErrHypothesisDependency/does not exist", err)
	}

	// cross-task / foreign dependency
	foreign := p1Hyp(t, store, other.ID, "foreign hypothesis")
	_, err = store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "foreign dep", DependsOn: []string{foreign.ID}})
	if !errors.Is(err, ErrHypothesisDependency) || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("foreign dependency error = %v, want ErrHypothesisDependency/does not exist", err)
	}

	// depends_on is immutable: UpdateHypothesis ignores any changed DependsOn.
	child.Title = "child renamed"
	child.DependsOn = []string{}
	updated, err := store.UpdateHypothesis(ctx, child)
	if err != nil {
		t.Fatalf("UpdateHypothesis: %v", err)
	}
	if len(updated.DependsOn) != 1 || updated.DependsOn[0] != root.ID {
		t.Fatalf("depends_on changed by UpdateHypothesis: %v, want [%s]", updated.DependsOn, root.ID)
	}

	// max 16 dependencies (after dedupe)
	deps := make([]string, 0, 17)
	for i := 0; i < 17; i++ {
		h := p1Hyp(t, store, task.ID, "dep-"+string(rune('a'+i)))
		deps = append(deps, h.ID)
	}
	_, err = store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "too many deps", DependsOn: deps})
	if !errors.Is(err, ErrHypothesisDependency) || !strings.Contains(err.Error(), "at most 16") {
		t.Fatalf("17 dependencies error = %v, want ErrHypothesisDependency/at most 16", err)
	}
	if _, err := store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "sixteen deps", DependsOn: deps[:16]}); err != nil {
		t.Fatalf("16 dependencies should be allowed: %v", err)
	}

	// cycle: normal creation can never form one because every dep must already
	// exist; the DFS is defense-in-depth for a legacy/corrupt graph. Close a
	// cycle root -> child -> root through the raw column, then any new dependent
	// of either node must be rejected with a clear cycle error.
	if _, err := store.DB().ExecContext(ctx, `UPDATE hypotheses SET depends_on_json = ? WHERE id = ?`,
		`["`+child.ID+`"]`, root.ID); err != nil {
		t.Fatalf("corrupt depends_on for cycle test: %v", err)
	}
	_, err = store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "cycle dependent", DependsOn: []string{root.ID}})
	if !errors.Is(err, ErrHypothesisDependency) || !strings.Contains(strings.ToLower(err.Error()), "cycle") {
		t.Fatalf("cycle dependency error = %v, want ErrHypothesisDependency/cycle", err)
	}
}

func TestHypothesisTruthRequiresTrustedEvidence(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")
	other := p1Task(t, store, "*.other.test")

	// Model-set status verified, no evidence => possible, never a satisfied dep.
	h := p1Hyp(t, store, task.ID, "model claimed verified")
	h = p1SetHypStatus(t, store, h.ID, HypothesisVerified, "model says done")
	truth, err := store.EvaluateHypothesisTruth(ctx, h)
	if err != nil {
		t.Fatalf("EvaluateHypothesisTruth: %v", err)
	}
	if truth.Verified || truth.EvidenceGrade != EvidenceGradePossible || truth.EvidenceBacked {
		t.Fatalf("model-only verified hypothesis truth = %+v, want unverified/possible", truth)
	}
	if !strings.Contains(truth.Reason, "no hypothesis-linked evidence") {
		t.Fatalf("truth reason should explain missing evidence: %q", truth.Reason)
	}

	dep := p1Hyp(t, store, task.ID, "dependent on model claim", h.ID)
	view, err := store.HypothesisViewFor(ctx, dep)
	if err != nil {
		t.Fatalf("HypothesisViewFor: %v", err)
	}
	if view.Ready || view.EvidenceGrade != EvidenceGradePossible || len(view.UnmetDependencies) != 1 || view.UnmetDependencies[0] != h.ID {
		t.Fatalf("dependent view = %+v, want not ready with unmet dep %s", view, h.ID)
	}
	if len(view.Blockers) == 0 || !strings.Contains(strings.Join(view.Blockers, " "), "no trusted evidence") {
		t.Fatalf("dependent blockers = %v, want no-trusted-evidence blocker", view.Blockers)
	}
	if _, claimed, cerr := store.ClaimNextHypothesis(ctx, task.ID); cerr != nil || claimed {
		t.Fatalf("model-only dependency must not be claimable (claimed=%v err=%v)", claimed, cerr)
	}

	// verifier_agent (LLM) verification is advisory only.
	ev := p1LinkEvidence(t, store, task.ID, h.ID, "supports", "worker evidence")
	p1VerifyEvidence(t, store, task.ID, ev.ID, "verifier_agent", "verified")
	truth, _ = store.EvaluateHypothesisTruth(ctx, h)
	if truth.Verified || truth.EvidenceGrade != EvidenceGradePossible || len(truth.VerifiedEvidenceIDs) != 0 {
		t.Fatalf("verifier_agent must not promote dependency truth: %+v", truth)
	}
	if _, claimed, _ := store.ClaimNextHypothesis(ctx, task.ID); claimed {
		t.Fatalf("verifier_agent-only evidence must not satisfy the prerequisite")
	}

	// Operator (trusted) verification promotes the dependency and the dependent.
	p1VerifyEvidence(t, store, task.ID, ev.ID, VerifierOperator, "verified")
	truth, _ = store.EvaluateHypothesisTruth(ctx, h)
	if !truth.Verified || truth.EvidenceGrade != EvidenceGradeBacked || !truth.EvidenceBacked {
		t.Fatalf("operator-verified hypothesis truth = %+v, want evidence_backed", truth)
	}
	if len(truth.VerifiedBy) != 1 || truth.VerifiedBy[0] != VerifierOperator || len(truth.VerifiedEvidenceIDs) != 1 {
		t.Fatalf("trusted provenance not reported: %+v", truth)
	}
	view, _ = store.HypothesisViewFor(ctx, dep)
	if !view.Ready || !view.Claimable || view.EvidenceGrade != EvidenceGradePossible {
		t.Fatalf("dependent view after trusted evidence = %+v, want ready+claimable pending dependent", view)
	}
	claimed, ok, err := store.ClaimNextHypothesis(ctx, task.ID)
	if err != nil || !ok || claimed.ID != dep.ID {
		t.Fatalf("dependent claim = (%+v, %v, %v), want %s", claimed.ID, ok, err, dep.ID)
	}

	// checkpoint operator_approved / frozen flags never count as verification.
	flagged, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID: task.ID, Title: "frozen and approved but no evidence", Status: HypothesisVerified,
		Checkpoint: map[string]any{"operator_approved": true, "frozen_at": "2026-01-01T00:00:00Z"},
	})
	if err != nil {
		t.Fatalf("CreateHypothesis flagged: %v", err)
	}
	truth, _ = store.EvaluateHypothesisTruth(ctx, flagged)
	if truth.Verified || truth.EvidenceGrade != EvidenceGradePossible {
		t.Fatalf("checkpoint flags must not count as verification: %+v", truth)
	}

	// A trusted contradiction blocks even when trusted supporting evidence exists.
	contra := p1Hyp(t, store, task.ID, "contradicted hypothesis")
	support := p1LinkEvidence(t, store, task.ID, contra.ID, "supports", "supporting proof")
	p1VerifyEvidence(t, store, task.ID, support.ID, VerifierOperator, "verified")
	contra = p1SetHypStatus(t, store, contra.ID, HypothesisVerified, "verified then contested")
	truth, _ = store.EvaluateHypothesisTruth(ctx, contra)
	if !truth.Verified {
		t.Fatalf("precondition: support alone should verify: %+v", truth)
	}
	contraEv := p1LinkEvidence(t, store, task.ID, contra.ID, "contradicts", "negative control")
	p1VerifyEvidence(t, store, task.ID, contraEv.ID, VerifierOperator, "verified")
	truth, _ = store.EvaluateHypothesisTruth(ctx, contra)
	if truth.Verified || truth.EvidenceGrade != EvidenceGradePossible || len(truth.TrustedContradictionIDs) == 0 {
		t.Fatalf("trusted contradiction must block: %+v", truth)
	}

	// A trusted contradiction on the supporting evidence itself also blocks.
	contra2 := p1Hyp(t, store, task.ID, "contradicted support")
	support2 := p1LinkEvidence(t, store, task.ID, contra2.ID, "supports", "support to contradict")
	contra2 = p1SetHypStatus(t, store, contra2.ID, HypothesisVerified, "verified with contested support")
	p1VerifyEvidence(t, store, task.ID, support2.ID, VerifierOperator, "contradicted")
	truth, _ = store.EvaluateHypothesisTruth(ctx, contra2)
	if truth.Verified || len(truth.ContradictedEvidenceIDs) == 0 {
		t.Fatalf("contradicted supporting evidence must block: %+v", truth)
	}

	// deterministic_rule (a trusted built-in oracle authority) also satisfies a
	// prerequisite, using the same shared verification ledger.
	detHyp := p1Hyp(t, store, task.ID, "deterministically verified")
	detEv := p1LinkEvidence(t, store, task.ID, detHyp.ID, "supports", "oracle evidence")
	verifyEvidence(t, store, task.ID, detEv.ID, VerifierDeterministicRule, "verified")
	detHyp = p1SetHypStatus(t, store, detHyp.ID, HypothesisVerified, "deterministic oracle verdict")
	truth, _ = store.EvaluateHypothesisTruth(ctx, detHyp)
	if !truth.Verified || truth.EvidenceGrade != EvidenceGradeBacked || len(truth.VerifiedBy) != 1 || truth.VerifiedBy[0] != VerifierDeterministicRule {
		t.Fatalf("deterministic_rule-backed hypothesis truth = %+v, want evidence_backed/trusted", truth)
	}

	// Foreign-task evidence never counts even if linked with supports and
	// trusted-verified in its own task.
	foreignHyp := p1Hyp(t, store, task.ID, "foreign evidence")
	foreignEv := p1LinkEvidence(t, store, other.ID, "hyp_foreign_placeholder", "supports", "foreign")
	// Re-link the other-task evidence to this task's hypothesis (LinkEvidence
	// has no cross-task guard; the ledger must ignore it by evidence.task_id).
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: foreignEv.ID, TargetKind: "hypothesis", TargetID: foreignHyp.ID,
		Relation: "supports", CreatedBy: "test",
	}); err != nil {
		t.Fatalf("cross-task link: %v", err)
	}
	p1VerifyEvidence(t, store, other.ID, foreignEv.ID, VerifierOperator, "verified")
	foreignHyp = p1SetHypStatus(t, store, foreignHyp.ID, HypothesisVerified, "verified on foreign evidence")
	truth, _ = store.EvaluateHypothesisTruth(ctx, foreignHyp)
	if truth.Verified || truth.EvidenceGrade != EvidenceGradePossible {
		t.Fatalf("foreign evidence must not verify a hypothesis: %+v", truth)
	}
}

func TestClaimSkipsUnmetDependencies(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")

	prereq := p1HypPriority(t, store, task.ID, "prerequisite", 10)
	dependent := p1HypPriority(t, store, task.ID, "high-priority dependent", 99, prereq.ID)

	// The dependent has much higher priority, but its prerequisite is unmet.
	claimed, ok, err := store.ClaimNextHypothesis(ctx, task.ID)
	if err != nil || !ok || claimed.ID != prereq.ID {
		t.Fatalf("first claim = (%q, %v, %v), want prerequisite %s", claimed.ID, ok, err, prereq.ID)
	}
	if _, ok, err := store.ClaimNextHypothesis(ctx, task.ID); err != nil || ok {
		t.Fatalf("second claim should skip unmet dependent (ok=%v err=%v)", ok, err)
	}

	// Model-only verified prereq still does not unlock the dependent.
	p1SetHypStatus(t, store, prereq.ID, HypothesisVerified, "model claim")
	if _, ok, _ := store.ClaimNextHypothesis(ctx, task.ID); ok {
		t.Fatalf("model-only verified prerequisite must not unlock dependent")
	}

	// Trusted evidence unlocks it.
	p1BackHypothesis(t, store, task.ID, prereq.ID, "prereq proof")
	claimed, ok, err = store.ClaimNextHypothesis(ctx, task.ID)
	if err != nil || !ok || claimed.ID != dependent.ID {
		t.Fatalf("dependent claim after trusted prereq = (%q, %v, %v), want %s", claimed.ID, ok, err, dependent.ID)
	}
	if claimed.Attempts != 1 || claimed.Status != HypothesisRunning {
		t.Fatalf("claimed dependent = %+v, want running attempts=1", claimed)
	}
}

func TestDeletingEvidenceReBlocksDependent(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")

	prereq := p1Hyp(t, store, task.ID, "prerequisite")
	dep := p1Hyp(t, store, task.ID, "dependent", prereq.ID)
	ev := p1BackHypothesis(t, store, task.ID, prereq.ID, "prereq proof")

	view, err := store.HypothesisViewFor(ctx, dep)
	if err != nil || !view.Ready || len(view.Blockers) != 0 {
		t.Fatalf("dependent view before delete = %+v (err %v), want ready", view, err)
	}

	// Delete the only trusted evidence item: the dependency immediately loses
	// evidence-backed truth and the dependent is blocked again.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, ev.ID); err != nil {
		t.Fatalf("delete evidence: %v", err)
	}
	truth, _ := store.EvaluateHypothesisTruth(ctx, p1MustGetHyp(t, store, prereq.ID))
	if truth.Verified || truth.EvidenceGrade != EvidenceGradePossible {
		t.Fatalf("prereq truth after evidence delete = %+v, want possible/unverified", truth)
	}
	view, _ = store.HypothesisViewFor(ctx, dep)
	if view.Ready || len(view.UnmetDependencies) != 1 || !strings.Contains(strings.Join(view.Blockers, " "), "no trusted evidence") {
		t.Fatalf("dependent view after delete = %+v, want blocked with no-trusted-evidence blocker", view)
	}
	if _, claimed, _ := store.ClaimNextHypothesis(ctx, task.ID); claimed {
		t.Fatalf("dependent must not be claimable after its evidence was deleted")
	}

	// Re-verifying new evidence restores readiness.
	ev2 := p1LinkEvidence(t, store, task.ID, prereq.ID, "supports", "second proof")
	p1VerifyEvidence(t, store, task.ID, ev2.ID, VerifierOperator, "verified")
	view, _ = store.HypothesisViewFor(ctx, dep)
	if !view.Ready {
		t.Fatalf("dependent should be ready again after fresh trusted evidence: %+v", view)
	}
	claimed, ok, err := store.ClaimNextHypothesis(ctx, task.ID)
	if err != nil || !ok || claimed.ID != dep.ID {
		t.Fatalf("claim after re-verification = (%q, %v, %v), want %s", claimed.ID, ok, err, dep.ID)
	}
}

func p1MustGetHyp(t *testing.T, store *Store, id string) Hypothesis {
	t.Helper()
	h, err := store.GetHypothesis(context.Background(), id)
	if err != nil {
		t.Fatalf("GetHypothesis(%s): %v", id, err)
	}
	return h
}

func TestDependentFalsifiedOnTerminalPrereq(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")

	// Deliberately give dependents higher priority than their prerequisite so a
	// single pass cannot resolve the chain; the cascade must iterate.
	a := p1HypPriority(t, store, task.ID, "terminal prereq", 10)
	b := p1HypPriority(t, store, task.ID, "dependent b", 90, a.ID)
	c := p1HypPriority(t, store, task.ID, "transitive dependent c", 95, b.ID)
	independent := p1HypPriority(t, store, task.ID, "independent", 50)

	p1SetHypStatus(t, store, a.ID, HypothesisFalsified, "no SQL injection after baseline + payload checks")
	cascaded, err := store.CascadeTerminalDependents(ctx, task.ID)
	if err != nil {
		t.Fatalf("CascadeTerminalDependents: %v", err)
	}
	if len(cascaded) != 2 {
		t.Fatalf("cascaded %d hypotheses (%v), want 2 (b and c)", len(cascaded), p1HypIDs(cascaded))
	}
	gotB := p1MustGetHyp(t, store, b.ID)
	gotC := p1MustGetHyp(t, store, c.ID)
	if gotB.Status != HypothesisFalsified || gotC.Status != HypothesisFalsified {
		t.Fatalf("cascade statuses: b=%s c=%s, want falsified", gotB.Status, gotC.Status)
	}
	if !strings.Contains(gotB.Conclusion, "prerequisite hypothesis "+a.ID+" is falsified") ||
		!strings.Contains(gotB.Conclusion, "no SQL injection") {
		t.Fatalf("b conclusion = %q, want prerequisite + original conclusion", gotB.Conclusion)
	}
	if !strings.Contains(gotC.Conclusion, "prerequisite hypothesis "+b.ID+" is falsified") {
		t.Fatalf("c conclusion = %q, want transitive prerequisite reason", gotC.Conclusion)
	}
	if got := p1MustGetHyp(t, store, independent.ID); got.Status != HypothesisPending {
		t.Fatalf("independent hypothesis status = %s, want pending", got.Status)
	}
	view, _ := store.HypothesisViewFor(ctx, p1Hyp(t, store, task.ID, "late dependent", b.ID))
	if view.Ready || len(view.Blockers) == 0 || !strings.Contains(strings.Join(view.Blockers, " "), "terminal") {
		t.Fatalf("view of a dependent on cascaded hypothesis = %+v, want terminal blocker", view)
	}

	// Stalled is terminal too.
	stalled := p1HypPriority(t, store, task.ID, "stalled prereq", 10)
	stalledDep := p1HypPriority(t, store, task.ID, "depends on stalled", 20, stalled.ID)
	p1SetHypStatus(t, store, stalled.ID, HypothesisStalled, "stagnation breaker")
	if _, err := store.CascadeTerminalDependents(ctx, task.ID); err != nil {
		t.Fatalf("CascadeTerminalDependents stalled: %v", err)
	}
	got := p1MustGetHyp(t, store, stalledDep.ID)
	if got.Status != HypothesisFalsified || !strings.Contains(got.Conclusion, "is stalled") {
		t.Fatalf("dependent on stalled prereq = %s / %q, want falsified", got.Status, got.Conclusion)
	}

	// A model-only "verified" prerequisite is NOT terminal and must not cascade.
	modelVerified := p1HypPriority(t, store, task.ID, "model-only verified prereq", 10)
	modelDep := p1HypPriority(t, store, task.ID, "waits for trusted evidence", 20, modelVerified.ID)
	p1SetHypStatus(t, store, modelVerified.ID, HypothesisVerified, "model claim only")
	before, _ := store.CascadeTerminalDependents(ctx, task.ID)
	for _, h := range before {
		if h.ID == modelDep.ID {
			t.Fatalf("model-only verified prerequisite must not cascade its dependent")
		}
	}
	if got := p1MustGetHyp(t, store, modelDep.ID); got.Status != HypothesisPending {
		t.Fatalf("dependent on model-only verified prereq = %s, want pending", got.Status)
	}
}

func p1HypIDs(items []Hypothesis) []string {
	out := make([]string, 0, len(items))
	for _, h := range items {
		out = append(out, h.ID)
	}
	return out
}

func TestRequeueRunningHypothesesOnRestart(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")
	other := p1Task(t, store, "*.other.test")

	running, err := store.CreateHypothesis(ctx, Hypothesis{TaskID: task.ID, Title: "leftover running", Status: HypothesisRunning})
	if err != nil {
		t.Fatalf("create running: %v", err)
	}
	pending := p1Hyp(t, store, task.ID, "already pending")
	verified := p1Hyp(t, store, task.ID, "verified stays")
	p1SetHypStatus(t, store, verified.ID, HypothesisVerified, "done")
	otherRunning, err := store.CreateHypothesis(ctx, Hypothesis{TaskID: other.ID, Title: "other task running", Status: HypothesisRunning})
	if err != nil {
		t.Fatalf("create other running: %v", err)
	}

	n, err := store.RequeueRunningHypotheses(ctx, task.ID)
	if err != nil || n != 1 {
		t.Fatalf("RequeueRunningHypotheses = (%d, %v), want (1, nil)", n, err)
	}
	if got := p1MustGetHyp(t, store, running.ID); got.Status != HypothesisPending {
		t.Fatalf("leftover running status = %s, want pending", got.Status)
	}
	if got := p1MustGetHyp(t, store, pending.ID); got.Status != HypothesisPending {
		t.Fatalf("pending status changed to %s", got.Status)
	}
	if got := p1MustGetHyp(t, store, verified.ID); got.Status != HypothesisVerified {
		t.Fatalf("verified status changed to %s", got.Status)
	}
	if got := p1MustGetHyp(t, store, otherRunning.ID); got.Status != HypothesisRunning {
		t.Fatalf("other task's running hypothesis changed to %s", got.Status)
	}
}

// ---------------------------------------------------------------------------
// P1-B target gate store semantics
// ---------------------------------------------------------------------------

func TestTargetGateDiscoveryAutoApproveAndPending(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test", "exact.example.test")
	// Disable the gate for this task first so we can prove CheckTargetGate honors
	// the switch only after we exercise the normal (enabled) path; use a fresh
	// task for the disabled case below.

	// 1. Wildcard-scope new subdomain => pending (intended), no scope widening.
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "api.example.test", Source: "sync_recon:httpx"}); err != nil {
		t.Fatalf("UpsertAsset wildcard host: %v", err)
	}
	row, err := store.GetTargetApproval(ctx, task.ID, "api.example.test")
	if err != nil {
		t.Fatalf("GetTargetApproval: %v", err)
	}
	if row.State != TargetStatePending || row.Source != TargetSourceDiscovery || row.DecidedBy != "" {
		t.Fatalf("wildcard discovered target = %+v, want pending/discovery", row)
	}
	dec, err := store.CheckTargetGate(ctx, task.ID, "https://api.example.test:443/v1")
	if err != nil || dec.Allowed || dec.State != TargetStatePending {
		t.Fatalf("CheckTargetGate pending = %+v (err %v)", dec, err)
	}
	blocked, reason, err := store.TargetGateBlocksHypothesis(ctx, task.ID, "https://api.example.test/v1")
	if err != nil || !blocked || !strings.Contains(reason, "pending") {
		t.Fatalf("TargetGateBlocksHypothesis = (%v, %q, %v), want blocked/pending", blocked, reason, err)
	}

	// 2. Rediscovery/update never changes state or source.
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetURL, Value: "https://api.example.test/v1", Source: "nuclei"}); err != nil {
		t.Fatalf("UpsertAsset rediscovery: %v", err)
	}
	row, _ = store.GetTargetApproval(ctx, task.ID, "api.example.test")
	if row.State != TargetStatePending || row.Source != TargetSourceDiscovery {
		t.Fatalf("rediscovery changed target row: %+v", row)
	}

	// 3. Explicit exact include host => approved.
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "exact.example.test"}); err != nil {
		t.Fatalf("UpsertAsset exact: %v", err)
	}
	row, _ = store.GetTargetApproval(ctx, task.ID, "exact.example.test")
	if row.State != TargetStateApproved || row.Source != TargetSourceScopeInclude || row.DecidedBy != "system" {
		t.Fatalf("exact-scope target = %+v, want approved/scope_include", row)
	}
	if dec, _ := store.CheckTargetGate(ctx, task.ID, "https://exact.example.test/"); !dec.Allowed || dec.State != TargetStateApproved {
		t.Fatalf("exact-scope CheckTargetGate = %+v, want allowed/approved", dec)
	}

	// 4. Endpoint assets never create target records (per-URL approval is cut).
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetEndpoint, Value: "/admin/users", URL: "https://ep.example.test/admin/users"}); err != nil {
		t.Fatalf("UpsertAsset endpoint: %v", err)
	}
	if _, err := store.GetTargetApproval(ctx, task.ID, "ep.example.test"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("endpoint asset created target row (err=%v), want skipped", err)
	}

	// 5. A host with a legacy/pre-existing asset (inserted before v16, so no
	// target row yet) is a known host: the first target record is auto-approved.
	now := ms(time.Now())
	if _, err := store.DB().ExecContext(ctx, `INSERT INTO assets (id, task_id, type, value, first_seen_at, last_seen_at) VALUES(?,?,?,?,?,?)`,
		"ast_legacy_p1", task.ID, AssetDomain, "legacy.example.test", now, now); err != nil {
		t.Fatalf("insert legacy asset: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetURL, Value: "https://legacy.example.test/", URL: "https://legacy.example.test/"}); err != nil {
		t.Fatalf("UpsertAsset known host: %v", err)
	}
	row, _ = store.GetTargetApproval(ctx, task.ID, "legacy.example.test")
	if row.State != TargetStateApproved || row.Source != TargetSourceKnownHost {
		t.Fatalf("known-host target = %+v, want approved/known_host", row)
	}

	// 6. Apex include entry does NOT auto-approve a subdomain (only exact host
	// enumeration). It is still in scope, so it is pending rather than blocked
	// by scope.
	apexTask := p1Task(t, store, "apex.example.test")
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: apexTask.ID, Type: AssetDomain, Value: "sub.apex.example.test"}); err != nil {
		t.Fatalf("UpsertAsset apex subdomain: %v", err)
	}
	row, _ = store.GetTargetApproval(ctx, apexTask.ID, "sub.apex.example.test")
	if row.State != TargetStatePending {
		t.Fatalf("apex-scope subdomain target = %+v, want pending", row)
	}

	// 7. Explicit host entries (including path/URL-qualified ones) name the host;
	// wildcard, CIDR and apex-implied subdomains do not.
	policy := ScopePolicy{Include: []string{"path.example.test/admin", "https://path2.example.test/admin/*", "*.wild.example.test", "10.0.0.0/24", "exact.example.test", "https://url.example.test:8443"}}
	for _, host := range []string{"api.wild.example.test", "10.0.0.7", "sub.exact.example.test"} {
		if scopeNamesHost(policy, host) {
			t.Fatalf("scopeNamesHost(%q) = true, want false", host)
		}
	}
	for _, host := range []string{"path.example.test", "path2.example.test", "exact.example.test", "url.example.test"} {
		if !scopeNamesHost(policy, host) {
			t.Fatalf("scopeNamesHost(%q) = false, want true", host)
		}
	}
}

// TestDenyStaysDeniedAfterRediscovery: a denied host is sticky across asset
// rediscovery/updates (including new asset types for the same host); neither a
// later discovery nor an explicit re-upsert can flip it back to pending or
// approved.
func TestDenyStaysDeniedAfterRediscovery(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")

	first, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "deny-sticky.example.test", Source: "sync_recon:subfinder"})
	if err != nil {
		t.Fatalf("UpsertAsset discovery: %v", err)
	}
	if first.TaskID != task.ID {
		t.Fatalf("unexpected asset task %q", first.TaskID)
	}
	if _, err := store.DenyTarget(ctx, task.ID, "deny-sticky.example.test", "operator", "do not touch"); err != nil {
		t.Fatalf("DenyTarget: %v", err)
	}
	for i, asset := range []Asset{
		{TaskID: task.ID, Type: AssetURL, Value: "https://deny-sticky.example.test/", Source: "sync_recon:httpx"},
		{TaskID: task.ID, Type: AssetService, Value: "deny-sticky.example.test:443", Port: 443, Source: "sync_recon:nmap"},
		{TaskID: task.ID, Type: AssetDomain, Value: "deny-sticky.example.test", Source: "sync_recon:subfinder"}, // exact same (task,type,value) conflict update
	} {
		if _, err := store.UpsertAsset(ctx, asset); err != nil {
			t.Fatalf("rediscovery #%d: %v", i+1, err)
		}
		row, gerr := store.GetTargetApproval(ctx, task.ID, "deny-sticky.example.test")
		if gerr != nil || row.State != TargetStateDenied || row.DecidedBy != "operator" || row.Feedback != "do not touch" {
			t.Fatalf("denied host after rediscovery #%d = %+v (err %v), want sticky denial", i+1, row, gerr)
		}
	}
	blocked, reason, err := store.TargetGateBlocksHypothesis(ctx, task.ID, "https://deny-sticky.example.test/")
	if err != nil || !blocked || !strings.Contains(reason, "denied") || !strings.Contains(reason, "do not touch") {
		t.Fatalf("denied host after rediscovery should stay blocked: blocked=%v reason=%q err=%v", blocked, reason, err)
	}
	// Explicit operator approve is the only way out; rediscovery never changes it.
	if row, err := store.ApproveTarget(ctx, task.ID, "deny-sticky.example.test", "operator", "override"); err != nil || row.State != TargetStateApproved {
		t.Fatalf("explicit operator override = %+v (err %v), want approved", row, err)
	}
}

// TestTargetGateApproveDenyVisibilityAndDisable covers operator decisions,
// sticky denial, activity audit and the task-level gate switch.
func TestTargetGateApproveDenyVisibilityAndDisable(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")

	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "approve.example.test"}); err != nil {
		t.Fatalf("UpsertAsset approve host: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "deny.example.test"}); err != nil {
		t.Fatalf("UpsertAsset deny host: %v", err)
	}

	// Operator approvals are recorded with decided_by + activity audit.
	approved, err := store.ApproveTarget(ctx, task.ID, "https://approve.example.test:8443/path", "operator:cli", "looks good")
	if err != nil {
		t.Fatalf("ApproveTarget: %v", err)
	}
	if approved.Host != "approve.example.test" || approved.State != TargetStateApproved || approved.DecidedBy != "operator:cli" || approved.DecidedAt == nil || approved.Feedback != "looks good" {
		t.Fatalf("approved row = %+v", approved)
	}
	if dec, _ := store.CheckTargetGate(ctx, task.ID, "approve.example.test"); !dec.Allowed || dec.State != TargetStateApproved {
		t.Fatalf("approved gate decision = %+v", dec)
	}

	denied, err := store.DenyTarget(ctx, task.ID, "deny.example.test", "operator:slash", "out of bounds")
	if err != nil {
		t.Fatalf("DenyTarget: %v", err)
	}
	if denied.State != TargetStateDenied || denied.DecidedBy != "operator:slash" {
		t.Fatalf("denied row = %+v", denied)
	}

	// Rediscovery never re-approves a denied host (denied is sticky).
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetURL, Value: "https://deny.example.test/api"}); err != nil {
		t.Fatalf("UpsertAsset denied rediscovery: %v", err)
	}
	row, _ := store.GetTargetApproval(ctx, task.ID, "deny.example.test")
	if row.State != TargetStateDenied || row.DecidedBy != "operator:slash" || row.Feedback != "out of bounds" {
		t.Fatalf("denied host changed after rediscovery: %+v", row)
	}
	if blocked, reason, _ := store.TargetGateBlocksHypothesis(ctx, task.ID, "https://deny.example.test/api"); !blocked || !strings.Contains(reason, "denied") {
		t.Fatalf("denied TargetGateBlocksHypothesis = (%v, %q), want blocked/denied", blocked, reason)
	}

	// An approved host stays approved on rediscovery.
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetURL, Value: "https://approve.example.test/"}); err != nil {
		t.Fatalf("UpsertAsset approved rediscovery: %v", err)
	}
	row, _ = store.GetTargetApproval(ctx, task.ID, "approve.example.test")
	if row.State != TargetStateApproved {
		t.Fatalf("approved host changed after rediscovery: %+v", row)
	}

	// Activity audit records the operator + decision.
	activities, err := store.ListActivity(ctx, task.ID, 0, 100)
	if err != nil {
		t.Fatalf("ListActivity: %v", err)
	}
	audited := 0
	for _, a := range activities {
		if a.Kind == ActivityTarget && strings.Contains(a.Title, "deny.example.test") && strings.Contains(a.Detail, "decided_by=operator:slash") {
			audited++
		}
	}
	if audited == 0 {
		t.Fatalf("missing target approval activity audit: %+v", activities)
	}

	// List is pending-first and includes all hosts.
	rows, err := store.ListTargetApprovals(ctx, task.ID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListTargetApprovals = %d rows (err %v), want 2", len(rows), err)
	}

	// Operator can disable the whole gate; pending hosts are then allowed, but
	// the stored pending states are unchanged. Scope/RoE still runs before it.
	pre := p1Hyp(t, store, task.ID, "pending target hypothesis")
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "fresh.example.test"}); err != nil {
		t.Fatalf("UpsertAsset fresh: %v", err)
	}
	pre = p1SetHypTarget(t, store, pre.ID, "https://fresh.example.test/")
	if blocked, _, _ := store.TargetGateBlocksHypothesis(ctx, task.ID, pre.TargetValue); !blocked {
		t.Fatalf("fresh pending target should block before disable")
	}
	off := false
	if _, err := store.UpdateTask(ctx, task.ID, UpdateTaskInput{TargetGateEnabled: &off}); err != nil {
		t.Fatalf("disable gate: %v", err)
	}
	if dec, _ := store.CheckTargetGate(ctx, task.ID, "fresh.example.test"); !dec.Allowed || dec.State != TargetGateDisabled {
		t.Fatalf("disabled gate decision = %+v, want allowed/disabled", dec)
	}
	if blocked, _, _ := store.TargetGateBlocksHypothesis(ctx, task.ID, "https://fresh.example.test/"); blocked {
		t.Fatalf("disabled gate still blocks target")
	}
	if claimed, ok, cerr := store.ClaimNextHypothesis(ctx, task.ID); cerr != nil || !ok || claimed.ID != pre.ID {
		t.Fatalf("disabled gate should allow claiming the pending-target hypothesis: claimed=%q ok=%v err=%v", claimed.ID, ok, cerr)
	}
	if row, _ := store.GetTargetApproval(ctx, task.ID, "fresh.example.test"); row.State != TargetStatePending {
		t.Fatalf("disabling the gate changed stored target state: %+v", row)
	}

	// Pre-approval of an undiscovered host is allowed and survives discovery.
	preApproved, err := store.ApproveTarget(ctx, task.ID, "preapproved.example.test", "operator:cli", "")
	if err != nil || preApproved.State != TargetStateApproved || preApproved.Source != TargetSourceOperator {
		t.Fatalf("pre-approval = %+v (err %v)", preApproved, err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "preapproved.example.test"}); err != nil {
		t.Fatalf("UpsertAsset preapproved: %v", err)
	}
	if row, _ := store.GetTargetApproval(ctx, task.ID, "preapproved.example.test"); row.State != TargetStateApproved {
		t.Fatalf("pre-approved target changed on discovery: %+v", row)
	}
}

func p1SetHypTarget(t *testing.T, store *Store, hypID, target string) Hypothesis {
	t.Helper()
	// UpdateHypothesis does not manage target_value; set it directly for the
	// scheduler/target-gate tests (the hypothesis was just created without one).
	if _, err := store.DB().ExecContext(context.Background(), `UPDATE hypotheses SET target_value = ? WHERE id = ?`, target, hypID); err != nil {
		t.Fatalf("set target_value: %v", err)
	}
	return p1MustGetHyp(t, store, hypID)
}

// ---------------------------------------------------------------------------
// P1-C evidence grade
// ---------------------------------------------------------------------------

func p1CreateVerifiedEdge(t *testing.T, store *Store, taskID, from, to string) Evidence {
	t.Helper()
	ctx := context.Background()
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID: taskID, Kind: EvidenceHTTP, Title: "edge proof " + from + "->" + to,
		Content: "HTTP/1.1 200 OK\nproof", SourceTool: "http_request", Host: "api.example.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	p1VerifyEvidence(t, store, taskID, ev.ID, VerifierOperator, "verified")
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: taskID, Src: from, Dst: to, Rel: EdgeReaches,
		EvidenceID: ev.ID, Confidence: 0.9, Verified: true,
	}); err != nil {
		t.Fatalf("RecordAttackEdge: %v", err)
	}
	return ev
}

func TestAttackPathEvidenceGradeDowngradesOnDelete(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.example.test")
	ev := p1CreateVerifiedEdge(t, store, task.ID, "asset:entry", "svc:admin")

	paths, err := store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths = %d paths (err %v), want 1", len(paths), err)
	}
	if !paths[0].FullyVerified || paths[0].EvidenceGrade != EvidenceGradeBacked {
		t.Fatalf("verified path = fullyVerified=%v grade=%s, want true/evidence_backed", paths[0].FullyVerified, paths[0].EvidenceGrade)
	}

	// Deleting the evidence immediately downgrades the derived grade.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, ev.ID); err != nil {
		t.Fatalf("delete evidence: %v", err)
	}
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths after delete = %d paths (err %v), want 1", len(paths), err)
	}
	if paths[0].FullyVerified || paths[0].EvidenceGrade != EvidenceGradePossible {
		t.Fatalf("downgraded path = fullyVerified=%v grade=%s, want false/possible", paths[0].FullyVerified, paths[0].EvidenceGrade)
	}
}

func TestReportMarksEvidenceGrade(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	svc := NewService(store)
	task := p1Task(t, store, "*.example.test")
	ev := p1CreateVerifiedEdge(t, store, task.ID, "asset:entry", "svc:admin")

	report, err := svc.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport markdown: %v", err)
	}
	for _, want := range []string{"Evidence Grade: evidence_backed", "模型整理，等级以证据为准", "fullyVerified=true"} {
		if !strings.Contains(report.Content, want) {
			t.Fatalf("markdown report missing %q:\n%s", want, report.Content)
		}
	}
	htmlReport, err := svc.GenerateReport(ctx, task.ID, "html")
	if err != nil {
		t.Fatalf("GenerateReport html: %v", err)
	}
	for _, want := range []string{"Evidence Grade: evidence_backed", "模型整理，等级以证据为准"} {
		if !strings.Contains(htmlReport.Content, want) {
			t.Fatalf("html report missing %q", want)
		}
	}

	// After the evidence is deleted, the regenerated report marks the path possible.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, ev.ID); err != nil {
		t.Fatalf("delete evidence: %v", err)
	}
	report, err = svc.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport markdown after delete: %v", err)
	}
	if !strings.Contains(report.Content, "Evidence Grade: possible") || strings.Contains(report.Content, "Evidence Grade: evidence_backed") {
		t.Fatalf("report did not downgrade grade to possible:\n%s", report.Content)
	}
}
