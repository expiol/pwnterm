package tools

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/verify"
)

// newBooleanDiffOracleServer serves the paired true/false responses that make a
// boolean-diff oracle return a positive (vulnerable) verdict.
func newBooleanDiffOracleServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("filter") == "match_true" {
			_, _ = fmt.Fprint(w, `{"count":2,"items":["alpha","beta"]}`)
			return
		}
		_, _ = fmt.Fprint(w, `{"count":0,"items":[]}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func booleanDiffOracleArgs(srv *httptest.Server, findingID string) map[string]any {
	return map[string]any{
		"oracle":       verify.OracleBooleanDiff,
		"finding_id":   findingID,
		"url":          srv.URL + "/api/items/search?filter=match_true",
		"false_url":    srv.URL + "/api/items/search?filter=match_false",
		"sample_pairs": 3,
	}
}

func mustCriterion(t *testing.T, h *oracleHarness, id string) platform.Criterion {
	t.Helper()
	c, err := h.store.GetCriterion(h.ctx, id)
	if err != nil {
		t.Fatalf("GetCriterion %s: %v", id, err)
	}
	return c
}

func criterionIDs(criteria []platform.Criterion) map[string]platform.Criterion {
	out := make(map[string]platform.Criterion, len(criteria))
	for _, c := range criteria {
		out[c.ID] = c
	}
	return out
}

func oracleNextStepsText(out map[string]any) string {
	steps, _ := out["nextSteps"].([]any)
	parts := make([]string, 0, len(steps))
	for _, s := range steps {
		parts = append(parts, fmt.Sprint(s))
	}
	return strings.Join(parts, "\n")
}

func oracleCriteriaJSON(t *testing.T, out map[string]any) map[string]map[string]any {
	t.Helper()
	raw, ok := out["criteria"].([]any)
	if !ok {
		t.Fatalf("run_oracle output has no criteria summary: %v", out["criteria"])
	}
	byID := make(map[string]map[string]any, len(raw))
	for _, item := range raw {
		m, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("criteria entry is not an object: %#v", item)
		}
		byID[fmt.Sprint(m["criterionId"])] = m
	}
	return byID
}

// TestRunOraclePositivePromotesCriteriaBoundToFindingEvidence is the PWN-43
// regression: criteria attached to the finding's old (untrusted) supporting
// evidence stay partial when a positive oracle verifies the finding with new
// oracle evidence, leaving GoalGate blocked. run_oracle must attach the new
// oracle evidence to those criteria and promote them to verified, while leaving
// unrelated and falsified criteria alone.
func TestRunOraclePositivePromotesCriteriaBoundToFindingEvidence(t *testing.T) {
	h := newOracleHarness(t, "oracle criteria sync", "127.0.0.1")
	srv := newBooleanDiffOracleServer(t)
	finding := h.reportCandidate("Boolean differential on /api/items/search", "127.0.0.1", srv.URL+"/api/items/search", "broken access control")

	oldEv, err := h.store.AddEvidence(h.ctx, platform.Evidence{
		TaskID: h.task.ID, Kind: platform.EvidenceHTTP, Title: "old manual proof",
		Content: "GET /api/items/search?filter=match_true", SourceTool: "http_request", Host: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("AddEvidence old: %v", err)
	}
	unrelatedEv, err := h.store.AddEvidence(h.ctx, platform.Evidence{
		TaskID: h.task.ID, Kind: platform.EvidenceHTTP, Title: "unrelated proof",
		Content: "GET /api/other", SourceTool: "http_request", Host: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("AddEvidence unrelated: %v", err)
	}
	// The old evidence supports the finding, and the finding records it too.
	if err := h.store.LinkEvidence(h.ctx, platform.EvidenceLink{
		EvidenceID: oldEv.ID, TargetKind: "finding", TargetID: finding.ID, Relation: "supports", CreatedBy: "agent",
	}); err != nil {
		t.Fatalf("LinkEvidence old->finding: %v", err)
	}
	fresh := h.finding(finding.ID)
	fresh.EvidenceIDs = []string{oldEv.ID}
	if _, err := h.store.UpdateFinding(h.ctx, fresh); err != nil {
		t.Fatalf("UpdateFinding evidence ids: %v", err)
	}

	criteria := []platform.Criterion{
		{ID: "crt_flag_retrieved", TaskID: h.task.ID, Statement: "flag_retrieved", Required: true, Status: platform.CriterionPartial, EvidenceIDs: []string{oldEv.ID}, Blocker: "oracle evidence pending"},
		{ID: "crt_waf_bypass_isolated", TaskID: h.task.ID, Statement: "waf_bypass_isolated", Required: true, Status: platform.CriterionPartial, EvidenceIDs: []string{oldEv.ID}, Blocker: "oracle evidence pending"},
		{ID: "crt_unmet_linked", TaskID: h.task.ID, Statement: "unmet criterion bound to old evidence", Required: false, Status: platform.CriterionUnmet, EvidenceIDs: []string{oldEv.ID}, Blocker: "not yet demonstrated"},
		{ID: "crt_unrelated", TaskID: h.task.ID, Statement: "unrelated criterion", Required: false, Status: platform.CriterionPartial, EvidenceIDs: []string{unrelatedEv.ID}, Blocker: "unrelated evidence"},
		{ID: "crt_falsified", TaskID: h.task.ID, Statement: "falsified criterion", Required: false, Status: platform.CriterionFalsified, EvidenceIDs: []string{oldEv.ID}, Blocker: "falsified by operator"},
	}
	for _, c := range criteria {
		if _, err := h.store.UpsertCriterion(h.ctx, c, "test"); err != nil {
			t.Fatalf("UpsertCriterion %s: %v", c.ID, err)
		}
	}

	beforeGate, err := h.store.EvaluateGoalGate(h.ctx, h.task.ID)
	if err != nil {
		t.Fatalf("EvaluateGoalGate before oracle: %v", err)
	}
	if beforeGate.Allowed {
		t.Fatalf("GoalGate must be blocked before the oracle: %+v", beforeGate)
	}

	out := h.mustOracle(booleanDiffOracleArgs(srv, finding.ID))
	if oracleOutString(out, "verdict") != verify.VerdictVulnerable || oracleOutString(out, "verificationResult") != "verified" {
		t.Fatalf("boolean-diff oracle did not verify: verdict=%v result=%v", out["verdict"], out["verificationResult"])
	}
	findingOut, _ := out["finding"].(map[string]any)
	if findingOut == nil || findingOut["verified"] != true {
		t.Fatalf("oracle output finding is not verified: %v", out["finding"])
	}
	oracleEvidenceID := oracleOutString(out, "evidenceId")
	if oracleEvidenceID == "" || oracleEvidenceID == oldEv.ID {
		t.Fatalf("oracle evidence id = %q, want a new id distinct from old evidence %s", oracleEvidenceID, oldEv.ID)
	}

	byID := criterionIDs(mustListCriteria(t, h))
	for _, id := range []string{"crt_flag_retrieved", "crt_waf_bypass_isolated", "crt_unmet_linked"} {
		c, ok := byID[id]
		if !ok {
			t.Fatalf("criterion %s not found after oracle", id)
		}
		if c.Status != platform.CriterionVerified {
			t.Fatalf("criterion %s status = %q, want verified", id, c.Status)
		}
		if c.Blocker != "" {
			t.Fatalf("criterion %s blocker = %q, want cleared", id, c.Blocker)
		}
		if !containsString(c.EvidenceIDs, oldEv.ID) || !containsString(c.EvidenceIDs, oracleEvidenceID) {
			t.Fatalf("criterion %s evidence ids = %v, want old %s and new oracle %s", id, c.EvidenceIDs, oldEv.ID, oracleEvidenceID)
		}
		links, lerr := h.store.ListEvidenceLinksForTarget(h.ctx, "criterion", id)
		if lerr != nil {
			t.Fatalf("ListEvidenceLinksForTarget %s: %v", id, lerr)
		}
		linkedNew := false
		for _, l := range links {
			if l.EvidenceID == oracleEvidenceID && l.Relation == "supports" && l.CreatedBy == "oracle_auto_criteria" {
				linkedNew = true
			}
		}
		if !linkedNew {
			t.Fatalf("criterion %s has no oracle_auto_criteria supports link to new oracle evidence %s: %+v", id, oracleEvidenceID, links)
		}
	}

	unrelated := byID["crt_unrelated"]
	if unrelated.Status != platform.CriterionPartial {
		t.Fatalf("unrelated criterion status = %q, want partial (must not be promoted)", unrelated.Status)
	}
	if containsString(unrelated.EvidenceIDs, oracleEvidenceID) {
		t.Fatalf("unrelated criterion gained oracle evidence: %v", unrelated.EvidenceIDs)
	}
	if unrelated.Blocker != "unrelated evidence" {
		t.Fatalf("unrelated criterion blocker = %q, want unchanged", unrelated.Blocker)
	}
	falsified := byID["crt_falsified"]
	if falsified.Status != platform.CriterionFalsified {
		t.Fatalf("falsified criterion status = %q, want falsified (must not be promoted)", falsified.Status)
	}
	if containsString(falsified.EvidenceIDs, oracleEvidenceID) {
		t.Fatalf("falsified criterion gained oracle evidence: %v", falsified.EvidenceIDs)
	}
	if falsified.Blocker != "falsified by operator" {
		t.Fatalf("falsified criterion blocker = %q, want unchanged", falsified.Blocker)
	}

	afterGate, err := h.store.EvaluateGoalGate(h.ctx, h.task.ID)
	if err != nil {
		t.Fatalf("EvaluateGoalGate after oracle: %v", err)
	}
	if !afterGate.Allowed || afterGate.VerifiedRequired != afterGate.TotalRequired {
		t.Fatalf("GoalGate after oracle = %+v, want allowed with all required criteria verified", afterGate)
	}

	criteriaJSON := oracleCriteriaJSON(t, out)
	for _, id := range []string{"crt_flag_retrieved", "crt_waf_bypass_isolated", "crt_unmet_linked"} {
		entry, ok := criteriaJSON[id]
		if !ok {
			t.Fatalf("oracle output criteria summary missing %s: %v", id, out["criteria"])
		}
		if entry["status"] != platform.CriterionVerified {
			t.Fatalf("criteria summary %s status = %v, want verified", id, entry["status"])
		}
		if entry["evidenceId"] != oracleEvidenceID {
			t.Fatalf("criteria summary %s evidenceId = %v, want %s", id, entry["evidenceId"], oracleEvidenceID)
		}
		if entry["statement"] == "" || entry["previousStatus"] == "" {
			t.Fatalf("criteria summary %s incomplete: %v", id, entry)
		}
	}
	if _, ok := criteriaJSON["crt_unrelated"]; ok {
		t.Fatalf("criteria summary includes unrelated criterion: %v", out["criteria"])
	}
	if _, ok := criteriaJSON["crt_falsified"]; ok {
		t.Fatalf("criteria summary includes falsified criterion: %v", out["criteria"])
	}
	steps := oracleNextStepsText(out)
	for _, want := range []string{"Promoted", "crt_flag_retrieved", "crt_waf_bypass_isolated", "goal_met", "continue processing the remaining criteria"} {
		if !strings.Contains(steps, want) {
			t.Fatalf("nextSteps missing %q:\n%s", want, steps)
		}
	}
}

// TestRunOraclePositiveWithoutLinkedCriteriaDoesNotFabricatePromotion ensures a
// positive oracle with no criteria attached to the finding's supporting evidence
// leaves unrelated criteria untouched and keeps the original finding hint.
func TestRunOraclePositiveWithoutLinkedCriteriaDoesNotFabricatePromotion(t *testing.T) {
	h := newOracleHarness(t, "oracle criteria no linked criteria", "127.0.0.1")
	srv := newBooleanDiffOracleServer(t)
	finding := h.reportCandidate("Boolean differential on /api/items/search", "127.0.0.1", srv.URL+"/api/items/search", "broken access control")

	unrelatedEv, err := h.store.AddEvidence(h.ctx, platform.Evidence{
		TaskID: h.task.ID, Kind: platform.EvidenceHTTP, Title: "unrelated proof",
		Content: "GET /api/other", SourceTool: "http_request", Host: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("AddEvidence unrelated: %v", err)
	}
	if _, err := h.store.UpsertCriterion(h.ctx, platform.Criterion{
		ID: "crt_unrelated_required", TaskID: h.task.ID, Statement: "unrelated required criterion",
		Required: true, Status: platform.CriterionPartial, EvidenceIDs: []string{unrelatedEv.ID}, Blocker: "unrelated evidence",
	}, "test"); err != nil {
		t.Fatalf("UpsertCriterion unrelated: %v", err)
	}

	out := h.mustOracle(booleanDiffOracleArgs(srv, finding.ID))
	if oracleOutString(out, "verdict") != verify.VerdictVulnerable {
		t.Fatalf("boolean-diff oracle verdict = %v, want vulnerable", out["verdict"])
	}
	if _, exists := out["criteria"]; exists {
		t.Fatalf("no criteria should be promoted, got criteria summary: %v", out["criteria"])
	}
	c := mustCriterion(t, h, "crt_unrelated_required")
	if c.Status != platform.CriterionPartial || containsString(c.EvidenceIDs, oracleOutString(out, "evidenceId")) {
		t.Fatalf("unrelated criterion changed: %+v", c)
	}
	gate, err := h.store.EvaluateGoalGate(h.ctx, h.task.ID)
	if err != nil {
		t.Fatalf("EvaluateGoalGate: %v", err)
	}
	if gate.Allowed {
		t.Fatalf("GoalGate should remain blocked by the unrelated required criterion: %+v", gate)
	}
	steps := oracleNextStepsText(out)
	if strings.Contains(steps, "Promoted") || strings.Contains(steps, "goal_met") {
		t.Fatalf("nextSteps fabricated a criteria promotion:\n%s", steps)
	}
	if !strings.Contains(steps, "Finding "+finding.ID+" status=") {
		t.Fatalf("nextSteps lost the original finding status hint:\n%s", steps)
	}
}

// TestRunOraclePositiveCriteriaSyncFailureWarnsWithoutLosingVerification covers
// the failure path: the oracle evidence is already saved and the finding is
// verified, so a criterion update error must surface as a warning in NextSteps
// while run_oracle still returns a successful, verified result.
func TestRunOraclePositiveCriteriaSyncFailureWarnsWithoutLosingVerification(t *testing.T) {
	h := newOracleHarness(t, "oracle criteria sync failure", "127.0.0.1")
	srv := newBooleanDiffOracleServer(t)
	finding := h.reportCandidate("Boolean differential on /api/items/search", "127.0.0.1", srv.URL+"/api/items/search", "broken access control")

	// Evidence from another task can be linked in the DB but can never be saved
	// onto a criterion of this task, so UpsertCriterion rejects the promotion.
	otherTask, err := h.store.CreateTask(h.ctx, platform.CreateTaskInput{Goal: "other task", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask other: %v", err)
	}
	foreignEv, err := h.store.AddEvidence(h.ctx, platform.Evidence{
		TaskID: otherTask.ID, Kind: platform.EvidenceHTTP, Title: "foreign proof", Content: "foreign",
	})
	if err != nil {
		t.Fatalf("AddEvidence foreign: %v", err)
	}
	if err := h.store.LinkEvidence(h.ctx, platform.EvidenceLink{
		EvidenceID: foreignEv.ID, TargetKind: "criterion", TargetID: "crt_foreign_linked", Relation: "supports", CreatedBy: "test",
	}); err != nil {
		t.Fatalf("LinkEvidence foreign->criterion: %v", err)
	}
	if _, err := h.store.UpsertCriterion(h.ctx, platform.Criterion{
		ID: "crt_foreign_linked", TaskID: h.task.ID, Statement: "criterion bound to foreign evidence",
		Required: false, Status: platform.CriterionPartial, Blocker: "waiting",
	}, "test"); err != nil {
		t.Fatalf("UpsertCriterion foreign-linked: %v", err)
	}
	fresh := h.finding(finding.ID)
	fresh.EvidenceIDs = []string{foreignEv.ID}
	if _, err := h.store.UpdateFinding(h.ctx, fresh); err != nil {
		t.Fatalf("UpdateFinding evidence ids: %v", err)
	}

	out := h.mustOracle(booleanDiffOracleArgs(srv, finding.ID))
	if oracleOutString(out, "verdict") != verify.VerdictVulnerable || oracleOutString(out, "verificationResult") != "verified" {
		t.Fatalf("oracle verification was lost on criteria sync failure: verdict=%v result=%v", out["verdict"], out["verificationResult"])
	}
	if oracleOutString(out, "verificationId") == "" || oracleOutString(out, "evidenceId") == "" {
		t.Fatalf("oracle result missing verification/evidence ids: %v", out)
	}
	findingOut, _ := out["finding"].(map[string]any)
	if findingOut == nil || findingOut["verified"] != true {
		t.Fatalf("finding must remain verified when criteria sync fails: %v", out["finding"])
	}
	steps := oracleNextStepsText(out)
	if !strings.Contains(steps, "crt_foreign_linked") || !strings.Contains(steps, "could not be promoted") {
		t.Fatalf("nextSteps missing criteria sync warning:\n%s", steps)
	}
	if c := mustCriterion(t, h, "crt_foreign_linked"); c.Status != platform.CriterionPartial {
		t.Fatalf("failed criterion status = %q, want partial", c.Status)
	}
}

func mustListCriteria(t *testing.T, h *oracleHarness) []platform.Criterion {
	t.Helper()
	criteria, err := h.store.ListCriteria(h.ctx, h.task.ID)
	if err != nil {
		t.Fatalf("ListCriteria: %v", err)
	}
	return criteria
}
