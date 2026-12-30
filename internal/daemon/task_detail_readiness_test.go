package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// fetchTaskDetailRaw returns the task-detail API payload as raw JSON fields so
// tests can assert both presence of keys and decoded values.
func fetchTaskDetailRaw(t *testing.T, client *http.Client, srv *Server, taskID, tok string) map[string]json.RawMessage {
	t.Helper()
	resp, body := doJSON(t, client, http.MethodGet, srv.URL()+"/api/v1/tasks/"+taskID, "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/tasks/%s = %d (%s)", taskID, resp.StatusCode, body)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &raw); err != nil {
		t.Fatalf("decode task detail: %v\n%s", err, body)
	}
	return raw
}

// TestTaskDetailExposesHypothesisReadinessAndGoalGate checks that the task
// detail API serves the derived HypothesisView projection (readiness,
// claimable, blockers, dependsOn, evidenceGrade) and a read-only goalGate
// verdict, and that the no-criteria gate matches EvaluateGoalGate.
func TestTaskDetailExposesHypothesisReadinessAndGoalGate(t *testing.T) {
	srv, store, client, tok := newHardeningServer(t, nil)
	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "task detail readiness", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	root, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Title: "root branch", Domain: "web", TargetValue: "http://127.0.0.1/",
	})
	if err != nil {
		t.Fatalf("CreateHypothesis root: %v", err)
	}
	child, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID: task.ID, Title: "blocked child", Domain: "web", TargetValue: "http://127.0.0.1/admin",
		DependsOn: []string{root.ID},
	})
	if err != nil {
		t.Fatalf("CreateHypothesis child: %v", err)
	}

	raw := fetchTaskDetailRaw(t, client, srv, task.ID, tok)
	hypsRaw, ok := raw["hypotheses"]
	if !ok {
		t.Fatalf("task detail missing hypotheses field: %v", rawKeys(raw))
	}
	gateRaw, ok := raw["goalGate"]
	if !ok {
		t.Fatalf("task detail missing goalGate field: %v", rawKeys(raw))
	}

	// No criteria: goalGate must still be present and behave exactly like the
	// existing EvaluateGoalGate authority (no trusted evidence => not allowed).
	expectedGate, err := store.EvaluateGoalGate(ctx, task.ID)
	if err != nil {
		t.Fatalf("EvaluateGoalGate: %v", err)
	}
	var gotGate platform.GoalGateVerdict
	if err := json.Unmarshal(gateRaw, &gotGate); err != nil {
		t.Fatalf("decode goalGate: %v\n%s", err, gateRaw)
	}
	if gotGate.Allowed != expectedGate.Allowed || gotGate.RecommendedStatus != expectedGate.RecommendedStatus ||
		gotGate.TotalRequired != expectedGate.TotalRequired || gotGate.VerifiedRequired != expectedGate.VerifiedRequired ||
		!reflect.DeepEqual(gotGate.Remaining, expectedGate.Remaining) || !reflect.DeepEqual(gotGate.Blockers, expectedGate.Blockers) {
		t.Fatalf("goalGate = %+v, want EvaluateGoalGate %+v", gotGate, expectedGate)
	}
	if gotGate.Allowed {
		t.Fatalf("no-criteria task without trusted evidence must not be allowed: %+v", gotGate)
	}

	var views []platform.HypothesisView
	if err := json.Unmarshal(hypsRaw, &views); err != nil {
		t.Fatalf("decode hypotheses: %v\n%s", err, hypsRaw)
	}
	if len(views) != 2 {
		t.Fatalf("task detail hypotheses = %d, want 2:\n%s", len(views), hypsRaw)
	}
	byID := make(map[string]platform.HypothesisView, len(views))
	for _, view := range views {
		byID[view.ID] = view
	}
	rootView, ok := byID[root.ID]
	if !ok {
		t.Fatalf("root hypothesis %s missing from detail: %s", root.ID, hypsRaw)
	}
	if !rootView.Ready || !rootView.Claimable || len(rootView.Blockers) != 0 {
		t.Fatalf("root view = %+v, want ready/claimable with no blockers", rootView)
	}
	childView, ok := byID[child.ID]
	if !ok {
		t.Fatalf("child hypothesis %s missing from detail: %s", child.ID, hypsRaw)
	}
	if childView.Ready || childView.Claimable {
		t.Fatalf("blocked child view = %+v, want not ready/not claimable", childView)
	}
	if len(childView.DependsOn) != 1 || childView.DependsOn[0] != root.ID {
		t.Fatalf("child dependsOn = %v, want [%s]", childView.DependsOn, root.ID)
	}
	if len(childView.Blockers) == 0 || !strings.Contains(strings.Join(childView.Blockers, "; "), "dependency "+root.ID) {
		t.Fatalf("child blockers = %v, want dependency blocker for %s", childView.Blockers, root.ID)
	}

	// The serialized projection must carry the derived field names consumers
	// rely on, not just the raw hypothesis columns.
	hypsJSON := string(hypsRaw)
	for _, key := range []string{`"ready"`, `"claimable"`, `"blockers"`, `"dependsOn"`, `"evidenceGrade"`} {
		if !strings.Contains(hypsJSON, key) {
			t.Fatalf("task detail hypotheses missing derived field %s:\n%s", key, hypsJSON)
		}
	}
}

// TestTaskDetailGoalGateExposesRemainingCriteriaAndBlockers checks that a task
// with required but unverified criteria reports goalGate.allowed=false together
// with remaining criteria and their blockers.
func TestTaskDetailGoalGateExposesRemainingCriteriaAndBlockers(t *testing.T) {
	srv, store, client, tok := newHardeningServer(t, nil)
	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "task detail criteria gate", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	criterion, err := store.UpsertCriterion(ctx, platform.Criterion{
		TaskID: task.ID, Statement: "prove admin access", Required: true,
		Status: platform.CriterionUnmet, Blocker: "needs trusted proof",
	}, "operator")
	if err != nil {
		t.Fatalf("UpsertCriterion: %v", err)
	}

	raw := fetchTaskDetailRaw(t, client, srv, task.ID, tok)
	gateRaw, ok := raw["goalGate"]
	if !ok {
		t.Fatalf("task detail missing goalGate field: %v", rawKeys(raw))
	}
	expectedGate, err := store.EvaluateGoalGate(ctx, task.ID)
	if err != nil {
		t.Fatalf("EvaluateGoalGate: %v", err)
	}
	if expectedGate.Allowed {
		t.Fatalf("unverified criterion unexpectedly allowed the goal gate: %+v", expectedGate)
	}
	var gotGate platform.GoalGateVerdict
	if err := json.Unmarshal(gateRaw, &gotGate); err != nil {
		t.Fatalf("decode goalGate: %v\n%s", err, gateRaw)
	}
	if gotGate.Allowed {
		t.Fatalf("goalGate.allowed = true, want false: %+v", gotGate)
	}
	if gotGate.TotalRequired != 1 || gotGate.VerifiedRequired != 0 {
		t.Fatalf("goalGate counts = total %d verified %d, want 1/0", gotGate.TotalRequired, gotGate.VerifiedRequired)
	}
	if len(gotGate.Remaining) == 0 {
		t.Fatalf("goalGate.remaining empty, want the unmet criterion: %+v", gotGate)
	}
	foundRemaining := false
	for _, remaining := range gotGate.Remaining {
		if remaining.ID == criterion.ID {
			foundRemaining = true
		}
	}
	if !foundRemaining {
		t.Fatalf("goalGate.remaining = %+v, want criterion %s", gotGate.Remaining, criterion.ID)
	}
	if len(gotGate.Blockers) == 0 || !strings.Contains(strings.Join(gotGate.Blockers, "; "), "needs trusted proof") {
		t.Fatalf("goalGate.blockers = %v, want the criterion blocker", gotGate.Blockers)
	}
	if !reflect.DeepEqual(gotGate.Blockers, expectedGate.Blockers) {
		t.Fatalf("goalGate.blockers = %v, want EvaluateGoalGate %v", gotGate.Blockers, expectedGate.Blockers)
	}
}

func rawKeys(raw map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(raw))
	for key := range raw {
		keys = append(keys, key)
	}
	return keys
}
