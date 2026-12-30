package tools

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func newManageCriteriaTestEnv(t *testing.T) (context.Context, *platform.Store, string, map[string]types.Tool) {
	t.Helper()
	ctx := context.Background()
	store := openV2TestStore(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "atomic criteria test"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	tools := v2ToolMap(NewWorldV2Tools(store, func() string { return task.ID }, nil))
	return ctx, store, task.ID, tools
}

func TestSetObjectiveAtomicRejectsVerifiedCriterionWithoutTrustedEvidence(t *testing.T) {
	ctx, store, taskID, tools := newManageCriteriaTestEnv(t)
	// Model-authored text plus an advisory verifier_agent row must never count
	// as trusted verification for status=verified.
	untrusted, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: taskID, Kind: platform.EvidenceNote, Content: "model claim", Trust: platform.TrustAgent,
	})
	if err != nil {
		t.Fatalf("add untrusted evidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: taskID, EvidenceID: untrusted.ID, VerifiedBy: "verifier_agent", Method: "cross_artifact_check", Result: "verified",
	}); err != nil {
		t.Fatalf("record advisory verification: %v", err)
	}

	_, err = invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action":    "set_objective",
		"statement": "Should not persist",
		"criteria": []map[string]any{
			{"id": "crt_partial", "statement": "Partial progress", "status": "partial"},
			{"id": "crt_bad", "statement": "Verified without trusted evidence", "status": "verified", "evidence_ids": []string{untrusted.ID}},
		},
	})
	if err == nil {
		t.Fatal("set_objective accepted a verified criterion without trusted evidence")
	}
	for _, want := range []string{"crt_bad", "Verified without trusted evidence", "deterministic_rule or operator"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("set_objective error = %q, want it to mention %q", err.Error(), want)
		}
	}
	if _, gerr := store.GetObjective(ctx, taskID); !errors.Is(gerr, platform.ErrNotFound) {
		t.Fatalf("objective persisted despite rejected batch: err=%v", gerr)
	}
	criteria, cerr := store.ListCriteria(ctx, taskID)
	if cerr != nil {
		t.Fatalf("list criteria: %v", cerr)
	}
	if len(criteria) != 0 {
		t.Fatalf("criteria persisted despite rejected batch: %+v", criteria)
	}
}

func TestSetObjectiveAtomicKeepsExistingStateOnFailure(t *testing.T) {
	ctx, store, taskID, tools := newManageCriteriaTestEnv(t)
	mustInvokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action":    "set_objective",
		"statement": "Original objective",
		"criteria": []map[string]any{
			{"id": "crt_keep", "statement": "Keep me", "required": true, "status": "unmet"},
		},
	})
	before, err := store.GetObjective(ctx, taskID)
	if err != nil {
		t.Fatalf("get objective before: %v", err)
	}

	_, err = invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action":    "set_objective",
		"statement": "Replacement objective",
		"criteria": []map[string]any{
			{"id": "crt_keep", "statement": "Keep me", "status": "partial"},
			{"id": "crt_new", "statement": "New verified criterion", "status": "verified"},
		},
	})
	if err == nil {
		t.Fatal("set_objective accepted a batch whose second criterion is unverified")
	}
	for _, want := range []string{"crt_new", "New verified criterion", "deterministic_rule or operator"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("set_objective error = %q, want it to mention %q", err.Error(), want)
		}
	}

	after, err := store.GetObjective(ctx, taskID)
	if err != nil {
		t.Fatalf("get objective after: %v", err)
	}
	if after.ID != before.ID || after.Statement != "Original objective" {
		t.Fatalf("objective changed by rejected batch: before=%+v after=%+v", before, after)
	}
	criteria, err := store.ListCriteria(ctx, taskID)
	if err != nil {
		t.Fatalf("list criteria: %v", err)
	}
	if len(criteria) != 1 || criteria[0].ID != "crt_keep" || criteria[0].Status != platform.CriterionUnmet {
		t.Fatalf("criteria changed by rejected batch: %+v", criteria)
	}
}

func TestSetObjectiveAtomicRejectsInvalidStatusAndMissingEvidence(t *testing.T) {
	cases := []struct {
		name     string
		criteria []map[string]any
		wantErr  string
	}{
		{
			name: "invalid status",
			criteria: []map[string]any{
				{"id": "crt_partial", "statement": "Partial progress", "status": "partial"},
				{"id": "crt_invalid", "statement": "Bad status criterion", "status": "done"},
			},
			wantErr: "invalid criterion status",
		},
		{
			name: "missing evidence id",
			criteria: []map[string]any{
				{"id": "crt_partial", "statement": "Partial progress", "status": "partial"},
				{"id": "crt_missing", "statement": "Missing evidence criterion", "status": "verified", "evidence_ids": []string{"evd_does_not_exist"}},
			},
			wantErr: "deterministic_rule or operator",
		},
		{
			name: "missing evidence on partial criterion",
			criteria: []map[string]any{
				{"id": "crt_partial", "statement": "Partial progress", "status": "partial"},
				{"id": "crt_missing_partial", "statement": "Missing evidence partial", "status": "partial", "evidence_ids": []string{"evd_does_not_exist"}},
			},
			wantErr: "does not exist in task",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, store, taskID, tools := newManageCriteriaTestEnv(t)
			_, err := invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
				"action":    "set_objective",
				"statement": "Should not persist",
				"criteria":  tc.criteria,
			})
			if err == nil {
				t.Fatal("set_objective accepted an invalid batch")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("set_objective error = %q, want it to contain %q", err.Error(), tc.wantErr)
			}
			if _, gerr := store.GetObjective(ctx, taskID); !errors.Is(gerr, platform.ErrNotFound) {
				t.Fatalf("objective persisted despite rejected batch: err=%v", gerr)
			}
			criteria, cerr := store.ListCriteria(ctx, taskID)
			if cerr != nil {
				t.Fatalf("list criteria: %v", cerr)
			}
			if len(criteria) != 0 {
				t.Fatalf("criteria persisted despite rejected batch: %+v", criteria)
			}
		})
	}
}

func TestSetObjectiveAtomicAcceptsPartialAndTrustedVerified(t *testing.T) {
	ctx, store, taskID, tools := newManageCriteriaTestEnv(t)
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: taskID, Kind: platform.EvidenceNote, Content: "trusted proof", Trust: platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: taskID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("verify evidence: %v", err)
	}

	out, err := invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action":    "set_objective",
		"statement": "Valid objective",
		"criteria": []map[string]any{
			{"id": "crt_partial", "statement": "Partial progress", "status": "partial"},
			{"id": "crt_verified", "statement": "Trusted verified criterion", "status": "verified", "evidence_ids": []string{ev.ID}},
		},
	})
	if err != nil {
		t.Fatalf("set_objective valid batch failed: %v", err)
	}
	if !strings.Contains(out, "criteria_updated=2") || !strings.Contains(out, "goal_allowed=false") {
		t.Fatalf("set_objective output = %q", out)
	}
	obj, err := store.GetObjective(ctx, taskID)
	if err != nil || obj.Statement != "Valid objective" {
		t.Fatalf("objective = %+v (err %v)", obj, err)
	}
	criteria, err := store.ListCriteria(ctx, taskID)
	if err != nil {
		t.Fatalf("list criteria: %v", err)
	}
	byID := map[string]platform.Criterion{}
	for _, c := range criteria {
		byID[c.ID] = c
	}
	if len(criteria) != 2 || byID["crt_partial"].Status != platform.CriterionPartial {
		t.Fatalf("criteria = %+v", criteria)
	}
	verified, ok := byID["crt_verified"]
	if !ok || verified.Status != platform.CriterionVerified {
		t.Fatalf("verified criterion = %+v (ok=%v)", verified, ok)
	}
	if len(verified.EvidenceIDs) != 1 || verified.EvidenceIDs[0] != ev.ID {
		t.Fatalf("verified criterion evidence = %+v, want %s", verified.EvidenceIDs, ev.ID)
	}
}

func TestSetObjectivePreflightSimulatesDuplicateCriterionIDs(t *testing.T) {
	ctx, store, taskID, tools := newManageCriteriaTestEnv(t)
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: taskID, Kind: platform.EvidenceNote, Content: "trusted proof", Trust: platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: taskID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("verify evidence: %v", err)
	}

	// The first input links trusted evidence to crt_dup; the second input sees
	// that planned state and can therefore be verified without repeating the id.
	out, err := invokeV2Tool(t, tools[toolManageCriteria], map[string]any{
		"action":    "set_objective",
		"statement": "Duplicate id objective",
		"criteria": []map[string]any{
			{"id": "crt_dup", "statement": "Duplicate criterion", "status": "partial", "evidence_ids": []string{ev.ID}},
			{"id": "crt_dup", "status": "verified"},
		},
	})
	if err != nil {
		t.Fatalf("set_objective with duplicate criterion ids failed: %v", err)
	}
	if !strings.Contains(out, "criteria_updated=2") {
		t.Fatalf("set_objective output = %q", out)
	}
	criteria, err := store.ListCriteria(ctx, taskID)
	if err != nil {
		t.Fatalf("list criteria: %v", err)
	}
	if len(criteria) != 1 || criteria[0].Status != platform.CriterionVerified {
		t.Fatalf("duplicate-id criteria = %+v", criteria)
	}
}
