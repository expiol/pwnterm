package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// TestProposeHypothesisDeduplicatesActiveBranches covers the server-side
// propose_hypothesis guard: an active branch with the same normalized
// (domain, target_value, title) is reported instead of duplicated, while
// distinct branches and retries after verified/falsified stay allowed.
func TestProposeHypothesisDeduplicatesActiveBranches(t *testing.T) {
	ctx := context.Background()
	store := openV2TestStore(t)
	svc := platform.NewService(store)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal: "hypothesis dedupe", Scope: []string{"127.0.0.1"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	set := &platformToolset{service: svc, sessionID: "sess_dedupe", boundTaskID: task.ID}
	tm := v2ToolMap(NewWorkbenchTools(set, nil))
	propose := tm[toolProposeHypothesis]
	update := tm[toolUpdateHypothesis]
	if propose == nil || update == nil {
		t.Fatalf("workbench hypothesis tools missing: %v", sortedToolNames(tm))
	}
	countHypotheses := func() int {
		t.Helper()
		rows, lerr := store.ListHypotheses(ctx, task.ID, "all", 500)
		if lerr != nil {
			t.Fatalf("ListHypotheses: %v", lerr)
		}
		return len(rows)
	}

	firstOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "Check SQL Injection on login", "target_value": "http://127.0.0.1/login",
		"domain": "web", "priority": 80,
	})
	firstID := fieldValue(t, firstOut, "id")
	if firstID == "" {
		t.Fatalf("first propose output has no id: %q", firstOut)
	}

	// Case, surrounding whitespace and collapsed inner whitespace normalize to
	// the same branch: it must be reported, not created, and must not error.
	dupOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "  check   sql INJECTION on login ", "target_value": " HTTP://127.0.0.1/LOGIN ",
		"domain": "WEB",
	})
	for _, want := range []string{firstID, "Check SQL Injection on login", "status=pending", "update_hypothesis"} {
		if !strings.Contains(dupOut, want) {
			t.Fatalf("duplicate output missing %q:\n%s", want, dupOut)
		}
	}
	if strings.Contains(dupOut, "Hypothesis queued:") {
		t.Fatalf("duplicate propose still reported a queued hypothesis:\n%s", dupOut)
	}
	if n := countHypotheses(); n != 1 {
		t.Fatalf("hypothesis count after active duplicate = %d, want 1", n)
	}

	// running and waiting_approval are active too and must block duplicates.
	for _, status := range []string{platform.HypothesisRunning, platform.HypothesisWaitingApproval} {
		mustInvokeV2Tool(t, update, map[string]any{"hypothesis_id": firstID, "status": status})
		out := mustInvokeV2Tool(t, propose, map[string]any{
			"title": "Check SQL Injection on login", "target_value": "http://127.0.0.1/login", "domain": "web",
		})
		for _, want := range []string{firstID, "status=" + status, "update_hypothesis"} {
			if !strings.Contains(out, want) {
				t.Fatalf("duplicate output while %s missing %q:\n%s", status, want, out)
			}
		}
		if n := countHypotheses(); n != 1 {
			t.Fatalf("hypothesis count after %s duplicate = %d, want 1", status, n)
		}
	}

	// Same title/domain but a different target is a legitimate branch.
	otherTargetOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "Check SQL Injection on login", "target_value": "http://127.0.0.1/admin", "domain": "web",
	})
	otherTargetID := fieldValue(t, otherTargetOut, "id")
	if otherTargetID == "" || otherTargetID == firstID {
		t.Fatalf("different-target propose = %q, want a new hypothesis id", otherTargetOut)
	}

	// Same title/target but a different domain is a legitimate branch too.
	otherDomainOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "Check SQL Injection on login", "target_value": "http://127.0.0.1/login", "domain": "api",
	})
	otherDomainID := fieldValue(t, otherDomainOut, "id")
	if otherDomainID == "" || otherDomainID == firstID || otherDomainID == otherTargetID {
		t.Fatalf("different-domain propose = %q, want a new hypothesis id", otherDomainOut)
	}
	if n := countHypotheses(); n != 3 {
		t.Fatalf("hypothesis count after distinct branches = %d, want 3", n)
	}

	// Falsifying the original branch allows a new mechanism to retry it.
	mustInvokeV2Tool(t, update, map[string]any{"hypothesis_id": firstID, "status": platform.HypothesisFalsified})
	retryOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "Check SQL Injection on login", "target_value": "http://127.0.0.1/login", "domain": "web",
	})
	retryID := fieldValue(t, retryOut, "id")
	if retryID == "" || retryID == firstID || retryID == otherTargetID || retryID == otherDomainID {
		t.Fatalf("retry after falsified = %q, want a new hypothesis id", retryOut)
	}
	if n := countHypotheses(); n != 4 {
		t.Fatalf("hypothesis count after falsified retry = %d, want 4", n)
	}

	// A verified branch is terminal as well: re-proposing the same branch is
	// allowed for a new mechanism.
	mustInvokeV2Tool(t, update, map[string]any{"hypothesis_id": otherTargetID, "status": platform.HypothesisVerified})
	verifiedRetryOut := mustInvokeV2Tool(t, propose, map[string]any{
		"title": "Check SQL Injection on login", "target_value": "http://127.0.0.1/admin", "domain": "web",
	})
	verifiedRetryID := fieldValue(t, verifiedRetryOut, "id")
	if verifiedRetryID == "" || verifiedRetryID == otherTargetID {
		t.Fatalf("retry after verified = %q, want a new hypothesis id", verifiedRetryOut)
	}
	if n := countHypotheses(); n != 5 {
		t.Fatalf("hypothesis count after verified retry = %d, want 5", n)
	}
}
