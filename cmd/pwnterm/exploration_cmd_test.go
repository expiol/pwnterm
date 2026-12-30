package main_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestTaskExplorationCLI(t *testing.T) {
	home := t.TempDir()
	store := openStore(t, home)
	ctx := context.Background()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "CLI exploration test",
		Goal:  "Assess cli-exploration.acme.test order access",
		Scope: []string{"cli-exploration.acme.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:             task.ID,
		Kind:               platform.EvidenceHTTP,
		Title:              "Order 1001 readable cross-tenant",
		Host:               "cli-exploration.acme.test",
		VerificationStatus: platform.VerificationVerified,
		Content:            "GET /v1/orders/1001 -> 200",
	})
	if err != nil {
		t.Fatalf("add evidence: %v", err)
	}
	finding, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:      task.ID,
		Title:       "IDOR on order endpoint",
		Severity:    platform.SeverityHigh,
		Status:      platform.FindingConfirmed,
		EvidenceIDs: []string{ev.ID},
	})
	if err != nil {
		t.Fatalf("create finding: %v", err)
	}
	if _, err := store.CreateHypothesis(ctx, platform.Hypothesis{
		TaskID:    task.ID,
		Title:     "Test order endpoint authorization",
		FindingID: finding.ID,
		Priority:  80,
	}); err != nil {
		t.Fatalf("create hypothesis: %v", err)
	}

	// Human-readable summary: header, node/edge/anchor sections, seeded goal.
	res := runCLI(t, home, nil, "task", "exploration", task.IssueKey)
	if res.exitCode != 0 {
		t.Fatalf("task exploration: exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	for _, want := range []string{
		task.IssueKey, task.ID, platform.ExplorationProjectionSchemaVersion,
		"NODES", "EDGES", "ANCHORS",
		"goal:" + task.ID, "Test order endpoint authorization", "IDOR on order endpoint",
	} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("task exploration output missing %q:\n%s", want, res.stdout)
		}
	}

	// --json emits the full projection document and accepts the tsk_* id.
	res = runCLI(t, home, nil, "task", "exploration", task.ID, "--json")
	if res.exitCode != 0 {
		t.Fatalf("task exploration --json: exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	var proj platform.ExplorationProjection
	if err := json.Unmarshal([]byte(res.stdout), &proj); err != nil {
		t.Fatalf("decode task exploration --json: %v\n%s", err, res.stdout)
	}
	if proj.SchemaVersion != platform.ExplorationProjectionSchemaVersion || proj.TaskID != task.ID || proj.IssueKey != task.IssueKey {
		t.Fatalf("unexpected projection header: %+v", proj)
	}
	if len(proj.Nodes) == 0 || len(proj.Edges) == 0 {
		t.Fatalf("expected nodes and edges, got nodes=%d edges=%d", len(proj.Nodes), len(proj.Edges))
	}

	// Existing help surface stays intact and the new subcommand is discoverable.
	res = runCLI(t, home, nil, "task", "--help")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "exploration") || !strings.Contains(res.stdout, "show") {
		t.Fatalf("task --help: exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	res = runCLI(t, home, nil, "task", "exploration", "--help")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "exploration <task-ref>") {
		t.Fatalf("task exploration --help: exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
}
