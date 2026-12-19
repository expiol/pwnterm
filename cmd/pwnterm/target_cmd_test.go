package main_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// TestTargetCLIApproveDenyList covers the operator-only `pwnterm target
// list|approve|deny` commands end to end against the real CLI binary.
func TestTargetCLIApproveDenyList(t *testing.T) {
	home := t.TempDir()
	res := runCLI(t, home, nil, "task", "create", "--goal", "target gate CLI test", "--scope", "*.example.test")
	if res.exitCode != 0 {
		t.Fatalf("task create failed: %+v", res)
	}

	ctx := context.Background()
	dbPath := filepath.Join(home, "platform.db")
	store, err := platform.Open(dbPath)
	if err != nil {
		t.Fatalf("open workspace DB: %v", err)
	}
	tasks, err := store.ListTasks(ctx, platform.TaskFilter{Limit: 10})
	if err != nil || len(tasks) != 1 {
		_ = store.Close()
		t.Fatalf("ListTasks after CLI create = %d (err %v), want 1", len(tasks), err)
	}
	task := tasks[0]
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "api.example.test", Source: "sync_recon:httpx"}); err != nil {
		_ = store.Close()
		t.Fatalf("seed discovered asset: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, platform.Asset{TaskID: task.ID, Type: platform.AssetDomain, Value: "deny.example.test", Source: "sync_recon:httpx"}); err != nil {
		_ = store.Close()
		t.Fatalf("seed discovered asset: %v", err)
	}
	_ = store.Close()

	// list --task shows pending discovered hosts.
	res = runCLI(t, home, nil, "target", "list", "--task", task.ID)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "api.example.test") || !strings.Contains(res.stdout, "pending") || !strings.Contains(res.stdout, "target gate: ON") {
		t.Fatalf("target list pending = %+v", res)
	}

	// approve <task> <host> [feedback...]
	res = runCLI(t, home, nil, "target", "approve", task.IssueKey, "api.example.test", "verified with operator")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Target approved: api.example.test") || !strings.Contains(res.stdout, "decided_by=operator:cli") {
		t.Fatalf("target approve = %+v", res)
	}
	// deny <task> <host>
	res = runCLI(t, home, nil, "target", "deny", task.IssueKey, "https://deny.example.test/path", "out of bounds")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Target denied: deny.example.test") {
		t.Fatalf("target deny = %+v", res)
	}

	// list reflects both decisions and decided_by/feedback.
	res = runCLI(t, home, nil, "target", "list", "--task", task.IssueKey)
	for _, want := range []string{"api.example.test", "deny.example.test", "approved", "denied", "operator:cli", "verified with operator", "out of bounds"} {
		if !strings.Contains(res.stdout, want) {
			t.Fatalf("target list missing %q:\n%s", want, res.stdout)
		}
	}

	// decided_by + audit trail persisted.
	store, err = platform.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen workspace DB: %v", err)
	}
	defer store.Close()
	approved, err := store.GetTargetApproval(ctx, task.ID, "api.example.test")
	if err != nil || approved.State != platform.TargetStateApproved || approved.DecidedBy != "operator:cli" || approved.Feedback != "verified with operator" {
		t.Fatalf("approved row = %+v (err %v)", approved, err)
	}
	denied, err := store.GetTargetApproval(ctx, task.ID, "deny.example.test")
	if err != nil || denied.State != platform.TargetStateDenied || denied.DecidedBy != "operator:cli" || denied.Feedback != "out of bounds" {
		t.Fatalf("denied row = %+v (err %v)", denied, err)
	}
	activities, err := store.ListActivity(ctx, task.ID, 0, 100)
	if err != nil {
		t.Fatalf("ListActivity: %v", err)
	}
	audited := false
	for _, a := range activities {
		if a.Kind == platform.ActivityTarget && strings.Contains(a.Title, "api.example.test") && strings.Contains(a.Detail, "decided_by=operator:cli") {
			audited = true
		}
	}
	if !audited {
		t.Fatalf("target approval activity audit missing: %+v", activities)
	}

	// `target list` without --task is a usage error (operator must name the task).
	res = runCLI(t, home, nil, "target", "list")
	if res.exitCode == 0 || !strings.Contains(res.stderr+res.stdout, "--task") {
		t.Fatalf("target list without --task = %+v, want --task error", res)
	}
}
