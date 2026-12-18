package runtime

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestSessionIDsAreRandomAndTaskScoped(t *testing.T) {
	m := NewSessionManager(nil)
	defer m.CloseAll()
	ctx := context.Background()

	a, err := m.Open(ctx, "task-a", "shell-a", "cat", "")
	if err != nil {
		t.Fatalf("open a: %v", err)
	}
	b, err := m.Open(ctx, "task-a", "shell-b", "cat", "")
	if err != nil {
		t.Fatalf("open b: %v", err)
	}
	idPattern := regexp.MustCompile(`^ses_[0-9a-f]{16}$`)
	if !idPattern.MatchString(a.ID) || !idPattern.MatchString(b.ID) {
		t.Fatalf("session IDs = %q, %q; want random ses_<16 hex> (not sequential)", a.ID, b.ID)
	}
	if a.ID == b.ID {
		t.Fatalf("duplicate session ID %q", a.ID)
	}

	if out, _, err := m.Exec(ctx, "task-a", a.ID, "echo OWNER_OK", 300*time.Millisecond); err != nil || !strings.Contains(out, "OWNER_OK") {
		t.Fatalf("owner Exec = %q, %v", out, err)
	}
	// A different task must not be able to list, drive or close task-a's session.
	if _, _, err := m.Exec(ctx, "task-b", a.ID, "echo CROSS_TASK_PWNED", 150*time.Millisecond); err == nil {
		t.Fatal("cross-task Exec succeeded")
	}
	if err := m.Close("task-b", a.ID); err == nil {
		t.Fatal("cross-task Close succeeded")
	}
	for _, s := range m.List("task-b") {
		if s.ID == a.ID {
			t.Fatalf("List(task-b) leaked task-a session %s", s.ID)
		}
	}
	// The failed cross-task write must not have been delivered.
	out, _, err := m.Exec(ctx, "task-a", a.ID, "echo AFTER_ATTEMPT", 300*time.Millisecond)
	if err != nil {
		t.Fatalf("owner Exec after cross-task attempt: %v", err)
	}
	if strings.Contains(out, "CROSS_TASK_PWNED") {
		t.Fatalf("cross-task input was delivered: %q", out)
	}
	if !strings.Contains(out, "AFTER_ATTEMPT") {
		t.Fatalf("owner session output = %q, want AFTER_ATTEMPT", out)
	}

	// Sessions with no owning task are never visible to a task-filtered list.
	orphan, err := m.Open(ctx, "", "orphan", "cat", "")
	if err != nil {
		t.Fatalf("open orphan: %v", err)
	}
	for _, s := range m.List("task-a") {
		if s.ID == orphan.ID {
			t.Fatalf("List(task-a) included unowned session %s", orphan.ID)
		}
	}
	if _, _, err := m.Exec(ctx, "task-a", orphan.ID, "echo x", 50*time.Millisecond); err == nil {
		t.Fatal("task-a was able to exec an unowned session")
	}
	if len(m.List("")) < 3 {
		t.Fatalf("admin List(\"\") = %d sessions, want all 3", len(m.List("")))
	}
	if err := m.Close("task-a", a.ID); err != nil {
		t.Fatalf("owner Close: %v", err)
	}
	if _, _, err := m.Exec(ctx, "task-a", a.ID, "echo gone", 50*time.Millisecond); err == nil {
		t.Fatal("exec succeeded on a closed session")
	}
}
