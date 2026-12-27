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

func TestStaleSessionPollingGuardDistinguishesPromptsFromSilentProcess(t *testing.T) {
	m := NewSessionManager(nil)
	defer m.CloseAll()
	ctx := context.Background()

	// 1. Silent long-running process: first 2 empty reads stay silent; 3rd+ emits silent-process hint.
	silent, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-stale",
		Name:    "silent",
		Command: "sleep 30",
		Backend: BackendPipe,
	})
	if err != nil {
		t.Fatalf("open silent: %v", err)
	}
	for i := 1; i <= 2; i++ {
		res, err := m.Read(ctx, "task-stale", silent.ID, 0, 16, 0)
		if err != nil {
			t.Fatalf("silent read %d: %v", i, err)
		}
		if res.Text != "" || len(res.Events) != 0 {
			t.Fatalf("silent read %d should be empty before threshold, got text=%q events=%v", i, res.Text, res.Events)
		}
	}
	res3, err := m.Read(ctx, "task-stale", silent.ID, 0, 16, 0)
	if err != nil {
		t.Fatalf("silent read 3: %v", err)
	}
	if !strings.Contains(res3.Text, "[STALE SESSION: no new output across 3 consecutive reads") ||
		!strings.Contains(res3.Text, "silent long-running process") {
		t.Fatalf("silent read 3 missing silent-process diagnostic: %q", res3.Text)
	}
	if len(res3.Events) == 0 || !strings.Contains(res3.Events[0], "silent_process") {
		t.Fatalf("silent read 3 missing diagnostic event: %v", res3.Events)
	}

	// 2. Interactive prompts on trailing line are identified on 3rd+ empty read,
	// and sending new output resets the consecutive empty-read counter.
	catSess, err := m.OpenSession(ctx, OpenOptions{
		TaskID:  "task-stale",
		Name:    "prompted",
		Command: "cat",
		Backend: BackendPipe,
	})
	if err != nil {
		t.Fatalf("open prompted: %v", err)
	}

	prompts := []struct {
		line string
		want string
	}{
		{"[sudo] Password: ", "Password:"},
		{"Enter passphrase for key '/id_ed25519': ", "passphrase"},
		{"mysql> ", "mysql>"},
		{"postgres=# ", "postgres=#"},
		{"(gdb) ", "(gdb)"},
		{"(pdb) ", "(pdb)"},
		{"Proceed with installation? [y/N] ", "[y/N]"},
	}

	for _, tc := range prompts {
		sent, err := m.Send(ctx, "task-stale", catSess.ID, "\n"+tc.line, false, 60*time.Millisecond, 16)
		if err != nil {
			t.Fatalf("send prompt %q: %v", tc.line, err)
		}
		cursor := sent.Cursor
		// Empty reads 1 and 2 must remain empty after new output/send reset.
		r1, err := m.Read(ctx, "task-stale", catSess.ID, cursor, 16, 0)
		if err != nil || r1.Text != "" {
			t.Fatalf("prompt %q read 1 = (%q, %v), want empty", tc.line, r1.Text, err)
		}
		r2, err := m.Read(ctx, "task-stale", catSess.ID, cursor, 16, 0)
		if err != nil || r2.Text != "" {
			t.Fatalf("prompt %q read 2 = (%q, %v), want empty", tc.line, r2.Text, err)
		}
		r3, err := m.Read(ctx, "task-stale", catSess.ID, cursor, 16, 0)
		if err != nil {
			t.Fatalf("prompt %q read 3: %v", tc.line, err)
		}
		if !strings.Contains(r3.Text, "[STALE SESSION: no new output across 3 consecutive reads") ||
			!strings.Contains(r3.Text, "interactive prompt") ||
			!strings.Contains(r3.Text, tc.want) {
			t.Fatalf("prompt %q read 3 text = %q, want interactive prompt %q", tc.line, r3.Text, tc.want)
		}
		if len(r3.Events) == 0 || !strings.Contains(r3.Events[0], "interactive_prompt") {
			t.Fatalf("prompt %q read 3 events = %v, want interactive_prompt event", tc.line, r3.Events)
		}
	}
}
