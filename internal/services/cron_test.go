package services

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
)

func TestCronSchedulerCreateListDeletePersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scheduled_tasks.json")
	scheduler := NewCronScheduler(path, nil)

	task, err := scheduler.Create(CronTask{
		Name:     "say hi",
		Schedule: "0 * * * *",
		Command:  "echo hi",
	})
	if err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if len(scheduler.List()) != 1 {
		t.Fatalf("List len = %d, want 1", len(scheduler.List()))
	}

	reloaded := NewCronScheduler(path, nil)
	if err := reloaded.Start(); err != nil {
		t.Fatalf("Start reload error: %v", err)
	}
	defer reloaded.Stop()
	if got := reloaded.List(); len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("reloaded tasks = %+v, want id %s", got, task.ID)
	}

	if err := reloaded.Delete(task.ID); err != nil {
		t.Fatalf("Delete error: %v", err)
	}
	if len(reloaded.List()) != 0 {
		t.Fatalf("List after delete = %+v, want empty", reloaded.List())
	}
}

func TestRunCronCommandBlocksUnsafeCommands(t *testing.T) {
	cases := []struct {
		name    string
		command string
	}{
		{"command substitution", "echo $(rm -rf /tmp/evil)"},
		{"backtick substitution", "echo `whoami`"},
		{"zsh dangerous builtin", "zmodload zsh/system"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := runCronCommand(context.Background(), CronTask{Command: tc.command})
			if err == nil {
				t.Fatalf("runCronCommand(%q) = nil, want shell-safety error", tc.command)
			}
			if !strings.Contains(err.Error(), "shell safety policy") {
				t.Fatalf("runCronCommand(%q) error = %v, want shell-safety block", tc.command, err)
			}
		})
	}
}

func TestRunCronCommandAllowsSafeCommand(t *testing.T) {
	if err := runCronCommand(context.Background(), CronTask{Command: "true"}); err != nil {
		t.Fatalf("runCronCommand(true) = %v, want nil", err)
	}
}
