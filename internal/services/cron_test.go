package services

import (
	"path/filepath"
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
