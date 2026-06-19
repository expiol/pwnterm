package tasks

import "testing"

func TestTeamManagerCreateListDelete(t *testing.T) {
	manager := NewTeamManager()
	if err := manager.Create("Alpha", []string{"task-1", "task-2"}); err != nil {
		t.Fatalf("Create error: %v", err)
	}
	if err := manager.Create("alpha", []string{"task-3"}); err == nil {
		t.Fatal("Create duplicate succeeded, want error")
	}
	teams := manager.List()
	if got := teams["alpha"]; len(got) != 2 || got[0] != "task-1" || got[1] != "task-2" {
		t.Fatalf("team tasks = %#v", got)
	}
	deleted, err := manager.Delete("ALPHA")
	if err != nil {
		t.Fatalf("Delete error: %v", err)
	}
	if len(deleted) != 2 {
		t.Fatalf("deleted = %#v, want 2 tasks", deleted)
	}
	if _, err := manager.Delete("alpha"); err == nil {
		t.Fatal("Delete missing team succeeded, want error")
	}
}
