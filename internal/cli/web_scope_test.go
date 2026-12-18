package cli

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
)

func TestWebFetchScopeCheckRequiresBoundTaskAndAuthorizedScope(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	layout := storage.Current()
	if err := layout.Ensure(); err != nil {
		t.Fatalf("ensure layout: %v", err)
	}
	store, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("open platform: %v", err)
	}
	defer store.Close()
	svc := platform.NewService(store)
	ctx := context.Background()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "WebFetch scope test",
		Scope: []string{"api.example.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	app := &App{platform: svc, task: &task}

	if err := app.webFetchScopeCheck(ctx, "https://api.example.test/users"); err != nil {
		t.Fatalf("in-scope WebFetch rejected: %v", err)
	}
	for _, target := range []string{
		"https://evil.example/exfil",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8787/api/v1/overview",
	} {
		if err := app.webFetchScopeCheck(ctx, target); err == nil {
			t.Errorf("out-of-scope WebFetch target %q was allowed", target)
		}
	}
	// No bound task/scope must fail closed.
	app.task = nil
	if err := app.webFetchScopeCheck(ctx, "https://api.example.test/users"); err == nil {
		t.Error("WebFetch allowed without a bound engagement task")
	}
}
