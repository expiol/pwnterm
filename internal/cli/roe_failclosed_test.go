package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
)

func TestEvaluateRoEActionFailsClosedOnStoreError(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "roe fail closed", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.DB().ExecContext(ctx, `DROP TABLE roe_versions`); err != nil {
		t.Fatal(err)
	}
	app := &App{platform: platform.NewService(store)}
	dec := app.evaluateRoEAction(ctx, task.ID, "http_request", json.RawMessage(`{"url":"http://example.test/"}`), platform.ActionClassification{Technique: platform.TechniqueActiveScan})
	if dec == nil || dec.Behavior != types.PermissionBehaviorDeny {
		t.Fatalf("RoE store error decision = %+v, want deny", dec)
	}
}
