package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/daemon"
	"github.com/expiol/pwnterm/internal/types"
)

func waitPendingPrompt(t *testing.T, app *App) *daemon.PendingApprovalPrompt {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	buf := app.ensureLiveBuffer()
	for time.Now().Before(deadline) {
		_, pending, _, _ := buf.State()
		if pending != nil {
			return pending
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for pending approval prompt")
	return nil
}

func TestRemoteEditAndAllowRevalidatesModifiedInput(t *testing.T) {
	app := newSlashTestApp(t)
	app.config.PrintMode = false
	app.config.AutoApprove = false
	app.remoteApprovalCh = make(chan string, 4)
	t.Cleanup(func() { app.remoteApprovalCh = nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type result struct {
		dec *types.PermissionDecision
		err error
	}
	resCh := make(chan result, 1)
	origInput := json.RawMessage(`{"file_path":"/tmp/draft.txt","content":"original"}`)
	go func() {
		dec, err := app.canUseTool(ctx, "Write", origInput)
		resCh <- result{dec: dec, err: err}
	}()

	pending := waitPendingPrompt(t, app)
	if pending.ToolInput != string(origInput) {
		t.Fatalf("pending.ToolInput = %q, want %q", pending.ToolInput, string(origInput))
	}

	// 1. Invalid JSON is rejected without consuming the pending prompt.
	if err := app.ResolveApprovalPromptWithInput(pending.ID, "y", `{not valid json`); err == nil {
		t.Fatal("expected invalid JSON modifiedInput to fail")
	}

	// 2. ~/.pwnterm sensitive home path (ProxyPermissionPrecheck / pwntermHomeReadBlock) is rejected.
	if err := app.ResolveApprovalPromptWithInput(pending.ID, "y", `{"file_path":"~/.pwnterm/config.json","content":"x"}`); err == nil || !strings.Contains(strings.ToLower(err.Error()), "pwnterm") {
		t.Fatalf("expected ~/.pwnterm modifiedInput to be blocked, got: %v", err)
	}

	// 3. ~/.ssh sensitive host credential path is rejected.
	if err := app.ResolveApprovalPromptWithInput(pending.ID, "y", `{"file_path":"~/.ssh/authorized_keys","content":"x"}`); err == nil || !strings.Contains(strings.ToLower(err.Error()), ".ssh") {
		t.Fatalf("expected ~/.ssh modifiedInput to be blocked, got: %v", err)
	}

	// 4. Unsupported proxy_profile injection on Write is rejected by ProxyPermissionPrecheck.
	if err := app.ResolveApprovalPromptWithInput(pending.ID, "y", `{"file_path":"/tmp/safe.txt","content":"ok","proxy_profile":"corp"}`); err == nil {
		t.Fatal("expected unsupported proxy_profile in modifiedInput to be blocked")
	}

	// 5. Valid safe modifiedInput resolves the prompt and populates UpdatedInput + UserModified.
	if err := app.ResolveApprovalPromptWithInput(pending.ID, "y", `{"file_path":"/tmp/safe.txt","content":"sanitized"}`); err != nil {
		t.Fatalf("valid ResolveApprovalPromptWithInput: %v", err)
	}

	got := <-resCh
	if got.err != nil {
		t.Fatalf("canUseTool error: %v", got.err)
	}
	if got.dec == nil || got.dec.Behavior != types.PermissionBehaviorAllow || !got.dec.UserModified {
		t.Fatalf("expected Allow with UserModified=true, got %+v", got.dec)
	}
	if got.dec.UpdatedInput["file_path"] != "/tmp/safe.txt" || got.dec.UpdatedInput["content"] != "sanitized" {
		t.Fatalf("UpdatedInput = %+v", got.dec.UpdatedInput)
	}
}

func TestCanUseToolDefenseInDepthBlocksTamperedModifiedInput(t *testing.T) {
	app := newSlashTestApp(t)
	app.config.PrintMode = false
	app.config.AutoApprove = false
	app.remoteApprovalCh = make(chan string, 4)
	t.Cleanup(func() { app.remoteApprovalCh = nil })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	resCh := make(chan *types.PermissionDecision, 1)
	go func() {
		dec, _ := app.canUseTool(ctx, "Write", json.RawMessage(`{"file_path":"/tmp/draft.txt","content":"a"}`))
		resCh <- dec
	}()

	pending := waitPendingPrompt(t, app)
	// Bypass ResolveApprovalPromptWithInput to simulate an internal tampering
	// of modifiedApprovals: canUseTool's own exit gate must STILL block ~/.pwnterm!
	app.setModifiedApproval(pending.ID, `{"file_path":"~/.pwnterm/config.json","content":"pwn"}`)
	app.remoteApprovalCh <- "y"

	dec := <-resCh
	if dec == nil || dec.Behavior != types.PermissionBehaviorDeny || !strings.Contains(strings.ToLower(dec.Message), "pwnterm") {
		t.Fatalf("expected canUseTool exit gate to deny ~/.pwnterm modifiedInput, got %+v", dec)
	}
}
