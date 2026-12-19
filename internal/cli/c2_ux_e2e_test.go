package cli

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
	"github.com/expiol/pwnterm/internal/plugin/c2protocol"
)

// TestC2MockAddKeepsPerCallApproval is the real-harness acceptance for the
// one-step `/plugin add --test-only c2-mock` flow:
//
//	demo → installed+verified+enabled+task-allowed → c2_list_sessions works
//	→ c2_task_execute STILL requires live interactive operator approval
//
// (the demo/use UX must never weaken the per-call approval invariant).
func TestC2MockAddKeepsPerCallApproval(t *testing.T) {
	app, task, runner := newC2E2EApp(t)
	ctx := app.ctx

	// Nothing installed yet: c2_* tools are hidden.
	if c2HasTool(app, "c2_list_sessions") {
		t.Fatal("c2_* tools visible before the add")
	}

	out, handled, _ := app.handleSlash("/plugin add --test-only c2-mock")
	if !handled {
		t.Fatal("/plugin add --test-only c2-mock not handled")
	}
	c2MustContain(t, out, "Added bundled plugin c2-mock", "official=false", "AUTHORIZED", "c2_list_sessions", "live interactive operator approval")
	if strings.Contains(strings.ToLower(out), "demo") {
		t.Fatalf("/plugin add output mentions demo:\n%s", out)
	}

	entry, err := app.PluginStore().Get("c2-mock")
	if err != nil {
		t.Fatalf("c2-mock not installed after /plugin add: %v", err)
	}
	if !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified || entry.SignatureOfficial || entry.SignerKeyID == "" {
		t.Fatalf("c2-mock lock entry after demo = %+v", entry)
	}
	if report, verr := app.PluginStore().Verify("c2-mock"); verr != nil || !report.OK || !report.SignatureOK {
		t.Fatalf("Verify(c2-mock) after demo = %+v err=%v", report, verr)
	}
	fresh, err := app.platform.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.PluginStore().PluginAuthorizedForTask("c2-mock", fresh); err != nil {
		t.Fatalf("c2-mock not authorized for active task after demo: %v", err)
	}
	if !c2HasTool(app, "c2_list_sessions") || !c2HasTool(app, "c2_task_execute") || !c2HasTool(app, "c2_task_stop") {
		t.Fatal("c2_* tools not visible after /plugin add")
	}

	// Read-only list: task auth only, works through the real adapter binary.
	out = c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "c2-mock v1.0.0", "mock-sess-1", "plugin:c2-mock")

	// Execute still needs live interactive approval: PrintMode+AutoApprove
	// (the --yes equivalent) cannot approve it, no adapter call is made and no
	// prompt is shown in non-interactive mode.
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	prompts.reset("y")
	app.config.PrintMode = true
	app.config.AutoApprove = true
	denied := c2Denied(t, app, "c2_task_execute", map[string]any{
		"action_id": "ux-denied-1", "session_id": "mock-sess-1", "command_kind": "shell", "command": "echo nope",
	})
	c2MustContain(t, denied, "live interactive operator approval", "non-interactive", "--yes")
	if ps := prompts.taken(); len(ps) != 0 {
		t.Fatalf("non-interactive execute showed a prompt: %v", ps)
	}
	if n := runner.count(c2protocol.MethodTaskExecute); n != 0 {
		t.Fatalf("non-interactive execute reached the adapter %d times", n)
	}
	app.config.PrintMode = false
	app.config.AutoApprove = false

	// Doctor: usable for the active task; /plugin use is idempotent and does
	// not reinstall or alter approval state.
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	c2MustContain(t, out, "Result: USABLE", "✓ task-authorization", "c2-config")
	out, _, _ = app.handleSlash("/plugin use c2-mock")
	c2MustContain(t, out, "already enabled", "AUTHORIZED (already allowed", "no package changes")
	if report, verr := app.PluginStore().Verify("c2-mock"); verr != nil || !report.OK {
		t.Fatalf("Verify(c2-mock) after /plugin use = %+v err=%v", report, verr)
	}
	// list_sessions post-use still works.
	out = c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out, "mock-sess-1")
}
