package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/storage"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/types"
)

func TestToolInstallGatesAndLiveOperatorApprovalFlow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake package-manager shim test")
	}

	// Put a fake `go` and fake `brew` shim on a controlled temp PATH so no real
	// network package manager runs and binary detection is 100% deterministic.
	fakeBinDir := t.TempDir()
	brewLog := filepath.Join(t.TempDir(), "brew.log")
	brewScript := "#!/bin/sh\n" +
		"echo \"$@\" >> " + brewLog + "\n" +
		"cat <<'EOF' > " + filepath.Join(fakeBinDir, "ffuf") + "\n" +
		"#!/bin/sh\n" +
		"echo 'ffuf v2.1.0-test'\n" +
		"EOF\n" +
		"chmod +x " + filepath.Join(fakeBinDir, "ffuf") + "\n"
	if err := os.WriteFile(filepath.Join(fakeBinDir, "brew"), []byte(brewScript), 0o755); err != nil {
		t.Fatalf("write fake brew: %v", err)
	}
	t.Setenv("PWNTERM_STRICT_PATH", "1")
	t.Setenv("PATH", fakeBinDir+":/usr/bin:/bin")

	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	ctx := context.Background()

	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	t.Cleanup(func() { app.asyncPromptHook = nil })

	// 0. Initial catalog summary does NOT mark ffuf* before installation.
	initialSummary := app.catalogSummary()
	if strings.Contains(initialSummary, "ffuf*") {
		t.Fatalf("ffuf unexpectedly marked on PATH before install:\n%s", initialSummary)
	}

	// 1. Subagent / delegated run context is denied outright without prompting.
	prompts.reset("y")
	subCtx := tools.WithProxyRunScope(ctx, tools.ProxyRunScope{Delegated: true, TaskID: task.ID})
	subMsg := pluginMustDeny(t, app, subCtx, tools.ToolInstallName, map[string]any{"name": "ffuf"})
	c2MustContain(t, subMsg, "not available to subagents", "nothing was installed")
	if len(prompts.taken()) != 0 {
		t.Fatal("subagent tool_install showed an operator prompt")
	}

	// 2. Plan mode is denied outright without prompting.
	app.planMode = true
	planMsg := pluginMustDeny(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf"})
	app.planMode = false
	c2MustContain(t, planMsg, "denied in plan mode", "nothing was installed")
	if len(prompts.taken()) != 0 {
		t.Fatal("plan-mode tool_install showed an operator prompt")
	}

	// 3. Non-interactive PrintMode + AutoApprove (--yes) + bypassPermissions CANNOT bypass!
	app.config.PrintMode = true
	app.config.AutoApprove = true
	app.permissionManager.SetMode(types.PermissionModeBypassPermissions)
	prompts.reset("y")
	printMsg := pluginMustDeny(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf"})
	c2MustContain(t, printMsg, "live interactive operator approval", "non-interactive", "--yes")
	if len(prompts.taken()) != 0 {
		t.Fatal("print-mode tool_install showed an operator prompt")
	}

	// 4. Direct execution bypassing canUseTool precheck is refused (missing one-shot ticket).
	rawArgs, _ := json.Marshal(map[string]any{"name": "ffuf", "manager": "brew"})
	tl, ok := app.toolRegistry.Get(tools.ToolInstallName)
	if !ok || tl == nil {
		t.Fatal("tool_install not registered on app.toolRegistry")
	}
	if _, cerr := tl.Call(ctx, rawArgs, &types.ToolContext{ToolUseId: "tu_direct"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "no live interactive operator approval") {
		t.Fatalf("direct tool_install without precheck ticket = %v, want refusal", cerr)
	}

	// Restore interactive session with AutoApprove=true (--yes) to prove --yes STILL prompts!
	app.config.PrintMode = false
	app.config.AutoApprove = true
	app.permissionManager.SetMode(types.PermissionModeDefault)

	// 5. Unknown pack is rejected before any prompt.
	unknownMsg := pluginMustDeny(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "not-a-real-tool"})
	c2MustContain(t, unknownMsg, "not found in embedded tool_catalog", "nothing was installed")
	if len(prompts.taken()) != 0 {
		t.Fatal("unknown pack showed an operator prompt")
	}

	// 6. Active RoE denying local_admin blocks tool_install before any prompt.
	roeContract := platform.DefaultConservativeRoE(task.IssueKey, []string{"127.0.0.1"}, nil)
	roeContract.Techniques.Deny = append(roeContract.Techniques.Deny, platform.TechniqueLocalAdmin)
	if _, err := app.platform.Store().SaveActiveRoE(ctx, task.ID, roeContract, "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE deny: %v", err)
	}
	roeMsg := pluginMustDeny(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf", "manager": "brew"})
	c2MustContain(t, roeMsg, "blocked by active RoE", "roe.techniques.deny")
	if len(prompts.taken()) != 0 {
		t.Fatal("RoE-blocked tool_install showed an operator prompt")
	}
	// Activate a clean RoE allowing local_admin so we can test interactive decline & approval.
	cleanRoE := platform.DefaultConservativeRoE(task.IssueKey, []string{"127.0.0.1"}, nil)
	cleanRoE.Techniques.Allow = append(cleanRoE.Techniques.Allow, platform.TechniqueLocalAdmin)
	if _, err := app.platform.Store().SaveActiveRoE(ctx, task.ID, cleanRoE, "test", "test"); err != nil {
		t.Fatalf("SaveActiveRoE clean: %v", err)
	}

	// 7. Operator declines ('n') at live prompt even with AutoApprove=true -> nothing installed.
	prompts.reset("n")
	declineMsg := pluginMustDeny(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf", "manager": "brew"})
	c2MustContain(t, declineMsg, "operator declined installing catalog tool ffuf", "nothing was installed")
	taken := prompts.taken()
	if len(taken) != 1 {
		t.Fatalf("decline prompt count = %d, want 1", len(taken))
	}
	c2PromptContains(t, taken[0], "tool_install requires approval", "tool: ffuf", "package command [brew]: brew install ffuf")
	skillFile := filepath.Join(storage.Current().SkillsDir, "ffuf", "SKILL.md")
	if _, statErr := os.Stat(skillFile); !os.IsNotExist(statErr) {
		t.Fatalf("declined tool_install wrote %s", skillFile)
	}

	// 8. Operator approves ('y') -> installs SKILL.md + runs fake brew + refreshes CatalogSummary (* marker)!
	prompts.reset("y")
	out := pluginMustRun(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf", "manager": "brew"})
	if len(prompts.taken()) != 1 {
		t.Fatal("approved tool_install did not prompt once")
	}
	for _, want := range []string{
		"tool_install applied after live operator approval: ffuf",
		"brew install ffuf",
		filepath.Join(fakeBinDir, "ffuf"),
		`Skill(skill_name="ffuf")`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("approved tool_install output missing %q:\n%s", want, out)
		}
	}
	if _, statErr := os.Stat(skillFile); statErr != nil {
		t.Fatalf("approved tool_install did not write SKILL.md: %v", statErr)
	}
	logBytes, err := os.ReadFile(brewLog)
	if err != nil || !strings.Contains(string(logBytes), "install ffuf") {
		t.Fatalf("fake brew log = %q, err=%v; want 'install ffuf'", string(logBytes), err)
	}
	// CatalogSummary cache must have been invalidated so ffuf* now appears immediately!
	refreshedSummary := app.catalogSummary()
	if !strings.Contains(refreshedSummary, "ffuf*") {
		t.Fatalf("refreshed catalogSummary missing ffuf* after install:\n%s", refreshedSummary)
	}

	// 9. Ticket is one-shot: forcing install_binary=true directly without a second operator prompt is refused.
	forceRaw, _ := json.Marshal(map[string]any{"name": "ffuf", "install_binary": true, "manager": "brew"})
	if _, cerr := tl.Call(ctx, forceRaw, &types.ToolContext{ToolUseId: "tu_replay"}, nil, nil, nil); cerr == nil || !strings.Contains(cerr.Error(), "no live interactive operator approval") {
		t.Fatalf("replayed tool_install without second ticket = %v, want refusal", cerr)
	}

	// 10. Calling tool_install again with default args when BOTH SKILL.md and binary are already on PATH
	// hits the zero-mutation AlreadySatisfied fast-path without nagging the operator or re-running brew.
	prompts.reset("n")
	satisfiedOut := pluginMustRun(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf"})
	if len(prompts.taken()) != 0 {
		t.Fatalf("already-satisfied tool_install prompted unexpectedly: %v", prompts.taken())
	}
	if !strings.Contains(satisfiedOut, "already installed and ready") {
		t.Fatalf("already-satisfied output = %q", satisfiedOut)
	}

	// 11. If SKILL.md is deleted on disk, InstalledOnDisk detects the missing file so AlreadySatisfied
	// does NOT falsely claim ready without re-approving and restoring SKILL.md.
	if err := os.Remove(skillFile); err != nil {
		t.Fatalf("remove SKILL.md: %v", err)
	}
	prompts.reset("y")
	restoredOut := pluginMustRun(t, app, ctx, tools.ToolInstallName, map[string]any{"name": "ffuf"})
	if len(prompts.taken()) != 1 {
		t.Fatalf("missing SKILL.md should prompt to restore adapter, got %d prompts", len(prompts.taken()))
	}
	if _, statErr := os.Stat(skillFile); statErr != nil {
		t.Fatalf("restored SKILL.md missing: %v", statErr)
	}
	if strings.Contains(restoredOut, skillFile) {
		t.Fatalf("model output leaked PWNTERM_HOME path %q:\n%s", skillFile, restoredOut)
	}
}
