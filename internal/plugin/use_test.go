package plugin

import (
	"strings"
	"testing"
)

// TestUseInstalledDryRunAndIdempotence covers the shared `plugin use` core:
// verify + enable + optional task grant, dry-run planning with zero writes,
// and idempotent repeated use.
func TestUseInstalledDryRunAndIdempotence(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "use installed")
	ctx := testCtx()

	// Install the demo enabled but without a task grant.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, ID: "c2-mock", TestOnly: true}); err != nil {
		t.Fatalf("EnsureDemo: %v", err)
	}
	if _, err := store.SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	before, err := store.Get("c2-mock")
	if err != nil {
		t.Fatal(err)
	}

	// Dry-run: plans enable + task allow, mutates nothing.
	res, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, DryRun: true})
	if err != nil {
		t.Fatalf("UseInstalled dry-run: %v", err)
	}
	if !res.DryRun || res.EnabledNow || res.TaskGranted || res.AlreadyAuthorized {
		t.Fatalf("dry-run result = %+v", res)
	}
	if len(res.Plan) < 2 || !strings.Contains(strings.Join(res.Plan, "\n"), "would enable") || !strings.Contains(strings.Join(res.Plan, "\n"), "would allow plugin c2-mock") {
		t.Fatalf("dry-run plan = %v", res.Plan)
	}
	after, _ := store.Get("c2-mock")
	if after.Enabled || after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("dry-run mutated the plugin: before=%+v after=%+v", before, after)
	}
	gotTask, _ := ps.GetTask(ctx, task.ID)
	if len(gotTask.AllowedPlugins) != 0 {
		t.Fatalf("dry-run granted the task: %v", gotTask.AllowedPlugins)
	}

	// Real use: enables + grants.
	res, err = UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatalf("UseInstalled: %v", err)
	}
	if !res.EnabledNow || !res.TaskGranted || res.AlreadyAuthorized || res.AlreadyEnabled {
		t.Fatalf("use result = %+v", res)
	}
	if !res.Entry.Enabled || res.Entry.SignatureStatus != SignatureVerified {
		t.Fatalf("use entry = %+v", res.Entry)
	}
	if len(res.Surfaces) == 0 || res.NextPrompt == "" {
		t.Fatalf("use result missing surfaces/next prompt: %+v", res)
	}
	fresh, _ := ps.GetTask(ctx, task.ID)
	if err := store.PluginAuthorizedForTask("c2-mock", fresh); err != nil {
		t.Fatalf("not authorized after use: %v", err)
	}

	// Second use: idempotent, no reinstall, no re-grant.
	second, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey})
	if err != nil {
		t.Fatalf("second UseInstalled: %v", err)
	}
	if second.EnabledNow || second.TaskGranted || !second.AlreadyAuthorized || !second.AlreadyEnabled {
		t.Fatalf("second use result = %+v", second)
	}
	if !second.Entry.InstalledAt.Equal(res.Entry.InstalledAt) || second.Entry.ManifestSHA256 != res.Entry.ManifestSHA256 {
		t.Fatal("second use changed the installed package")
	}

	// Bad task fails BEFORE mutation: plugin stays disabled, task not granted.
	if _, err := store.SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	if _, err := RevokePluginForTask(ctx, ps, store, "c2-mock", task.IssueKey); err != nil {
		t.Fatal(err)
	}
	if _, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: "PWN-404404"}); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("bad-task use error = %v, want not found", err)
	}
	entryAfter, _ := store.Get("c2-mock")
	if entryAfter.Enabled {
		t.Fatal("bad-task use enabled the plugin")
	}
	taskAfter, _ := ps.GetTask(ctx, task.ID)
	if len(taskAfter.AllowedPlugins) != 0 {
		t.Fatalf("bad-task use granted the task: %v", taskAfter.AllowedPlugins)
	}

	// Unknown id points at the bundled catalog add/setup command (or install path).
	if _, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-sliver"}); err == nil || !strings.Contains(err.Error(), "plugin setup c2-sliver") {
		t.Fatalf("unknown-id use error = %v, want setup hint", err)
	}
	if _, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "mcp-cve-kb"}); err == nil || !strings.Contains(err.Error(), "plugin add mcp-cve-kb") {
		t.Fatalf("uninstalled bundled use error = %v, want add hint", err)
	}
	if _, err := UseInstalled(ctx, UseOptions{Store: store, ID: "nope"}); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("unknown non-demo id error = %v", err)
	}
}

// TestUseInstalledRestrictionBlocksWithoutMutation proves a plugin-side
// allowedTasks restriction that excludes the requested task fails before the
// plugin is enabled or the task is granted.
func TestUseInstalledRestrictionBlocksWithoutMutation(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "use restricted")
	ctx := testCtx()
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
		t.Fatalf("EnsureDemo: %v", err)
	}
	if _, err := store.SetAllowedTasks("mcp-cve-kb", []string{"PWN-999999"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetEnabled("mcp-cve-kb", false); err != nil {
		t.Fatal(err)
	}
	if _, err := RevokePluginForTask(ctx, ps, store, "mcp-cve-kb", task.IssueKey); err != nil {
		t.Fatal(err)
	}

	// Dry-run flags the block, changes nothing.
	dry, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey, DryRun: true})
	if err != nil {
		t.Fatalf("dry-run UseInstalled: %v", err)
	}
	if !dry.AuthBlocked || !strings.Contains(dry.AuthBlockedReason, "task restrict mcp-cve-kb --clear") {
		t.Fatalf("dry-run AuthBlocked = %v reason=%q", dry.AuthBlocked, dry.AuthBlockedReason)
	}
	if len(dry.Plan) == 0 || !strings.Contains(strings.Join(dry.Plan, "\n"), "✗") {
		t.Fatalf("dry-run plan = %v", dry.Plan)
	}

	// Real use fails before enabling or granting.
	res, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
	if err == nil || !strings.Contains(err.Error(), "allowedTasks") || !strings.Contains(err.Error(), "task restrict mcp-cve-kb --clear") {
		t.Fatalf("restricted use error = %v", err)
	}
	if !res.AuthBlocked {
		t.Fatalf("restricted use AuthBlocked=false: %+v", res)
	}
	entry, _ := store.Get("mcp-cve-kb")
	if entry.Enabled {
		t.Fatal("restricted use enabled the plugin despite the restriction")
	}
	gotTask, _ := ps.GetTask(ctx, task.ID)
	if len(gotTask.AllowedPlugins) != 0 {
		t.Fatalf("restricted use granted the task despite the restriction: %v", gotTask.AllowedPlugins)
	}

	// Clearing the restriction makes use succeed.
	if _, err := store.ClearAllowedTasks("mcp-cve-kb"); err != nil {
		t.Fatal(err)
	}
	if _, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
		t.Fatalf("use after clearing restriction: %v", err)
	}
	entry, _ = store.Get("mcp-cve-kb")
	if !entry.Enabled {
		t.Fatal("use after clearing restriction did not enable the plugin")
	}
	// EnsureDemo on a restricted plugin fails closed the same way.
	if _, err := store.SetAllowedTasks("mcp-cve-kb", []string{"PWN-999999"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetEnabled("mcp-cve-kb", false); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err == nil || !strings.Contains(err.Error(), "allowedTasks") {
		t.Fatalf("EnsureDemo on restricted plugin error = %v", err)
	}
	entry, _ = store.Get("mcp-cve-kb")
	if entry.Enabled {
		t.Fatal("EnsureDemo enabled a restricted plugin")
	}
}

// TestUseInstalledVerifyFailureNoMutation proves a tampered installed package
// fails use with remove/reinstall guidance and is not enabled.
func TestUseInstalledVerifyFailureNoMutation(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "use tampered")
	ctx := testCtx()
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	pkgDir, err := store.PackageDir("c2-mock", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(pkgDir+"/"+ManifestFileName, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey}); err == nil || !strings.Contains(err.Error(), "remove") {
		t.Fatalf("tampered use error = %v, want remove hint", err)
	}
	entry, _ := store.Get("c2-mock")
	if entry.Enabled {
		t.Fatal("tampered use enabled the plugin")
	}
	// EnsureAdd also refuses to reinstall/replace.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true}); err == nil || !strings.Contains(err.Error(), "remove") {
		t.Fatalf("tampered add error = %v, want remove hint", err)
	}
}
