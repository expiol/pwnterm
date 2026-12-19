package plugin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// TestAgentInstallAndSearchHideInternalAdapters proves the agent-facing
// surfaces never reveal (or hint at) hidden/internal test adapters:
//   - plugin_install of c2-mock returns the SAME generic unknown-id error as an
//     arbitrary unknown id, containing no c2-mock/test-only/--test-only copy;
//   - plugin_search never lists c2-mock even when the operator installed it via
//     the explicit test-only path;
//   - the no-match search hint has no "test-only internal adapters" wording.
func TestAgentInstallAndSearchHideInternalAdapters(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "hide internal adapters")
	ctx := testCtx()
	// Operator explicitly installs the hidden adapter through the test-only path.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true}); err != nil {
		t.Fatalf("EnsureAdd c2-mock (test-only): %v", err)
	}
	refresh, err := ps.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}

	res, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Task: &refresh})
	if err != nil {
		t.Fatalf("SearchAgentCatalog: %v", err)
	}
	out := FormatAgentSearchResult(res)
	data, _ := json.Marshal(res)
	for _, forbidden := range []string{"c2-mock", "test-only", "--test-only"} {
		if strings.Contains(strings.ToLower(out), forbidden) {
			t.Errorf("plugin_search output leaks %q while c2-mock is installed:\n%s", forbidden, out)
		}
		if strings.Contains(strings.ToLower(string(data)), forbidden) {
			t.Errorf("plugin_search JSON leaks %q while c2-mock is installed", forbidden)
		}
	}

	noMatch, err := SearchAgentCatalog(AgentSearchOptions{Store: store, Query: "zzz-no-such-capability"})
	if err != nil {
		t.Fatal(err)
	}
	noMatchOut := FormatAgentSearchResult(noMatch)
	for _, forbidden := range []string{"c2-mock", "test-only", "--test-only", "internal adapters"} {
		if strings.Contains(strings.ToLower(noMatchOut), forbidden) {
			t.Errorf("plugin_search no-match hint leaks %q:\n%s", forbidden, noMatchOut)
		}
	}

	_, mockErr := ResolveAgentInstallPlanIn("", AgentInstallRequest{ID: "c2-mock"})
	_, unknownErr := ResolveAgentInstallPlanIn("", AgentInstallRequest{ID: "does-not-exist"})
	if mockErr == nil || unknownErr == nil {
		t.Fatalf("c2-mock/unknown must be rejected: mock=%v unknown=%v", mockErr, unknownErr)
	}
	if mockErr.Error() != unknownErr.Error() {
		t.Fatalf("c2-mock error differs from generic unknown-id error:\nmock:    %s\nunknown: %s", mockErr, unknownErr)
	}
	for _, forbidden := range []string{"c2-mock", "test-only", "--test-only", "reference adapter", "internal"} {
		if strings.Contains(strings.ToLower(mockErr.Error()), forbidden) {
			t.Errorf("c2-mock plugin_install error leaks %q: %v", forbidden, mockErr)
		}
	}
}

// TestAgentSliverConfigPathResolutionCwdTildeSymlink covers agent config-path
// normalization: session cwd for relative paths, ~ expansion, absolute paths
// and symlink canonicalization all yield the same canonical absolute path the
// approval card, ticket fingerprint and SetupC2Sliver's stored SLIVER_CONFIG use.
func TestAgentSliverConfigPathResolutionCwdTildeSymlink(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	cwd := t.TempDir()
	cfgJSON := []byte(setupSliverCFGJSON("agent-cwd"))
	writeCfg := func(p string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, cfgJSON, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	relPath := filepath.Join(cwd, "operator.cfg")
	homePath := filepath.Join(fakeHome, "sliver.cfg")
	realPath := filepath.Join(cwd, "real-symlink-target.cfg")
	linkPath := filepath.Join(cwd, "link.cfg")
	writeCfg(relPath)
	writeCfg(homePath)
	writeCfg(realPath)
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	canon := func(p string) string {
		t.Helper()
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatalf("EvalSymlinks(%s): %v", p, err)
		}
		return r
	}
	wantRel, wantHome, wantReal := canon(relPath), canon(homePath), canon(realPath)

	cases := []struct {
		name string
		in   string
		want string
	}{
		{"relative to session cwd", "operator.cfg", wantRel},
		{"dot-relative", "./operator.cfg", wantRel},
		{"tilde", "~/sliver.cfg", wantHome},
		{"absolute", relPath, wantRel},
		{"symlink", "link.cfg", wantReal},
	}
	for _, tc := range cases {
		plan, err := ResolveAgentInstallPlanIn(cwd, AgentInstallRequest{ID: "c2-sliver", Config: tc.in, BridgeURL: "https://bridge.example:9443"})
		if err != nil {
			t.Errorf("%s: ResolveAgentInstallPlanIn(%q): %v", tc.name, tc.in, err)
			continue
		}
		if plan.ConfigPath != tc.want {
			t.Errorf("%s: plan.ConfigPath = %q, want canonical %q", tc.name, plan.ConfigPath, tc.want)
		}
		if !filepath.IsAbs(plan.ConfigPath) {
			t.Errorf("%s: plan.ConfigPath %q is not absolute", tc.name, plan.ConfigPath)
		}
	}

	// SetupC2Sliver stores EXACTLY the canonical path the plan/card/fingerprint
	// use (and re-validating the already-absolute path is stable).
	plan, err := ResolveAgentInstallPlanIn(cwd, AgentInstallRequest{ID: "c2-sliver", Config: "operator.cfg", BridgeURL: "https://bridge.example:9443"})
	if err != nil {
		t.Fatalf("resolve cwd plan: %v", err)
	}
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "agent sliver cwd")
	res, err := SetupC2Sliver(testCtx(), SetupC2Options{
		Store: store, Platform: ps,
		ConfigPath: plan.ConfigPath,
		BridgeURL:  "https://bridge.example:9443",
		TaskRef:    task.IssueKey,
		Env:        func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("SetupC2Sliver with canonical agent path: %v", err)
	}
	if res.ConfigPath != plan.ConfigPath {
		t.Fatalf("Setup result ConfigPath = %q, want plan path %q", res.ConfigPath, plan.ConfigPath)
	}
	stored, rerr := ReadPluginEnv(home, "c2-sliver")
	if rerr != nil || stored["SLIVER_CONFIG"] != plan.ConfigPath {
		t.Fatalf("stored SLIVER_CONFIG = %q (err=%v), want %q", stored["SLIVER_CONFIG"], rerr, plan.ConfigPath)
	}
}

// TestPreflightAgentInstallConflictsAndSideEffectFree proves the pre-approval
// dry run:
//   - succeeds for a valid request without creating lockfile/key/env-store state;
//   - refuses an already-installed same-id package with different content;
//   - refuses a plugin-side allowedTasks restriction that would block the task.
func TestPreflightAgentInstallConflictsAndSideEffectFree(t *testing.T) {
	ctx := testCtx()

	// (a) happy-path dry run must not mutate anything.
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "preflight happy")
	addPlan, err := ResolveAgentInstallPlanIn("", AgentInstallRequest{ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	if err := PreflightAgentInstall(ctx, addPlan, store, ps, task.IssueKey); err != nil {
		t.Fatalf("preflight fresh mcp-cve-kb: %v", err)
	}
	calderaPlan, err := ResolveAgentInstallPlanIn("", AgentInstallRequest{ID: "c2-caldera", URL: "https://caldera.example:8443"})
	if err != nil {
		t.Fatal(err)
	}
	if err := PreflightAgentInstall(ctx, calderaPlan, store, ps, task.IssueKey); err != nil {
		t.Fatalf("preflight fresh c2-caldera: %v", err)
	}
	for _, p := range []string{
		filepath.Join(home, "plugin-lock.json"),
		filepath.Join(home, "plugin-keys"),
		filepath.Join(home, "plugin-env"),
	} {
		if _, serr := os.Stat(p); !os.IsNotExist(serr) {
			t.Fatalf("preflight created %s (must be side-effect free)", p)
		}
	}

	// (b) plugin-side allowedTasks restriction blocks the task.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
		t.Fatalf("EnsureAdd mcp-cve-kb: %v", err)
	}
	if _, err := store.SetAllowedTasks("mcp-cve-kb", []string{"PWN-other"}); err != nil {
		t.Fatalf("SetAllowedTasks: %v", err)
	}
	err = PreflightAgentInstall(ctx, addPlan, store, ps, task.IssueKey)
	if err == nil {
		t.Fatal("preflight allowed a plugin-side allowedTasks-restricted task")
	}
	if !strings.Contains(err.Error(), "plugin_install preflight") || !strings.Contains(strings.ToLower(err.Error()), "allowedtasks") {
		t.Fatalf("restricted preflight error = %v, want allowedTasks detail", err)
	}

	// (c) same-id package with different content (not the bundled first-party
	// package) is refused before any prompt/install.
	home2 := t.TempDir()
	store2 := NewStore(home2)
	ps2, task2 := newPlatformTask(t, home2, "preflight different package")
	dir, digest, _ := stagePackage(t, playbookManifest("mcp-cve-kb"), playbookFiles("mcp-cve-kb"))
	if _, ierr := store2.Install(ctx, InstallOptions{Source: dir, SHA256: digest}); ierr != nil {
		t.Fatalf("install custom same-id package: %v", ierr)
	}
	plan2, err := ResolveAgentInstallPlanIn("", AgentInstallRequest{ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	err = PreflightAgentInstall(ctx, plan2, store2, ps2, task2.IssueKey)
	if err == nil {
		t.Fatal("preflight allowed an existing same-id package with different content")
	}
	if !strings.Contains(err.Error(), "plugin_install preflight") || !strings.Contains(err.Error(), "NOT the bundled first-party package") {
		t.Fatalf("provenance preflight error = %v, want bundled-provenance refusal", err)
	}
	entry, gerr := store2.Get("mcp-cve-kb")
	if gerr != nil || entry.Name != "Test playbook pack" {
		t.Fatalf("preflight mutated the existing package: entry=%+v err=%v", entry, gerr)
	}
}

func TestAgentInstallApprovalTaintWarning(t *testing.T) {
	plan, err := ResolveAgentInstallPlan(AgentInstallRequest{ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatal(err)
	}
	task := &platform.Task{ID: "tsk_taint", IssueKey: "PWN-9"}
	warn := "PROMPT-INJECTION ALERT — Cross-boundary taint guard (tainted by c2_list_sessions (instruction_override)): plugin_install installs/enables a host plugin and grants it task access"
	detail := FormatAgentInstallApproval(AgentInstallApproval{Plan: plan, Task: task, TaintWarning: warn})
	flat := strings.NewReplacer(" ", "", "\n", "").Replace(detail)
	for _, want := range []string{"taintwarning:PROMPT-INJECTIONALERT", "Cross-boundarytaintguard", "plugin_installinstalls/enablesahostplugin"} {
		if !strings.Contains(flat, want) {
			t.Errorf("approval detail missing taint warning %q:\n%s", want, detail)
		}
	}
	clean := FormatAgentInstallApproval(AgentInstallApproval{Plan: plan, Task: task})
	if strings.Contains(clean, "taint warning:") || strings.Contains(clean, "PROMPT-INJECTION") {
		t.Errorf("clean approval detail unexpectedly carries a taint warning:\n%s", clean)
	}
}
