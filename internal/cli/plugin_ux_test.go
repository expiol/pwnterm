package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

// TestSlashPluginExamplesAndDemoWithoutTask covers the embedded demo catalog
// and the no-active-task UX: /plugin demo installs+enables and tells the
// operator exactly how to bind a task and authorize the plugin.
func TestSlashPluginExamplesAndDemoWithoutTask(t *testing.T) {
	app := newSlashTestApp(t)
	t.Setenv("CALDERA_API_KEY", "")
	t.Setenv("CALDERA_URL", "")

	// Empty list points at the demo catalog instead of only manual install.
	out, handled, exit := app.handleSlash("/plugin list")
	if !handled || exit || !strings.Contains(out, "No plugins installed") || !strings.Contains(out, "/plugin examples") {
		t.Fatalf("/plugin list (empty) = %q handled=%v exit=%v", out, handled, exit)
	}

	// /plugin examples: id, kind, description, requirements, state, suggested command.
	out, handled, exit = app.handleSlash("/plugin examples")
	if !handled || exit {
		t.Fatalf("/plugin examples handled=%v exit=%v", handled, exit)
	}
	for _, want := range []string{
		"Embedded demos (6)", "c2-caldera", "c2-mock", "c2-sliver", "mcp-cve-kb", "playbook-authz-review", "report-executive-brief",
		"requirements:", "CALDERA_API_KEY", "SLIVER_CONFIG", "state: not installed", "/plugin demo c2-mock", "no active task",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin examples missing %q:\n%s", want, out)
		}
	}
	// /plugin demo with no id is the same catalog.
	outNoID, _, _ := app.handleSlash("/plugin demo")
	if !strings.Contains(outNoID, "Embedded demos (6)") {
		t.Fatalf("/plugin demo (no id) = %q, want catalog", outNoID)
	}

	// /plugin demo without an active task: install + enable, no task grant.
	out, handled, _ = app.handleSlash("/plugin demo c2-mock")
	if !handled {
		t.Fatal("/plugin demo c2-mock not handled")
	}
	for _, want := range []string{
		"installed from the embedded catalog", "official=false", "local demo key", "enabled now",
		"no active task", "What's now available", "c2_list_sessions", "live interactive operator approval",
		"/task use <task-ref>", "/plugin use c2-mock",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin demo c2-mock (no task) missing %q:\n%s", want, out)
		}
	}
	entry, err := app.PluginStore().Get("c2-mock")
	if err != nil {
		t.Fatalf("c2-mock not installed after /plugin demo: %v", err)
	}
	if !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified || entry.SignatureOfficial {
		t.Fatalf("c2-mock entry after demo = %+v", entry)
	}
	if _, verr := app.PluginStore().Verify("c2-mock"); verr != nil {
		t.Fatalf("demo-installed c2-mock does not verify: %v", verr)
	}

	// Idempotent: second demo does not reinstall.
	out, _, _ = app.handleSlash("/plugin demo c2-mock")
	if !strings.Contains(out, "already installed — no reinstall") {
		t.Fatalf("second /plugin demo = %q, want no-reinstall", out)
	}

	// /plugin list: state + next-step hint pointing at binding a task.
	out, _, _ = app.handleSlash("/plugin list")
	for _, want := range []string{"c2-mock", "enabled", "taskAuth=no-task-bound", "next:", "task use"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin list missing %q:\n%s", want, out)
		}
	}

	// /plugin use without an active task is a clear error and changes nothing.
	before, _ := app.PluginStore().Get("c2-mock")
	out, _, _ = app.handleSlash("/plugin use c2-mock")
	if !strings.Contains(out, "no active task") || !strings.Contains(out, "Nothing was changed") || !strings.Contains(out, "/task use") {
		t.Fatalf("/plugin use without task = %q", out)
	}
	after, _ := app.PluginStore().Get("c2-mock")
	if before.UpdatedAt != after.UpdatedAt {
		t.Fatal("/plugin use without task mutated the plugin")
	}

	// /plugin doctor without a task: NOT READY when no task authorizes the
	// plugin (never an unconditional USABLE), with task-create/use guidance.
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	for _, want := range []string{"Result: NOT READY", "no task authorizes plugin c2-mock yet", "pwnterm task create", "--task <task-ref>", "✓ c2-config:"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-mock (no task) missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Result: USABLE") {
		t.Errorf("/plugin doctor c2-mock (no task, zero authorizing tasks) must not say USABLE:\n%s", out)
	}
	// /plugin inspect without a task reports auth as not checked (concise).
	out, _, _ = app.handleSlash("/plugin inspect c2-mock")
	for _, want := range []string{"c2: provider=mock", "task auth: not checked", "signature: verified", "official=false"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin inspect c2-mock missing %q:\n%s", want, out)
		}
	}

	// c2-caldera installs fine, but doctor diagnoses missing CALDERA_API_KEY and
	// fails (not usable) with the exact export hint.
	out, _, _ = app.handleSlash("/plugin demo c2-caldera")
	if !strings.Contains(out, "CALDERA_API_KEY") {
		t.Fatalf("/plugin demo c2-caldera = %q, want env requirement hint", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-caldera")
	for _, want := range []string{"✗ c2-config", "CALDERA_API_KEY is not set", "export CALDERA_API_KEY", "Result: NOT READY"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-caldera missing %q:\n%s", want, out)
		}
	}

	// Unknown demo id points at the catalog.
	out, _, _ = app.handleSlash("/plugin demo no-such-demo")
	if !strings.Contains(out, "unknown demo") || !strings.Contains(out, "plugin examples") {
		t.Fatalf("/plugin demo unknown = %q", out)
	}

	// /plugin help is the 3-step quickstart and has no stale v3.3/--pubkey text.
	out, _, _ = app.handleSlash("/plugin help")
	for _, want := range []string{"quickstart", "/plugin examples", "/plugin demo c2-mock", "ask the agent", "/plugin use <id|.pwnterm-plugin>", "/plugin doctor <id>", "--dry-run", "--task <ref>"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin help missing %q:\n%s", want, out)
		}
	}
	for _, stale := range []string{"never sufficient", "v3.3", "not supported in v3.3"} {
		if strings.Contains(out, stale) {
			t.Errorf("/plugin help still contains stale %q:\n%s", stale, out)
		}
	}
}

// TestSlashPluginDemoUseDoctorWithActiveTask covers the active-task UX:
// /plugin demo (install+enable+allow), /plugin use (enable+allow), /plugin
// doctor, /plugin inspect and the updated /plugin list hints.
func TestSlashPluginDemoUseDoctorWithActiveTask(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	_ = task
	ctx := app.ctx

	// /plugin examples for the active task shows the task ref and "try" command.
	out, _, _ := app.handleSlash("/plugin examples")
	if !strings.Contains(out, "/plugin demo mcp-cve-kb") || !strings.Contains(out, "allow active task PWN-1") || strings.Contains(out, "No active task bound") {
		t.Fatalf("/plugin examples with active task = %q", out)
	}

	// ---- mcp-cve-kb: demo → authorized → visible tools → callable ----
	out, _, _ = app.handleSlash("/plugin demo mcp-cve-kb")
	for _, want := range []string{
		"installed from the embedded catalog", "local demo key", "AUTHORIZED", "What's now available",
		"mcp__mcp-cve-kb__lookup-cve", "mcp__mcp-cve-kb__search-cves", "Next: ask the agent",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin demo mcp-cve-kb missing %q:\n%s", want, out)
		}
	}
	entry, err := app.PluginStore().Get("mcp-cve-kb")
	if err != nil || !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified {
		t.Fatalf("mcp-cve-kb entry = %+v err=%v", entry, err)
	}
	fresh, err := app.platform.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.PluginStore().PluginAuthorizedForTask("mcp-cve-kb", fresh); err != nil {
		t.Fatalf("mcp-cve-kb not authorized after /plugin demo: %v", err)
	}
	active := app.activeSessionTools()
	if !hasToolName(active, "mcp__mcp-cve-kb__lookup-cve") || !hasToolName(active, "mcp__mcp-cve-kb__search-cves") {
		t.Fatalf("plugin MCP tools not visible after /plugin demo: %v", pluginMCPNames(active))
	}
	mustAllow(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"})

	// The reference adapter actually serves the lookup through the real launcher.
	lookupOut, _, callErr := app.CallPluginMCPTool(ctx, "mcp__mcp-cve-kb__lookup-cve", []byte(`{"cve":"CVE-2021-44228"}`))
	if callErr != nil {
		t.Fatalf("CallPluginMCPTool after /plugin demo: %v", callErr)
	}
	if !strings.Contains(lookupOut, "CVE-2021-44228") || !strings.Contains(strings.ToLower(lookupOut), "log4j") {
		t.Fatalf("unexpected lookup output: %q", lookupOut)
	}

	// /plugin list: AUTHORIZED + a next hint that mentions the tool.
	out, _, _ = app.handleSlash("/plugin list")
	for _, want := range []string{"mcp-cve-kb", "taskAuth=AUTHORIZED", "next:", "mcp__mcp-cve-kb__lookup-cve"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin list missing %q:\n%s", want, out)
		}
	}

	// /plugin use: idempotent (already enabled + authorized; no reinstall).
	out, _, _ = app.handleSlash("/plugin use mcp-cve-kb")
	for _, want := range []string{"already enabled", "AUTHORIZED (already allowed", "no package changes"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin use mcp-cve-kb missing %q:\n%s", want, out)
		}
	}
	// second demo also skips reinstall.
	out, _, _ = app.handleSlash("/plugin demo mcp-cve-kb")
	if !strings.Contains(out, "already installed — no reinstall") {
		t.Fatalf("second demo = %q", out)
	}

	// /plugin doctor: all checks pass, usable for the active task.
	out, _, _ = app.handleSlash("/plugin doctor mcp-cve-kb")
	for _, want := range []string{"Result: USABLE", "✓ task-authorization:", "✓ verify:", "task PWN-1 may use it"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor mcp-cve-kb missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "✗") {
		t.Errorf("/plugin doctor mcp-cve-kb has failures:\n%s", out)
	}

	// /plugin inspect: concise summary with tools + task auth.
	out, _, _ = app.handleSlash("/plugin inspect mcp-cve-kb")
	for _, want := range []string{"tools:", "lookup-cve readOnly=true", "task auth: AUTHORIZED", "permissions: spawn=true", "signature: verified"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin inspect mcp-cve-kb missing %q:\n%s", want, out)
		}
	}

	// Unknown id via /plugin use points at the demo catalog.
	out, _, _ = app.handleSlash("/plugin use no-such-plugin")
	if !strings.Contains(out, "not installed") || !strings.Contains(out, "/plugin examples") || !strings.Contains(out, "/plugin demo") {
		t.Fatalf("/plugin use unknown id = %q", out)
	}

	// ---- playbook + report demos ----
	out, _, _ = app.handleSlash("/plugin demo playbook-authz-review")
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, "plugin:playbook-authz-review") {
		t.Fatalf("/plugin demo playbook = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor playbook-authz-review")
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "playbook content pack") {
		t.Fatalf("/plugin doctor playbook = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin inspect playbook-authz-review")
	if !strings.Contains(out, "playbook: skill=SKILL.md") || !strings.Contains(out, "task auth: AUTHORIZED") {
		t.Fatalf("/plugin inspect playbook = %q", out)
	}

	out, _, _ = app.handleSlash("/plugin demo report-executive-brief")
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, "pwnterm plugin render report-executive-brief --task") {
		t.Fatalf("/plugin demo report = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor report-executive-brief")
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "Next: pwnterm plugin render report-executive-brief --task") {
		t.Fatalf("/plugin doctor report = %q", out)
	}

	// ---- c2-mock demo: authorized, next prompt names c2_list_sessions ----
	out, _, _ = app.handleSlash("/plugin demo c2-mock")
	for _, want := range []string{"AUTHORIZED", "c2_list_sessions", "live interactive operator approval", "Next: ask the agent to run `c2_list_sessions`"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin demo c2-mock missing %q:\n%s", want, out)
		}
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "c2-config") {
		t.Fatalf("/plugin doctor c2-mock = %q", out)
	}

	// Plugin-side restriction blocks the active task → doctor shows the exact
	// restrict --clear command; after clearing, usable again.
	if out, _, _ = app.handleSlash("/plugin task restrict c2-mock PWN-999999"); !strings.Contains(out, "taskRestricted=true") || !strings.Contains(out, "PWN-999999") {
		t.Fatalf("/plugin task restrict = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: NOT USABLE") || !strings.Contains(out, "task restrict c2-mock --clear") {
		t.Fatalf("/plugin doctor restricted c2-mock = %q", out)
	}
	if out, _, _ = app.handleSlash("/plugin task restrict c2-mock --clear"); !strings.Contains(out, "restriction cleared") {
		t.Fatalf("/plugin task restrict --clear = %q", out)
	}

	// Disabled → doctor says so; /plugin use re-enables + keeps the task allow.
	if out, _, _ = app.handleSlash("/plugin disable c2-mock"); !strings.Contains(out, "disabled") {
		t.Fatalf("/plugin disable c2-mock = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: NOT USABLE") || !strings.Contains(out, "✗ enabled:") {
		t.Fatalf("/plugin doctor disabled c2-mock = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin use c2-mock")
	if !strings.Contains(out, "enabled now") || !strings.Contains(out, "AUTHORIZED (already allowed") {
		t.Fatalf("/plugin use c2-mock after disable = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: USABLE") {
		t.Fatalf("/plugin doctor after /plugin use = %q", out)
	}
}

// TestSlashPluginArgParsingDryRunAndExplicitTask is the review-fix regression
// suite for slash argument handling:
//   - `/plugin demo c2-mock --dry-run` must NOT install anything;
//   - `/plugin demo c2-mock --task PWN-2` grants PWN-2, not the active task;
//   - unknown flags / extra args / missing values are rejected with usage,
//     never silently ignored;
//   - inspect/doctor/use accept `--task <ref>` and reject bad args.
func TestSlashPluginArgParsingDryRunAndExplicitTask(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	active := bindProxyTestTask(t, app, "", nil) // PWN-1, bound
	other, err := app.platform.Store().CreateTask(app.ctx, platform.CreateTaskInput{Goal: "second plugin UX task", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask other: %v", err)
	}
	refB := other.IssueKey
	if refB == "" {
		refB = other.ID
	}
	home := os.Getenv("PWNTERM_HOME")
	lockPath := filepath.Join(home, "plugin-lock.json")

	// 1) --dry-run: plan only; nothing installed, no lockfile, task not granted.
	out, _, _ := app.handleSlash("/plugin demo c2-mock --dry-run")
	for _, want := range []string{"Dry run — no changes made.", "would install demo c2-mock", "would allow plugin c2-mock for task " + active.IssueKey, "What would be available", "c2_list_sessions"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin demo --dry-run missing %q:\n%s", want, out)
		}
	}
	if _, gerr := app.PluginStore().Get("c2-mock"); gerr == nil {
		t.Fatal("/plugin demo c2-mock --dry-run installed the plugin")
	}
	if _, serr := os.Stat(lockPath); !os.IsNotExist(serr) {
		t.Fatalf("/plugin demo --dry-run wrote plugin-lock.json: %v", serr)
	}
	freshActive, _ := app.platform.Store().GetTask(app.ctx, active.ID)
	if len(freshActive.AllowedPlugins) != 0 {
		t.Fatalf("/plugin demo --dry-run granted the active task: %v", freshActive.AllowedPlugins)
	}

	// 2) Explicit --task grants that task, not the active task.
	out, _, _ = app.handleSlash("/plugin demo c2-mock --task " + refB)
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, refB) {
		t.Fatalf("/plugin demo --task %s = %q", refB, out)
	}
	if strings.Contains(out, "AUTHORIZED for "+active.IssueKey) {
		t.Fatalf("/plugin demo --task granted the active task too:\n%s", out)
	}
	entry, gerr := app.PluginStore().Get("c2-mock")
	if gerr != nil || !entry.Enabled {
		t.Fatalf("c2-mock after /plugin demo --task: entry=%+v err=%v", entry, gerr)
	}
	freshActive, _ = app.platform.Store().GetTask(app.ctx, active.ID)
	freshOther, _ := app.platform.Store().GetTask(app.ctx, other.ID)
	if len(freshActive.AllowedPlugins) != 0 {
		t.Fatalf("explicit --task still granted the active task: %v", freshActive.AllowedPlugins)
	}
	if len(freshOther.AllowedPlugins) != 1 || freshOther.AllowedPlugins[0] != "c2-mock" {
		t.Fatalf("explicit --task did not grant %s: %v", refB, freshOther.AllowedPlugins)
	}
	if err := app.PluginStore().PluginAuthorizedForTask("c2-mock", freshOther); err != nil {
		t.Fatalf("c2-mock not authorized for explicit task: %v", err)
	}

	// 3) Dry-run on the already-installed plugin: plan only, no mutation.
	before, _ := app.PluginStore().Get("c2-mock")
	out, _, _ = app.handleSlash("/plugin demo c2-mock --dry-run")
	if !strings.Contains(out, "Dry run") || !strings.Contains(out, "already installed") || !strings.Contains(out, "would allow plugin c2-mock for task "+active.IssueKey) {
		t.Fatalf("/plugin demo --dry-run (installed) = %q", out)
	}
	after, _ := app.PluginStore().Get("c2-mock")
	if !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("/plugin demo --dry-run mutated the lockfile: %v -> %v", before.UpdatedAt, after.UpdatedAt)
	}
	freshActive, _ = app.platform.Store().GetTask(app.ctx, active.ID)
	if len(freshActive.AllowedPlugins) != 0 {
		t.Fatalf("/plugin demo --dry-run (installed) granted the active task: %v", freshActive.AllowedPlugins)
	}

	// 4) Slash argument errors: unknown flags, extra args, missing values are
	// rejected with usage and change nothing.
	before, _ = app.PluginStore().Get("c2-mock")
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"/plugin demo c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin demo <id> [--task <task-ref>] [--dry-run]"}},
		{"/plugin demo c2-mock extra", []string{"unexpected argument", "usage: /plugin demo"}},
		{"/plugin demo --dry-run", []string{"missing demo id", "usage: /plugin demo"}},
		{"/plugin demo c2-mock --task", []string{"flag --task requires a value", "usage: /plugin demo"}},
		{"/plugin demo c2-mock --dry-run=maybe", []string{"boolean flag", "usage: /plugin demo"}},
		{"/plugin use c2-mock extra", []string{"unexpected argument", "usage: /plugin use"}},
		{"/plugin use c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin use"}},
		{"/plugin use c2-mock --sha256 " + strings.Repeat("a", 64), []string{"--pubkey/--sha256 only apply to a .pwnterm-plugin bundle"}},
		{"/plugin inspect c2-mock extra", []string{"unexpected argument", "usage: /plugin inspect"}},
		{"/plugin inspect c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin inspect"}},
		{"/plugin doctor c2-mock extra", []string{"unexpected argument", "usage: /plugin doctor"}},
		{"/plugin doctor c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin doctor"}},
		{"/plugin examples extra", []string{"usage: /plugin examples"}},
	} {
		out, _, _ = app.handleSlash(tc.line)
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%q missing %q:\n%s", tc.line, want, out)
			}
		}
		if strings.Contains(out, "AUTHORIZED (allowedPlugins granted now") || strings.Contains(out, "installed from the embedded catalog") {
			t.Errorf("%q unexpectedly performed a mutation:\n%s", tc.line, out)
		}
	}
	after, _ = app.PluginStore().Get("c2-mock")
	if !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("rejected slash args mutated the plugin: %v -> %v", before.UpdatedAt, after.UpdatedAt)
	}
	freshActive, _ = app.platform.Store().GetTask(app.ctx, active.ID)
	if len(freshActive.AllowedPlugins) != 0 {
		t.Fatalf("rejected slash args granted the active task: %v", freshActive.AllowedPlugins)
	}

	// 5) inspect/doctor/use honor explicit --task.
	out, _, _ = app.handleSlash("/plugin inspect c2-mock --task " + refB)
	if !strings.Contains(out, "task auth: AUTHORIZED for "+refB) {
		t.Fatalf("/plugin inspect --task %s = %q", refB, out)
	}
	out, _, _ = app.handleSlash("/plugin inspect c2-mock")
	if !strings.Contains(out, "task auth: NOT AUTHORIZED for "+active.IssueKey) {
		t.Fatalf("/plugin inspect (active task, not granted) = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock --task " + refB)
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "task "+refB+" may use it") {
		t.Fatalf("/plugin doctor --task %s = %q", refB, out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: NOT USABLE") || !strings.Contains(out, "✗ task-authorization") {
		t.Fatalf("/plugin doctor (active task not granted) = %q", out)
	}
	// With an active task bound, `/plugin doctor <id>` checks THAT task; it must
	// not say USABLE even though another task authorizes the plugin.
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: NOT USABLE") || !strings.Contains(out, "task "+active.IssueKey+" is NOT authorized") {
		t.Fatalf("/plugin doctor (active task not authorized) = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock --task " + active.IssueKey)
	if strings.Contains(out, "Result: USABLE") {
		t.Fatalf("doctor says USABLE for a non-authorizing task:\n%s", out)
	}
	out, _, _ = app.handleSlash("/plugin use c2-mock --task " + refB + " --dry-run")
	if !strings.Contains(out, "Dry run — no changes made.") || !strings.Contains(out, "is already authorized") {
		t.Fatalf("/plugin use --task %s --dry-run = %q", refB, out)
	}
	out, _, _ = app.handleSlash("/plugin use c2-mock --task " + refB)
	if !strings.Contains(out, "AUTHORIZED (already allowed") {
		t.Fatalf("/plugin use --task %s = %q", refB, out)
	}

	// 6) TUI `/plugin use <.pwnterm-plugin>`: bundle verify + trust (local key),
	// install -> enable -> allow explicit task; idempotent on second use.
	mcpDir := filepath.Join(t.TempDir(), "mcp-cve-kb")
	if err := plugin.ExtractDemo("mcp-cve-kb", mcpDir); err != nil {
		t.Fatalf("ExtractDemo: %v", err)
	}
	if _, kerr := plugin.Keygen(home, "tuikey", false); kerr != nil {
		t.Fatalf("Keygen tuikey: %v", kerr)
	}
	packed, perr := plugin.PackBundle(plugin.PackOptions{Source: mcpDir, KeyRef: "tuikey", Home: home})
	if perr != nil {
		t.Fatalf("PackBundle: %v", perr)
	}
	bundle := packed.BundlePath

	out, _, _ = app.handleSlash("/plugin use " + bundle + " --task " + refB + " --dry-run")
	for _, want := range []string{"Dry run — no changes made.", "Bundle verified:", "would install the verified package", "would allow plugin mcp-cve-kb for task " + refB, "mcp__mcp-cve-kb__lookup-cve"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin use bundle --dry-run missing %q:\n%s", want, out)
		}
	}
	if _, gerr := app.PluginStore().Get("mcp-cve-kb"); gerr == nil {
		t.Fatal("/plugin use bundle --dry-run installed the bundle")
	}
	out, _, _ = app.handleSlash("/plugin use " + bundle + " --task " + refB)
	for _, want := range []string{"Installed plugin mcp-cve-kb", "from bundle", "signer trust:", "matches local operator key", "AUTHORIZED", "What's now available", "mcp__mcp-cve-kb__lookup-cve"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin use bundle missing %q:\n%s", want, out)
		}
	}
	bEntry, berr := app.PluginStore().Get("mcp-cve-kb")
	if berr != nil || !bEntry.Enabled || bEntry.SourceType != "bundle" || bEntry.SignatureStatus != plugin.SignatureVerified {
		t.Fatalf("mcp-cve-kb entry after TUI bundle use = %+v err=%v", bEntry, berr)
	}
	freshB, _ := app.platform.Store().GetTask(app.ctx, other.ID)
	if err := app.PluginStore().PluginAuthorizedForTask("mcp-cve-kb", freshB); err != nil {
		t.Fatalf("bundle plugin not authorized for explicit task: %v", err)
	}
	out, _, _ = app.handleSlash("/plugin use " + bundle + " --task " + refB)
	if !strings.Contains(out, "matches the installed package") || !strings.Contains(out, "no reinstall") {
		t.Fatalf("second /plugin use bundle = %q", out)
	}

	// Unknown external signer (key from another home) → executable bundle
	// rejected without --pubkey; --pubkey <file> pins it explicitly.
	otherHome := t.TempDir()
	otherKP, kerr := plugin.Keygen(otherHome, "external", false)
	if kerr != nil {
		t.Fatal(kerr)
	}
	extDir := filepath.Join(t.TempDir(), "c2-sliver")
	if err := plugin.ExtractDemo("c2-sliver", extDir); err != nil {
		t.Fatal(err)
	}
	extRes, perr := plugin.PackBundle(plugin.PackOptions{Source: extDir, KeyRef: otherKP.PrivateKeyPath, Home: otherHome})
	if perr != nil {
		t.Fatalf("PackBundle external key: %v", perr)
	}
	out, _, _ = app.handleSlash("/plugin use " + extRes.BundlePath + " --task " + refB)
	if !strings.Contains(out, "not a local operator key") || !strings.Contains(out, "--pubkey") || !strings.Contains(out, otherKP.KeyID) {
		t.Fatalf("unknown-signer TUI bundle use = %q", out)
	}
	if _, gerr := app.PluginStore().Get("c2-sliver"); gerr == nil {
		t.Fatal("unknown-signer executable bundle was installed without --pubkey")
	}
	out, _, _ = app.handleSlash("/plugin use " + extRes.BundlePath + " --task " + refB + " --pubkey " + otherKP.PublicKeyPath)
	if !strings.Contains(out, "Installed plugin c2-sliver") || !strings.Contains(out, "explicit --pubkey pin") || !strings.Contains(out, "AUTHORIZED") {
		t.Fatalf("pinned TUI bundle use = %q", out)
	}

	// Non-existent .pwnterm-plugin via /plugin install: must not complain about
	// a missing --sha256 (bundle path is recognised by suffix).
	out, _, _ = app.handleSlash("/plugin install /tmp/does-not-exist-ux.pwnterm-plugin")
	if !strings.Contains(out, "does-not-exist-ux.pwnterm-plugin") || strings.Contains(out, "SHA-256") {
		t.Fatalf("/plugin install missing bundle = %q", out)
	}
}

// TestSlashPluginDoctorNoActiveTaskReadiness covers `/plugin doctor <id>` when
// no task is bound: READY only because a workspace task authorizes the plugin
// (never an unconditional USABLE); `/plugin use` still requires --task.
func TestSlashPluginDoctorNoActiveTaskReadiness(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task, err := app.platform.Store().CreateTask(app.ctx, platform.CreateTaskInput{Goal: "unbound task for readiness", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	ref := task.IssueKey
	if ref == "" {
		ref = task.ID
	}
	// Explicit --task works even with no active task bound (and grants only it).
	demoOut, _, _ := app.handleSlash("/plugin demo c2-mock --task " + ref)
	if !strings.Contains(demoOut, "AUTHORIZED") || !strings.Contains(demoOut, ref) {
		t.Fatalf("/plugin demo --task with no active task = %q", demoOut)
	}
	fresh, _ := app.platform.Store().GetTask(app.ctx, task.ID)
	if len(fresh.AllowedPlugins) != 1 || fresh.AllowedPlugins[0] != "c2-mock" {
		t.Fatalf("explicit --task demo did not grant the task: %v", fresh.AllowedPlugins)
	}

	// No active task: doctor reports READY because the task authorizes it.
	out, _, _ := app.handleSlash("/plugin doctor c2-mock")
	for _, want := range []string{"Result: READY", "task " + ref + " authorizes it", "task-authorization"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor (no active task, READY) missing %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"Result: USABLE", "NOT READY"} {
		if strings.Contains(out, bad) {
			t.Errorf("/plugin doctor (no active task) contains %q:\n%s", bad, out)
		}
	}

	// No active task and no --task: /plugin use is a clear error (nothing changed).
	out, _, _ = app.handleSlash("/plugin use c2-mock")
	if !strings.Contains(out, "no active task") || !strings.Contains(out, "Nothing was changed") {
		t.Fatalf("/plugin use (no active task) = %q", out)
	}

	// Explicit --task works even with no active task bound.
	out, _, _ = app.handleSlash("/plugin use c2-mock --task " + ref)
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, "already enabled") {
		t.Fatalf("/plugin use --task with no active task = %q", out)
	}

	// After a disable, doctor on the unbound task goes back to NOT READY (not
	// USABLE) and says why.
	if _, err := app.PluginStore().SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: NOT READY") || !strings.Contains(out, "✗ enabled") {
		t.Fatalf("/plugin doctor (disabled, no active task) = %q", out)
	}
}
