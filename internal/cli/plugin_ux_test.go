package cli

import (
	"strings"
	"testing"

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

	// /plugin doctor without a task: usable, task auth explicitly not checked.
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	for _, want := range []string{"Result: USABLE", "○ task-authorization: not checked", "✓ c2-config:", "--task <task-ref>"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-mock (no task) missing %q:\n%s", want, out)
		}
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
	for _, want := range []string{"✗ c2-config", "CALDERA_API_KEY is not set", "export CALDERA_API_KEY", "Result: NOT USABLE"} {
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
	for _, want := range []string{"quickstart", "/plugin examples", "/plugin demo c2-mock", "ask the agent", "/plugin use <id>", "/plugin doctor <id>"} {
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
