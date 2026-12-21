package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

func uxSliverCfg() string {
	return `{"operator":"op","lhost":"127.0.0.1","lport":31337,"token":"cfg-token-secret","ca_certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
}

func uxNoDemo(t *testing.T, out string) {
	t.Helper()
	if strings.Contains(strings.ToLower(out), "demo") {
		t.Fatalf("output must not mention demo:\n%s", out)
	}
}

// TestSlashPluginCatalogAndAddWithoutTask covers the real (non-demo) UX with no
// active task: catalog, add (dry-run / real), C2 setup dry-run, list hints,
// doctor readiness, and the strict argument handling.
func TestSlashPluginCatalogAndAddWithoutTask(t *testing.T) {
	app := newSlashTestApp(t)
	for _, k := range []string{"CALDERA_API_KEY", "CALDERA_URL", "SLIVER_CONFIG", "SLIVER_BRIDGE_URL", "SLIVER_BRIDGE_TOKEN"} {
		t.Setenv(k, "")
	}
	home := os.Getenv("PWNTERM_HOME")
	lockPath := filepath.Join(home, "plugin-lock.json")

	// Empty list: core tools work without plugins; point at the real catalog.
	out, handled, exit := app.handleSlash("/plugin list")
	if !handled || exit {
		t.Fatalf("/plugin list handled=%v exit=%v", handled, exit)
	}
	for _, want := range []string{"No extra plugins installed", "Core PwnTerm tools work without plugins", "real C2 (c2-caldera/c2-sliver)", "read-only MCP (mcp-cve-kb)", "Run `/plugin catalog`"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin list (empty) missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)

	// Catalog: 5 real first-party plugins, commands, requirements, state; the
	// test-only c2-mock is hidden and there is no demo wording.
	out, _, _ = app.handleSlash("/plugin catalog")
	for _, want := range []string{
		"Bundled first-party plugins (5)", "c2-caldera", "c2-sliver", "mcp-cve-kb", "playbook-authz-review", "report-executive-brief",
		"requirements:", "state: not installed", "/plugin setup c2-caldera --url", "/plugin setup c2-sliver --config",
		"/plugin add mcp-cve-kb --task <task-ref>", "/plugin add playbook-authz-review", "/plugin add report-executive-brief",
		"Your own plugin:", "/plugin use <bundle.pwnterm-plugin|dir|zip>", "plugin keygen / sign / pack",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin catalog missing %q:\n%s", want, out)
		}
	}
	// Default catalog must not advertise test-only integration at all (no
	// c2-mock, no --include-test/--test-only hint).
	for _, leak := range []string{"c2-mock", "test-only", "include-test", "--test-only"} {
		if strings.Contains(out, leak) {
			t.Errorf("/plugin catalog leaks %q:\n%s", leak, out)
		}
	}
	uxNoDemo(t, out)
	// Hidden alias /plugin examples still works but carries no demo wording.
	out, _, _ = app.handleSlash("/plugin examples")
	if !strings.Contains(out, "Bundled first-party plugins (5)") {
		t.Fatalf("/plugin examples alias = %q", out)
	}
	uxNoDemo(t, out)
	// --include-test reveals c2-mock as test-only.
	out, _, _ = app.handleSlash("/plugin catalog --include-test")
	for _, want := range []string{"Bundled first-party plugins (6)", "c2-mock", "test-only internal adapter", "/plugin add --test-only c2-mock"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin catalog --include-test missing %q:\n%s", want, out)
		}
	}

	// Catalog argument errors.
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"/plugin catalog --bogus", []string{"unknown flag --bogus", "usage: /plugin catalog"}},
		{"/plugin catalog extra", []string{"unexpected argument", "usage: /plugin catalog"}},
		{"/plugin add", []string{"Bundled first-party plugins (5)"}},
		{"/plugin add mcp-cve-kb --bogus", []string{"unknown flag --bogus", "usage: /plugin add <bundled-id>"}},
		{"/plugin add mcp-cve-kb extra", []string{"unexpected argument", "usage: /plugin add <bundled-id>"}},
		{"/plugin add --dry-run", []string{"missing bundled plugin id", "usage: /plugin add <bundled-id>"}},
		{"/plugin add mcp-cve-kb --task", []string{"flag --task requires a value", "usage: /plugin add"}},
		{"/plugin add mcp-cve-kb --dry-run=maybe", []string{"boolean flag", "usage: /plugin add"}},
	} {
		out, _, _ = app.handleSlash(tc.line)
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%q missing %q:\n%s", tc.line, want, out)
			}
		}
		if strings.Contains(out, "AUTHORIZED (allowedPlugins granted now") || strings.Contains(out, "Added bundled plugin") {
			t.Errorf("%q unexpectedly performed a mutation:\n%s", tc.line, out)
		}
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("invalid/arg-only commands wrote plugin-lock.json: %v", err)
	}

	// /plugin setup dry-run (no key, no env file, no install, no key creation).
	out, _, _ = app.handleSlash("/plugin setup c2-caldera --url http://127.0.0.1:7777 --dry-run --no-store")
	for _, want := range []string{"Dry run — no changes made.", "would build bundled plugin c2-caldera", "permissions.network=[127.0.0.1:7777]", "would NOT store any secrets", "What would be available", "c2_list_sessions"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup dry-run missing %q:\n%s", want, out)
		}
	}
	if _, err := app.PluginStore().Get("c2-caldera"); err == nil {
		t.Fatal("setup dry-run installed c2-caldera")
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("setup dry-run wrote plugin-lock.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-keys", "default.key")); !os.IsNotExist(err) {
		t.Fatalf("setup dry-run generated the operator key: %v", err)
	}

	// /plugin add dry-run: plan only, no install, no key file.
	out, _, _ = app.handleSlash("/plugin add --test-only c2-mock --dry-run")
	for _, want := range []string{"Dry run — no changes made.", "would install bundled plugin c2-mock", "would generate the local operator signing key", "no --task: plugin would be enabled but NOT authorized for any task", "What would be available", "c2_list_sessions"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin add --dry-run missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)
	if _, err := app.PluginStore().Get("c2-mock"); err == nil {
		t.Fatal("/plugin add --test-only c2-mock --dry-run installed the plugin")
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Fatalf("/plugin add --dry-run wrote plugin-lock.json: %v", err)
	}

	// c2-mock without the hidden --test-only flag: indistinguishable from an
	// unknown bundled id (no c2-mock/--test-only hint is printed).
	out, _, _ = app.handleSlash("/plugin add c2-mock")
	if !strings.Contains(out, "unknown bundled plugin") {
		t.Fatalf("/plugin add c2-mock without --test-only = %q", out)
	}
	for _, leak := range []string{"--test-only", "test-only", "plugin add --test-only"} {
		if strings.Contains(out, leak) {
			t.Fatalf("/plugin add c2-mock without flag leaks %q: %q", leak, out)
		}
	}
	uxNoDemo(t, out)
	if _, err := app.PluginStore().Get("c2-mock"); err == nil {
		t.Fatal("c2-mock installed without --test-only")
	}

	// c2-caldera/sliver are refused by add with a setup hint.
	out, _, _ = app.handleSlash("/plugin add c2-caldera")
	if !strings.Contains(out, "needs real configuration") || !strings.Contains(out, "plugin setup c2-caldera --url") {
		t.Fatalf("/plugin add c2-caldera = %q", out)
	}
	if _, err := app.PluginStore().Get("c2-caldera"); err == nil {
		t.Fatal("plugin add installed c2-caldera without setup")
	}

	// Real add of the test-only adapter (no task): local operator key is
	// auto-created under ~/.pwnterm/plugin-keys/default.key and printed.
	out, _, _ = app.handleSlash("/plugin add --test-only c2-mock")
	for _, want := range []string{
		"Added bundled plugin c2-mock", "operator key:", "default.key", "official=false",
		"state: enabled now", "not authorized — no active task bound", "What's now available",
		"c2_list_sessions", "Next: bind a task with `/task use <task-ref>`", "/plugin use c2-mock",
		"test-only internal reference adapter",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin add c2-mock missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)
	entry, gerr := app.PluginStore().Get("c2-mock")
	if gerr != nil || !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified || entry.SignatureOfficial {
		t.Fatalf("c2-mock entry after add = %+v err=%v", entry, gerr)
	}
	if entry.SourceType != "bundled" || entry.Source != "bundled:c2-mock" {
		t.Fatalf("c2-mock source = %q / %q, want bundled", entry.Source, entry.SourceType)
	}
	if _, verr := app.PluginStore().Verify("c2-mock"); verr != nil {
		t.Fatalf("add-installed c2-mock does not verify: %v", verr)
	}
	keyPath := filepath.Join(home, "plugin-keys", "default.key")
	if info, serr := os.Stat(keyPath); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("default operator key %s: err=%v", keyPath, serr)
	}
	if pubRaw, rerr := os.ReadFile(filepath.Join(home, "plugin-keys", "default.pub")); rerr != nil || len(pubRaw) != 32 {
		t.Fatalf("default operator pubkey: %d bytes err=%v", len(pubRaw), rerr)
	}
	if tk, terr := plugin.LoadTrustedKeyFile(filepath.Join(home, "plugin-keys", "default.pub")); terr != nil || entry.SignerKeyID != tk.KeyID {
		t.Fatalf("lock signer %q != default key %q (err=%v)", entry.SignerKeyID, tk.KeyID, terr)
	}

	// Idempotent second add: no reinstall.
	out, _, _ = app.handleSlash("/plugin add --test-only c2-mock")
	if !strings.Contains(out, "already installed — no reinstall") {
		t.Fatalf("second /plugin add = %q", out)
	}

	// /plugin list: state + next-step hint.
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

	// /plugin doctor without a task and with zero tasks: NOT READY (never USABLE).
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	for _, want := range []string{"Result: NOT READY", "no task authorizes plugin c2-mock yet", "pwnterm task create", "--task <task-ref>", "✓ c2-config:"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-mock (no task) missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Result: USABLE") {
		t.Errorf("/plugin doctor c2-mock (no task, zero authorizing tasks) must not say USABLE:\n%s", out)
	}
	uxNoDemo(t, out)

	// /plugin inspect without a task: concise, bundled marker, no auth check.
	out, _, _ = app.handleSlash("/plugin inspect c2-mock")
	for _, want := range []string{"c2: provider=mock", "task auth: not checked", "signature: verified", "official=false", "(bundled first-party)"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin inspect c2-mock missing %q:\n%s", want, out)
		}
	}

	// /plugin setup c2-caldera without --url: usage (TUI has no step-by-step
	// prompt for URL; the CLI prompts in a terminal).
	out, _, _ = app.handleSlash("/plugin setup c2-caldera")
	if !strings.Contains(out, "requires --url") || !strings.Contains(out, "usage: /plugin setup c2-caldera") {
		t.Fatalf("/plugin setup c2-caldera without --url = %q", out)
	}
	// Non-loopback http is rejected before any mutation.
	out, _, _ = app.handleSlash("/plugin setup c2-caldera --url http://caldera.example.com:8443 --no-store")
	if !strings.Contains(out, "https is required for non-loopback") {
		t.Fatalf("/plugin setup non-loopback http = %q", out)
	}
	if _, err := app.PluginStore().Get("c2-caldera"); err == nil {
		t.Fatal("invalid setup URL installed c2-caldera")
	}

	// Real c2-caldera setup with --no-store (no key prompt in tests): installs
	// configured manifest, warns about missing API key, prints export hints.
	out, _, _ = app.handleSlash("/plugin setup c2-caldera --url http://127.0.0.1:8888 --no-store")
	for _, want := range []string{
		"Set up c2-caldera", "endpoint:     127.0.0.1:8888", "permissions.network=[127.0.0.1:8888]",
		"env store:    not written (--no-store)", "Warnings:", "CALDERA_API_KEY is not set",
		"export CALDERA_API_KEY=<your Caldera API key>", "export CALDERA_URL='http://127.0.0.1:8888'",
		"pwnterm plugin doctor c2-caldera", "c2_list_sessions", "Next: bind a task",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup c2-caldera --no-store missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)
	calEntry, cerr := app.PluginStore().Get("c2-caldera")
	if cerr != nil || !calEntry.Enabled || calEntry.SignatureStatus != plugin.SignatureVerified || calEntry.SourceType != "bundled" {
		t.Fatalf("c2-caldera entry after setup = %+v err=%v", calEntry, cerr)
	}
	calMan, merr := app.PluginStore().InstalledManifest("c2-caldera")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(calMan.Permissions.Network) != 1 || calMan.Permissions.Network[0] != "127.0.0.1:8888" {
		t.Fatalf("c2-caldera permissions.network = %v, want [127.0.0.1:8888]", calMan.Permissions.Network)
	}
	// Only manifest-declared env refs remain: CALDERA_API_KEY/CALDERA_URL.
	declared := strings.Join(calMan.SecretEnvNames(), ",")
	if declared != "CALDERA_API_KEY,CALDERA_URL" {
		t.Fatalf("c2-caldera declared env refs = %q", declared)
	}
	if _, serr := os.Stat(filepath.Join(home, "plugin-env", "c2-caldera.env")); !os.IsNotExist(serr) {
		t.Fatalf("--no-store wrote a plugin-env file: %v", serr)
	}
	// Doctor: CALDERA_API_KEY missing, CALDERA_URL from the stored/default path.
	out, _, _ = app.handleSlash("/plugin doctor c2-caldera")
	for _, want := range []string{"✗ c2-config", "CALDERA_API_KEY: not set", "export CALDERA_API_KEY", "Result: NOT READY"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-caldera missing %q:\n%s", want, out)
		}
	}

	// c2-sliver setup with a real config file + bridge URL, --no-store.
	cfgPath := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(cfgPath, []byte(uxSliverCfg()), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, _ = app.handleSlash("/plugin setup c2-sliver --config " + cfgPath + " --bridge-url http://127.0.0.1:8080 --no-store")
	for _, want := range []string{
		"Set up c2-sliver", "endpoint:     127.0.0.1:8080", "permissions.network=[127.0.0.1:8080]",
		"sliver config:", "SLIVER_CONFIG", "export SLIVER_CONFIG='" + cfgPath + "'",
		"export SLIVER_BRIDGE_URL='http://127.0.0.1:8080'", "SLIVER_BRIDGE_TOKEN", "pwnterm plugin doctor c2-sliver", "c2_list_sessions",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup c2-sliver missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "cfg-token-secret") {
		t.Fatalf("setup output leaked the Sliver .cfg token:\n%s", out)
	}
	uxNoDemo(t, out)
	slMan, serr := app.PluginStore().InstalledManifest("c2-sliver")
	if serr != nil {
		t.Fatal(serr)
	}
	if len(slMan.Permissions.Network) != 1 || slMan.Permissions.Network[0] != "127.0.0.1:8080" {
		t.Fatalf("c2-sliver permissions.network = %v", slMan.Permissions.Network)
	}
	// Corrupt config fails validation without echoing content.
	badCfg := filepath.Join(t.TempDir(), "bad.cfg")
	if err := os.WriteFile(badCfg, []byte(`{"secret":"corrupt-secret-value"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _, _ = app.handleSlash("/plugin setup c2-sliver --config " + badCfg + " --bridge-url http://127.0.0.1:8080 --no-store")
	if !strings.Contains(out, "not a valid Sliver operator config") || strings.Contains(out, "corrupt-secret-value") {
		t.Fatalf("/plugin setup corrupt sliver config = %q", out)
	}

	// Unknown add ids / unknown setup targets / unknown secret subcommand.
	out, _, _ = app.handleSlash("/plugin add no-such-plugin")
	if !strings.Contains(out, "unknown bundled plugin") || !strings.Contains(out, "plugin catalog") {
		t.Fatalf("/plugin add unknown = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin setup no-such")
	if !strings.Contains(out, "unknown setup target") || !strings.Contains(out, "c2-caldera, c2-sliver") {
		t.Fatalf("/plugin setup unknown = %q", out)
	}

	// /plugin help: real 3-step quickstart, no demo, no examples entry.
	out, _, _ = app.handleSlash("/plugin help")
	for _, want := range []string{"quickstart", "/plugin catalog", "/plugin add mcp-cve-kb", "/plugin setup c2-caldera --url", "ask the agent", "/plugin use <id|.pwnterm-plugin>", "/plugin doctor <id>", "/plugin secret", "--dry-run", "--task <ref>"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin help missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)
	if strings.Contains(out, "/plugin examples") || strings.Contains(out, "/plugin demo") {
		t.Errorf("/plugin help still advertises examples/demo:\n%s", out)
	}
	for _, leak := range []string{"c2-mock", "test-only", "include-test", "--test-only"} {
		if strings.Contains(out, leak) {
			t.Errorf("/plugin help leaks hidden test-only integration %q:\n%s", leak, out)
		}
	}
}

// TestSlashPluginAddUseDoctorWithActiveTask covers the active-task UX:
// /plugin catalog, /plugin add (install+enable+allow), use, doctor, inspect and
// the list hints, plus the real builtin MCP adapter call.
func TestSlashPluginAddUseDoctorWithActiveTask(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	task := bindProxyTestTask(t, app, "", nil)
	ctx := app.ctx

	// /plugin catalog for the active task lists the real commands.
	out, _, _ := app.handleSlash("/plugin catalog")
	if !strings.Contains(out, "/plugin add mcp-cve-kb --task <task-ref>") || !strings.Contains(out, "/plugin setup c2-caldera --url") || strings.Contains(out, "c2-mock") {
		t.Fatalf("/plugin catalog with active task = %q", out)
	}

	// ---- mcp-cve-kb: add → authorized → visible tools → callable ----
	out, _, _ = app.handleSlash("/plugin add mcp-cve-kb")
	for _, want := range []string{
		"Added bundled plugin mcp-cve-kb", "local operator key", "official=false", "AUTHORIZED", "What's now available",
		"mcp__mcp-cve-kb__lookup-cve", "mcp__mcp-cve-kb__search-cves", "Next: ask the agent",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin add mcp-cve-kb missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)
	entry, err := app.PluginStore().Get("mcp-cve-kb")
	if err != nil || !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified || entry.SourceType != "bundled" {
		t.Fatalf("mcp-cve-kb entry = %+v err=%v", entry, err)
	}
	fresh, err := app.platform.Store().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := app.PluginStore().PluginAuthorizedForTask("mcp-cve-kb", fresh); err != nil {
		t.Fatalf("mcp-cve-kb not authorized after /plugin add: %v", err)
	}
	if len(fresh.AllowedPlugins) != 1 || fresh.AllowedPlugins[0] != "mcp-cve-kb" {
		t.Fatalf("task allowedPlugins = %v", fresh.AllowedPlugins)
	}
	active := app.activeSessionTools()
	if !hasToolName(active, "mcp__mcp-cve-kb__lookup-cve") || !hasToolName(active, "mcp__mcp-cve-kb__search-cves") {
		t.Fatalf("plugin MCP tools not visible after /plugin add: %v", pluginMCPNames(active))
	}
	mustAllow(t, app, "mcp__mcp-cve-kb__lookup-cve", map[string]any{"cve": "CVE-2021-44228"})
	lookupOut, _, callErr := app.CallPluginMCPTool(ctx, "mcp__mcp-cve-kb__lookup-cve", []byte(`{"cve":"CVE-2021-44228"}`))
	if callErr != nil {
		t.Fatalf("CallPluginMCPTool after /plugin add: %v", callErr)
	}
	if !strings.Contains(lookupOut, "CVE-2021-44228") || !strings.Contains(strings.ToLower(lookupOut), "log4j") {
		t.Fatalf("unexpected lookup output: %q", lookupOut)
	}

	// /plugin list: AUTHORIZED + next hint naming the tool.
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
	// second add also skips reinstall.
	out, _, _ = app.handleSlash("/plugin add mcp-cve-kb")
	if !strings.Contains(out, "already installed — no reinstall") {
		t.Fatalf("second add = %q", out)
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
	for _, want := range []string{"tools:", "lookup-cve readOnly=true", "task auth: AUTHORIZED", "permissions: spawn=true", "signature: verified", "(bundled first-party)"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin inspect mcp-cve-kb missing %q:\n%s", want, out)
		}
	}

	// Unknown id via /plugin use points at the catalog/add/setup commands.
	out, _, _ = app.handleSlash("/plugin use no-such-plugin")
	if !strings.Contains(out, "not installed") || !strings.Contains(out, "/plugin catalog") {
		t.Fatalf("/plugin use unknown id = %q", out)
	}

	// ---- playbook + report adds ----
	out, _, _ = app.handleSlash("/plugin add playbook-authz-review")
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, "plugin:playbook-authz-review") {
		t.Fatalf("/plugin add playbook = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor playbook-authz-review")
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "playbook content pack") {
		t.Fatalf("/plugin doctor playbook = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin inspect playbook-authz-review")
	if !strings.Contains(out, "playbook: skill=SKILL.md") || !strings.Contains(out, "task auth: AUTHORIZED") {
		t.Fatalf("/plugin inspect playbook = %q", out)
	}

	out, _, _ = app.handleSlash("/plugin add report-executive-brief")
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, "pwnterm plugin render report-executive-brief --task") {
		t.Fatalf("/plugin add report = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor report-executive-brief")
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "Next: pwnterm plugin render report-executive-brief --task") {
		t.Fatalf("/plugin doctor report = %q", out)
	}

	// ---- c2-mock via add --test-only ----
	out, _, _ = app.handleSlash("/plugin add --test-only c2-mock")
	for _, want := range []string{"AUTHORIZED", "c2_list_sessions", "live interactive operator approval", "Next: ask the agent to run `c2_list_sessions`"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin add --test-only c2-mock missing %q:\n%s", want, out)
		}
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-mock")
	if !strings.Contains(out, "Result: USABLE") || !strings.Contains(out, "c2-config") {
		t.Fatalf("/plugin doctor c2-mock = %q", out)
	}

	// Plugin-side restriction blocks the active task → doctor shows exact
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

// TestSlashPluginArgParsingDryRunAndExplicitTask is the strict-argument and
// explicit-task regression suite, adapted to `plugin add` / catalog:
//   - `--dry-run` must NOT install anything;
//   - `--task PWN-2` grants PWN-2, not the active task;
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
	out, _, _ := app.handleSlash("/plugin add --test-only c2-mock --dry-run")
	for _, want := range []string{"Dry run — no changes made.", "would install bundled plugin c2-mock", "would allow plugin c2-mock for task " + active.IssueKey, "What would be available", "c2_list_sessions"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin add --dry-run missing %q:\n%s", want, out)
		}
	}
	uxNoDemo(t, out)
	if _, gerr := app.PluginStore().Get("c2-mock"); gerr == nil {
		t.Fatal("/plugin add --dry-run installed the plugin")
	}
	if _, serr := os.Stat(lockPath); !os.IsNotExist(serr) {
		t.Fatalf("/plugin add --dry-run wrote plugin-lock.json: %v", serr)
	}
	freshActive, _ := app.platform.Store().GetTask(app.ctx, active.ID)
	if len(freshActive.AllowedPlugins) != 0 {
		t.Fatalf("/plugin add --dry-run granted the active task: %v", freshActive.AllowedPlugins)
	}

	// 2) Explicit --task grants that task, not the active task.
	out, _, _ = app.handleSlash("/plugin add --test-only c2-mock --task " + refB)
	if !strings.Contains(out, "AUTHORIZED") || !strings.Contains(out, refB) {
		t.Fatalf("/plugin add --task %s = %q", refB, out)
	}
	if strings.Contains(out, "AUTHORIZED for "+active.IssueKey) {
		t.Fatalf("/plugin add --task granted the active task too:\n%s", out)
	}
	entry, gerr := app.PluginStore().Get("c2-mock")
	if gerr != nil || !entry.Enabled {
		t.Fatalf("c2-mock after /plugin add --task: entry=%+v err=%v", entry, gerr)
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
	out, _, _ = app.handleSlash("/plugin add --test-only c2-mock --dry-run")
	if !strings.Contains(out, "Dry run") || !strings.Contains(out, "already installed") || !strings.Contains(out, "would allow plugin c2-mock for task "+active.IssueKey) {
		t.Fatalf("/plugin add --dry-run (installed) = %q", out)
	}
	after, _ := app.PluginStore().Get("c2-mock")
	if !after.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("/plugin add --dry-run mutated the lockfile: %v -> %v", before.UpdatedAt, after.UpdatedAt)
	}
	freshActive, _ = app.platform.Store().GetTask(app.ctx, active.ID)
	if len(freshActive.AllowedPlugins) != 0 {
		t.Fatalf("/plugin add --dry-run (installed) granted the active task: %v", freshActive.AllowedPlugins)
	}

	// 4) Slash argument errors: unknown flags, extra args, missing values are
	// rejected with usage and change nothing.
	before, _ = app.PluginStore().Get("c2-mock")
	for _, tc := range []struct {
		line string
		want []string
	}{
		{"/plugin add c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin add <bundled-id>"}},
		{"/plugin add c2-mock extra", []string{"unexpected argument", "usage: /plugin add <bundled-id>"}},
		{"/plugin add --dry-run", []string{"missing bundled plugin id", "usage: /plugin add <bundled-id>"}},
		{"/plugin add c2-mock --task", []string{"flag --task requires a value", "usage: /plugin add <bundled-id>"}},
		{"/plugin add c2-mock --dry-run=maybe", []string{"boolean flag", "usage: /plugin add <bundled-id>"}},
		{"/plugin use c2-mock extra", []string{"unexpected argument", "usage: /plugin use"}},
		{"/plugin use c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin use"}},
		{"/plugin use c2-mock --sha256 " + strings.Repeat("a", 64), []string{"--pubkey/--sha256 only apply to a .pwnterm-plugin bundle"}},
		{"/plugin inspect c2-mock extra", []string{"unexpected argument", "usage: /plugin inspect"}},
		{"/plugin inspect c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin inspect"}},
		{"/plugin doctor c2-mock extra", []string{"unexpected argument", "usage: /plugin doctor"}},
		{"/plugin doctor c2-mock --bogus", []string{"unknown flag --bogus", "usage: /plugin doctor"}},
		{"/plugin setup c2-caldera --bogus", []string{"unknown flag --bogus", "usage: /plugin setup"}},
		{"/plugin setup c2-caldera --url", []string{"flag --url requires a value", "usage: /plugin setup"}},
		{"/plugin setup c2-caldera extra --url http://127.0.0.1:8888", []string{"unexpected argument", "usage: /plugin setup"}},
		{"/plugin secret bogus c2-mock", []string{"usage: /plugin secret"}},
		{"/plugin secret set c2-mock", []string{"usage: /plugin secret"}},
	} {
		out, _, _ = app.handleSlash(tc.line)
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%q missing %q:\n%s", tc.line, want, out)
			}
		}
		if strings.Contains(out, "AUTHORIZED (allowedPlugins granted now") || strings.Contains(out, "Added bundled plugin") {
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
	if err := plugin.ExtractBundledPlugin("mcp-cve-kb", mcpDir); err != nil {
		t.Fatalf("ExtractBundledPlugin: %v", err)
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
	if err := plugin.ExtractBundledPlugin("c2-sliver", extDir); err != nil {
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
	demoOut, _, _ := app.handleSlash("/plugin add --test-only c2-mock --task " + ref)
	if !strings.Contains(demoOut, "AUTHORIZED") || !strings.Contains(demoOut, ref) {
		t.Fatalf("/plugin add --task with no active task = %q", demoOut)
	}
	uxNoDemo(t, demoOut)
	fresh, _ := app.platform.Store().GetTask(app.ctx, task.ID)
	if len(fresh.AllowedPlugins) != 1 || fresh.AllowedPlugins[0] != "c2-mock" {
		t.Fatalf("explicit --task add did not grant the task: %v", fresh.AllowedPlugins)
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

// TestSlashPluginSetupAndSecretStore covers the real C2 setup + operator
// secret store through the TUI: hidden prompts (promptHook), env-file 0600,
// doctor secret states, no secret echo, removal cleanup and config-change
// refusal.
func TestSlashPluginSetupAndSecretStore(t *testing.T) {
	app := newProxyCLIApp(t, nil)
	home := os.Getenv("PWNTERM_HOME")
	// Bind a fresh task for setup --task.
	task, err := app.platform.Store().CreateTask(app.ctx, platform.CreateTaskInput{Goal: "plugin setup secret UX", Scope: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	ref := task.IssueKey
	if ref == "" {
		ref = task.ID
	}
	for _, k := range []string{"CALDERA_API_KEY", "CALDERA_URL", "SLIVER_CONFIG", "SLIVER_BRIDGE_URL", "SLIVER_BRIDGE_TOKEN"} {
		t.Setenv(k, "")
	}
	const calderaSecret = "super-secret-caldera-api-key-XYZ"
	var prompts []string
	app.promptHook = func(label string, secret bool) (string, error) {
		prompts = append(prompts, label)
		if strings.Contains(label, "Caldera API key") {
			return calderaSecret, nil
		}
		return "", nil
	}
	t.Cleanup(func() { app.promptHook = nil })

	// c2-caldera setup with hidden API-key prompt, task allow, stored env file.
	out, _, _ := app.handleSlash("/plugin setup c2-caldera --url http://127.0.0.1:8888 --task " + ref)
	for _, want := range []string{
		"Set up c2-caldera", "permissions.network=[127.0.0.1:8888]", "operator key:", "AUTHORIZED",
		"env store:", "plugin-env/c2-caldera.env", "stored vars:", "CALDERA_API_KEY", "CALDERA_URL",
		"pwnterm plugin doctor c2-caldera --task " + ref, "c2_list_sessions",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup c2-caldera --task missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, calderaSecret) {
		t.Fatalf("setup output leaked the API key:\n%s", out)
	}
	uxNoDemo(t, out)
	foundPrompt := false
	for _, p := range prompts {
		if strings.Contains(p, "Caldera API key") {
			foundPrompt = true
		}
	}
	if !foundPrompt {
		t.Fatalf("hidden Caldera API key prompt was not shown; prompts=%v", prompts)
	}
	// Stored env file: 0600 in a 0700 dir, contains the secret ONLY in that file.
	envFile, ferr := plugin.PluginEnvFile(home, "c2-caldera")
	if ferr != nil {
		t.Fatal(ferr)
	}
	st, serr := os.Stat(envFile)
	if serr != nil {
		t.Fatalf("env file missing: %v", serr)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("env file mode = %o, want 600", st.Mode().Perm())
	}
	if dinfo, derr := os.Stat(filepath.Dir(envFile)); derr != nil || dinfo.Mode().Perm() != 0o700 {
		t.Errorf("env dir mode = %v err=%v, want 700", dinfo.Mode().Perm(), derr)
	}
	if envData, rerr := os.ReadFile(envFile); rerr != nil || !strings.Contains(string(envData), calderaSecret) {
		t.Fatalf("stored env file does not contain the secret: err=%v", rerr)
	}
	// No secret in manifest, lockfile, audit log or doctor output/JSON.
	pkgDir, _ := app.PluginStore().PackageDir("c2-caldera", "1.0.0")
	for _, p := range []string{
		filepath.Join(pkgDir, plugin.ManifestFileName),
		filepath.Join(home, "plugin-lock.json"),
	} {
		if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), calderaSecret) {
			t.Fatalf("%s contains the API key secret", p)
		}
	}
	if audit, rerr := os.ReadFile(filepath.Join(home, "audit.log")); rerr == nil && strings.Contains(string(audit), calderaSecret) {
		t.Fatalf("audit.log contains the API key secret")
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-caldera --task " + ref)
	for _, want := range []string{"Result: USABLE", "CALDERA_API_KEY: set (stored, hidden)", "CALDERA_URL: set (stored, hidden)", "✓ task-authorization"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-caldera missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, calderaSecret) {
		t.Fatalf("doctor output leaked the API key:\n%s", out)
	}
	jsonRep, jerr := plugin.Doctor(app.ctx, plugin.DoctorOptions{Store: app.PluginStore(), Platform: app.platform.Store(), ID: "c2-caldera", TaskRef: ref, Home: home})
	if jerr != nil {
		t.Fatal(jerr)
	}
	raw, _ := json.Marshal(jsonRep)
	if strings.Contains(string(raw), calderaSecret) {
		t.Fatalf("doctor JSON leaked the API key: %s", raw)
	}

	// /plugin secret list: names + states only.
	out, _, _ = app.handleSlash("/plugin secret list c2-caldera")
	for _, want := range []string{"CALDERA_API_KEY: set (stored, hidden)", "CALDERA_URL: set (stored, hidden)", "plugin-env/c2-caldera.env"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin secret list missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, calderaSecret) {
		t.Fatalf("/plugin secret list leaked the value:\n%s", out)
	}

	// /plugin secret set: hidden prompt overwrite; never echoes.
	const rotatedSecret = "rotated-caldera-key-ABC"
	app.promptHook = func(label string, secret bool) (string, error) {
		if strings.Contains(label, "CALDERA_API_KEY") {
			return rotatedSecret, nil
		}
		return "", nil
	}
	out, _, _ = app.handleSlash("/plugin secret set c2-caldera CALDERA_API_KEY")
	if !strings.Contains(out, "stored CALDERA_API_KEY for c2-caldera") || strings.Contains(out, rotatedSecret) {
		t.Fatalf("/plugin secret set = %q", out)
	}
	if envData, _ := os.ReadFile(envFile); !strings.Contains(string(envData), rotatedSecret) {
		t.Fatal("rotated secret was not written to the env file")
	}
	// Setting an undeclared var is rejected.
	out, _, _ = app.handleSlash("/plugin secret set c2-caldera NOT_DECLARED")
	if !strings.Contains(out, "not declared") {
		t.Fatalf("/plugin secret set undeclared = %q", out)
	}

	// /plugin secret clear one var; doctor shows not set + NOT USABLE.
	out, _, _ = app.handleSlash("/plugin secret clear c2-caldera CALDERA_API_KEY")
	if !strings.Contains(out, "cleared stored CALDERA_API_KEY") {
		t.Fatalf("/plugin secret clear one = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin doctor c2-caldera --task " + ref)
	if !strings.Contains(out, "Result: NOT USABLE") || !strings.Contains(out, "CALDERA_API_KEY: not set") {
		t.Fatalf("/plugin doctor after clear = %q", out)
	}
	out, _, _ = app.handleSlash("/plugin secret list c2-caldera")
	if !strings.Contains(out, "CALDERA_API_KEY: not set") || !strings.Contains(out, "CALDERA_URL: set (stored, hidden)") {
		t.Fatalf("/plugin secret list after clear = %q", out)
	}
	// /plugin secret clear all removes the env file.
	out, _, _ = app.handleSlash("/plugin secret clear c2-caldera")
	if !strings.Contains(out, "cleared stored secrets") {
		t.Fatalf("/plugin secret clear all = %q", out)
	}
	if _, serr := os.Stat(envFile); !os.IsNotExist(serr) {
		t.Fatalf("env file still exists after clear all: %v", serr)
	}

	// Re-run setup with an env-var key via --api-key-env: matching config is
	// reused (no reinstall), key from the env var is stored without echo.
	const envSecret = "from-env-var-key-123"
	t.Setenv("MY_CALDERA_KEY", envSecret)
	out, _, _ = app.handleSlash("/plugin setup c2-caldera --url http://127.0.0.1:8888 --task " + ref + " --api-key-env MY_CALDERA_KEY")
	for _, want := range []string{"already installed with this configuration", "re-verified and reused", "AUTHORIZED", "env store:"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup reuse missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, envSecret) {
		t.Fatalf("setup --api-key-env output leaked the key:\n%s", out)
	}
	if envData, _ := os.ReadFile(envFile); !strings.Contains(string(envData), envSecret) {
		t.Fatal("--api-key-env value was not stored")
	}

	// --no-store with an existing stored env file: warn that the old file
	// remains and keep it; do not claim nothing is stored.
	out, _, _ = app.handleSlash("/plugin setup c2-caldera --url http://127.0.0.1:8888 --task " + ref + " --no-store")
	for _, want := range []string{"existing stored env file", "remains untouched", "--no-store does not remove it", "plugin secret clear c2-caldera", "no new values were stored"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup --no-store with existing env missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "nothing was stored") {
		t.Fatalf("/plugin setup --no-store with existing env falsely claims nothing is stored:\n%s", out)
	}
	if _, serr := os.Stat(envFile); serr != nil {
		t.Fatalf("--no-store removed the existing env file: %v", serr)
	}
	if data, _ := os.ReadFile(envFile); !strings.Contains(string(data), envSecret) {
		t.Fatal("--no-store changed the existing stored env file")
	}

	// Different configuration while installed with another URL is refused.
	out, _, _ = app.handleSlash("/plugin setup c2-caldera --url http://127.0.0.1:9999 --task " + ref + " --no-store")
	if !strings.Contains(out, "different configuration") || !strings.Contains(out, "plugin remove c2-caldera") {
		t.Fatalf("/plugin setup different config = %q", out)
	}
	if man, _ := app.PluginStore().InstalledManifest("c2-caldera"); len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != "127.0.0.1:8888" {
		t.Fatalf("different-config setup changed the installed manifest: %v", man.Permissions.Network)
	}

	// ---- c2-sliver setup with a real cfg + token from the environment ----
	cfgPath := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(cfgPath, []byte(uxSliverCfg()), 0o600); err != nil {
		t.Fatal(err)
	}
	const bridgeToken = "bridge-bearer-token-456"
	t.Setenv("SLIVER_BRIDGE_TOKEN", bridgeToken)
	out, _, _ = app.handleSlash("/plugin setup c2-sliver --config " + cfgPath + " --bridge-url http://127.0.0.1:8080 --task " + ref)
	for _, want := range []string{"Set up c2-sliver", "permissions.network=[127.0.0.1:8080]", "AUTHORIZED", "SLIVER_CONFIG", "SLIVER_BRIDGE_URL", "SLIVER_BRIDGE_TOKEN", "pwnterm plugin doctor c2-sliver --task " + ref, "c2_list_sessions"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup c2-sliver missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, bridgeToken) || strings.Contains(out, "cfg-token-secret") {
		t.Fatalf("setup output leaked a Sliver secret:\n%s", out)
	}
	slEnvFile, _ := plugin.PluginEnvFile(home, "c2-sliver")
	if data, rerr := os.ReadFile(slEnvFile); rerr != nil || !strings.Contains(string(data), bridgeToken) {
		t.Fatalf("sliver env file missing token: err=%v", rerr)
	}
	// Process env takes precedence over the stored token.
	out, _, _ = app.handleSlash("/plugin doctor c2-sliver --task " + ref)
	for _, want := range []string{"Result: USABLE", "SLIVER_CONFIG: set (stored, hidden)", "SLIVER_BRIDGE_TOKEN: set (env)", "SLIVER_BRIDGE_URL: set (stored, hidden)"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-sliver (env token) missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, bridgeToken) || strings.Contains(out, "cfg-token-secret") {
		t.Fatalf("doctor output leaked a Sliver secret:\n%s", out)
	}
	// With the env var unset the stored token is used: "set (stored, hidden)".
	t.Setenv("SLIVER_BRIDGE_TOKEN", "")
	out, _, _ = app.handleSlash("/plugin doctor c2-sliver --task " + ref)
	for _, want := range []string{"Result: USABLE", "SLIVER_BRIDGE_TOKEN: set (stored, hidden)", "SLIVER_CONFIG: set (stored, hidden)"} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin doctor c2-sliver (stored token) missing %q:\n%s", want, out)
		}
	}
	slMan, _ := app.PluginStore().InstalledManifest("c2-sliver")
	if len(slMan.Permissions.Network) != 1 || slMan.Permissions.Network[0] != "127.0.0.1:8080" {
		t.Fatalf("c2-sliver permissions.network = %v", slMan.Permissions.Network)
	}

	// Removing the plugin removes its stored env file too.
	out, _, _ = app.handleSlash("/plugin remove c2-caldera")
	if !strings.Contains(out, "plugin c2-caldera v1.0.0 removed") || !strings.Contains(out, "plugin-env secrets") {
		t.Fatalf("/plugin remove c2-caldera = %q", out)
	}
	if _, serr := os.Stat(envFile); !os.IsNotExist(serr) {
		t.Fatalf("remove left the plugin-env file behind: %v", serr)
	}
}
