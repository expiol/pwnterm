package cli

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

// TestC2CalderaSetupStoresKeyAndListsViaRealAdapter is the v3.5.1 real-binary
// acceptance for `plugin setup c2-caldera`: the operator enters the API key via
// the hidden prompt (stored 0600 in plugin-env; process env empty), setup
// rewrites permissions.network to the real httptest host:port, and the real
// builtin c2-caldera adapter is launched by the C2 broker with the STORED key
// and endpoint, listing sessions from the fake Caldera server.
func TestC2CalderaSetupStoresKeyAndListsViaRealAdapter(t *testing.T) {
	fake := newC2FakeCaldera("setup-caldera-key")
	srv := httptest.NewServer(fake)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	// Force the store path: no process env key/URL for the adapter.
	t.Setenv("CALDERA_API_KEY", "")
	t.Setenv("CALDERA_URL", "")
	t.Setenv("SLIVER_CONFIG", "")
	t.Setenv("SLIVER_BRIDGE_URL", "")
	t.Setenv("SLIVER_BRIDGE_TOKEN", "")

	app, task, _ := newC2E2EApp(t)
	taskRef := task.IssueKey
	if taskRef == "" {
		taskRef = task.ID
	}
	const apiKey = "setup-caldera-key"
	prompts := &c2PromptRecorder{}
	app.asyncPromptHook = prompts.hook()
	app.promptHook = func(label string, secret bool) (string, error) {
		if strings.Contains(label, "Caldera API key") {
			if !secret {
				t.Errorf("Caldera API key prompt was not marked secret: %q", label)
			}
			return apiKey, nil
		}
		return "", nil
	}
	t.Cleanup(func() { app.promptHook = nil })

	out, _, _ := app.handleSlash("/plugin setup c2-caldera --url " + srv.URL + " --task " + taskRef)
	for _, want := range []string{
		"Set up c2-caldera", "permissions.network=[" + u.Host + "]", "AUTHORIZED",
		"env store:", "plugin-env/c2-caldera.env", "stored vars:", "CALDERA_API_KEY", "CALDERA_URL",
		"pwnterm plugin doctor c2-caldera --task " + taskRef, "c2_list_sessions",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup c2-caldera missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, apiKey) {
		t.Fatalf("setup output leaked the API key:\n%s", out)
	}
	app.promptHook = nil

	entry, err := app.PluginStore().Get("c2-caldera")
	if err != nil || !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified || entry.SourceType != "bundled" {
		t.Fatalf("c2-caldera entry after setup = %+v err=%v", entry, err)
	}
	man, merr := app.PluginStore().InstalledManifest("c2-caldera")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != u.Host {
		t.Fatalf("permissions.network = %v, want [%s]", man.Permissions.Network, u.Host)
	}
	home := app.PluginStore().Layout().Home
	envFile, _ := plugin.PluginEnvFile(home, "c2-caldera")
	if st, serr := os.Stat(envFile); serr != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("plugin-env file %s: err=%v", envFile, serr)
	}
	stored, rerr := plugin.ReadPluginEnv(home, "c2-caldera")
	if rerr != nil || stored["CALDERA_API_KEY"] != apiKey || stored["CALDERA_URL"] != srv.URL {
		t.Fatalf("stored env mismatch (err=%v)", rerr)
	}
	// No secret in lockfile/audit.
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), apiKey) {
			t.Fatalf("%s contains the API key", p)
		}
	}

	// Real adapter launch through the C2 broker: the stored key + endpoint are
	// injected by the launcher for the manifest-declared env refs only.
	c2Run(t, app, "c2_list_sessions", map[string]any{})
	out2 := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out2, "c2-caldera v1.0.0", "cal-paw-1", "caldera-host.test", "plugin:c2-caldera")
	sawAgents := false
	fake.mu.Lock()
	for _, req := range fake.requests {
		if req == "GET /api/v2/agents" {
			sawAgents = true
		}
	}
	fake.mu.Unlock()
	if !sawAgents {
		t.Fatal("stored-key adapter never reached the fake Caldera /api/v2/agents endpoint")
	}

	// Interactive approval invariant is unchanged by setup: execute is denied
	// in non-interactive mode (PrintMode + AutoApprove cannot approve it).
	app.config.PrintMode = true
	app.config.AutoApprove = true
	prompts.reset("y")
	denied := c2Denied(t, app, "c2_task_execute", map[string]any{
		"action_id": "setup-denied-1", "session_id": "cal-paw-1", "command_kind": "shell", "command": "id",
	})
	c2MustContain(t, denied, "live interactive operator approval", "non-interactive", "--yes")
	app.config.PrintMode = false
	app.config.AutoApprove = false

	// Doctor reports the stored states (no values) and stays usable.
	doc, _, _ := app.handleSlash("/plugin doctor c2-caldera --task " + taskRef)
	for _, want := range []string{"Result: USABLE", "CALDERA_API_KEY: set (stored, hidden)", "CALDERA_URL: set (stored, hidden)", "✓ task-authorization"} {
		if !strings.Contains(doc, want) {
			t.Errorf("/plugin doctor c2-caldera missing %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, apiKey) {
		t.Fatalf("doctor output leaked the API key:\n%s", doc)
	}
}

// TestC2SliverSetupStoresEnvAndListsViaRealAdapter is the c2-sliver counterpart:
// operator .cfg + bridge URL + hidden-prompt bridge token → stored 0600 in
// plugin-env (process env empty) → real builtin c2-sliver adapter launched with
// the stored values reaches the fake bridge and lists sessions/listeners.
func TestC2SliverSetupStoresEnvAndListsViaRealAdapter(t *testing.T) {
	const bridgeToken = "sliver-bridge-secret-token"
	bridge := &c2FakeSliverBridge{auth: "Bearer " + bridgeToken, operator: "pwnterm-operator"}
	srv := httptest.NewServer(bridge)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)

	t.Setenv("CALDERA_API_KEY", "")
	t.Setenv("CALDERA_URL", "")
	t.Setenv("SLIVER_CONFIG", "")
	t.Setenv("SLIVER_BRIDGE_URL", "")
	t.Setenv("SLIVER_BRIDGE_TOKEN", "")

	cfg := map[string]any{
		"operator": "pwnterm-operator", "lhost": "10.0.0.10", "lport": 31337, "token": "operator-token-do-not-leak",
		"ca_certificate": "-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----",
		"private_key":    "-----BEGIN EC PRIVATE KEY-----\nSLIVER-SECRET-KEY\n-----END EC PRIVATE KEY-----",
		"certificate":    "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----",
	}
	rawCfg, _ := json.Marshal(cfg)
	cfgPath := filepath.Join(t.TempDir(), "operator.cfg")
	if err := os.WriteFile(cfgPath, rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}

	app, task, _ := newC2E2EApp(t)
	taskRef := task.IssueKey
	if taskRef == "" {
		taskRef = task.ID
	}
	app.promptHook = func(label string, secret bool) (string, error) {
		if strings.Contains(label, "Sliver bridge bearer token") {
			return bridgeToken, nil
		}
		return "", nil
	}
	t.Cleanup(func() { app.promptHook = nil })

	out, _, _ := app.handleSlash("/plugin setup c2-sliver --config " + cfgPath + " --bridge-url " + srv.URL + " --task " + taskRef)
	for _, want := range []string{
		"Set up c2-sliver", "permissions.network=[" + u.Host + "]", "AUTHORIZED",
		"sliver config:", "env store:", "plugin-env/c2-sliver.env", "SLIVER_CONFIG", "SLIVER_BRIDGE_URL", "SLIVER_BRIDGE_TOKEN",
		"pwnterm plugin doctor c2-sliver --task " + taskRef, "c2_list_sessions",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("/plugin setup c2-sliver missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, bridgeToken) || strings.Contains(out, "operator-token-do-not-leak") {
		t.Fatalf("setup output leaked a Sliver secret:\n%s", out)
	}
	app.promptHook = nil

	man, merr := app.PluginStore().InstalledManifest("c2-sliver")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != u.Host {
		t.Fatalf("permissions.network = %v, want [%s]", man.Permissions.Network, u.Host)
	}
	home := app.PluginStore().Layout().Home
	stored, rerr := plugin.ReadPluginEnv(home, "c2-sliver")
	if rerr != nil || stored["SLIVER_BRIDGE_TOKEN"] != bridgeToken || stored["SLIVER_CONFIG"] != cfgPath || stored["SLIVER_BRIDGE_URL"] != srv.URL {
		t.Fatalf("stored sliver env mismatch (err=%v)", rerr)
	}
	for _, p := range []string{filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		data, _ := os.ReadFile(p)
		if strings.Contains(string(data), bridgeToken) || strings.Contains(string(data), "operator-token-do-not-leak") {
			t.Fatalf("%s contains a Sliver secret", p)
		}
	}

	// Real adapter launch: env is empty, values come from the stored env file.
	out2 := c2Run(t, app, "c2_list_sessions", map[string]any{})
	c2MustContain(t, out2, "c2-sliver v1.0.0", "slv-1", "sliver-host.test", "plugin:c2-sliver")
	out2 = c2Run(t, app, "c2_list_listeners", map[string]any{})
	c2MustContain(t, out2, "10.0.0.10:8888", "mtls")

	doc, _, _ := app.handleSlash("/plugin doctor c2-sliver --task " + taskRef)
	for _, want := range []string{"Result: USABLE", "SLIVER_CONFIG: set (stored, hidden)", "SLIVER_BRIDGE_URL: set (stored, hidden)", "SLIVER_BRIDGE_TOKEN: set (stored, hidden)"} {
		if !strings.Contains(doc, want) {
			t.Errorf("/plugin doctor c2-sliver missing %q:\n%s", want, doc)
		}
	}
	if strings.Contains(doc, bridgeToken) || strings.Contains(doc, "operator-token-do-not-leak") {
		t.Fatalf("doctor output leaked a Sliver secret:\n%s", doc)
	}
}

// TestC2SliverSetupRelativeAndTildeConfigPaths is the regression for the
// adapter-cwd ENOENT bug: `--config` given as a cwd-relative path or with a
// leading `~/` must be resolved to an absolute path at setup time, stored as
// SLIVER_CONFIG, and still launch the real builtin c2-sliver adapter after the
// operator changes cwd (adapters run in a private temp cwd/HOME).
func TestC2SliverSetupRelativeAndTildeConfigPaths(t *testing.T) {
	const bridgeToken = "sliver-path-token"
	t.Setenv("CALDERA_API_KEY", "")
	t.Setenv("CALDERA_URL", "")
	t.Setenv("SLIVER_CONFIG", "")
	t.Setenv("SLIVER_BRIDGE_URL", "")
	t.Setenv("SLIVER_BRIDGE_TOKEN", "")

	// ---- relative --config from the current working directory ----
	bridge1 := &c2FakeSliverBridge{auth: "Bearer " + bridgeToken, operator: "op"}
	srv1 := httptest.NewServer(bridge1)
	defer srv1.Close()
	u1, _ := url.Parse(srv1.URL)
	cfgDir := t.TempDir()
	relCfg := filepath.Join(cfgDir, "operator.cfg")
	if err := os.WriteFile(relCfg, []byte(uxSliverCfg()), 0o600); err != nil {
		t.Fatal(err)
	}
	app1, task1, _ := newC2E2EApp(t)
	ref1 := task1.IssueKey
	if ref1 == "" {
		ref1 = task1.ID
	}
	app1.promptHook = func(label string, secret bool) (string, error) {
		if strings.Contains(label, "Sliver bridge bearer token") {
			return bridgeToken, nil
		}
		return "", nil
	}
	t.Chdir(cfgDir)
	out, _, _ := app1.handleSlash("/plugin setup c2-sliver --config operator.cfg --bridge-url " + srv1.URL + " --task " + ref1)
	app1.promptHook = nil
	for _, want := range []string{"Set up c2-sliver", "sliver config: " + relCfg, "permissions.network=[" + u1.Host + "]", "AUTHORIZED"} {
		if !strings.Contains(out, want) {
			t.Errorf("relative --config setup missing %q:\n%s", want, out)
		}
	}
	home1 := app1.PluginStore().Layout().Home
	stored1, rerr := plugin.ReadPluginEnv(home1, "c2-sliver")
	if rerr != nil {
		t.Fatal(rerr)
	}
	if stored1["SLIVER_CONFIG"] != relCfg || !filepath.IsAbs(stored1["SLIVER_CONFIG"]) {
		t.Fatalf("stored SLIVER_CONFIG = %q, want absolute %q", stored1["SLIVER_CONFIG"], relCfg)
	}
	man1, merr := app1.PluginStore().InstalledManifest("c2-sliver")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(man1.Permissions.Network) != 1 || man1.Permissions.Network[0] != u1.Host {
		t.Fatalf("permissions.network = %v, want [%s]", man1.Permissions.Network, u1.Host)
	}
	// Change cwd AFTER setup: the adapter still launches (private cwd, absolute
	// stored SLIVER_CONFIG) and lists sessions from the fake bridge.
	t.Chdir(t.TempDir())
	listOut := c2Run(t, app1, "c2_list_sessions", map[string]any{})
	c2MustContain(t, listOut, "c2-sliver v1.0.0", "slv-1", "sliver-host.test", "plugin:c2-sliver")

	// ---- ~/ --config: expanded via the operator's OS home, not cwd ----
	opHome := t.TempDir()
	t.Setenv("HOME", opHome)
	tildeCfg := filepath.Join(opHome, "operator.cfg")
	if err := os.WriteFile(tildeCfg, []byte(uxSliverCfg()), 0o600); err != nil {
		t.Fatal(err)
	}
	bridge2 := &c2FakeSliverBridge{auth: "Bearer " + bridgeToken, operator: "op"}
	srv2 := httptest.NewServer(bridge2)
	defer srv2.Close()
	u2, _ := url.Parse(srv2.URL)
	app2, task2, _ := newC2E2EApp(t)
	ref2 := task2.IssueKey
	if ref2 == "" {
		ref2 = task2.ID
	}
	app2.promptHook = func(label string, secret bool) (string, error) {
		if strings.Contains(label, "Sliver bridge bearer token") {
			return bridgeToken, nil
		}
		return "", nil
	}
	// Run from an unrelated cwd that has no operator.cfg: only ~ expansion can
	// find the file.
	t.Chdir(t.TempDir())
	out, _, _ = app2.handleSlash("/plugin setup c2-sliver --config ~/operator.cfg --bridge-url " + srv2.URL + " --task " + ref2)
	app2.promptHook = nil
	for _, want := range []string{"Set up c2-sliver", "sliver config: " + tildeCfg, "permissions.network=[" + u2.Host + "]", "AUTHORIZED"} {
		if !strings.Contains(out, want) {
			t.Errorf("~/ --config setup missing %q:\n%s", want, out)
		}
	}
	home2 := app2.PluginStore().Layout().Home
	stored2, rerr := plugin.ReadPluginEnv(home2, "c2-sliver")
	if rerr != nil {
		t.Fatal(rerr)
	}
	if stored2["SLIVER_CONFIG"] != tildeCfg || !filepath.IsAbs(stored2["SLIVER_CONFIG"]) {
		t.Fatalf("stored SLIVER_CONFIG = %q, want expanded absolute %q", stored2["SLIVER_CONFIG"], tildeCfg)
	}
	// Change cwd again and verify the real adapter lists sessions with the
	// stored, expanded config.
	t.Chdir(t.TempDir())
	listOut = c2Run(t, app2, "c2_list_sessions", map[string]any{})
	c2MustContain(t, listOut, "c2-sliver v1.0.0", "slv-1", "sliver-host.test", "plugin:c2-sliver")
}
