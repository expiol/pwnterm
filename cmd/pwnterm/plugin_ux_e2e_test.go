package main_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin"
)

func uxIssueKey(t *testing.T, home, taskID string) string {
	t.Helper()
	task, err := openStore(t, home).GetTask(context.Background(), taskID)
	if err != nil {
		t.Fatalf("GetTask(%s): %v", taskID, err)
	}
	if task.IssueKey == "" {
		t.Fatalf("task %s has no issue key", taskID)
	}
	return task.IssueKey
}

func uxMustOK(t *testing.T, res cliResult, label string) {
	t.Helper()
	if res.exitCode != 0 {
		t.Fatalf("%s: exit=%d\nstdout:\n%s\nstderr:\n%s", label, res.exitCode, res.stdout, res.stderr)
	}
}

func uxMustContain(t *testing.T, res cliResult, label string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(res.stdout, w) {
			t.Fatalf("%s: stdout missing %q\nstdout:\n%s\nstderr:\n%s", label, w, res.stdout, res.stderr)
		}
	}
}

func uxReadLock(t *testing.T, home string) plugin.Lock {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(home, "plugin-lock.json"))
	if err != nil {
		t.Fatalf("read plugin-lock.json: %v", err)
	}
	var lock plugin.Lock
	if err := json.Unmarshal(raw, &lock); err != nil {
		t.Fatalf("parse plugin-lock.json: %v", err)
	}
	return lock
}

func uxReadZip(t *testing.T, path string) map[string][]byte {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("open zip %s: %v", path, err)
	}
	defer zr.Close()
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, oerr := f.Open()
		if oerr != nil {
			t.Fatalf("open %s: %v", f.Name, oerr)
		}
		data, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			t.Fatalf("read %s: %v", f.Name, rerr)
		}
		out[f.Name] = data
	}
	return out
}

func uxWriteZip(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip %s: %v", path, err)
	}
	zw := zip.NewWriter(f)
	names := make([]string, 0, len(entries))
	for n := range entries {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		w, werr := zw.Create(n)
		if werr != nil {
			t.Fatalf("zip create %s: %v", n, werr)
		}
		if _, werr := w.Write(entries[n]); werr != nil {
			t.Fatalf("zip write %s: %v", n, werr)
		}
	}
	if cerr := zw.Close(); cerr != nil {
		t.Fatalf("close zip: %v", cerr)
	}
	if cerr := f.Close(); cerr != nil {
		t.Fatalf("close file: %v", cerr)
	}
}

// TestPluginUXDemoCLIEndToEnd drives the real binary through the new one-step
// demo UX: examples → demo (dry-run, idempotent, offline, task-validated) →
// verify/lockfile/task-allow → use/inspect/doctor → mcp demo → --yes/sentinel
// rejection → tamper fails closed.
func uxSliverCfgJSON() string {
	return `{"operator":"op","lhost":"127.0.0.1","lport":31337,"token":"cfg-token-secret","ca_certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----","private_key":"-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----","certificate":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"}`
}

var uxClearPluginEnv = []string{
	"CALDERA_API_KEY=", "CALDERA_URL=",
	"SLIVER_CONFIG=", "SLIVER_BRIDGE_URL=", "SLIVER_BRIDGE_TOKEN=",
}

func uxNoDemo(t *testing.T, res cliResult, label string) {
	t.Helper()
	if strings.Contains(strings.ToLower(res.stdout+res.stderr), "demo") {
		t.Fatalf("%s: output mentions demo:\nstdout:\n%s\nstderr:\n%s", label, res.stdout, res.stderr)
	}
}

// TestPluginUXCatalogAddSetupCLIEndToEnd drives the real binary through the
// real-plugin UX with no demo promotion: catalog → add (local operator key,
// official=false, bundled provenance, idempotent, task validated) → verify/
// inspect/doctor/use → help/--yes/sentinel → tamper fails closed.
func TestPluginUXCatalogAddSetupCLIEndToEnd(t *testing.T) {
	home := t.TempDir()
	taskRef := newTask(t, home, "Plugin UX catalog/add E2E", "example.test")
	issueKey := uxIssueKey(t, home, taskRef)
	_ = issueKey

	// Empty list: core tools work without plugins; point at the real catalog.
	res := runCLI(t, home, nil, "plugin", "list")
	uxMustOK(t, res, "plugin list (empty)")
	uxMustContain(t, res, "plugin list (empty)", "No extra plugins installed", "Core PwnTerm tools work without plugins", "c2-caldera/c2-sliver", "mcp-cve-kb", "pwnterm plugin catalog")
	uxNoDemo(t, res, "plugin list (empty)")

	// catalog: 5 real first-party plugins with requirements/state/commands; c2-mock hidden.
	res = runCLI(t, home, nil, "plugin", "catalog")
	uxMustOK(t, res, "plugin catalog")
	uxMustContain(t, res, "plugin catalog",
		"Bundled first-party plugins (5)", "c2-caldera", "c2-sliver", "mcp-cve-kb", "playbook-authz-review", "report-executive-brief",
		"requirements:", "state:        not installed",
		"pwnterm plugin setup c2-caldera --url <https-url> --task <task-ref>",
		"pwnterm plugin setup c2-sliver --config <sliver-operator.cfg> --bridge-url <https-url> --task <task-ref>",
		"pwnterm plugin add mcp-cve-kb --task <task-ref>",
		"Your own plugin:", "pwnterm plugin use <bundle.pwnterm-plugin|dir|zip> --task <task-ref>", "pwnterm plugin keygen / sign / pack")
	for _, leak := range []string{"c2-mock", "test-only", "include-test", "--test-only"} {
		if strings.Contains(res.stdout, leak) {
			t.Fatalf("default catalog leaks hidden test-only integration %q:\n%s", leak, res.stdout)
		}
	}
	if strings.Contains(strings.ToLower(res.stdout), "demo") {
		t.Fatalf("default catalog mentions demo:\n%s", res.stdout)
	}
	// Hidden backwards-compatible alias examples.
	res = runCLI(t, home, nil, "plugin", "examples")
	uxMustOK(t, res, "plugin examples alias")
	uxMustContain(t, res, "plugin examples alias", "Bundled first-party plugins (5)")
	uxNoDemo(t, res, "plugin examples alias")

	// catalog --json: machine-readable action/command/state.
	res = runCLI(t, home, nil, "plugin", "catalog", "--json")
	uxMustOK(t, res, "plugin catalog --json")
	var catJSON []map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &catJSON); err != nil {
		t.Fatalf("plugin catalog --json is not JSON: %v\n%s", err, res.stdout)
	}
	if len(catJSON) != 5 {
		t.Fatalf("plugin catalog --json has %d entries, want 5", len(catJSON))
	}
	actions := map[string]string{}
	for _, e := range catJSON {
		id, _ := e["id"].(string)
		act, _ := e["action"].(string)
		actions[id] = act
		if _, bad := e["testOnly"]; bad {
			t.Fatalf("default catalog --json includes testOnly entry %v", e)
		}
	}
	if actions["c2-caldera"] != "setup" || actions["c2-sliver"] != "setup" || actions["mcp-cve-kb"] != "add" || actions["playbook-authz-review"] != "add" || actions["report-executive-brief"] != "add" {
		t.Fatalf("catalog actions = %v", actions)
	}
	// --include-test adds the hidden test-only adapter (marked test-only).
	res = runCLI(t, home, nil, "plugin", "catalog", "--include-test", "--json")
	uxMustOK(t, res, "plugin catalog --include-test --json")
	catJSON = nil
	if err := json.Unmarshal([]byte(res.stdout), &catJSON); err != nil {
		t.Fatalf("plugin catalog --include-test --json invalid: %v", err)
	}
	if len(catJSON) != 6 {
		t.Fatalf("catalog --include-test has %d entries, want 6", len(catJSON))
	}
	sawTestOnly := false
	for _, e := range catJSON {
		if e["id"] == "c2-mock" {
			sawTestOnly = e["testOnly"] == true && e["action"] == "test-only"
			if cmd, _ := e["command"].(string); !strings.Contains(cmd, "--test-only c2-mock") {
				t.Fatalf("c2-mock command = %q, want --test-only", cmd)
			}
		}
	}
	if !sawTestOnly {
		t.Fatalf("c2-mock missing or not marked test-only under --include-test: %v", catJSON)
	}

	// add --dry-run: plan only, no lockfile, no operator key, no install.
	res = runCLI(t, home, nil, "plugin", "add", "--test-only", "c2-mock", "--task", taskRef, "--dry-run")
	uxMustOK(t, res, "plugin add --dry-run")
	uxMustContain(t, res, "plugin add --dry-run", "Dry run", "would install bundled plugin c2-mock", "would generate the local operator signing key", "would allow plugin c2-mock for task", "would enable", "What would be available")
	uxNoDemo(t, res, "plugin add --dry-run")
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote plugin-lock.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-keys", "default.key")); !os.IsNotExist(err) {
		t.Fatalf("dry-run generated the operator key: %v", err)
	}
	// Bad --task fails BEFORE any mutation (no install/key/lockfile).
	res = runCLI(t, home, nil, "plugin", "add", "--test-only", "c2-mock", "--task", "PWN-999999")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not found") {
		t.Fatalf("add with bad task should fail with not-found: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("bad-task add wrote plugin-lock.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-keys", "default.key")); !os.IsNotExist(err) {
		t.Fatalf("bad-task add generated the operator key: %v", err)
	}

	// c2-mock is hidden/test-only: without the hidden --test-only flag it looks
	// like any unknown bundled id (no c2-mock/--test-only hint is printed).
	res = runCLI(t, home, nil, "plugin", "add", "c2-mock")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "unknown bundled plugin") {
		t.Fatalf("add c2-mock without --test-only: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	for _, leak := range []string{"--test-only", "test-only", "plugin add --test-only"} {
		if strings.Contains(res.stderr, leak) {
			t.Fatalf("add c2-mock without flag leaks %q: %s", leak, res.stderr)
		}
	}
	uxNoDemo(t, res, "plugin add c2-mock (refused)")
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("refused test-only add wrote plugin-lock.json: %v", err)
	}
	// c2-caldera/c2-sliver are refused by add with a setup hint.
	for _, id := range []string{"c2-caldera", "c2-sliver"} {
		res = runCLI(t, home, nil, "plugin", "add", id)
		if res.exitCode == 0 || !strings.Contains(res.stderr, "needs real configuration") || !strings.Contains(res.stderr, "pwnterm plugin setup "+id) {
			t.Fatalf("add %s should point at setup: exit=%d stderr=%s", id, res.exitCode, res.stderr)
		}
	}

	// Real add: install + enable + task allow, signed with the auto-created
	// local operator "default" key (official=false, bundled provenance).
	res = runCLI(t, home, nil, "plugin", "add", "--test-only", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin add c2-mock")
	uxMustContain(t, res, "plugin add c2-mock",
		"Added bundled plugin c2-mock v1.0.0", "operator key:", "plugin-keys/default.key", "created now", "official=false",
		"local operator key", "What's now available", "c2_list_sessions", "AUTHORIZED", "Next prompt: ask the agent to run `c2_list_sessions`")
	uxNoDemo(t, res, "plugin add c2-mock")
	lock := uxReadLock(t, home)
	entry, ok := lock.Plugins["c2-mock"]
	if !ok {
		t.Fatal("c2-mock not recorded in plugin-lock.json")
	}
	if !entry.Enabled || entry.SignatureStatus != plugin.SignatureVerified || entry.SignatureOfficial {
		t.Fatalf("c2-mock lock entry = %+v", entry)
	}
	if entry.SignerKeyID == "" || entry.SignerPublicKey == "" || entry.SignatureAlgorithm != "ed25519" {
		t.Fatalf("c2-mock lock signer fields = %+v", entry)
	}
	if entry.SourceType != "bundled" || entry.Source != "bundled:c2-mock" {
		t.Fatalf("c2-mock source = %q (%s), want bundled:c2-mock/bundled", entry.Source, entry.SourceType)
	}
	// Persistent local operator key files (0600, .pub raw 32-byte Ed25519).
	privPath := filepath.Join(home, "plugin-keys", "default.key")
	pubPath := filepath.Join(home, "plugin-keys", "default.pub")
	if info, serr := os.Stat(privPath); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("default operator key %s: err=%v", privPath, serr)
	}
	if info, serr := os.Stat(pubPath); serr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("default operator pubkey %s: err=%v", pubPath, serr)
	}
	if tk, terr := plugin.LoadTrustedKeyFile(pubPath); terr != nil || tk.KeyID != entry.SignerKeyID {
		t.Fatalf("lock signer %q != default operator key %q (err=%v)", entry.SignerKeyID, tk.KeyID, terr)
	}
	freshTask, err := openStore(t, home).GetTask(context.Background(), taskRef)
	if err != nil {
		t.Fatal(err)
	}
	if len(freshTask.AllowedPlugins) != 1 || freshTask.AllowedPlugins[0] != "c2-mock" {
		t.Fatalf("task allowedPlugins = %v, want [c2-mock]", freshTask.AllowedPlugins)
	}
	res = runCLI(t, home, nil, "plugin", "verify", "c2-mock")
	uxMustOK(t, res, "plugin verify c2-mock")
	uxMustContain(t, res, "plugin verify c2-mock", "ok: plugin c2-mock", "signatureOk=true")

	// Idempotent: second add skips reinstall (no replace), same install time/key.
	res = runCLI(t, home, nil, "plugin", "add", "--test-only", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "second plugin add c2-mock")
	uxMustContain(t, res, "second plugin add c2-mock", "already installed", "skipped reinstall (no replace)", "verified and reused", "AUTHORIZED")
	lock2 := uxReadLock(t, home)
	if !lock2.Plugins["c2-mock"].InstalledAt.Equal(entry.InstalledAt) || lock2.Plugins["c2-mock"].SignerKeyID != entry.SignerKeyID {
		t.Fatalf("second add reinstalled/changed c2-mock: %+v -> %+v", entry, lock2.Plugins["c2-mock"])
	}

	// plugin use on the installed id: dry-run plan then real idempotent enable+allow.
	res = runCLI(t, home, nil, "plugin", "use", "c2-mock", "--task", taskRef, "--dry-run")
	uxMustOK(t, res, "plugin use c2-mock --dry-run")
	uxMustContain(t, res, "plugin use c2-mock --dry-run", "Dry run", "already authorized", "What would be available")
	res = runCLI(t, home, nil, "plugin", "use", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin use c2-mock")
	uxMustContain(t, res, "plugin use c2-mock", "already enabled", "AUTHORIZED (already allowed", "no package changes", "What's now available")

	// inspect: concise summary (not a raw manifest dump), bundled marker.
	res = runCLI(t, home, nil, "plugin", "inspect", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin inspect c2-mock")
	uxMustContain(t, res, "plugin inspect c2-mock", "c2: provider=mock", "task auth: AUTHORIZED", "permissions:", "signature: verified", "official=false", "(bundled first-party)")
	if strings.Contains(res.stdout, "manifestSha256") || strings.Contains(res.stdout, "pluginAllowedTasks") {
		t.Fatalf("plugin inspect looks like a raw show dump:\n%s", res.stdout)
	}
	res = runCLI(t, home, nil, "plugin", "inspect", "c2-mock", "--task", taskRef, "--json")
	uxMustOK(t, res, "plugin inspect --json")
	var insJSON map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &insJSON); err != nil {
		t.Fatalf("inspect --json invalid: %v\n%s", err, res.stdout)
	}
	if insJSON["taskAuthState"] != "authorized" {
		t.Fatalf("inspect --json taskAuthState = %v", insJSON["taskAuthState"])
	}

	// doctor: usable for the task; missing bundled plugin diagnosed before install.
	res = runCLI(t, home, nil, "plugin", "doctor", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin doctor c2-mock")
	uxMustContain(t, res, "plugin doctor c2-mock", "Result: USABLE", "✓ task-authorization", "task PWN-1 may use it", "✓ c2-config")
	// Without --task: READY because a workspace task authorizes it; never USABLE.
	res = runCLI(t, home, nil, "plugin", "doctor", "c2-mock")
	uxMustOK(t, res, "plugin doctor c2-mock (no --task, READY)")
	uxMustContain(t, res, "plugin doctor c2-mock (no --task, READY)", "Result: READY", "task PWN-1 authorizes it")
	if strings.Contains(res.stdout, "Result: USABLE") {
		t.Fatalf("no-task doctor said USABLE:\n%s", res.stdout)
	}
	res = runCLI(t, home, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef)
	if res.exitCode == 0 {
		t.Fatalf("doctor for a missing bundled plugin should exit non-zero:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "✗ installed") || !strings.Contains(res.stdout, "pwnterm plugin add mcp-cve-kb --task "+taskRef) {
		t.Fatalf("doctor missing-plugin output:\n%s\nstderr:%s", res.stdout, res.stderr)
	}
	// doctor --json is machine-readable and exits non-zero when unusable.
	res = runCLI(t, home, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef, "--json")
	if res.exitCode == 0 {
		t.Fatal("doctor --json for missing plugin exited 0")
	}
	var docJSON map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &docJSON); err != nil {
		t.Fatalf("doctor --json invalid: %v\n%s", err, res.stdout)
	}
	if docJSON["usable"] != false || docJSON["installed"] != false {
		t.Fatalf("doctor --json = %v", docJSON)
	}

	// Add mcp-cve-kb (real bundled MCP), task allowed.
	res = runCLI(t, home, nil, "plugin", "add", "mcp-cve-kb", "--task", taskRef)
	uxMustOK(t, res, "plugin add mcp-cve-kb")
	uxMustContain(t, res, "plugin add mcp-cve-kb", "Added bundled plugin mcp-cve-kb", "AUTHORIZED", "mcp__mcp-cve-kb__lookup-cve", "mcp__mcp-cve-kb__search-cves")
	res = runCLI(t, home, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef)
	uxMustOK(t, res, "plugin doctor mcp-cve-kb")
	uxMustContain(t, res, "plugin doctor mcp-cve-kb", "Result: USABLE", "✓ task-authorization")
	// catalog reports installed/enabled state.
	res = runCLI(t, home, nil, "plugin", "catalog")
	uxMustOK(t, res, "plugin catalog (installed)")
	uxMustContain(t, res, "plugin catalog (installed)", "installed, enabled")

	// No automatic install: `use <id>` and `doctor` never install a missing
	// plugin; a fresh home stays untouched (and points at add/setup).
	freshHome := t.TempDir()
	res = runCLI(t, freshHome, nil, "plugin", "use", "c2-mock")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not installed") || !strings.Contains(res.stderr, "plugin use <dir|zip|.pwnterm-plugin>") {
		t.Fatalf("use on missing hidden c2-mock should fail with generic local-package hint: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if strings.Contains(res.stderr, "--test-only") || strings.Contains(res.stderr, "plugin add") || strings.Contains(res.stderr, "plugin catalog") {
		t.Fatalf("use on missing c2-mock advertises hidden catalog/add: %s", res.stderr)
	}
	res = runCLI(t, freshHome, nil, "plugin", "doctor", "c2-mock")
	if res.exitCode == 0 {
		t.Fatalf("doctor for missing c2-mock should exit non-zero:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout+res.stderr, "--test-only") || strings.Contains(res.stdout+res.stderr, "plugin add") || strings.Contains(res.stdout, "bundled first-party plugin available") {
		t.Fatalf("doctor for missing c2-mock advertises hidden test-only add:\nstdout:%s\nstderr:%s", res.stdout, res.stderr)
	}
	if !strings.Contains(res.stdout, "plugin use <dir|zip|.pwnterm-plugin>") {
		t.Fatalf("doctor for missing c2-mock should give generic local-package guidance:\n%s", res.stdout)
	}
	res = runCLI(t, freshHome, nil, "plugin", "doctor", "mcp-cve-kb")
	if res.exitCode == 0 || !strings.Contains(res.stdout, "pwnterm plugin add mcp-cve-kb") {
		t.Fatalf("doctor on missing plugin should exit non-zero with add hint: exit=%d stdout=%s", res.exitCode, res.stdout)
	}
	if _, err := os.Stat(filepath.Join(freshHome, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("use/doctor on a missing plugin auto-installed it: %v", err)
	}

	// --yes is still rejected for every operator-only mutation path.
	for _, args := range [][]string{
		{"plugin", "add", "--test-only", "c2-mock", "--yes"},
		{"plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--yes"},
		{"plugin", "secret", "set", "c2-mock", "X", "--yes"},
		{"plugin", "use", "c2-mock", "--yes"},
		{"plugin", "keygen", "--yes"},
		{"plugin", "sign", "x", "--yes"},
		{"plugin", "pack", "x", "--yes"},
	} {
		res = runCLI(t, home, nil, args...)
		if res.exitCode == 0 || !strings.Contains(res.stderr, "--yes is not accepted") {
			t.Fatalf("%v should be rejected by the --yes guard: exit=%d stderr=%s", args, res.exitCode, res.stderr)
		}
	}

	// Bad task on plugin use is rejected before any mutation.
	res = runCLI(t, home, nil, "plugin", "use", "c2-mock", "--task", "PWN-404404")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not found") {
		t.Fatalf("plugin use with bad task: exit=%d stderr=%s", res.exitCode, res.stderr)
	}

	// add without --task on an installed plugin: no task grant, exact next command.
	res = runCLI(t, home, nil, "plugin", "add", "--test-only", "c2-mock")
	uxMustOK(t, res, "plugin add c2-mock no task")
	uxMustContain(t, res, "plugin add c2-mock no task", "not granted (no --task given)", "Next: pwnterm plugin use c2-mock --task <task-ref>")

	// Tamper the installed mcp-cve-kb: verify fails, doctor says remove/add, and
	// add fails closed (does NOT silently reinstall/replace).
	pkgDir := filepath.Join(home, "plugins", "packages", "mcp-cve-kb", "1.0.0")
	manifestPath := filepath.Join(pkgDir, plugin.ManifestFileName)
	origManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, append(append([]byte(nil), origManifest...), []byte("\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, home, nil, "plugin", "verify", "mcp-cve-kb")
	if res.exitCode == 0 || !strings.Contains(res.stdout, "FAILED") {
		t.Fatalf("tampered verify should fail: exit=%d stdout=%s stderr=%s", res.exitCode, res.stdout, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stdout, "✗ verify") || !strings.Contains(res.stdout, "plugin remove mcp-cve-kb") {
		t.Fatalf("doctor tampered output:\n%s\nstderr:%s", res.stdout, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "add", "mcp-cve-kb", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "remove") {
		t.Fatalf("add on tampered install should fail closed: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	afterTamper, _ := os.ReadFile(manifestPath)
	if !bytes.Equal(afterTamper, append(append([]byte(nil), origManifest...), '\n')) {
		t.Fatal("add silently replaced the tampered installed package")
	}

	// Unknown add id / unknown installed id errors.
	res = runCLI(t, home, nil, "plugin", "add", "no-such-plugin")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "unknown bundled plugin") || !strings.Contains(res.stderr, "plugin catalog") {
		t.Fatalf("unknown add error: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "use", "no-such-plugin")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not installed") || !strings.Contains(res.stderr, "plugin catalog") {
		t.Fatalf("unknown plugin use error: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	// Unknown setup target.
	res = runCLI(t, home, nil, "plugin", "setup", "no-such")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "unknown setup target") || !strings.Contains(res.stderr, "c2-caldera, c2-sliver") {
		t.Fatalf("unknown setup target error: exit=%d stderr=%s", res.exitCode, res.stderr)
	}

	// Help: real catalog/add/setup/secret quickstart; no demo or examples wording.
	res = runCLI(t, home, nil, "plugin", "--help")
	uxMustOK(t, res, "plugin --help")
	uxMustContain(t, res, "plugin --help", "plugin catalog", "plugin setup c2-caldera", "plugin add mcp-cve-kb", "plugin secret", "plugin use", "plugin doctor", "plugin pack")
	uxNoDemo(t, res, "plugin --help")
	if strings.Contains(res.stdout, "plugin examples") || strings.Contains(res.stdout, "plugin demo") {
		t.Fatalf("plugin --help still advertises examples/demo:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, "never sufficient") || strings.Contains(res.stdout, "not supported in v3.3") {
		t.Fatalf("plugin --help still has stale text:\n%s", res.stdout)
	}
	res = runCLI(t, home, nil, "plugin", "help")
	uxMustOK(t, res, "plugin help")
	uxMustContain(t, res, "plugin help", "plugin catalog", "plugin setup c2-caldera", "plugin add mcp-cve-kb", "plugin doctor")
	uxNoDemo(t, res, "plugin help")
	// Hidden test-only integration and its hidden flags never appear in help.
	for _, args := range [][]string{
		{"plugin", "--help"},
		{"plugin", "help"},
		{"plugin", "catalog", "--help"},
		{"plugin", "add", "--help"},
		{"plugin", "setup", "--help"},
		{"plugin", "use", "--help"},
		{"plugin", "secret", "--help"},
	} {
		h := runCLI(t, home, nil, args...)
		uxMustOK(t, h, strings.Join(args, " "))
		for _, leak := range []string{"c2-mock", "test-only", "include-test", "--include-test", "--test-only"} {
			if strings.Contains(h.stdout+h.stderr, leak) {
				t.Errorf("%v help leaks hidden test-only integration %q:\n%s", args, leak, h.stdout+h.stderr)
			}
		}
	}
	// Hidden flags still work when used explicitly.
	res = runCLI(t, home, nil, "plugin", "catalog", "--include-test")
	uxMustOK(t, res, "plugin catalog --include-test (hidden flag)")
	uxMustContain(t, res, "plugin catalog --include-test (hidden flag)", "Bundled first-party plugins (6)", "c2-mock")
	res = runCLI(t, home, nil, "plugin", "install", "--help")
	uxMustOK(t, res, "plugin install --help")
	if strings.Contains(res.stdout, "never sufficient") {
		t.Fatalf("plugin install --help still says --pubkey is never sufficient:\n%s", res.stdout)
	}
	uxMustContain(t, res, "plugin install --help", "OS sandbox", ".pwnterm-plugin")

	// Sentinel: every operator-only plugin subcommand fails closed under
	// PWNTERM_AGENT_SUBPROCESS=1 and writes nothing (including new commands).
	sentinelHome := t.TempDir()
	sentinel := []string{"PWNTERM_AGENT_SUBPROCESS=1"}
	for _, args := range [][]string{
		{"plugin", "catalog"},
		{"plugin", "add", "--test-only", "c2-mock"},
		{"plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888"},
		{"plugin", "secret", "list", "c2-mock"},
		{"plugin", "use", "c2-mock"},
		{"plugin", "doctor", "c2-mock"},
		{"plugin", "inspect", "c2-mock"},
		{"plugin", "keygen", "--name", "x"},
		{"plugin", "sign", "."},
		{"plugin", "pack", "."},
	} {
		res = runCLI(t, sentinelHome, sentinel, args...)
		out := res.stdout + res.stderr
		if res.exitCode == 0 || !strings.Contains(out, "operator-only") || !strings.Contains(out, "PWNTERM_AGENT_SUBPROCESS") {
			t.Fatalf("%v under sentinel should fail closed: exit=%d out=%s", args, res.exitCode, out)
		}
	}
	if _, err := os.Stat(filepath.Join(sentinelHome, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("sentinel-guarded add wrote plugin-lock.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sentinelHome, "plugin-keys")); !os.IsNotExist(err) {
		t.Fatalf("sentinel-guarded command wrote plugin-keys: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sentinelHome, "plugin-env")); !os.IsNotExist(err) {
		t.Fatalf("sentinel-guarded command wrote plugin-env: %v", err)
	}
	// Without the sentinel the same fresh home works (add no-task path).
	res = runCLI(t, sentinelHome, nil, "plugin", "add", "--test-only", "c2-mock")
	uxMustOK(t, res, "plugin add c2-mock (fresh home, no task)")
	uxMustContain(t, res, "plugin add c2-mock (fresh home, no task)", "not granted (no --task given)", "Next: pwnterm plugin use c2-mock --task <task-ref>")
	// Fresh home with no tasks: zero tasks authorize the plugin => NOT READY
	// and a non-zero exit (never an unconditional USABLE).
	res = runCLI(t, sentinelHome, nil, "plugin", "doctor", "c2-mock")
	if res.exitCode == 0 {
		t.Fatalf("doctor without any authorizing task should exit non-zero:\n%s", res.stdout)
	}
	uxMustContain(t, res, "plugin doctor c2-mock (no task)", "Result: NOT READY", "✗ task-authorization", "pwnterm task create", "no task authorizes plugin c2-mock yet")
	if strings.Contains(res.stdout, "Result: USABLE") {
		t.Fatalf("no-task doctor said USABLE without any authorizing task:\n%s", res.stdout)
	}
}

// TestPluginUXSetupSecretCLIEndToEnd drives the real C2 setup wizard and the
// operator secret store through the real binary: URL policy, dry-run no writes,
// API key via stdin hidden input, manifest network rewrite, plugin-env 0600,
// doctor secret states, rotation/clear/remove, no secret echo in output/lock/
// manifest/audit/JSON, idempotent reuse, different-config refusal, c2-sliver.
func TestPluginUXSetupSecretCLIEndToEnd(t *testing.T) {
	home := t.TempDir()
	taskRef := newTask(t, home, "Plugin UX setup/secret E2E", "127.0.0.1")
	issueKey := uxIssueKey(t, home, taskRef)
	_ = issueKey
	const apiKey = "caldera-e2e-api-key-secret-123"

	// --url is required in non-interactive mode (stdin is not a terminal).
	res := runCLI(t, home, nil, "plugin", "setup", "c2-caldera")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "--url is required in non-interactive mode") {
		t.Fatalf("setup without --url should fail with guidance: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	// Non-loopback plain http is rejected before any mutation.
	res = runCLI(t, home, nil, "plugin", "setup", "c2-caldera", "--url", "http://caldera.example.com:8443", "--no-store")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "https is required for non-loopback") {
		t.Fatalf("non-loopback http setup should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	// Credentials in URL rejected.
	res = runCLI(t, home, nil, "plugin", "setup", "c2-caldera", "--url", "https://user:pw@caldera.example.com:8443", "--no-store")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "must not embed credentials") {
		t.Fatalf("credential URL setup should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("invalid setup wrote plugin-lock.json: %v", err)
	}

	// --dry-run: validates and prints the plan; no lockfile, key, env file.
	res = runCLI(t, home, nil, "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--task", taskRef, "--dry-run", "--no-store")
	uxMustOK(t, res, "plugin setup --dry-run")
	uxMustContain(t, res, "plugin setup --dry-run", "Dry run", "would build bundled plugin c2-caldera", "permissions.network=[127.0.0.1:8888]", "would NOT store any secrets", "c2_list_sessions")
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("setup dry-run wrote plugin-lock.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-keys", "default.key")); !os.IsNotExist(err) {
		t.Fatalf("setup dry-run generated the operator key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-env")); !os.IsNotExist(err) {
		t.Fatalf("setup dry-run wrote plugin-env: %v", err)
	}
	// Bad --task fails before any mutation.
	res = runCLI(t, home, nil, "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--task", "PWN-999999", "--no-store")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not found") {
		t.Fatalf("setup with bad task should fail: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("bad-task setup wrote plugin-lock.json: %v", err)
	}

	// Real setup with the API key from stdin (never a command-line value).
	res = runCLIWithInput(t, home, apiKey+"\n", nil, "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--task", taskRef, "--api-key-stdin")
	uxMustOK(t, res, "plugin setup c2-caldera")
	uxMustContain(t, res, "plugin setup c2-caldera",
		"Set up c2-caldera v1.0.0", "permissions.network=[127.0.0.1:8888]", "operator key:", "plugin-keys/default.key", "created now", "official=false",
		"AUTHORIZED", "env store:", "plugin-env/c2-caldera.env", "stored vars:", "CALDERA_API_KEY", "CALDERA_URL",
		"pwnterm plugin doctor c2-caldera --task "+taskRef, "c2_list_sessions")
	for _, noExport := range []string{"export CALDERA_API_KEY=", "export CALDERA_URL="} {
		if strings.Contains(res.stdout, noExport) {
			t.Fatalf("stored setup printed export hint %q for an already-stored value:\n%s", noExport, res.stdout)
		}
	}
	uxNoDemo(t, res, "plugin setup c2-caldera")
	if strings.Contains(res.stdout+res.stderr, apiKey) {
		t.Fatalf("setup output leaked the API key:\n%s\n%s", res.stdout, res.stderr)
	}
	calEntry := uxReadLock(t, home).Plugins["c2-caldera"]
	if !calEntry.Enabled || calEntry.SignatureStatus != plugin.SignatureVerified || calEntry.SignatureOfficial || calEntry.SourceType != "bundled" {
		t.Fatalf("c2-caldera lock entry = %+v", calEntry)
	}
	calMan, merr := plugin.NewStore(home).InstalledManifest("c2-caldera")
	if merr != nil {
		t.Fatal(merr)
	}
	if len(calMan.Permissions.Network) != 1 || calMan.Permissions.Network[0] != "127.0.0.1:8888" {
		t.Fatalf("c2-caldera permissions.network = %v, want [127.0.0.1:8888]", calMan.Permissions.Network)
	}
	if got := strings.Join(calMan.SecretEnvNames(), ","); got != "CALDERA_API_KEY,CALDERA_URL" {
		t.Fatalf("c2-caldera env refs = %q", got)
	}
	envFile, _ := plugin.PluginEnvFile(home, "c2-caldera")
	if st, serr := os.Stat(envFile); serr != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("plugin-env file %s: err=%v", envFile, serr)
	}
	if dinfo, derr := os.Stat(filepath.Dir(envFile)); derr != nil || dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("plugin-env dir mode: err=%v", derr)
	}
	if stored, rerr := plugin.ReadPluginEnv(home, "c2-caldera"); rerr != nil || stored["CALDERA_API_KEY"] != apiKey || stored["CALDERA_URL"] != "http://127.0.0.1:8888" {
		t.Fatalf("stored env mismatch (err=%v)", rerr)
	}
	// No secret in manifest, lockfile, audit log or any setup output.
	pkgDir := filepath.Join(home, "plugins", "packages", "c2-caldera", "1.0.0")
	for _, p := range []string{filepath.Join(pkgDir, plugin.ManifestFileName), filepath.Join(home, "plugin-lock.json"), filepath.Join(home, "audit.log")} {
		if data, rerr := os.ReadFile(p); rerr == nil && strings.Contains(string(data), apiKey) {
			t.Fatalf("%s contains the API key secret", p)
		}
	}

	// doctor with task: stored secret state reported, no value echoed; usable.
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "doctor", "c2-caldera", "--task", taskRef)
	uxMustOK(t, res, "plugin doctor c2-caldera")
	uxMustContain(t, res, "plugin doctor c2-caldera", "Result: USABLE", "CALDERA_API_KEY: set (stored, hidden)", "CALDERA_URL: set (stored, hidden)", "✓ task-authorization")
	if strings.Contains(res.stdout+res.stderr, apiKey) {
		t.Fatalf("doctor output leaked the API key:\n%s\n%s", res.stdout, res.stderr)
	}
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "doctor", "c2-caldera", "--task", taskRef, "--json")
	uxMustOK(t, res, "plugin doctor c2-caldera --json")
	if strings.Contains(res.stdout, apiKey) {
		t.Fatalf("doctor --json leaked the API key:\n%s", res.stdout)
	}
	var docJSON map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &docJSON); err != nil {
		t.Fatalf("doctor --json invalid: %v\n%s", err, res.stdout)
	}
	checks, _ := docJSON["checks"].([]any)
	foundStored := false
	for _, c := range checks {
		cm, _ := c.(map[string]any)
		if cm["name"] == "c2-config" {
			detail, _ := cm["detail"].(string)
			foundStored = strings.Contains(detail, "CALDERA_API_KEY: set (stored, hidden)")
		}
	}
	if !foundStored {
		t.Fatalf("doctor --json c2-config missing stored state: %s", res.stdout)
	}

	// plugin secret list: names + states only, never values.
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "secret", "list", "c2-caldera")
	uxMustOK(t, res, "plugin secret list")
	uxMustContain(t, res, "plugin secret list", "CALDERA_API_KEY: set (stored, hidden)", "CALDERA_URL: set (stored, hidden)", "plugin-env/c2-caldera.env")
	if strings.Contains(res.stdout, apiKey) {
		t.Fatalf("secret list leaked the API key:\n%s", res.stdout)
	}

	// plugin secret set --stdin rotates the value (hidden; never echoed).
	const rotated = "rotated-caldera-secret-456"
	res = runCLIWithInput(t, home, rotated+"\n", nil, "plugin", "secret", "set", "c2-caldera", "CALDERA_API_KEY", "--stdin")
	uxMustOK(t, res, "plugin secret set --stdin")
	uxMustContain(t, res, "plugin secret set --stdin", "stored CALDERA_API_KEY for c2-caldera", "0600", "value hidden")
	if strings.Contains(res.stdout+res.stderr, rotated) {
		t.Fatalf("plugin secret set echoed the secret:\n%s\n%s", res.stdout, res.stderr)
	}
	if stored, rerr := plugin.ReadPluginEnv(home, "c2-caldera"); rerr != nil || stored["CALDERA_API_KEY"] != rotated {
		t.Fatalf("rotated secret not stored (err=%v)", rerr)
	}
	// Non-manifest-declared vars are rejected.
	res = runCLIWithInput(t, home, "x\n", nil, "plugin", "secret", "set", "c2-caldera", "NOT_DECLARED", "--stdin")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not declared") {
		t.Fatalf("secret set undeclared var should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}

	// secret clear one var; doctor shows not set + NOT USABLE; then clear all
	// removes the env file.
	res = runCLI(t, home, nil, "plugin", "secret", "clear", "c2-caldera", "CALDERA_API_KEY")
	uxMustOK(t, res, "plugin secret clear one")
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "doctor", "c2-caldera", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stdout, "CALDERA_API_KEY: not set") || !strings.Contains(res.stdout, "Result: NOT USABLE") {
		t.Fatalf("doctor after secret clear should be NOT USABLE:\n%s\nstderr:%s", res.stdout, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "secret", "clear", "c2-caldera")
	uxMustOK(t, res, "plugin secret clear all")
	if _, serr := os.Stat(envFile); !os.IsNotExist(serr) {
		t.Fatalf("clear all left the env file: %v", serr)
	}

	// Re-run setup with matching config and the key from an env var: reuse (no
	// reinstall), store the env value without echoing it.
	const envKey = "from-env-var-caldera-key-789"
	res = runCLI(t, home, append([]string{"MY_CALDERA_KEY=" + envKey}, uxClearPluginEnv...), "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--task", taskRef, "--api-key-env", "MY_CALDERA_KEY")
	uxMustOK(t, res, "plugin setup reuse --api-key-env")
	uxMustContain(t, res, "plugin setup reuse --api-key-env", "already installed with this configuration", "re-verified and reused", "AUTHORIZED", "env store:")
	if strings.Contains(res.stdout+res.stderr, envKey) {
		t.Fatalf("setup --api-key-env output leaked the key:\n%s\n%s", res.stdout, res.stderr)
	}
	if stored, rerr := plugin.ReadPluginEnv(home, "c2-caldera"); rerr != nil || stored["CALDERA_API_KEY"] != envKey {
		t.Fatalf("--api-key-env value not stored (err=%v)", rerr)
	}
	if lock3 := uxReadLock(t, home); !lock3.Plugins["c2-caldera"].InstalledAt.Equal(calEntry.InstalledAt) {
		t.Fatal("matching setup reinstall/replaced c2-caldera")
	}

	// --no-store with an existing stored env file: warn explicitly that the
	// old file remains (and keep it); never claim "nothing was stored".
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--task", taskRef, "--no-store")
	uxMustOK(t, res, "plugin setup --no-store with existing env")
	uxMustContain(t, res, "plugin setup --no-store with existing env",
		"existing stored env file", "remains untouched", "--no-store does not remove it", "plugin secret clear c2-caldera",
		"no new values were stored", "existing stored env file "+envFile+" remains")
	if strings.Contains(res.stdout, "nothing was stored") {
		t.Fatalf("--no-store with existing env falsely claims nothing is stored:\n%s", res.stdout)
	}
	if stored, rerr := plugin.ReadPluginEnv(home, "c2-caldera"); rerr != nil || stored["CALDERA_API_KEY"] != envKey {
		t.Fatalf("--no-store removed/changed the existing stored env: %v err=%v", stored, rerr)
	}
	if _, serr := os.Stat(envFile); serr != nil {
		t.Fatalf("--no-store removed the existing env file: %v", serr)
	}

	// Different configuration while installed is refused; manifest unchanged.
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:9999", "--task", taskRef, "--no-store")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "different configuration") || !strings.Contains(res.stderr, "plugin remove c2-caldera") {
		t.Fatalf("setup with different URL should be refused: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if man, _ := plugin.NewStore(home).InstalledManifest("c2-caldera"); len(man.Permissions.Network) != 1 || man.Permissions.Network[0] != "127.0.0.1:8888" {
		t.Fatalf("refused setup changed the installed manifest: %v", man.Permissions.Network)
	}

	// ---- c2-sliver: real cfg + bridge URL + bridge token from stdin. The
	// --config path is given RELATIVE from the process cwd (runCLI sets cwd to
	// the home dir); setup must resolve + store an ABSOLUTE path because the
	// adapter launches with a private cwd. ----
	cfgPath := filepath.Join(home, "operator.cfg")
	if err := os.WriteFile(cfgPath, []byte(uxSliverCfgJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	// The real binary resolves the relative path against its cwd; on macOS the
	// cwd reported by the child can be the /private/var physical path.
	realHome, rerr := filepath.EvalSymlinks(home)
	if rerr != nil {
		t.Fatal(rerr)
	}
	realCfgPath := filepath.Join(realHome, "operator.cfg")
	const bridgeToken = "sliver-bridge-token-secret-789"
	res = runCLIWithInput(t, home, bridgeToken+"\n", uxClearPluginEnv, "plugin", "setup", "c2-sliver", "--config", "operator.cfg", "--bridge-url", "http://127.0.0.1:8080", "--task", taskRef, "--bridge-token-stdin")
	uxMustOK(t, res, "plugin setup c2-sliver")
	uxMustContain(t, res, "plugin setup c2-sliver",
		"Set up c2-sliver v1.0.0", "permissions.network=[127.0.0.1:8080]", "AUTHORIZED", "sliver config: "+realCfgPath, "SLIVER_CONFIG", "SLIVER_BRIDGE_URL", "SLIVER_BRIDGE_TOKEN",
		"pwnterm plugin doctor c2-sliver --task "+taskRef, "c2_list_sessions")
	for _, noExport := range []string{"export SLIVER_CONFIG=", "export SLIVER_BRIDGE_URL=", "export SLIVER_BRIDGE_TOKEN="} {
		if strings.Contains(res.stdout, noExport) {
			t.Fatalf("stored sliver setup printed export hint %q for an already-stored value:\n%s", noExport, res.stdout)
		}
	}
	if strings.Contains(res.stdout+res.stderr, bridgeToken) || strings.Contains(res.stdout+res.stderr, "cfg-token-secret") {
		t.Fatalf("sliver setup output leaked a secret:\n%s\n%s", res.stdout, res.stderr)
	}
	slMan, _ := plugin.NewStore(home).InstalledManifest("c2-sliver")
	if len(slMan.Permissions.Network) != 1 || slMan.Permissions.Network[0] != "127.0.0.1:8080" {
		t.Fatalf("c2-sliver permissions.network = %v", slMan.Permissions.Network)
	}
	slEnvFile, _ := plugin.PluginEnvFile(home, "c2-sliver")
	if stored, rerr := plugin.ReadPluginEnv(home, "c2-sliver"); rerr != nil || stored["SLIVER_BRIDGE_TOKEN"] != bridgeToken || stored["SLIVER_CONFIG"] != realCfgPath || !filepath.IsAbs(stored["SLIVER_CONFIG"]) || stored["SLIVER_BRIDGE_URL"] != "http://127.0.0.1:8080" {
		t.Fatalf("stored sliver env mismatch or non-absolute SLIVER_CONFIG (err=%v)", rerr)
	}
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "doctor", "c2-sliver", "--task", taskRef)
	uxMustOK(t, res, "plugin doctor c2-sliver")
	uxMustContain(t, res, "plugin doctor c2-sliver", "Result: USABLE", "SLIVER_CONFIG: set (stored, hidden)", "SLIVER_BRIDGE_URL: set (stored, hidden)", "SLIVER_BRIDGE_TOKEN: set (stored, hidden)", "✓ task-authorization")
	if strings.Contains(res.stdout+res.stderr, bridgeToken) || strings.Contains(res.stdout+res.stderr, "cfg-token-secret") {
		t.Fatalf("sliver doctor output leaked a secret:\n%s\n%s", res.stdout, res.stderr)
	}
	res = runCLI(t, home, uxClearPluginEnv, "plugin", "doctor", "c2-sliver", "--task", taskRef, "--json")
	uxMustOK(t, res, "plugin doctor c2-sliver --json")
	if strings.Contains(res.stdout, bridgeToken) || strings.Contains(res.stdout, "cfg-token-secret") {
		t.Fatalf("sliver doctor --json leaked a secret:\n%s", res.stdout)
	}
	// Corrupt Sliver cfg is rejected without echoing content.
	badCfg := filepath.Join(t.TempDir(), "bad.cfg")
	if err := os.WriteFile(badCfg, []byte(`{"secret":"corrupt-sliver-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, home, nil, "plugin", "setup", "c2-sliver", "--config", badCfg, "--bridge-url", "http://127.0.0.1:8080", "--task", taskRef, "--no-store")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not a valid Sliver operator config") || strings.Contains(res.stderr, "corrupt-sliver-secret") {
		t.Fatalf("corrupt sliver config should be rejected without echo: exit=%d stderr=%s", res.exitCode, res.stderr)
	}

	// Removing the plugin removes its stored env file too.
	res = runCLI(t, home, nil, "plugin", "remove", "c2-sliver")
	uxMustOK(t, res, "plugin remove c2-sliver")
	uxMustContain(t, res, "plugin remove c2-sliver", "Removed plugin c2-sliver v1.0.0", "plugin-env secrets")
	if _, serr := os.Stat(slEnvFile); !os.IsNotExist(serr) {
		t.Fatalf("remove left the plugin-env file behind: %v", serr)
	}

	// CLI --no-store on a fresh home exports every required var (nothing was
	// persisted), and a second --no-store without an env file still has no
	// "existing env remains" warning.
	noStoreHome := t.TempDir()
	noStoreTask := newTask(t, noStoreHome, "Plugin UX no-store exports", "127.0.0.1")
	res = runCLI(t, noStoreHome, uxClearPluginEnv, "plugin", "setup", "c2-caldera", "--url", "http://127.0.0.1:8888", "--task", noStoreTask, "--no-store")
	uxMustOK(t, res, "plugin setup --no-store fresh")
	uxMustContain(t, res, "plugin setup --no-store fresh",
		"export CALDERA_API_KEY=<your Caldera API key>", "export CALDERA_URL='http://127.0.0.1:8888'",
		"--no-store: nothing was stored", "CALDERA_API_KEY is not set")
	if _, serr := os.Stat(filepath.Join(noStoreHome, "plugin-env")); !os.IsNotExist(serr) {
		t.Fatalf("--no-store fresh wrote plugin-env: %v", serr)
	}

	// CLI ~/config: expanded via HOME (the operator's OS home), resolved to an
	// absolute path at setup time.
	opHome := t.TempDir()
	if err := os.WriteFile(filepath.Join(opHome, "operator.cfg"), []byte(uxSliverCfgJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	tildeHome := t.TempDir()
	tildeTask := newTask(t, tildeHome, "Plugin UX tilde config", "127.0.0.1")
	res = runCLI(t, tildeHome, append([]string{"HOME=" + opHome}, uxClearPluginEnv...), "plugin", "setup", "c2-sliver", "--config", "~/operator.cfg", "--bridge-url", "http://127.0.0.1:8080", "--task", tildeTask, "--no-store")
	uxMustOK(t, res, "plugin setup c2-sliver ~/config --no-store")
	uxMustContain(t, res, "plugin setup c2-sliver ~/config --no-store",
		"sliver config: "+filepath.Join(opHome, "operator.cfg"),
		"export SLIVER_CONFIG='"+filepath.Join(opHome, "operator.cfg")+"'",
		"export SLIVER_BRIDGE_URL='http://127.0.0.1:8080'", "export SLIVER_BRIDGE_TOKEN=<optional bearer token>")
	if _, serr := os.Stat(filepath.Join(tildeHome, "plugin-env")); !os.IsNotExist(serr) {
		t.Fatalf("tilde --no-store wrote plugin-env: %v", serr)
	}
}

// TestPluginUXKeygenSignPackBundleCLIEndToEnd covers the operator signing
// toolchain: keygen → sign (detached, outside the package) → pack
// (.pwnterm-plugin bundle) → use/install bundle (verified, signed, no flags) →
// tamper rejection → loose dir/zip still require --sha256 and signature.
func TestPluginUXKeygenSignPackBundleCLIEndToEnd(t *testing.T) {
	home := t.TempDir()
	taskRef := newTask(t, home, "Plugin UX bundle E2E", "example.test")
	issueKey := uxIssueKey(t, home, taskRef)

	// Work on a copy of an embedded example (never the repo tree).
	work := t.TempDir()
	pkgDir := filepath.Join(work, "mcp-cve-kb")
	if err := plugin.ExtractBundledPlugin("mcp-cve-kb", pkgDir); err != nil {
		t.Fatalf("ExtractDemo: %v", err)
	}

	// keygen: default name + explicit name, permissions, refusal to overwrite.
	res := runCLI(t, home, nil, "plugin", "keygen", "--name", "uxkey")
	uxMustOK(t, res, "plugin keygen")
	uxMustContain(t, res, "plugin keygen", "Generated Ed25519 plugin signing key", "fingerprint:", "uxkey.key", "uxkey.pub")
	privPath := filepath.Join(home, "plugin-keys", "uxkey.key")
	pubPath := filepath.Join(home, "plugin-keys", "uxkey.pub")
	for _, p := range []string{privPath, pubPath} {
		info, serr := os.Stat(p)
		if serr != nil {
			t.Fatalf("keygen did not create %s: %v", p, serr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", p, info.Mode().Perm())
		}
	}
	pubRaw, err := os.ReadFile(pubPath)
	if err != nil || len(pubRaw) != 32 {
		t.Fatalf("public key = %d bytes err=%v, want raw 32-byte Ed25519", len(pubRaw), err)
	}
	res = runCLI(t, home, nil, "plugin", "keygen", "--name", "uxkey")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "--force") {
		t.Fatalf("keygen overwrite should be refused: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "keygen", "--name", "uxkey", "--force")
	uxMustOK(t, res, "plugin keygen --force")
	// The rotated public key changed; re-read for the rest of the test.
	pubRaw, err = os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubRaw) != 32 {
		t.Fatalf("rotated public key = %d bytes, want 32", len(pubRaw))
	}

	// sign: detached signature written OUTSIDE the package by default.
	res = runCLI(t, home, nil, "plugin", "sign", pkgDir, "--key", "uxkey")
	uxMustOK(t, res, "plugin sign")
	uxMustContain(t, res, "plugin sign", "Signed plugin mcp-cve-kb v1.0.0", "ed25519 key=", "signature:", "manifestSha256:", "sha256:")
	sigPath := pkgDir + ".sig"
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil || len(sigBytes) != 64 {
		t.Fatalf("detached signature %s = %d bytes err=%v, want 64", sigPath, len(sigBytes), err)
	}
	if _, serr := os.Stat(filepath.Join(pkgDir, "mcp-cve-kb.sig")); !os.IsNotExist(serr) {
		t.Fatalf("signature was written inside the package dir: %v", serr)
	}
	res = runCLI(t, home, nil, "plugin", "sign", pkgDir, "--key", "uxkey", "--out", filepath.Join(pkgDir, "bad.sig"))
	if res.exitCode == 0 || !strings.Contains(res.stderr, "OUTSIDE") {
		t.Fatalf("sign --out inside package should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "sign", pkgDir, "--key", "missing-key")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "keygen") {
		t.Fatalf("sign with missing key should hint keygen: exit=%d stderr=%s", res.exitCode, res.stderr)
	}

	// pack: .pwnterm-plugin bundle; refuses overwrite without --force.
	bundlePath := filepath.Join(work, "mcp-cve-kb.pwnterm-plugin")
	res = runCLI(t, home, nil, "plugin", "pack", pkgDir, "--key", "uxkey", "--out", bundlePath)
	uxMustOK(t, res, "plugin pack")
	uxMustContain(t, res, "plugin pack", "Packed plugin mcp-cve-kb v1.0.0", "packageSha256:", "signer: ed25519 key=", "official=false", "accepted at use/install when it matches a local plugin-keys/*.pub or an explicit --pubkey")
	bundleInfo, err := os.Stat(bundlePath)
	if err != nil || bundleInfo.Size() == 0 {
		t.Fatalf("bundle not written: %v", err)
	}
	res = runCLI(t, home, nil, "plugin", "pack", pkgDir, "--key", "uxkey", "--out", bundlePath)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "--force") {
		t.Fatalf("pack overwrite should be refused: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "pack", pkgDir, "--key", "uxkey", "--out", bundlePath, "--force")
	uxMustOK(t, res, "plugin pack --force")
	res = runCLI(t, home, nil, "plugin", "hash", bundlePath)
	uxMustOK(t, res, "plugin hash bundle")
	hashOut := strings.TrimSpace(res.stdout)
	const hashLabel = "packageSha256: "
	if !strings.HasPrefix(hashOut, hashLabel) {
		t.Fatalf("plugin hash bundle = %q, want explicit %q label (not a bare/ambiguous digest)", hashOut, hashLabel)
	}
	bundleSHA := strings.TrimSpace(strings.TrimPrefix(hashOut, hashLabel))
	if len(bundleSHA) != 64 {
		t.Fatalf("plugin hash bundle = %q, want 64-hex package sha256 after label", hashOut)
	}

	// Another operator key (for mismatched --pubkey pin tests).
	res = runCLI(t, home, nil, "plugin", "keygen", "--name", "other")
	uxMustOK(t, res, "plugin keygen --name other")
	otherPubPath := filepath.Join(home, "plugin-keys", "other.pub")
	res = runCLI(t, home, nil, "plugin", "keygen", "--name", "other", "--force")
	uxMustOK(t, res, "plugin keygen --name other --force")

	// ---- same-home zero-friction: signer matches a local <home>/plugin-keys/*.pub ----
	res = runCLI(t, home, nil, "plugin", "use", bundlePath, "--task", taskRef, "--dry-run")
	uxMustOK(t, res, "plugin use bundle local-key dry-run")
	uxMustContain(t, res, "plugin use bundle local-key dry-run", "Dry run", "Bundle verified", "signer matches local operator key", "would allow plugin mcp-cve-kb for task", "mcp__mcp-cve-kb__lookup-cve")
	res = runCLI(t, home, nil, "plugin", "use", bundlePath, "--task", taskRef)
	uxMustOK(t, res, "plugin use bundle local-key")
	uxMustContain(t, res, "plugin use bundle local-key", "Installed plugin mcp-cve-kb v1.0.0 (stdio-mcp) from bundle", "signer trust:", "signer matches local operator key", "AUTHORIZED", "What's now available")
	res = runCLI(t, home, nil, "plugin", "verify", "mcp-cve-kb")
	uxMustOK(t, res, "verify same-home local-key bundle install")
	uxMustContain(t, res, "verify same-home local-key bundle install", "signatureOk=true")

	// ---- use bundle on a fresh home + task (external signer needs --pubkey) ----
	home2 := t.TempDir()
	taskRef2 := newTask(t, home2, "Plugin UX bundle use", "example.test")
	issueKey2 := uxIssueKey(t, home2, taskRef2)
	// Unknown external signer, executable kind, no --pubkey → rejected with the
	// fingerprint and a --pubkey hint; nothing installed.
	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not a local operator key") || !strings.Contains(res.stderr, "--pubkey") || !strings.Contains(res.stderr, "ed25519") && !strings.Contains(res.stderr, "signer key") {
		t.Fatalf("unknown-signer executable bundle should be rejected with --pubkey hint: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home2, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("rejected unknown-signer bundle use wrote plugin-lock.json: %v", err)
	}
	// Wrong --pubkey pin (different key) → rejected with both key ids.
	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2, "--pubkey", otherPubPath)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "does not match the bundle signer") {
		t.Fatalf("mismatched --pubkey pin should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	// Wrong --sha256 pin → rejected.
	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2, "--pubkey", pubPath, "--sha256", strings.Repeat("0", 64))
	if res.exitCode == 0 || !strings.Contains(res.stderr, "does not match the bundle package digest") {
		t.Fatalf("wrong --sha256 bundle pin should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home2, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("rejected bundle pins wrote plugin-lock.json: %v", err)
	}

	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2, "--pubkey", pubPath, "--dry-run")
	uxMustOK(t, res, "plugin use bundle --dry-run")
	uxMustContain(t, res, "plugin use bundle --dry-run", "Dry run", "Bundle verified", "signer: ed25519 key=", "explicit --pubkey pin", "would allow plugin mcp-cve-kb for task", "mcp__mcp-cve-kb__lookup-cve")
	if _, err := os.Stat(filepath.Join(home2, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run bundle use wrote plugin-lock.json: %v", err)
	}
	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2, "--pubkey", pubPath)
	uxMustOK(t, res, "plugin use bundle")
	uxMustContain(t, res, "plugin use bundle", "Installed plugin mcp-cve-kb v1.0.0 (stdio-mcp) from bundle", "bundle-provided key", "signer fingerprint:", "explicit --pubkey pin", "AUTHORIZED", "What's now available", "mcp__mcp-cve-kb__lookup-cve")
	lock := uxReadLock(t, home2)
	bEntry := lock.Plugins["mcp-cve-kb"]
	if bEntry.SourceType != "bundle" || bEntry.Source != bundlePath {
		t.Fatalf("bundle lock entry source = %q (%s), want bundle %s", bEntry.Source, bEntry.SourceType, bundlePath)
	}
	if !bEntry.Enabled || bEntry.SignatureStatus != plugin.SignatureVerified || bEntry.SignatureOfficial || bEntry.SignerKeyID == "" || bEntry.SignerPublicKey == "" {
		t.Fatalf("bundle lock entry = %+v", bEntry)
	}
	if bEntry.ArchiveSHA256 != bundleSHA {
		t.Fatalf("bundle lock ArchiveSHA256 = %s, want bundled package sha256 %s", bEntry.ArchiveSHA256, bundleSHA)
	}
	res = runCLI(t, home2, nil, "plugin", "verify", "mcp-cve-kb")
	uxMustOK(t, res, "verify bundle-installed plugin")
	uxMustContain(t, res, "verify bundle-installed plugin", "signatureOk=true")
	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2, "--pubkey", pubPath)
	uxMustOK(t, res, "plugin use bundle again")
	uxMustContain(t, res, "plugin use bundle again", "matches the installed package", "no reinstall", "AUTHORIZED")
	// Matching --sha256 pin (from `plugin hash <bundle>`) is accepted.
	res = runCLI(t, home2, nil, "plugin", "use", bundlePath, "--task", taskRef2, "--pubkey", pubPath, "--sha256", bundleSHA)
	uxMustOK(t, res, "plugin use bundle matching --sha256 pin")
	uxMustContain(t, res, "plugin use bundle matching --sha256 pin", "matches the installed package", "AUTHORIZED")
	res = runCLI(t, home2, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef2)
	uxMustOK(t, res, "doctor bundle-installed plugin")
	uxMustContain(t, res, "doctor bundle-installed plugin", "Result: USABLE", "✓ task-authorization")
	res = runCLI(t, home2, nil, "plugin", "inspect", "mcp-cve-kb", "--task", taskRef2)
	uxMustOK(t, res, "inspect bundle-installed plugin")
	uxMustContain(t, res, "inspect bundle-installed plugin", "task auth: AUTHORIZED", "official=false", "tools:")

	// ---- plugin install <bundle> on another fresh home ----
	home3 := t.TempDir()
	// Unknown external signer via `plugin install` is rejected too.
	res = runCLI(t, home3, nil, "plugin", "install", bundlePath)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not a local operator key") || !strings.Contains(res.stderr, "--pubkey") {
		t.Fatalf("install unknown-signer executable bundle should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home3, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("rejected unknown-signer bundle install wrote plugin-lock.json: %v", err)
	}
	res = runCLI(t, home3, nil, "plugin", "install", bundlePath, "--pubkey", pubPath)
	uxMustOK(t, res, "plugin install bundle")
	uxMustContain(t, res, "plugin install bundle", "Installed plugin mcp-cve-kb v1.0.0 (stdio-mcp) from bundle", "bundle-provided key", "never official", "signer fingerprint:", "explicit --pubkey pin", "state:          disabled")
	res = runCLI(t, home3, nil, "plugin", "install", bundlePath, "--pubkey", pubPath, "--sha256", strings.Repeat("a", 64))
	if res.exitCode == 0 || !strings.Contains(res.stderr, "does not match the bundle package digest") {
		t.Fatalf("install bundle with wrong --sha256 should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home3, nil, "plugin", "install", bundlePath, "--pubkey", pubPath)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "already installed") {
		t.Fatalf("second install bundle should fail: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	// Matching pins on a fresh home → install works.
	homePinned := t.TempDir()
	res = runCLI(t, homePinned, nil, "plugin", "install", bundlePath, "--pubkey", pubPath, "--sha256", bundleSHA)
	uxMustOK(t, res, "plugin install bundle with matching pins")
	uxMustContain(t, res, "plugin install bundle with matching pins", "Installed plugin mcp-cve-kb", "explicit --pubkey pin")
	if lock3 := uxReadLock(t, home3); !lock3.Plugins["mcp-cve-kb"].Enabled {
		res = runCLI(t, home3, nil, "plugin", "use", "mcp-cve-kb")
		uxMustOK(t, res, "plugin use installed-bundle id")
		uxMustContain(t, res, "plugin use installed-bundle id", "enabled now", "What's now available")
	}

	// ---- tampered bundles are rejected by use and install ----
	entries := uxReadZip(t, bundlePath)
	tamperedManifest := map[string][]byte{}
	for k, v := range entries {
		tamperedManifest[k] = append([]byte(nil), v...)
	}
	tamperedManifest["plugin/"+plugin.ManifestFileName] = append(tamperedManifest["plugin/"+plugin.ManifestFileName], []byte(" ")...)
	tamperManifestPath := filepath.Join(work, "tampered-manifest.pwnterm-plugin")
	uxWriteZip(t, tamperManifestPath, tamperedManifest)
	tamperedHash := map[string][]byte{}
	for k, v := range entries {
		tamperedHash[k] = append([]byte(nil), v...)
	}
	var meta plugin.BundleManifest
	if err := json.Unmarshal(tamperedHash["bundle.json"], &meta); err != nil {
		t.Fatal(err)
	}
	meta.PackageSHA256 = strings.Repeat("0", 64)
	metaRaw, _ := json.Marshal(meta)
	tamperedHash["bundle.json"] = metaRaw
	tamperHashPath := filepath.Join(work, "tampered-hash.pwnterm-plugin")
	uxWriteZip(t, tamperHashPath, tamperedHash)

	for _, tc := range []struct{ name, path, want string }{
		{"manifest", tamperManifestPath, "signature"},
		{"hash", tamperHashPath, "packageSha256 mismatch"},
	} {
		homeTamper := t.TempDir()
		res = runCLI(t, homeTamper, nil, "plugin", "use", tc.path)
		if res.exitCode == 0 || !strings.Contains(strings.ToLower(res.stderr), strings.ToLower(tc.want)) {
			t.Fatalf("use tampered bundle (%s): exit=%d stderr=%s", tc.name, res.exitCode, res.stderr)
		}
		res = runCLI(t, homeTamper, nil, "plugin", "install", tc.path)
		if res.exitCode == 0 || !strings.Contains(strings.ToLower(res.stderr), strings.ToLower(tc.want)) {
			t.Fatalf("install tampered bundle (%s): exit=%d stderr=%s", tc.name, res.exitCode, res.stderr)
		}
		if _, err := os.Stat(filepath.Join(homeTamper, "plugin-lock.json")); !os.IsNotExist(err) {
			t.Fatalf("tampered bundle (%s) left a lockfile: %v", tc.name, err)
		}
	}

	// ---- content pack + unknown external signer: allowed, fingerprint printed ----
	contentDir := filepath.Join(work, "report-ux")
	if err := plugin.ExtractBundledPlugin("report-executive-brief", contentDir); err != nil {
		t.Fatal(err)
	}
	contentRes, cerr := plugin.PackBundle(plugin.PackOptions{Source: contentDir, KeyRef: "uxkey", Home: home})
	if cerr != nil {
		t.Fatalf("PackBundle content: %v", cerr)
	}
	contentHome := t.TempDir()
	contentTask := newTask(t, contentHome, "Plugin UX content bundle", "example.test")
	res = runCLI(t, contentHome, nil, "plugin", "use", contentRes.BundlePath, "--task", contentTask, "--dry-run")
	uxMustOK(t, res, "plugin use content bundle unknown signer dry-run")
	uxMustContain(t, res, "plugin use content bundle unknown signer dry-run", "Bundle verified", "ed25519 key="+contentRes.SignerKeyID, "unknown signer", "content pack", "would allow plugin report-executive-brief for task")
	// A mismatched --pubkey pin is still rejected for a content pack.
	res = runCLI(t, contentHome, nil, "plugin", "use", contentRes.BundlePath, "--task", contentTask, "--pubkey", otherPubPath)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "does not match the bundle signer") {
		t.Fatalf("content bundle with mismatched --pubkey should be rejected: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, contentHome, nil, "plugin", "use", contentRes.BundlePath, "--task", contentTask)
	uxMustOK(t, res, "plugin use content bundle unknown signer")
	uxMustContain(t, res, "plugin use content bundle unknown signer", "Installed plugin report-executive-brief", "signer fingerprint:", "unknown signer", "content pack", "AUTHORIZED")
	res = runCLI(t, contentHome, nil, "plugin", "verify", "report-executive-brief")
	uxMustOK(t, res, "verify content bundle install")
	uxMustContain(t, res, "verify content bundle install", "signatureOk=true")

	// ---- loose dir/zip still require --sha256 and signature flags ----
	home4 := t.TempDir()
	taskRef4 := newTask(t, home4, "Plugin UX loose dir", "example.test")
	issueKey4 := uxIssueKey(t, home4, taskRef4)
	looseDir := filepath.Join(work, "loose-mcp")
	if err := plugin.ExtractBundledPlugin("mcp-cve-kb", looseDir); err != nil {
		t.Fatal(err)
	}
	loosePin, err := plugin.ComputeDirSHA256(looseDir)
	if err != nil {
		t.Fatal(err)
	}
	looseSig := filepath.Join(work, "loose.sig")
	res = runCLI(t, home, nil, "plugin", "sign", looseDir, "--key", "uxkey", "--out", looseSig)
	uxMustOK(t, res, "sign loose dir")

	res = runCLI(t, home4, nil, "plugin", "use", looseDir, "--task", taskRef4)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "--sha256") {
		t.Fatalf("loose dir use without --sha256 should fail: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home4, nil, "plugin", "use", looseDir, "--sha256", loosePin, "--task", taskRef4)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "signature is required") {
		t.Fatalf("unsigned loose executable should fail: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home4, nil, "plugin", "use", looseDir, "--sha256", strings.Repeat("0", 64), "--signature", looseSig, "--pubkey", pubPath, "--task", taskRef4)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "SHA-256") {
		t.Fatalf("loose dir wrong pin should fail: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home4, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("failed loose use wrote plugin-lock.json: %v", err)
	}

	res = runCLI(t, home4, nil, "plugin", "use", looseDir, "--sha256", loosePin, "--signature", looseSig, "--pubkey", pubPath, "--task", taskRef4, "--dry-run")
	uxMustOK(t, res, "loose use --dry-run")
	uxMustContain(t, res, "loose use --dry-run", "Dry run", "Verified dir package: plugin mcp-cve-kb", "would install", "would allow plugin mcp-cve-kb for task", "mcp__mcp-cve-kb__lookup-cve")
	if _, err := os.Stat(filepath.Join(home4, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("loose use --dry-run wrote plugin-lock.json: %v", err)
	}
	res = runCLI(t, home4, nil, "plugin", "use", looseDir, "--sha256", loosePin, "--signature", looseSig, "--pubkey", pubPath, "--task", taskRef4)
	uxMustOK(t, res, "loose use")
	uxMustContain(t, res, "loose use", "Installed plugin mcp-cve-kb v1.0.0 (stdio-mcp) from dir", "AUTHORIZED", "signature: verified (ed25519", "mcp__mcp-cve-kb__lookup-cve")
	// (the signature above is an operator key: official must be false)
	if strings.Contains(res.stdout, "official=true") {
		t.Fatalf("operator-key loose install recorded as official:\n%s", res.stdout)
	}
	res = runCLI(t, home4, nil, "plugin", "use", looseDir, "--sha256", loosePin, "--signature", looseSig, "--pubkey", pubPath, "--task", taskRef4)
	uxMustOK(t, res, "loose use again")
	uxMustContain(t, res, "loose use again", "matches the installed package", "no reinstall")

	_ = issueKey
	_ = issueKey2
	_ = issueKey4
}
