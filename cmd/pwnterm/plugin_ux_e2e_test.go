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
func TestPluginUXDemoCLIEndToEnd(t *testing.T) {
	home := t.TempDir()
	taskRef := newTask(t, home, "Plugin UX demo E2E", "example.test")
	issueKey := uxIssueKey(t, home, taskRef)
	_ = issueKey

	// Empty list points at the embedded demo catalog.
	res := runCLI(t, home, nil, "plugin", "list")
	uxMustOK(t, res, "plugin list (empty)")
	uxMustContain(t, res, "plugin list (empty)", "No plugins installed", "plugin examples")

	// examples: all six demos with kind/requirements/state/suggested command.
	res = runCLI(t, home, nil, "plugin", "examples")
	uxMustOK(t, res, "plugin examples")
	uxMustContain(t, res, "plugin examples",
		"Embedded demo plugins (6)", "c2-caldera", "c2-mock", "c2-sliver", "mcp-cve-kb", "playbook-authz-review", "report-executive-brief",
		"requirements:", "CALDERA_API_KEY", "SLIVER_CONFIG", "state:        not installed", "pwnterm plugin demo c2-mock --task <task-ref>")
	res = runCLI(t, home, nil, "plugin", "examples", "--json")
	uxMustOK(t, res, "plugin examples --json")
	var demoJSON []map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &demoJSON); err != nil {
		t.Fatalf("plugin examples --json is not JSON: %v\n%s", err, res.stdout)
	}
	if len(demoJSON) != 6 {
		t.Fatalf("plugin examples --json has %d entries, want 6", len(demoJSON))
	}

	// --dry-run: plan only, no lockfile, no package dir.
	res = runCLI(t, home, nil, "plugin", "demo", "c2-mock", "--task", taskRef, "--dry-run")
	uxMustOK(t, res, "plugin demo --dry-run")
	uxMustContain(t, res, "plugin demo --dry-run", "Dry run", "would install demo c2-mock", "would allow plugin c2-mock for task", "would enable")
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("dry-run wrote plugin-lock.json: %v", err)
	}
	// Bad --task fails BEFORE any mutation (no install, no lockfile).
	res = runCLI(t, home, nil, "plugin", "demo", "c2-mock", "--task", "PWN-999999")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not found") {
		t.Fatalf("demo with bad task should fail with not-found: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("bad-task demo wrote plugin-lock.json: %v", err)
	}

	// One-step demo: install + enable + task allow.
	res = runCLI(t, home, nil, "plugin", "demo", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin demo c2-mock")
	uxMustContain(t, res, "plugin demo c2-mock",
		"Installed demo c2-mock v1.0.0 from the embedded catalog", "local demo key", "official=false",
		"embedded demo catalog", "What's now available", "c2_list_sessions", "AUTHORIZED",
		"Next prompt: ask the agent to run `c2_list_sessions`")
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

	// Idempotent: second demo skips reinstall (no replace), same install time.
	res = runCLI(t, home, nil, "plugin", "demo", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "second plugin demo c2-mock")
	uxMustContain(t, res, "second plugin demo c2-mock", "already installed", "skipped reinstall (no replace)", "verified and reused", "AUTHORIZED")
	lock2 := uxReadLock(t, home)
	if !lock2.Plugins["c2-mock"].InstalledAt.Equal(entry.InstalledAt) {
		t.Fatalf("second demo reinstalled c2-mock: %v -> %v", entry.InstalledAt, lock2.Plugins["c2-mock"].InstalledAt)
	}

	// plugin use on the installed id: dry-run plan then real idempotent enable+allow.
	res = runCLI(t, home, nil, "plugin", "use", "c2-mock", "--task", taskRef, "--dry-run")
	uxMustOK(t, res, "plugin use c2-mock --dry-run")
	uxMustContain(t, res, "plugin use c2-mock --dry-run", "Dry run", "already authorized", "What would be available")
	res = runCLI(t, home, nil, "plugin", "use", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin use c2-mock")
	uxMustContain(t, res, "plugin use c2-mock", "already enabled", "AUTHORIZED (already allowed", "no package changes", "What's now available")

	// inspect: concise summary (not a raw manifest dump).
	res = runCLI(t, home, nil, "plugin", "inspect", "c2-mock", "--task", taskRef)
	uxMustOK(t, res, "plugin inspect c2-mock")
	uxMustContain(t, res, "plugin inspect c2-mock", "c2: provider=mock", "task auth: AUTHORIZED", "permissions:", "signature: verified", "official=false")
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

	// doctor: usable for the task; missing demo diagnosed before install.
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
		t.Fatalf("doctor for a missing demo should exit non-zero:\n%s", res.stdout)
	}
	if !strings.Contains(res.stdout, "✗ installed") || !strings.Contains(res.stdout, "pwnterm plugin demo mcp-cve-kb --task "+taskRef) {
		t.Fatalf("doctor missing-plugin output:\n%s\nstderr:%s", res.stdout, res.stderr)
	}
	// doctor --json is machine-readable and exits non-zero when unusable.
	res = runCLI(t, home, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef, "--json")
	if res.exitCode == 0 {
		t.Fatal("doctor --json for missing demo exited 0")
	}
	var docJSON map[string]any
	if err := json.Unmarshal([]byte(res.stdout), &docJSON); err != nil {
		t.Fatalf("doctor --json invalid: %v\n%s", err, res.stdout)
	}
	if docJSON["usable"] != false || docJSON["installed"] != false {
		t.Fatalf("doctor --json = %v", docJSON)
	}

	// Second demo: mcp-cve-kb, task allowed.
	res = runCLI(t, home, nil, "plugin", "demo", "mcp-cve-kb", "--task", taskRef)
	uxMustOK(t, res, "plugin demo mcp-cve-kb")
	uxMustContain(t, res, "plugin demo mcp-cve-kb", "Installed demo mcp-cve-kb", "AUTHORIZED", "mcp__mcp-cve-kb__lookup-cve", "mcp__mcp-cve-kb__search-cves")
	res = runCLI(t, home, nil, "plugin", "doctor", "mcp-cve-kb", "--task", taskRef)
	uxMustOK(t, res, "plugin doctor mcp-cve-kb")
	uxMustContain(t, res, "plugin doctor mcp-cve-kb", "Result: USABLE", "✓ task-authorization")
	// examples now reports installed/enabled state for both demos.
	res = runCLI(t, home, nil, "plugin", "examples")
	uxMustOK(t, res, "plugin examples (installed)")
	uxMustContain(t, res, "plugin examples (installed)", "installed, enabled")

	// No automatic install: `use <id>` and `doctor` never install a missing
	// plugin or a demo; a fresh home stays untouched.
	freshHome := t.TempDir()
	res = runCLI(t, freshHome, nil, "plugin", "use", "c2-mock")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not installed") || !strings.Contains(res.stderr, "plugin demo c2-mock") {
		t.Fatalf("use on missing plugin should fail with demo hint: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, freshHome, nil, "plugin", "doctor", "c2-mock")
	if res.exitCode == 0 || !strings.Contains(res.stdout, "pwnterm plugin demo c2-mock") {
		t.Fatalf("doctor on missing plugin should exit non-zero with demo hint: exit=%d stdout=%s", res.exitCode, res.stdout)
	}
	if _, err := os.Stat(filepath.Join(freshHome, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("use/doctor on a missing plugin auto-installed it: %v", err)
	}

	// --yes is still rejected for every new operator-only mutation path.
	for _, args := range [][]string{
		{"plugin", "demo", "c2-mock", "--yes"},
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

	// demo without --task on an installed plugin: no task grant, exact next command.
	res = runCLI(t, home, nil, "plugin", "demo", "c2-mock")
	uxMustOK(t, res, "plugin demo c2-mock no task")
	uxMustContain(t, res, "plugin demo c2-mock no task", "not granted (no --task given)", "Next: pwnterm plugin use c2-mock --task <task-ref>")

	// Tamper the installed mcp-cve-kb: verify fails, doctor says remove/reinstall,
	// and demo fails closed (does NOT silently reinstall/replace).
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
	res = runCLI(t, home, nil, "plugin", "demo", "mcp-cve-kb", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "remove") {
		t.Fatalf("demo on tampered install should fail closed: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	afterTamper, _ := os.ReadFile(manifestPath)
	if !bytes.Equal(afterTamper, append(append([]byte(nil), origManifest...), '\n')) {
		t.Fatal("demo silently replaced the tampered installed package")
	}

	// Unknown demo / unknown installed id errors.
	res = runCLI(t, home, nil, "plugin", "demo", "no-such-demo")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "unknown demo") || !strings.Contains(res.stderr, "plugin examples") {
		t.Fatalf("unknown demo error: exit=%d stderr=%s", res.exitCode, res.stderr)
	}
	res = runCLI(t, home, nil, "plugin", "use", "no-such-plugin")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not installed") || !strings.Contains(res.stderr, "plugin examples") {
		t.Fatalf("unknown plugin use error: exit=%d stderr=%s", res.exitCode, res.stderr)
	}

	// Stale help text is gone and the new commands are documented.
	res = runCLI(t, home, nil, "plugin", "--help")
	uxMustOK(t, res, "plugin --help")
	uxMustContain(t, res, "plugin --help", "plugin examples", "plugin demo", "plugin use", "plugin doctor", "plugin pack")
	if strings.Contains(res.stdout, "never sufficient") || strings.Contains(res.stdout, "not supported in v3.3") {
		t.Fatalf("plugin --help still has stale text:\n%s", res.stdout)
	}
	res = runCLI(t, home, nil, "plugin", "help")
	uxMustOK(t, res, "plugin help")
	uxMustContain(t, res, "plugin help", "plugin examples", "plugin demo", "plugin doctor")
	res = runCLI(t, home, nil, "plugin", "install", "--help")
	uxMustOK(t, res, "plugin install --help")
	if strings.Contains(res.stdout, "never sufficient") {
		t.Fatalf("plugin install --help still says --pubkey is never sufficient:\n%s", res.stdout)
	}
	uxMustContain(t, res, "plugin install --help", "OS sandbox", ".pwnterm-plugin")

	// Sentinel: every new operator-only subcommand fails closed under
	// PWNTERM_AGENT_SUBPROCESS=1 and writes nothing.
	sentinelHome := t.TempDir()
	sentinel := []string{"PWNTERM_AGENT_SUBPROCESS=1"}
	for _, args := range [][]string{
		{"plugin", "examples"},
		{"plugin", "demo", "c2-mock"},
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
		t.Fatalf("sentinel-guarded demo wrote plugin-lock.json: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sentinelHome, "plugin-keys")); !os.IsNotExist(err) {
		t.Fatalf("sentinel-guarded keygen wrote plugin-keys: %v", err)
	}
	// Without the sentinel the same fresh home works (demo no-task path).
	res = runCLI(t, sentinelHome, nil, "plugin", "demo", "c2-mock")
	uxMustOK(t, res, "plugin demo c2-mock (fresh home, no task)")
	uxMustContain(t, res, "plugin demo c2-mock (fresh home, no task)", "not granted (no --task given)", "Next: pwnterm plugin use c2-mock --task <task-ref>")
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
	if err := plugin.ExtractDemo("mcp-cve-kb", pkgDir); err != nil {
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
	if err := plugin.ExtractDemo("report-executive-brief", contentDir); err != nil {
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
	if err := plugin.ExtractDemo("mcp-cve-kb", looseDir); err != nil {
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
