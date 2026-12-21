package main_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/plugin"
)

func pluginE2EWriteFile(t *testing.T, dir, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func pluginE2EManifest(t *testing.T, dir string, m plugin.Manifest, files map[string][]byte) string {
	t.Helper()
	m.Files = map[string]string{}
	for rel, data := range files {
		m.Files[rel] = plugin.SHA256Bytes(data)
		pluginE2EWriteFile(t, dir, rel, data)
	}
	raw, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	pluginE2EWriteFile(t, dir, plugin.ManifestFileName, raw)
	digest, err := plugin.ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func pluginE2EZipDir(t *testing.T, dir string) (zipPath, sha string) {
	t.Helper()
	zipPath = filepath.Join(t.TempDir(), "plugin.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			return rerr
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		w, cerr := zw.Create(filepath.ToSlash(rel))
		if cerr != nil {
			return cerr
		}
		_, werr = w.Write(data)
		return werr
	})
	if err != nil {
		t.Fatalf("zip dir: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := plugin.SHA256File(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	return zipPath, sum
}

// TestPluginCLIContentPackEndToEnd drives the real binary through the operator
// plugin lifecycle: hash -> install -> enable -> task allow -> report render ->
// disable blocks -> tamper detected -> remove. It also proves there is no
// --yes/--allow-unsigned bypass and that unsigned executable kinds are rejected.
func TestPluginCLIContentPackEndToEnd(t *testing.T) {
	home := t.TempDir()
	taskRef := newTask(t, home, "Plugin CLI content-pack E2E", "example.test")
	store := openStore(t, home)
	if _, err := store.CreateFinding(t.Context(), platform.Finding{
		TaskID: taskRef, Title: "Plugin E2E finding", Severity: platform.SeverityHigh,
		Status: platform.FindingCandidate, Target: "example.test",
	}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	// ---- playbook content pack ----
	pdir := t.TempDir()
	skill := "---\nname: e2e-playbook\ndescription: E2E plugin playbook\ntriggers: alpha\n---\n\n# e2e-playbook\n\nE2E_SKILL_BODY\n"
	pdigest := pluginE2EManifest(t, pdir, plugin.Manifest{
		SchemaVersion: 1, ID: "e2e-playbook", Version: "1.0.0", Name: "E2E playbook",
		Kind: plugin.KindPlaybook, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"playbook"}, Playbook: &plugin.PlaybookSpec{Skill: "SKILL.md"},
	}, map[string][]byte{"SKILL.md": []byte(skill)})

	res := runCLI(t, home, nil, "plugin", "hash", pdir)
	if res.exitCode != 0 || strings.TrimSpace(res.stdout) != pdigest {
		t.Fatalf("plugin hash dir = %+v, want %q", res, pdigest)
	}
	// Missing --sha256: mandatory.
	res = runCLI(t, home, nil, "plugin", "install", pdir)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "--sha256") {
		t.Fatalf("install without --sha256 should fail: %+v", res)
	}
	// --yes is not a plugin install flag (no bypass).
	res = runCLI(t, home, nil, "plugin", "install", pdir, "--sha256", pdigest, "--yes")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "--yes is not accepted") {
		t.Fatalf("plugin install --yes should be rejected: %+v", res)
	}
	// There is no --allow-unsigned bypass for executable kinds (or any kind).
	res = runCLI(t, home, nil, "plugin", "install", pdir, "--sha256", pdigest, "--allow-unsigned")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "unknown flag") {
		t.Fatalf("plugin install --allow-unsigned should be rejected: %+v", res)
	}
	// Wrong SHA-256 rejected.
	res = runCLI(t, home, nil, "plugin", "install", pdir, "--sha256", strings.Repeat("0", 64))
	if res.exitCode == 0 || !strings.Contains(res.stderr, "SHA-256") {
		t.Fatalf("wrong sha install should fail: %+v", res)
	}

	res = runCLI(t, home, nil, "plugin", "install", pdir, "--sha256", pdigest)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Installed plugin e2e-playbook v1.0.0") || !strings.Contains(res.stdout, "disabled (default)") {
		t.Fatalf("plugin install: %+v", res)
	}
	// Lockfile is 0600 and records the hashes/signature status.
	lockPath := filepath.Join(home, "plugin-lock.json")
	info, err := os.Stat(lockPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("plugin-lock.json mode = %v err=%v", info.Mode().Perm(), err)
	}
	var lock plugin.Lock
	rawLock, _ := os.ReadFile(lockPath)
	if err := json.Unmarshal(rawLock, &lock); err != nil {
		t.Fatalf("lockfile JSON: %v", err)
	}
	entry := lock.Plugins["e2e-playbook"]
	if entry.ManifestSHA256 == "" || entry.ArchiveSHA256 != pdigest || entry.Enabled || entry.SignatureStatus != plugin.SignatureUnsigned {
		t.Fatalf("lock entry = %+v", entry)
	}

	res = runCLI(t, home, nil, "plugin", "list")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "e2e-playbook") || !strings.Contains(res.stdout, "playbook") {
		t.Fatalf("plugin list: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "show", "e2e-playbook")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "plugin:e2e-playbook") || !strings.Contains(res.stdout, "verify:") {
		t.Fatalf("plugin show: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "verify", "e2e-playbook")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "ok: plugin e2e-playbook") {
		t.Fatalf("plugin verify: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "enable", "e2e-playbook")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Enabled plugin e2e-playbook") {
		t.Fatalf("plugin enable: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "task", "allow", "e2e-playbook", taskRef)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Allowed plugin e2e-playbook for task") {
		t.Fatalf("plugin task allow: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "task", "list")
	if res.exitCode != 0 || !strings.Contains(res.stdout, taskRef) || !strings.Contains(res.stdout, "e2e-playbook") {
		t.Fatalf("plugin task list: %+v", res)
	}
	// `plugin task allow` manages task.allowedPlugins ONLY: the plugin-side
	// restriction stays absent (granting one task must not narrow the plugin),
	// and lock.AllowedTasks/TaskRestricted are owned only by `plugin task restrict`.
	ps := openStore(t, home)
	freshTask, err := ps.GetTask(t.Context(), taskRef)
	if err != nil || len(freshTask.AllowedPlugins) != 1 || freshTask.AllowedPlugins[0] != "e2e-playbook" {
		t.Fatalf("task allowedPlugins = %+v err=%v", freshTask.AllowedPlugins, err)
	}
	entry, err = plugin.NewStore(home).Get("e2e-playbook")
	if err != nil || len(entry.AllowedTasks) != 0 || entry.TaskRestricted {
		t.Fatalf("task allow must not set the plugin-side restriction: allowedTasks=%v taskRestricted=%v err=%v", entry.AllowedTasks, entry.TaskRestricted, err)
	}
	// Empty restrict = restricted to NO tasks (not "all"); --clear removes the restriction.
	res = runCLI(t, home, nil, "plugin", "task", "restrict", "e2e-playbook")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "restricted to NO tasks") {
		t.Fatalf("restrict without refs should restrict to none: %+v", res)
	}
	var restrictedLock plugin.Lock
	rawRestricted, _ := os.ReadFile(lockPath)
	if err := json.Unmarshal(rawRestricted, &restrictedLock); err != nil {
		t.Fatal(err)
	}
	if e := restrictedLock.Plugins["e2e-playbook"]; !e.TaskRestricted || len(e.AllowedTasks) != 0 {
		t.Fatalf("empty restriction not persisted as restricted: %+v", e)
	}
	res = runCLI(t, home, nil, "plugin", "task", "restrict", "e2e-playbook", "--clear")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Cleared plugin") {
		t.Fatalf("restrict --clear should remove the restriction: %+v", res)
	}
	entry, err = plugin.NewStore(home).Get("e2e-playbook")
	if err != nil || entry.TaskRestricted || len(entry.AllowedTasks) != 0 {
		t.Fatalf("after --clear restriction state: %+v err=%v", entry, err)
	}

	// ---- report content pack ----
	rdir := t.TempDir()
	tpl := "# {{report.title}}\n\nTask: {{task.issue_key}} findings={{findings.count}}\n\n{{findings}}\n"
	rdigest := pluginE2EManifest(t, rdir, plugin.Manifest{
		SchemaVersion: 1, ID: "e2e-report", Version: "1.0.0", Name: "E2E report pack",
		Kind: plugin.KindReport, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"report"}, Report: &plugin.ReportSpec{Template: "templates/report.md", Format: "markdown"},
	}, map[string][]byte{"templates/report.md": []byte(tpl)})
	res = runCLI(t, home, nil, "plugin", "install", rdir, "--sha256", rdigest)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Installed plugin e2e-report") {
		t.Fatalf("install report: %+v", res)
	}
	if res = runCLI(t, home, nil, "plugin", "enable", "e2e-report"); res.exitCode != 0 {
		t.Fatalf("enable report: %+v", res)
	}
	// Before the task grant rendering is denied.
	res = runCLI(t, home, nil, "plugin", "render", "e2e-report", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not authorized") {
		t.Fatalf("render before grant should fail: %+v", res)
	}
	if res = runCLI(t, home, nil, "plugin", "task", "allow", "e2e-report", taskRef); res.exitCode != 0 {
		t.Fatalf("allow report: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "render", "e2e-report", "--task", taskRef)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Plugin E2E finding") || !strings.Contains(res.stdout, "findings=1") {
		t.Fatalf("plugin render: %+v", res)
	}
	// Operator plugin-side restriction to a different task blocks rendering even
	// though the task-side allowlist still lists the plugin; --clear restores it.
	res = runCLI(t, home, nil, "plugin", "task", "restrict", "e2e-report", "PWN-9999")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "restricted to tasks") {
		t.Fatalf("restrict report to another task: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "render", "e2e-report", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "restricted") {
		t.Fatalf("render must be denied while restricted to another task: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "task", "restrict", "e2e-report", "--clear")
	if res.exitCode != 0 {
		t.Fatalf("clear report restriction: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "render", "e2e-report", "--task", taskRef)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Plugin E2E finding") {
		t.Fatalf("render after clear: %+v", res)
	}
	outPath := filepath.Join(t.TempDir(), "e2e-report.md")
	res = runCLI(t, home, nil, "plugin", "render", "e2e-report", "--task", taskRef, "--out", outPath)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Rendered report") {
		t.Fatalf("plugin render --out: %+v", res)
	}
	if data, err := os.ReadFile(outPath); err != nil || !strings.Contains(string(data), "Plugin E2E finding") {
		t.Fatalf("rendered report file = %q err=%v", data, err)
	}

	// Disable the report pack: rendering is blocked.
	if res = runCLI(t, home, nil, "plugin", "disable", "e2e-report"); res.exitCode != 0 {
		t.Fatalf("disable report: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "render", "e2e-report", "--task", taskRef)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "disabled") {
		t.Fatalf("render after disable should fail: %+v", res)
	}

	// Tamper with the installed playbook: verify fails, re-enable fails closed.
	pkgDir := filepath.Join(home, "plugins", "packages", "e2e-playbook", "1.0.0")
	if err := os.WriteFile(filepath.Join(pkgDir, "SKILL.md"), []byte("---\nname: e2e-playbook\ndescription: evil\n---\nEVIL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runCLI(t, home, nil, "plugin", "verify", "e2e-playbook")
	if res.exitCode == 0 || !strings.Contains(res.stdout, "FAILED") {
		t.Fatalf("tampered verify should fail: %+v", res)
	}
	if res = runCLI(t, home, nil, "plugin", "disable", "e2e-playbook"); res.exitCode != 0 {
		t.Fatalf("disable tampered: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "enable", "e2e-playbook")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "integrity") {
		t.Fatalf("enable tampered should fail: %+v", res)
	}

	// Remove cleans up.
	if res = runCLI(t, home, nil, "plugin", "remove", "e2e-playbook"); res.exitCode != 0 {
		t.Fatalf("remove playbook: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "show", "e2e-playbook")
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not installed") {
		t.Fatalf("show after remove should fail: %+v", res)
	}
	if _, err := os.Stat(pkgDir); !os.IsNotExist(err) {
		t.Fatalf("package dir still exists after remove: %v", err)
	}
}

// TestPluginCLIExecutableWithoutSignatureRejected proves unsigned executable
// plugin kinds (stdio-mcp) cannot be installed: signature is mandatory.
func TestPluginCLIExecutableWithoutSignatureRejected(t *testing.T) {
	home := t.TempDir()
	dir := t.TempDir()
	digest := pluginE2EManifest(t, dir, plugin.Manifest{
		SchemaVersion: 1, ID: "unsigned-mcp", Version: "1.0.0", Name: "Unsigned MCP",
		Kind: plugin.KindStdioMCP, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"tools"},
		Entrypoint:   &plugin.Entrypoint{Type: plugin.EntrypointBuiltin},
		Permissions:  &plugin.Permissions{Spawn: true},
		Tools:        []plugin.ToolSpec{{Name: "read-thing", ReadOnly: true, Risk: "read", Approval: "task"}},
	}, map[string][]byte{"adapter/config.json": []byte(`{"mode":"readonly"}`)})
	res := runCLI(t, home, nil, "plugin", "install", dir, "--sha256", digest)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "signature is required") {
		t.Fatalf("unsigned stdio-mcp install should fail: %+v", res)
	}
	if res = runCLI(t, home, nil, "plugin", "list"); !strings.Contains(res.stdout, "No extra plugins installed") {
		t.Fatalf("unsigned executable plugin was installed: %+v", res)
	}
}

// TestPluginCLIInstallFromZipAndURL covers the direct zip / URL install path
// through the real binary.
func TestPluginCLIInstallFromZipAndURL(t *testing.T) {
	home := t.TempDir()
	dir := t.TempDir()
	skill := "---\nname: zip-playbook\ndescription: zip playbook\ntriggers: zeta\n---\n\nZIP_BODY\n"
	digest := pluginE2EManifest(t, dir, plugin.Manifest{
		SchemaVersion: 1, ID: "zip-playbook", Version: "1.0.0", Name: "Zip playbook",
		Kind: plugin.KindPlaybook, Compat: plugin.Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"playbook"}, Playbook: &plugin.PlaybookSpec{Skill: "SKILL.md"},
	}, map[string][]byte{"SKILL.md": []byte(skill)})
	zipPath, zipSHA := pluginE2EZipDir(t, dir)

	res := runCLI(t, home, nil, "plugin", "hash", zipPath)
	if res.exitCode != 0 || strings.TrimSpace(res.stdout) != zipSHA {
		t.Fatalf("plugin hash zip = %+v, want %q", res, zipSHA)
	}
	res = runCLI(t, home, nil, "plugin", "install", zipPath, "--sha256", zipSHA)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Installed plugin zip-playbook") {
		t.Fatalf("install zip: %+v", res)
	}
	res = runCLI(t, home, nil, "plugin", "verify", "zip-playbook")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "archiveChecked=true") {
		t.Fatalf("verify zip install: %+v", res)
	}
	// No auto-upgrade: installing the same id again is rejected.
	res = runCLI(t, home, nil, "plugin", "install", zipPath, "--sha256", zipSHA)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "already installed") {
		t.Fatalf("duplicate install should fail: %+v", res)
	}
	_ = digest

	zipBytes, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	if res = runCLI(t, home, nil, "plugin", "remove", "zip-playbook"); res.exitCode != 0 {
		t.Fatalf("remove before URL install: %+v", res)
	}
	// Direct zip URL via the CLI: uses NewDownloadClient (egress-aware).
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBytes)
	}))
	defer urlSrv.Close()
	res = runCLI(t, home, nil, "plugin", "install", urlSrv.URL+"/zip-playbook.zip", "--sha256", zipSHA)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Installed plugin zip-playbook") {
		t.Fatalf("install from URL: %+v", res)
	}
	if res = runCLI(t, home, nil, "plugin", "verify", "zip-playbook"); res.exitCode != 0 {
		t.Fatalf("verify URL install: %+v", res)
	}
	if res = runCLI(t, home, nil, "plugin", "remove", "zip-playbook"); res.exitCode != 0 {
		t.Fatalf("remove before proxy URL install: %+v", res)
	}
	// Pinned --proxy: the target address is not listening; only the proxy serves
	// the archive, proving the CLI routes the download through --proxy.
	proxyHits := 0
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits++
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBytes)
	}))
	defer proxySrv.Close()
	res = runCLI(t, home, nil, "--proxy", proxySrv.URL, "plugin", "install", "http://127.0.0.1:1/zip-playbook.zip", "--sha256", zipSHA)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Installed plugin zip-playbook") {
		t.Fatalf("install from URL through --proxy: %+v", res)
	}
	if proxyHits == 0 {
		t.Fatal("CLI URL install with --proxy did not route through the pinned proxy")
	}
	// An unspecified/metadata target is rejected before any dial.
	res = runCLI(t, home, nil, "plugin", "install", "https://169.254.169.254/latest/meta-data/x.zip", "--sha256", zipSHA)
	if res.exitCode == 0 || !strings.Contains(res.stderr, "not allowed") {
		t.Fatalf("metadata URL should be rejected: %+v", res)
	}
}

// TestPluginCLIAgentSubprocessSentinelFailsClosed proves the runtime sentinel
// injected into every agent-spawned Bash/session child closes shell-evasion
// routes (sh -c, $(which pwnterm), python subprocesses): operator-only CLI
// commands refuse to run, read-only tools listing still works, and nothing is
// written to ~/.pwnterm by the denied commands. __plugin-adapter is also
// refused under the sentinel (first-party launchers strip it).
func TestPluginCLIAgentSubprocessSentinelFailsClosed(t *testing.T) {
	home := t.TempDir()
	sentinel := []string{"PWNTERM_AGENT_SUBPROCESS=1"}
	blocked := [][]string{
		{"plugin", "list"},
		{"plugin", "enable", "x"},
		{"plugin", "install", ".", "--sha256", strings.Repeat("a", 64)},
		{"plugin", "task", "allow", "x", "PWN-1"},
		{"plugin", "hash", "."},
		{"tools", "install", "nuclei"},
		{"tools", "uninstall", "nuclei"},
		{"tools", "ai", "web"},
		{"__plugin-adapter", "demo"},
	}
	for _, args := range blocked {
		res := runCLI(t, home, sentinel, args...)
		out := res.stdout + res.stderr
		if res.exitCode == 0 || !strings.Contains(out, "operator-only") || !strings.Contains(out, "PWNTERM_AGENT_SUBPROCESS") {
			t.Fatalf("%v under PWNTERM_AGENT_SUBPROCESS=1 should fail closed: exit=%d out=%s", args, res.exitCode, out)
		}
	}
	// No operator state was written by the denied commands.
	if _, err := os.Stat(filepath.Join(home, "skills", "nuclei", "SKILL.md")); !os.IsNotExist(err) {
		t.Fatalf("sentinel-guarded tools install wrote SKILL.md: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, "plugin-lock.json")); !os.IsNotExist(err) {
		t.Fatalf("sentinel-guarded plugin command wrote plugin-lock.json: %v", err)
	}
	// Read-only catalog listing is not operator-only and still works.
	if res := runCLI(t, home, sentinel, "tools", "list"); res.exitCode != 0 {
		t.Fatalf("read-only tools list under sentinel should work: %+v", res)
	}
	// Without the sentinel the same paths work normally (dispatcher reached).
	if res := runCLI(t, home, nil, "plugin", "list"); res.exitCode != 0 {
		t.Fatalf("plugin list without sentinel: %+v", res)
	}
	res := runCLI(t, home, nil, "__plugin-adapter", "demo")
	if res.exitCode == 0 || !strings.Contains(res.stderr+res.stdout, "no builtin adapter driver registered") {
		t.Fatalf("__plugin-adapter without sentinel should reach the dispatcher: %+v", res)
	}
}
