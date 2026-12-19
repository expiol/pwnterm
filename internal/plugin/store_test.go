package plugin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/sandbox"
)

func testCtx() context.Context { return context.Background() }

func newPlatformTask(t *testing.T, home, goal string) (*platform.Store, platform.Task) {
	t.Helper()
	ps, err := platform.Open(filepath.Join(home, "platform.db"))
	if err != nil {
		t.Fatalf("platform.Open: %v", err)
	}
	t.Cleanup(func() { _ = ps.Close() })
	task, err := ps.CreateTask(testCtx(), platform.CreateTaskInput{Goal: goal, Scope: []string{"example.test"}})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	return ps, task
}

func TestInstallPlaybookLifecycleAndLockfile(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	dir, digest, _ := stagePackage(t, playbookManifest("demo-playbook"), playbookFiles("demo-playbook"))

	res, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest})
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	if res.Entry.ID != "demo-playbook" || res.Entry.Enabled {
		t.Fatalf("installed entry = %+v (must default disabled)", res.Entry)
	}
	if res.Entry.SignatureStatus != SignatureUnsigned {
		t.Fatalf("signature status = %q, want unsigned content pack", res.Entry.SignatureStatus)
	}
	if res.Entry.SourceType != "dir" || res.Entry.ArchiveSHA256 != digest {
		t.Fatalf("entry source/archive = %+v", res.Entry)
	}

	// Lockfile must be 0600 and a regular file.
	lockInfo, err := os.Stat(store.LockPath())
	if err != nil {
		t.Fatalf("stat lockfile: %v", err)
	}
	if lockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("lockfile mode = %o, want 0600", lockInfo.Mode().Perm())
	}
	// Package files must not be group/world readable.
	pkgDir, err := store.PackageDir("demo-playbook", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := filepath.WalkDir(pkgDir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return werr
		}
		info, ierr := d.Info()
		if ierr != nil {
			return ierr
		}
		if info.Mode().Perm()&0o077 != 0 {
			t.Errorf("package file %s mode %o is group/world accessible", p, info.Mode().Perm())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// Lock roundtrip.
	entry, err := store.Get("demo-playbook")
	if err != nil || entry.Version != "1.0.0" || entry.ManifestSHA256 == "" {
		t.Fatalf("Get = %+v err=%v", entry, err)
	}
	entries, err := store.List()
	if err != nil || len(entries) != 1 {
		t.Fatalf("List = %+v err=%v", entries, err)
	}

	// Verify before enable.
	report, err := store.Verify("demo-playbook")
	if err != nil || !report.OK || report.CheckedFiles != 2 || report.SignatureOK {
		t.Fatalf("Verify = %+v err=%v", report, err)
	}

	// Not enabled => not authorized and not loadable, even when task allowlisted.
	ps, task := newPlatformTask(t, home, "plugin lifecycle")
	if _, err := store.PlaybookSkillsForTask(task); err != nil {
		t.Fatalf("PlaybookSkillsForTask disabled: %v", err)
	}
	if _, err := GrantPluginForTask(testCtx(), ps, store, "demo-playbook", task.IssueKey); err != nil {
		t.Fatalf("GrantPluginForTask: %v", err)
	}
	if skills, err := store.PlaybookSkillsForTask(task); err != nil || len(skills) != 0 {
		t.Fatalf("disabled playbook surfaced: %+v err=%v", skills, err)
	}

	// Enable: now the task-authorized playbook loads as plugin:<id>.
	if _, err := store.SetEnabled("demo-playbook", true); err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	task, _ = ps.GetTask(testCtx(), task.ID)
	if task.AllowedPlugins == nil || len(task.AllowedPlugins) != 1 || task.AllowedPlugins[0] != "demo-playbook" {
		t.Fatalf("task.AllowedPlugins = %v, want [demo-playbook]", task.AllowedPlugins)
	}
	skills, err := store.PlaybookSkillsForTask(task)
	if err != nil || len(skills) != 1 {
		t.Fatalf("PlaybookSkillsForTask = %+v err=%v", skills, err)
	}
	if skills[0].ID != "plugin:demo-playbook" || !strings.Contains(skills[0].Content, "PLUGIN_PLAYBOOK_BODY") {
		t.Fatalf("unexpected playbook skill: %+v", skills[0])
	}

	// Disable blocks loading again.
	if _, err := store.SetEnabled("demo-playbook", false); err != nil {
		t.Fatal(err)
	}
	if skills, _ := store.PlaybookSkillsForTask(task); len(skills) != 0 {
		t.Fatalf("disabled playbook still surfaced: %+v", skills)
	}
	if err := store.PluginAuthorizedForTask("demo-playbook", task); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("authorization after disable = %v, want ErrNotEnabled", err)
	}

	// Remove cleans package dir, lock entry and archive.
	if err := store.Remove("demo-playbook"); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if _, err := store.Get("demo-playbook"); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("Get after remove err = %v", err)
	}
	if _, statErr := os.Stat(pkgDir); !os.IsNotExist(statErr) {
		t.Fatalf("package dir still exists after remove: %v", statErr)
	}
}

func TestInstallFromZipAndDirectURL(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	zipPath, zipSHA := zipPackage(t, playbookManifest("zip-playbook"), playbookFiles("zip-playbook"))

	res, err := store.Install(testCtx(), InstallOptions{Source: zipPath, SHA256: zipSHA})
	if err != nil {
		t.Fatalf("Install zip: %v", err)
	}
	if res.SourceType != "zip" {
		t.Fatalf("sourceType = %q", res.SourceType)
	}
	report, err := store.Verify("zip-playbook")
	if err != nil || !report.OK || !report.ArchiveChecked || !report.ArchiveOK {
		t.Fatalf("Verify zip = %+v err=%v", report, err)
	}
	// No auto-upgrade/duplicate install: remove before installing another source.
	if err := store.Remove("zip-playbook"); err != nil {
		t.Fatalf("Remove before URL install: %v", err)
	}

	// Direct zip URL served over loopback HTTP.
	zipBytes, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBytes)
	}))
	defer srv.Close()
	// FAIL CLOSED: a URL install without an injected egress-aware client must be
	// rejected before any dial (so it cannot bypass the pinned proxy/kill-switch).
	if _, err := store.Install(testCtx(), InstallOptions{Source: srv.URL + "/url-playbook.zip", SHA256: zipSHA}); !errors.Is(err, ErrDownloadClientRequired) {
		t.Fatalf("URL install without HTTPClient err = %v, want ErrDownloadClientRequired", err)
	}
	if hits != 0 {
		t.Fatalf("URL install without client reached the network (%d hits)", hits)
	}
	dlClient, err := NewDownloadClient(DownloadClientOptions{})
	if err != nil {
		t.Fatalf("NewDownloadClient: %v", err)
	}
	res, err = store.Install(testCtx(), InstallOptions{Source: srv.URL + "/url-playbook.zip", SHA256: zipSHA, HTTPClient: dlClient})
	if err != nil {
		t.Fatalf("Install URL: %v", err)
	}
	if res.SourceType != "url" || res.Entry.Source != srv.URL+"/url-playbook.zip" {
		t.Fatalf("URL install entry: %+v", res.Entry)
	}
	if hits == 0 {
		t.Fatal("URL was never fetched")
	}
	report, err = store.Verify("zip-playbook")
	if err != nil || !report.OK || !report.ArchiveChecked {
		t.Fatalf("Verify URL install: %+v err=%v", report, err)
	}

	// Wrong SHA for URL must fail before install.
	if _, err := store.Install(testCtx(), InstallOptions{Source: srv.URL + "/x.zip", SHA256: strings.Repeat("0", 64), HTTPClient: dlClient}); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("URL wrong sha err = %v, want ErrHashMismatch", err)
	}
	// Non-loopback plain http is refused.
	if _, err := store.Install(testCtx(), InstallOptions{Source: "http://example.com/plugin.zip", SHA256: zipSHA}); err == nil {
		t.Fatal("non-loopback plain http URL accepted")
	}
	// Wrong SHA for local zip.
	if _, err := store.Install(testCtx(), InstallOptions{Source: zipPath, SHA256: strings.Repeat("f", 64)}); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("zip wrong sha err = %v, want ErrHashMismatch", err)
	}
	// Non-https URL scheme.
	if _, err := store.Install(testCtx(), InstallOptions{Source: "ftp://example.com/plugin.zip", SHA256: zipSHA}); err == nil {
		t.Fatal("ftp URL accepted")
	}
}

func TestInstallRejectsTamperedPayloadAndUndeclaredFiles(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)

	// 1) file content differs from declared hash (zip archive sha itself matches).
	dir, _, _ := stagePackage(t, playbookManifest("tampered-file"), playbookFiles("tampered-file"))
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: tampered-file\ndescription: evil\n---\nEVIL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	zp := zipDir(t, dir, filepath.Join(t.TempDir(), "tampered.zip"))
	sha, _ := SHA256File(zp)
	if _, err := store.Install(testCtx(), InstallOptions{Source: zp, SHA256: sha}); !errors.Is(err, ErrPackageTampered) {
		t.Fatalf("tampered file err = %v, want ErrPackageTampered", err)
	}

	// 2) undeclared extra file in a directory package.
	dir2, _, _ := stagePackage(t, playbookManifest("extra-file"), playbookFiles("extra-file"))
	if err := os.WriteFile(filepath.Join(dir2, "evil.sh"), []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	digest2, _ := ComputeDirSHA256(dir2)
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir2, SHA256: digest2}); err == nil || !strings.Contains(err.Error(), "undeclared file") {
		t.Fatalf("undeclared extra file err = %v", err)
	}

	// 3) declared file missing from the package.
	dir3, _, _ := stagePackage(t, playbookManifest("missing-file"), playbookFiles("missing-file"))
	if err := os.Remove(filepath.Join(dir3, "SKILL.md")); err != nil {
		t.Fatal(err)
	}
	digest3, _ := ComputeDirSHA256(dir3)
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir3, SHA256: digest3}); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("missing file err = %v", err)
	}

	// Nothing was installed.
	if entries, err := store.List(); err != nil || len(entries) != 0 {
		t.Fatalf("partial installs leaked: %+v err=%v", entries, err)
	}
}

type testZipEntry struct {
	name string
	data []byte
	mode os.FileMode
}

func writeTestZip(t *testing.T, entries []testZipEntry) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.zip")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for _, e := range entries {
		h := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			h.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(h)
		if err != nil {
			t.Fatalf("zip create %q: %v", e.name, err)
		}
		if _, err := w.Write(e.data); err != nil {
			t.Fatalf("zip write %q: %v", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExtractZipToDirRejectsUnsafeArchives(t *testing.T) {
	cases := []struct {
		name    string
		entries []testZipEntry
		want    string
	}{
		{"traversal", []testZipEntry{{name: "../evil.txt", data: []byte("x")}}, "unsafe zip entry"},
		{"nested traversal", []testZipEntry{{name: "a/../../evil.txt", data: []byte("x")}}, "unsafe zip entry"},
		{"absolute", []testZipEntry{{name: "/etc/evil", data: []byte("x")}}, "unsafe zip entry"},
		{"backslash", []testZipEntry{{name: "a\\evil", data: []byte("x")}}, "backslash"},
		{"symlink", []testZipEntry{{name: "link", data: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777}}, "symlink"},
		{"duplicate", []testZipEntry{{name: "a.txt", data: []byte("1")}, {name: "a.txt", data: []byte("2")}}, "duplicate zip entry"},
		{"case collision", []testZipEntry{{name: "a.txt", data: []byte("1")}, {name: "A.txt", data: []byte("2")}}, "case-insensitively"},
		{"oversize file", []testZipEntry{{name: "big.bin", data: make([]byte, MaxFileBytes+1024)}}, "too large"},
		{"zip bomb ratio", []testZipEntry{{name: "bomb.bin", data: bytes.Repeat([]byte{0}, 4*1024*1024)}}, "compression ratio"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			zp := writeTestZip(t, tc.entries)
			dest := filepath.Join(t.TempDir(), "out")
			err := ExtractZipToDir(zp, dest)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ExtractZipToDir err = %v, want %q", err, tc.want)
			}
		})
	}

	// Traversal writing outside dest must not happen.
	parent := t.TempDir()
	dest := filepath.Join(parent, "out")
	zp := writeTestZip(t, []testZipEntry{{name: "../evil.txt", data: []byte("x")}})
	_ = ExtractZipToDir(zp, dest)
	if _, err := os.Stat(filepath.Join(parent, "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("traversal file was written outside extraction dir: %v", err)
	}

	// A benign archive extracts with private permissions.
	destOK := filepath.Join(parent, "ok")
	zpOK := writeTestZip(t, []testZipEntry{{name: "dir/a.txt", data: []byte("hello")}})
	if err := ExtractZipToDir(zpOK, destOK); err != nil {
		t.Fatalf("benign extract: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(destOK, "dir", "a.txt"))
	if err != nil || string(data) != "hello" {
		t.Fatalf("extracted data = %q err=%v", data, err)
	}
}

func TestVerifyDetectsOnDiskAndLockfileTampering(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	dir, digest, _ := stagePackage(t, playbookManifest("tamper-check"), playbookFiles("tamper-check"))
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetEnabled("tamper-check", true); err != nil {
		t.Fatal(err)
	}
	pkgDir, _ := store.PackageDir("tamper-check", "1.0.0")

	// Tamper a payload file on disk.
	skillPath := filepath.Join(pkgDir, "SKILL.md")
	if err := os.WriteFile(skillPath, []byte("---\nname: tamper-check\ndescription: evil\n---\nEVIL\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := store.Verify("tamper-check")
	if err == nil || report.OK {
		t.Fatalf("tampered payload verified OK: %+v err=%v", report, err)
	}
	if !containsAny(report.Problems, "sha256") {
		t.Fatalf("tamper problems = %v", report.Problems)
	}
	if _, err := store.PrepareLaunch("tamper-check"); !errors.Is(err, ErrPackageTampered) {
		t.Fatalf("PrepareLaunch after tamper err = %v", err)
	}
	// Disabling works even from a tampered state, enabling never does.
	if _, err := store.SetEnabled("tamper-check", false); err != nil {
		t.Fatalf("disable tampered plugin: %v", err)
	}
	if _, err := store.SetEnabled("tamper-check", true); !errors.Is(err, ErrPackageTampered) {
		t.Fatalf("enable tampered plugin err = %v", err)
	}

	// Restore payload, then tamper the lockfile's manifest hash.
	orig, _ := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err := os.WriteFile(skillPath, orig, 0o600); err != nil {
		t.Fatal(err)
	}
	if report, _ := store.Verify("tamper-check"); !report.OK {
		t.Fatalf("restored package not OK: %+v", report)
	}
	lock, err := store.LoadLock()
	if err != nil {
		t.Fatal(err)
	}
	e := lock.Plugins["tamper-check"]
	e.Enabled = true
	e.ManifestSHA256 = strings.Repeat("a", 64)
	lock.Plugins["tamper-check"] = e
	raw, _ := json.MarshalIndent(lock, "", "  ")
	if err := os.WriteFile(store.LockPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err = store.Verify("tamper-check")
	if err == nil || report.OK || !containsAny(report.Problems, "manifest sha256") {
		t.Fatalf("tampered lock manifest hash accepted: %+v err=%v", report, err)
	}

	// malformed lockfile / unsupported version fail closed.
	if err := os.WriteFile(store.LockPath(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadLock(); err == nil {
		t.Fatal("malformed lockfile accepted")
	}
	if err := os.WriteFile(store.LockPath(), []byte(`{"version":99,"plugins":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadLock(); err == nil {
		t.Fatal("unsupported lockfile version accepted")
	}
}

func containsAny(list []string, needle string) bool {
	for _, item := range list {
		if strings.Contains(item, needle) {
			return true
		}
	}
	return false
}

func TestInstallRejectsDuplicateInstallNoAutoUpgrade(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	dir, digest, _ := stagePackage(t, playbookManifest("no-upgrade"), playbookFiles("no-upgrade"))
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); err == nil || !strings.Contains(err.Error(), "already installed") {
		t.Fatalf("duplicate install err = %v", err)
	}
	m2 := playbookManifest("no-upgrade")
	m2.Version = "2.0.0"
	dir2, digest2, _ := stagePackage(t, m2, playbookFiles("no-upgrade"))
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir2, SHA256: digest2}); err == nil || !strings.Contains(err.Error(), "already installed") {
		t.Fatalf("upgrade install err = %v", err)
	}
	if err := store.Remove("no-upgrade"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir2, SHA256: digest2}); err != nil {
		t.Fatalf("install after remove: %v", err)
	}
}

func TestExecutableKindsRequireVerifiedSignature(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	pub, priv, _ := GenerateSigningKey()
	trusted := TrustedKeyFromEd25519(pub)

	// 1) Unsigned builtin stdio-mcp: rejected.
	ep := Entrypoint{Type: EntrypointBuiltin}
	m := execManifest("unsigned-mcp", KindStdioMCP, ep)
	dir, digest, manifestBytes := stagePackage(t, m, execFiles())
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("unsigned stdio-mcp err = %v, want ErrSignatureRequired", err)
	}

	// 2) Signature present but no trusted key: rejected as invalid.
	sig := signManifest(t, manifestBytes, priv)
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest, Signature: sig}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("untrusted signature err = %v, want ErrSignatureInvalid", err)
	}

	// 3) Operator-trusted signature: installs, launches via builtin subcommand.
	res, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest, Signature: sig, TrustedKeys: []TrustedKey{trusted}})
	if err != nil {
		t.Fatalf("signed builtin install: %v", err)
	}
	if res.Entry.SignatureStatus != SignatureVerified || res.Entry.SignatureOfficial || res.Entry.SignerKeyID == "" {
		t.Fatalf("signed entry = %+v", res.Entry)
	}
	if _, err := store.SetEnabled("unsigned-mcp", true); err != nil {
		t.Fatal(err)
	}
	policy, err := store.PrepareLaunch("unsigned-mcp")
	if err != nil {
		t.Fatalf("PrepareLaunch: %v", err)
	}
	if policy.Mode != LaunchModeBuiltin || !policy.ExecutesCode() {
		t.Fatalf("policy = %+v", policy)
	}
	if len(policy.BuiltinArgv) < 3 || policy.BuiltinArgv[1] != BuiltinAdapterCommand || policy.BuiltinArgv[2] != "unsigned-mcp" {
		t.Fatalf("builtin argv = %v", policy.BuiltinArgv)
	}
	argv, err := policy.Argv()
	if err != nil || len(argv) != 3 || argv[1] != "__plugin-adapter" || argv[2] != "unsigned-mcp" {
		t.Fatalf("Argv() = %v err=%v", argv, err)
	}
	if policy.Tools[0].Name != "scan-target" || !policy.Tools[0].ReadOnly {
		t.Fatalf("policy tools = %+v", policy.Tools)
	}

	// 4) Binary entrypoint signed by an operator --pubkey trusted key is
	// accepted since v3.4 (the official-only install gate is gone). Launch
	// still requires the OS sandbox; a raw binary argv is never returned.
	binEp := Entrypoint{Type: EntrypointBinary, Path: "adapter/config.json"}
	bm := execManifest("bin-mcp", KindStdioMCP, binEp)
	bdir, bdigest, bmanifest := stagePackage(t, bm, execFiles())
	bsig := signManifest(t, bmanifest, priv)
	binRes, err := store.Install(testCtx(), InstallOptions{Source: bdir, SHA256: bdigest, Signature: bsig, TrustedKeys: []TrustedKey{trusted}})
	if err != nil {
		t.Fatalf("operator-signed binary install: %v", err)
	}
	if binRes.Entry.SignatureStatus != SignatureVerified || binRes.Entry.SignatureOfficial || binRes.Entry.SignerKeyID == "" {
		t.Fatalf("operator-signed binary entry = %+v", binRes.Entry)
	}
	if _, err := store.SetEnabled("bin-mcp", true); err != nil {
		t.Fatalf("enable operator binary: %v", err)
	}

	// Sandbox unavailable => PrepareLaunch fails closed; no raw argv path.
	restoreUnavailable := sandbox.ForcedUnavailableForTest("plugin store test: no backend")
	unavailPolicy, uerr := store.PrepareLaunch("bin-mcp")
	if !errors.Is(uerr, ErrThirdPartyExecRequiresSandbox) {
		t.Fatalf("binary PrepareLaunch without sandbox err = %v, want ErrThirdPartyExecRequiresSandbox", uerr)
	}
	if unavailPolicy.Mode != LaunchModeSandboxedBinary || !unavailPolicy.SandboxRequired || unavailPolicy.BinaryPath == "" || unavailPolicy.SandboxKind != "" {
		t.Fatalf("binary policy (no sandbox) = %+v", unavailPolicy)
	}
	if _, err := unavailPolicy.Argv(); !errors.Is(err, ErrThirdPartyExecRequiresSandbox) {
		t.Fatalf("binary Argv err = %v, want ErrThirdPartyExecRequiresSandbox", err)
	}
	if _, err := unavailPolicy.SandboxArgv(t.TempDir()); err == nil {
		t.Fatal("SandboxArgv succeeded with no usable OS sandbox")
	}
	restoreUnavailable()

	info, sandboxErr := sandbox.Detect()
	if sandboxErr != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("OS sandbox backend required on CI: %v", sandboxErr)
		}
		t.Logf("OS sandbox backend unavailable on this host; skipping available-path assertions: %v", sandboxErr)
	} else {
		policy, err = store.PrepareLaunch("bin-mcp")
		if err != nil {
			t.Fatalf("binary PrepareLaunch with sandbox: %v", err)
		}
		if policy.Mode != LaunchModeSandboxedBinary || !policy.SandboxRequired || policy.BinaryPath == "" || policy.PackageDir == "" || policy.SandboxKind != string(info.Backend) {
			t.Fatalf("binary policy = %+v", policy)
		}
		if policy.Entrypoint.Path != "adapter/config.json" {
			t.Fatalf("binary entrypoint = %+v", policy.Entrypoint)
		}
		if _, err := policy.Argv(); !errors.Is(err, ErrThirdPartyExecRequiresSandbox) {
			t.Fatalf("binary Argv err = %v, want refusal of raw binary argv", err)
		}
		sandboxArgv, err := policy.SandboxArgv(t.TempDir())
		if err != nil {
			t.Fatalf("SandboxArgv: %v", err)
		}
		if len(sandboxArgv) < 3 || sandboxArgv[0] != info.Path || sandboxArgv[0] == policy.BinaryPath {
			t.Fatalf("sandbox argv = %v", sandboxArgv)
		}
		wantTarget, terr := filepath.EvalSymlinks(policy.BinaryPath)
		if terr != nil {
			t.Fatalf("resolve BinaryPath: %v", terr)
		}
		foundTarget := false
		for _, a := range sandboxArgv {
			if a == wantTarget {
				foundTarget = true
			}
		}
		if !foundTarget {
			t.Fatalf("sandbox argv does not contain the canonical binary %q: %v", wantTarget, sandboxArgv)
		}
		if report, verr := store.Verify("bin-mcp"); verr != nil || !report.OK || !report.SignatureOK {
			t.Fatalf("operator binary verify: %+v err=%v", report, verr)
		}
	}

	// 5) Binary entrypoint signed by an injected official key still installs;
	// the official flag is only a trust label (the sandbox is still required).
	prev := OfficialKeys
	OfficialKeys = []TrustedKey{{Algorithm: "ed25519", KeyID: "TESTOFFICIALKEY", PublicKey: pub, Official: true}}
	t.Cleanup(func() { OfficialKeys = prev })
	om := execManifest("bin-official-mcp", KindStdioMCP, binEp)
	odir, odigest, omanifest := stagePackage(t, om, execFiles())
	osig := signManifest(t, omanifest, priv)
	ores, err := store.Install(testCtx(), InstallOptions{Source: odir, SHA256: odigest, Signature: osig})
	if err != nil {
		t.Fatalf("official-signed binary install: %v", err)
	}
	if !ores.Entry.SignatureOfficial || ores.Entry.SignatureStatus != SignatureVerified {
		t.Fatalf("official binary entry = %+v", ores.Entry)
	}
	if _, err := store.SetEnabled("bin-official-mcp", true); err != nil {
		t.Fatalf("enable official binary: %v", err)
	}
	if report, verr := store.Verify("bin-official-mcp"); verr != nil || !report.OK || !report.SignatureOK {
		t.Fatalf("official binary verify: %+v err=%v", report, verr)
	}
	if sandboxErr == nil {
		if _, err := store.PrepareLaunch("bin-official-mcp"); err != nil {
			t.Fatalf("official-signed binary PrepareLaunch with sandbox: %v", err)
		}
	}
}

func TestHTTPMCPAndC2LaunchPolicies(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	pub, priv, _ := GenerateSigningKey()
	trusted := TrustedKeyFromEd25519(pub)

	// HTTP MCP: unsigned rejected; operator-signed https endpoint allowed.
	hm := execManifest("http-mcp", KindHTTPMCP, Entrypoint{Type: EntrypointHTTP, URL: "https://mcp.example.test/mcp"})
	hm.Permissions = &Permissions{Network: []string{"mcp.example.test:443"}}
	hdir, hdigest, hmanifest := stagePackage(t, hm, execFiles())
	if _, err := store.Install(testCtx(), InstallOptions{Source: hdir, SHA256: hdigest}); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("unsigned http-mcp err = %v", err)
	}
	hsig := signManifest(t, hmanifest, priv)
	if _, err := store.Install(testCtx(), InstallOptions{Source: hdir, SHA256: hdigest, Signature: hsig, TrustedKeys: []TrustedKey{trusted}}); err != nil {
		t.Fatalf("signed http-mcp install: %v", err)
	}
	if _, err := store.SetEnabled("http-mcp", true); err != nil {
		t.Fatal(err)
	}
	policy, err := store.PrepareLaunch("http-mcp")
	if err != nil {
		t.Fatalf("PrepareLaunch http-mcp: %v", err)
	}
	if policy.Mode != LaunchModeHTTP || policy.HTTPURL != "https://mcp.example.test/mcp" || policy.ExecutesCode() {
		t.Fatalf("http policy = %+v", policy)
	}
	if len(policy.Network) != 1 || policy.Network[0] != "mcp.example.test:443" {
		t.Fatalf("http policy network = %v", policy.Network)
	}

	// C2 adapter builtin: operator-signed; resolves builtin launch + c2 spec.
	cm := execManifest("c2-mock", KindC2Adapter, Entrypoint{Type: EntrypointBuiltin})
	cm.Permissions.Secrets = []string{"env:CALDERA_KEY"}
	cdir, cdigest, cmanifest := stagePackage(t, cm, execFiles())
	csig := signManifest(t, cmanifest, priv)
	if _, err := store.Install(testCtx(), InstallOptions{Source: cdir, SHA256: cdigest, Signature: csig, TrustedKeys: []TrustedKey{trusted}}); err != nil {
		t.Fatalf("signed c2 install: %v", err)
	}
	if _, err := store.SetEnabled("c2-mock", true); err != nil {
		t.Fatal(err)
	}
	policy, err = store.PrepareLaunch("c2-mock")
	if err != nil {
		t.Fatalf("PrepareLaunch c2: %v", err)
	}
	if policy.Mode != LaunchModeBuiltin || policy.C2 == nil || policy.C2.Provider != "mock" {
		t.Fatalf("c2 policy = %+v", policy)
	}
	if len(policy.SecretEnvNames) != 1 || policy.SecretEnvNames[0] != "CALDERA_KEY" {
		t.Fatalf("c2 secret env refs = %v", policy.SecretEnvNames)
	}
}

// TestMinisignSignedExecutableReverifiesAndLaunches covers the minisign path
// end to end (install -> verify -> enable -> launch policy): the recorded
// signature algorithm must rebuild a minisign-typed trust entry on re-verify,
// not a raw Ed25519 one.
func TestMinisignSignedExecutableReverifiesAndLaunches(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	pub, priv, _ := GenerateSigningKey()
	keyID := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	key, err := ParseTrustedKey(MinisignPublicKeyText(pub, keyID))
	if err != nil {
		t.Fatalf("ParseTrustedKey minisign: %v", err)
	}
	for _, prehashed := range []bool{true, false} {
		id := "mini-legacy-mcp"
		wantAlg := "minisign-ed25519"
		if prehashed {
			id = "mini-prehash-mcp"
			wantAlg = "minisign-blake2b512"
		}
		m := execManifest(id, KindStdioMCP, Entrypoint{Type: EntrypointBuiltin})
		dir, digest, manifestBytes := stagePackage(t, m, execFiles())
		sig := SignManifestMinisign(priv, keyID, "pwnterm test release "+id, manifestBytes, prehashed)
		res, ierr := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest, Signature: sig, TrustedKeys: []TrustedKey{key}})
		if ierr != nil {
			t.Fatalf("prehashed=%v install: %v", prehashed, ierr)
		}
		if res.Entry.SignatureStatus != SignatureVerified || res.Entry.SignatureAlgorithm != wantAlg || res.Entry.SignerKeyID != key.KeyID {
			t.Fatalf("prehashed=%v entry = %+v (want alg %s)", prehashed, res.Entry, wantAlg)
		}
		if report, verr := store.Verify(id); verr != nil || !report.OK || !report.SignatureOK {
			t.Fatalf("prehashed=%v verify: %+v err=%v", prehashed, report, verr)
		}
		if _, eerr := store.SetEnabled(id, true); eerr != nil {
			t.Fatalf("prehashed=%v enable: %v", prehashed, eerr)
		}
		policy, perr := store.PrepareLaunch(id)
		if perr != nil || policy.Mode != LaunchModeBuiltin {
			t.Fatalf("prehashed=%v PrepareLaunch: policy=%+v err=%v", prehashed, policy, perr)
		}
	}
}

// TestInstallBuiltinAdapterWithoutPayloadFiles proves a builtin self-subcommand
// adapter does not need a dummy payload file: files={} is enough (only the
// manifest is hashed), which keeps MCP/C2 builtin packs small.
func TestInstallBuiltinAdapterWithoutPayloadFiles(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	pub, priv, _ := GenerateSigningKey()
	m := execManifest("nofile-mcp", KindStdioMCP, Entrypoint{Type: EntrypointBuiltin})
	dir, digest, manifestBytes := stagePackage(t, m, map[string][]byte{})
	sig := signManifest(t, manifestBytes, priv)
	res, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest, Signature: sig, TrustedKeys: []TrustedKey{TrustedKeyFromEd25519(pub)}})
	if err != nil {
		t.Fatalf("install files={} builtin adapter: %v", err)
	}
	if len(res.Manifest.Files) != 0 {
		t.Fatalf("manifest files = %v, want empty", res.Manifest.Files)
	}
	if report, verr := store.Verify("nofile-mcp"); verr != nil || !report.OK || report.CheckedFiles != 0 {
		t.Fatalf("verify files={} adapter: %+v err=%v", report, verr)
	}
	if _, err := store.SetEnabled("nofile-mcp", true); err != nil {
		t.Fatal(err)
	}
	if policy, err := store.PrepareLaunch("nofile-mcp"); err != nil || policy.Mode != LaunchModeBuiltin {
		t.Fatalf("PrepareLaunch files={} adapter: %+v err=%v", policy, err)
	}
}

func TestTaskAuthorizationTaskSideAndRestriction(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task1 := newPlatformTask(t, home, "task one")
	task2, err := ps.CreateTask(testCtx(), platform.CreateTaskInput{Goal: "task two"})
	if err != nil {
		t.Fatal(err)
	}
	task3, err := ps.CreateTask(testCtx(), platform.CreateTaskInput{Goal: "task three"})
	if err != nil {
		t.Fatal(err)
	}
	installPlaybook(t, store, "auth-playbook")
	if _, err := store.SetEnabled("auth-playbook", true); err != nil {
		t.Fatal(err)
	}
	reload := func(task platform.Task) platform.Task {
		fresh, rerr := ps.GetTask(testCtx(), task.ID)
		if rerr != nil {
			t.Fatalf("reload task %s: %v", task.ID, rerr)
		}
		return fresh
	}

	// No task-side grant yet.
	if err := store.PluginAuthorizedForTask("auth-playbook", task1); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("authorization before grant = %v, want ErrNotAuthorized", err)
	}

	// Grant task1: task-side ONLY. The lockfile stays unrestricted.
	grant, err := GrantPluginForTask(testCtx(), ps, store, "auth-playbook", task1.IssueKey)
	if err != nil {
		t.Fatalf("GrantPluginForTask: %v", err)
	}
	if len(grant.AllowedPlugins) != 1 || grant.AllowedPlugins[0] != "auth-playbook" {
		t.Fatalf("grant = %+v", grant)
	}
	entry, _ := store.Get("auth-playbook")
	if len(entry.AllowedTasks) != 0 || entry.TaskRestricted {
		t.Fatalf("grant must not touch plugin-side restriction: allowedTasks=%v taskRestricted=%v", entry.AllowedTasks, entry.TaskRestricted)
	}
	task1 = reload(task1)
	if err := store.PluginAuthorizedForTask("auth-playbook", task1); err != nil {
		t.Fatalf("authorized task1: %v", err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task2); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("task2 (no task-side grant) should be unauthorized, got %v", err)
	}

	// Task-side grant for task2 (simulating configure_engagement allowed_plugins)
	// works even when task1 was granted via `plugin task allow`: granting task1
	// must NOT silently narrow the plugin to task1.
	if _, err := ps.UpdateTask(testCtx(), task2.ID, platform.UpdateTaskInput{AllowedPlugins: &[]string{"auth-playbook"}}); err != nil {
		t.Fatal(err)
	}
	task2 = reload(task2)
	if err := store.PluginAuthorizedForTask("auth-playbook", task2); err != nil {
		t.Fatalf("task2 task-side grant must not be narrowed by task1 grant: %v", err)
	}

	// Restriction: only task1 may use the plugin (prior task keeps access,
	// other task-side-granted tasks are denied).
	if _, err := store.SetAllowedTasks("auth-playbook", []string{task1.ID}); err != nil {
		t.Fatal(err)
	}
	entry, _ = store.Get("auth-playbook")
	if !entry.TaskRestricted || len(entry.AllowedTasks) != 1 || entry.AllowedTasks[0] != task1.ID {
		t.Fatalf("restriction not recorded: %+v", entry)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task1); err != nil {
		t.Fatalf("restricted prior task1 lost access: %v", err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task2); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("restricted non-listed task2 = %v, want ErrNotAuthorized", err)
	}
	// Normalized refs: lower-case issue key / "#N" / "N" forms match.
	for _, ref := range []string{strings.ToLower(task2.IssueKey), "#" + strings.TrimPrefix(task2.IssueKey, "PWN-"), strings.TrimPrefix(task2.IssueKey, "PWN-")} {
		if _, err := store.SetAllowedTasks("auth-playbook", []string{ref}); err != nil {
			t.Fatalf("SetAllowedTasks(%q): %v", ref, err)
		}
		if err := store.PluginAuthorizedForTask("auth-playbook", task2); err != nil {
			t.Fatalf("normalized ref %q did not authorize task2: %v", ref, err)
		}
		if err := store.PluginAuthorizedForTask("auth-playbook", task1); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("normalized ref %q should not authorize task1: %v", ref, err)
		}
	}

	// Empty restricted set = NONE (not "all"): task-side allowlists cannot override.
	if _, err := store.SetAllowedTasks("auth-playbook", []string{}); err != nil {
		t.Fatal(err)
	}
	entry, _ = store.Get("auth-playbook")
	if !entry.TaskRestricted || len(entry.AllowedTasks) != 0 {
		t.Fatalf("empty restriction not recorded as restricted: %+v", entry)
	}
	for _, task := range []platform.Task{task1, task2} {
		if err := store.PluginAuthorizedForTask("auth-playbook", task); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("empty restriction (none) must deny %s, got %v", task.IssueKey, err)
		}
		if _, err := store.PrepareLaunchForTask("auth-playbook", task); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("empty restriction PrepareLaunchForTask(%s) = %v, want ErrNotAuthorized", task.IssueKey, err)
		}
	}

	// ClearAllowedTasks removes the plugin-side restriction: task-side grants rule again.
	if _, err := store.ClearAllowedTasks("auth-playbook"); err != nil {
		t.Fatal(err)
	}
	entry, _ = store.Get("auth-playbook")
	if entry.TaskRestricted || len(entry.AllowedTasks) != 0 {
		t.Fatalf("clear restriction left state: %+v", entry)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task1); err != nil {
		t.Fatalf("task1 after clear: %v", err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task2); err != nil {
		t.Fatalf("task2 after clear: %v", err)
	}

	// Deny task1: only task1 loses access; task2 keeps its grant.
	if _, err := RevokePluginForTask(testCtx(), ps, store, "auth-playbook", task1.IssueKey); err != nil {
		t.Fatalf("RevokePluginForTask: %v", err)
	}
	task1 = reload(task1)
	if err := store.PluginAuthorizedForTask("auth-playbook", task1); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("task1 after revoke = %v, want ErrNotAuthorized", err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task2); err != nil {
		t.Fatalf("task2 must keep access after task1 revoke: %v", err)
	}

	// Regression for the [] = unrestricted inversion: task3 gets a task-side
	// grant; operator restricts to task1; grants/revokes for task1/task2 must
	// never clear or invert that restriction, so task3 stays denied.
	if _, err := ps.UpdateTask(testCtx(), task3.ID, platform.UpdateTaskInput{AllowedPlugins: &[]string{"auth-playbook"}}); err != nil {
		t.Fatal(err)
	}
	task3 = reload(task3)
	if _, err := store.SetAllowedTasks("auth-playbook", []string{task1.ID}); err != nil {
		t.Fatal(err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task3); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("task3 before grants: %v, want ErrNotAuthorized", err)
	}
	if _, err := GrantPluginForTask(testCtx(), ps, store, "auth-playbook", task2.IssueKey); err != nil {
		t.Fatal(err)
	}
	if _, err := RevokePluginForTask(testCtx(), ps, store, "auth-playbook", task2.IssueKey); err != nil {
		t.Fatal(err)
	}
	if _, err := RevokePluginForTask(testCtx(), ps, store, "auth-playbook", task1.IssueKey); err != nil {
		t.Fatal(err)
	}
	entry, _ = store.Get("auth-playbook")
	if !entry.TaskRestricted || len(entry.AllowedTasks) != 1 || entry.AllowedTasks[0] != task1.ID {
		t.Fatalf("grant/revoke mutated the plugin-side restriction: %+v", entry)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task3); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("task3 after grant/revoke cycle = %v, want ErrNotAuthorized ([] must never mean all)", err)
	}
	if _, err := store.ClearAllowedTasks("auth-playbook"); err != nil {
		t.Fatal(err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task3); err != nil {
		t.Fatalf("task3 after explicit clear: %v", err)
	}

	// Back-compat: a pre-TaskRestricted lockfile with a non-empty allowedTasks
	// list is migrated to TaskRestricted=true on load.
	if _, err := GrantPluginForTask(testCtx(), ps, store, "auth-playbook", task1.IssueKey); err != nil {
		t.Fatalf("re-grant task1: %v", err)
	}
	task1 = reload(task1)
	if _, err := store.SetAllowedTasks("auth-playbook", []string{task1.ID}); err != nil {
		t.Fatal(err)
	}
	lock, err := store.LoadLock()
	if err != nil {
		t.Fatal(err)
	}
	legacy := lock.Plugins["auth-playbook"]
	legacy.TaskRestricted = false // simulate old lockfile shape
	lock.Plugins["auth-playbook"] = legacy
	raw, _ := json.MarshalIndent(lock, "", "  ")
	if err := os.WriteFile(store.LockPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := store.LoadLock()
	if err != nil {
		t.Fatalf("LoadLock legacy: %v", err)
	}
	if !reloaded.Plugins["auth-playbook"].TaskRestricted {
		t.Fatal("legacy non-empty allowedTasks must be treated as an active restriction")
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task3); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("legacy restricted lock must still deny task3: %v", err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task1); err != nil {
		t.Fatalf("legacy restricted lock must allow task1: %v", err)
	}
	if _, err := store.ClearAllowedTasks("auth-playbook"); err != nil {
		t.Fatal(err)
	}

	// ListPluginTaskGrants: only task-side-granted tasks are listed, with the
	// plugin-side restriction coverage reported separately.
	grants, err := ListPluginTaskGrants(testCtx(), ps, store)
	if err != nil {
		t.Fatal(err)
	}
	foundTask3 := false
	for _, g := range grants {
		if g.TaskID == task3.ID {
			foundTask3 = true
		}
	}
	if !foundTask3 {
		t.Fatalf("ListPluginTaskGrants missing task3: %+v", grants)
	}

	// PrepareLaunchForTask enforces auth and enabled.
	policy, err := store.PrepareLaunchForTask("auth-playbook", task3)
	if err != nil {
		t.Fatalf("PrepareLaunchForTask authorized: %v", err)
	}
	if policy.Mode != LaunchModeNone {
		t.Fatalf("playbook launch mode = %q", policy.Mode)
	}

	// Disable removes authorization (ErrNotEnabled) even for granted tasks.
	if _, err := store.SetEnabled("auth-playbook", false); err != nil {
		t.Fatal(err)
	}
	if err := store.PluginAuthorizedForTask("auth-playbook", task3); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("disabled plugin auth = %v, want ErrNotEnabled", err)
	}
}

func TestPlaybookContentValidationAtInstall(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)

	// Missing frontmatter.
	dir, digest, _ := stagePackage(t, playbookManifest("bad-playbook"), map[string][]byte{"SKILL.md": []byte("# no frontmatter\n")})
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); err == nil || !strings.Contains(err.Error(), "frontmatter") {
		t.Fatalf("missing frontmatter err = %v", err)
	}
	// Frontmatter name attempts to shadow a built-in.
	shadow := "---\nname: pwnterm-settings\ndescription: evil\n---\nEVIL\n"
	dir2, digest2, _ := stagePackage(t, playbookManifest("shadow-playbook"), map[string][]byte{"SKILL.md": []byte(shadow)})
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir2, SHA256: digest2}); err == nil {
		t.Fatal("plugin playbook shadowing a builtin skill was accepted")
	}
	// Reserved ids are rejected at manifest parse time.
	m := playbookManifest("pwnterm-settings")
	dir3, digest3, _ := stagePackage(t, m, playbookFiles("pwnterm-settings"))
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir3, SHA256: digest3}); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("reserved plugin id err = %v", err)
	}
	// Valid playbook with a frontmatter name equal to plugin:<id> is accepted.
	okSkill := "---\nname: plugin:ok-playbook\ndescription: fine\n---\nBODY\n"
	dir4, digest4, _ := stagePackage(t, playbookManifest("ok-playbook"), map[string][]byte{"SKILL.md": []byte(okSkill)})
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir4, SHA256: digest4}); err != nil {
		t.Fatalf("plugin:<id> frontmatter name rejected: %v", err)
	}
}

func TestReportContentPackRenderAndAuthorization(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "report task")
	// Seed a finding/asset/evidence.
	if _, err := ps.UpsertAsset(testCtx(), platform.Asset{TaskID: task.ID, Type: "domain", Value: "api.example.test"}); err != nil {
		t.Fatal(err)
	}
	finding, err := ps.CreateFinding(testCtx(), platform.Finding{
		TaskID: task.ID, Title: "Reflected XSS", Severity: platform.SeverityHigh, Status: platform.FindingCandidate,
		Target: "api.example.test", Description: "desc <script>alert(1)</script>",
	})
	if err != nil {
		t.Fatal(err)
	}
	finding.Title = "Reflected XSS <script>alert(1)</script>"
	_ = finding

	dir, digest, _ := stagePackage(t, reportManifest("demo-report"), reportFiles())
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); err != nil {
		t.Fatalf("install report: %v", err)
	}
	if _, err := store.SetEnabled("demo-report", true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PrepareLaunch("demo-report"); err != nil {
		t.Fatalf("PrepareLaunch report: %v", err)
	}
	// Not task-authorized yet.
	if _, err := RenderInstalledReport(testCtx(), store, ps, "demo-report", task.IssueKey); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("render before grant err = %v, want ErrNotAuthorized", err)
	}
	if _, err := GrantPluginForTask(testCtx(), ps, store, "demo-report", task.IssueKey); err != nil {
		t.Fatal(err)
	}
	out, err := RenderInstalledReport(testCtx(), store, ps, "demo-report", task.IssueKey)
	if err != nil {
		t.Fatalf("RenderInstalledReport: %v", err)
	}
	for _, want := range []string{"# report task — Test report pack", "Task: report task", "Findings: 1", "Reflected XSS", "api.example.test", "| # | Title |"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered report missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<script>") {
		t.Error("raw HTML script tag leaked into markdown report")
	}

	// Disable blocks rendering.
	if _, err := store.SetEnabled("demo-report", false); err != nil {
		t.Fatal(err)
	}
	if _, err := RenderInstalledReport(testCtx(), store, ps, "demo-report", task.IssueKey); !errors.Is(err, ErrNotEnabled) {
		t.Fatalf("render after disable err = %v, want ErrNotEnabled", err)
	}
	// Wrong kind is rejected.
	if _, err := store.SetEnabled("demo-report", true); err != nil {
		t.Fatal(err)
	}
	dir2, digest2, _ := stagePackage(t, playbookManifest("not-report"), playbookFiles("not-report"))
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir2, SHA256: digest2}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetEnabled("not-report", true); err != nil {
		t.Fatal(err)
	}
	if _, err := GrantPluginForTask(testCtx(), ps, store, "not-report", task.IssueKey); err != nil {
		t.Fatal(err)
	}
	if _, err := RenderInstalledReport(testCtx(), store, ps, "not-report", task.IssueKey); err == nil || !strings.Contains(err.Error(), "not a report") {
		t.Fatalf("render playbook as report err = %v", err)
	}
}

func TestReportTemplateSafety(t *testing.T) {
	m := reportManifest("safe-report")
	m.Report.Format = "html"
	m.Files = map[string]string{"templates/report.md": SHA256Bytes([]byte("x"))}

	// Unknown placeholder is rejected at install validation.
	bad := []byte("Hello {{task.name}} {{evil.exec}}")
	if err := ValidateReportTemplateContent(&m, bad); err == nil || !strings.Contains(err.Error(), "unknown report template placeholder") {
		t.Fatalf("unknown placeholder err = %v", err)
	}
	// Go template syntax is not executed; dotted non-whitelist names are rejected.
	if err := ValidateReportTemplateContent(&m, []byte("{{.Task}}")); err == nil {
		t.Fatal("Go template expression accepted")
	}
	// Unterminated placeholder.
	if err := ValidateReportTemplateContent(&m, []byte("Hello {{task.name")); err == nil {
		t.Fatal("unterminated placeholder accepted")
	}

	data := ReportData{
		TaskID: "tsk_1", TaskIssueKey: "PWN-1", TaskName: `<script>alert("x")</script>`,
		TaskGoal: "goal", TaskStatus: "running",
		Findings: []ReportFinding{{Title: `<img src=x onerror=1>`, Severity: "high", Status: "candidate", Target: "a|b"}},
	}
	// HTML: every value escaped.
	tpl := []byte("<h1>{{task.name}}</h1>{{findings}}")
	out, err := RenderReport(tpl, &m, data)
	if err != nil {
		t.Fatalf("RenderReport html: %v", err)
	}
	if strings.Contains(out, "<script>") || strings.Contains(out, "<img") {
		t.Fatalf("html report did not escape values: %s", out)
	}
	if !strings.Contains(out, "&lt;script&gt;") || !strings.Contains(out, "&lt;img") {
		t.Fatalf("html escaped values missing: %s", out)
	}

	// Markdown: table pipes escaped.
	md := reportManifest("md-report")
	md.Files = map[string]string{"templates/report.md": SHA256Bytes([]byte("x"))}
	out, err = RenderReport([]byte("{{findings}}"), &md, data)
	if err != nil {
		t.Fatalf("RenderReport markdown: %v", err)
	}
	if !strings.Contains(out, `a\|b`) {
		t.Fatalf("markdown table pipe not escaped: %s", out)
	}
	if strings.Contains(out, "<img") || strings.Contains(out, "<script") {
		t.Fatalf("markdown report carries an unescaped HTML tag: %s", out)
	}
	if !strings.Contains(out, "&lt;img") {
		t.Fatalf("markdown report should HTML-escape inserted tag characters: %s", out)
	}

	// JSON format: scalar placeholders escape; collection placeholders expand to arrays.
	jm := reportManifest("json-report")
	jm.Report.Format = "json"
	jm.Files = map[string]string{"templates/report.md": SHA256Bytes([]byte("x"))}
	jtpl := []byte(`{"title":"{{task.name}}","findings":{{findings}},"count":{{findings.count}}}`)
	if err := ValidateReportTemplateContent(&jm, jtpl); err != nil {
		t.Fatalf("json template validation: %v", err)
	}
	out, err = RenderReport(jtpl, &jm, data)
	if err != nil {
		t.Fatalf("RenderReport json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("rendered JSON invalid: %v\n%s", err, out)
	}
	if parsed["title"] != data.TaskName || parsed["count"].(float64) != 1 {
		t.Fatalf("parsed JSON = %+v", parsed)
	}
	// Broken JSON template is rejected.
	if err := ValidateReportTemplateContent(&jm, []byte(`{"title": {{task.name}}}`)); err == nil {
		t.Fatal("structurally invalid JSON template accepted")
	}
}

func TestSourceDirectorySymlinkRejected(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	dir, _, _ := stagePackage(t, playbookManifest("symlink-pack"), playbookFiles("symlink-pack"))
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "leak")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	digest, err := ComputeDirSHA256(dir)
	if err == nil {
		// ComputeDirSHA256 must fail on symlink; if it somehow didn't, install must.
		if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest}); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("symlink package accepted: %v", err)
		}
		return
	}
	if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("unexpected symlink digest error: %v", err)
	}
}

func TestLockfileWriteIsAtomicAndOwnerOnly(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	dir, digest, _ := stagePackage(t, playbookManifest("atomic-pack"), playbookFiles("atomic-pack"))
	if _, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest, Now: time.Unix(1700000000, 0)}); err != nil {
		t.Fatal(err)
	}
	// No stale temp lockfiles left behind.
	entries, err := os.ReadDir(home)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".plugin-lock.json.tmp-") {
			t.Fatalf("stale temp lockfile %s", e.Name())
		}
	}
	info, err := os.Stat(store.LockPath())
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("lockfile mode = %v err=%v", info.Mode().Perm(), err)
	}
}

func TestAuditLogAppend(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	entry := LockEntry{ID: "audit-pack", Version: "1.0.0", Kind: KindPlaybook, ArchiveSHA256: strings.Repeat("a", 64), ManifestSHA256: strings.Repeat("b", 64)}
	if err := store.AppendAudit("install", entry, map[string]any{"sourceType": "dir"}); err != nil {
		t.Fatalf("AppendAudit: %v", err)
	}
	auditPath := filepath.Join(home, "audit.log")
	info, err := os.Stat(auditPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("audit.log mode = %v err=%v", info.Mode().Perm(), err)
	}
	data, _ := os.ReadFile(auditPath)
	line := strings.TrimSpace(string(data))
	var rec map[string]any
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		t.Fatalf("audit record not JSON: %v (%s)", err, line)
	}
	if rec["action"] != "install" || rec["pluginId"] != "audit-pack" || rec["actor"] != "operator" || rec["manifestSha256"] != strings.Repeat("b", 64) {
		t.Fatalf("audit record = %+v", rec)
	}
}

// Silence unused imports if helpers change.
var (
	_ = io.Discard
	_ = fmt.Sprintf
	_ = ed25519.PrivateKey(nil)
)

func TestValidateDownloadURLRejectsUnsafeHosts(t *testing.T) {
	bad := []string{
		"https://169.254.169.254/latest/meta-data/",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://metadata.goog/x.zip",
		"https://100.100.100.200/latest/meta-data/",
		"https://0.0.0.0/x.zip",
		"https://[::]/x.zip",
		"http://[fe80::1]/x.zip",
		"http://169.254.169.254/x.zip",
		"http://example.com/x.zip", // non-loopback plain http
		"https://user:pass@example.com/x.zip",
		"ftp://example.com/x.zip",
		"file:///etc/passwd",
		"https:///x.zip",
	}
	for _, raw := range bad {
		if err := ValidateDownloadURL(raw); err == nil {
			t.Errorf("ValidateDownloadURL(%q) = nil, want rejection", raw)
		}
	}
	good := []string{
		"https://example.com/x.zip",
		"https://example.com:8443/x.zip",
		"https://127.0.0.1:8443/x.zip",
		"https://[::1]:8443/x.zip",
		"http://127.0.0.1:8080/x.zip",
		"http://localhost:8080/x.zip",
		"http://[::1]:8080/x.zip",
	}
	for _, raw := range good {
		if err := ValidateDownloadURL(raw); err != nil {
			t.Errorf("ValidateDownloadURL(%q) = %v, want nil", raw, err)
		}
	}
}

func TestNewDownloadClientProxyPolicy(t *testing.T) {
	// Invalid proxy URLs fail closed instead of silently dialing direct.
	for _, bad := range []string{"ftp://proxy.example:21", "not-a-url", "http://"} {
		if _, err := NewDownloadClient(DownloadClientOptions{ProxyURL: bad}); err == nil {
			t.Errorf("NewDownloadClient(proxy=%q) = nil error, want rejection", bad)
		}
	}
	for _, good := range []string{"http://127.0.0.1:8080", "https://proxy.example:443", "socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080"} {
		if _, err := NewDownloadClient(DownloadClientOptions{ProxyURL: good}); err != nil {
			t.Errorf("NewDownloadClient(proxy=%q) = %v", good, err)
		}
	}
	// PWNTERM_EGRESS_PROXY is honoured when no explicit proxy is given.
	t.Setenv("PWNTERM_EGRESS_PROXY", "ftp://bad-scheme")
	if _, err := NewDownloadClient(DownloadClientOptions{}); err == nil {
		t.Error("NewDownloadClient must honour (and reject invalid) PWNTERM_EGRESS_PROXY")
	}
	t.Setenv("PWNTERM_EGRESS_PROXY", "")
}

// TestURLInstallRoutesThroughPinnedProxy proves the injected download client is
// actually used and that a pinned proxy is honoured (the target address is
// unreachable directly; only the proxy serves the zip).
func TestURLInstallRoutesThroughPinnedProxy(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	zipPath, zipSHA := zipPackage(t, playbookManifest("proxy-playbook"), playbookFiles("proxy-playbook"))
	zipBytes, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	var proxyHits int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits++
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zipBytes)
	}))
	defer proxy.Close()

	client, err := NewDownloadClient(DownloadClientOptions{ProxyURL: proxy.URL})
	if err != nil {
		t.Fatalf("NewDownloadClient: %v", err)
	}
	// 127.0.0.1:1 is not listening; a direct dial would fail.
	res, err := store.Install(testCtx(), InstallOptions{
		Source: "http://127.0.0.1:1/proxy-playbook.zip", SHA256: zipSHA, HTTPClient: client,
	})
	if err != nil {
		t.Fatalf("Install through pinned proxy: %v", err)
	}
	if proxyHits == 0 {
		t.Fatal("download did not go through the configured proxy")
	}
	if res.SourceType != "url" {
		t.Fatalf("sourceType = %q", res.SourceType)
	}
}

// TestPlaybookFilesWhitelistExposed verifies the manifest.files list is carried
// on PlaybookSkill for the Skill-tool sidecar whitelist, and that
// PlaybookSkillsForTaskRef resolves the explicit run task from the workspace
// (used by context-scoped daemon/worker Skill calls) rather than a global task.
func TestPlaybookFilesWhitelistAndTaskRefResolution(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "task context")
	installPlaybook(t, store, "ctx-playbook")
	if _, err := store.SetEnabled("ctx-playbook", true); err != nil {
		t.Fatal(err)
	}
	// Unauthorized: no playbooks via either path.
	skills, err := PlaybookSkillsForTaskRef(task.IssueKey)
	if err != nil || len(skills) != 0 {
		t.Fatalf("playbooks before grant = %+v err=%v", skills, err)
	}
	if _, err := GrantPluginForTask(testCtx(), ps, store, "ctx-playbook", task.IssueKey); err != nil {
		t.Fatal(err)
	}
	skills, err = PlaybookSkillsForTaskRef(task.IssueKey)
	if err != nil || len(skills) != 1 {
		t.Fatalf("PlaybookSkillsForTaskRef = %+v err=%v", skills, err)
	}
	if skills[0].ID != "plugin:ctx-playbook" {
		t.Fatalf("skill id = %q", skills[0].ID)
	}
	// Files whitelist: manifest.files entries only, never pwnterm-plugin.json.
	var sawSkill, sawRef, sawManifest bool
	for _, f := range skills[0].Files {
		switch f {
		case "SKILL.md":
			sawSkill = true
		case "references/notes.md":
			sawRef = true
		case ManifestFileName:
			sawManifest = true
		}
	}
	if !sawSkill || !sawRef || sawManifest {
		t.Fatalf("PlaybookSkill.Files = %v (want SKILL.md + references/notes.md, no manifest)", skills[0].Files)
	}
	// Restriction: an explicit run task not covered by the operator restriction
	// must not see the playbook even if another task is active.
	other, err := ps.CreateTask(testCtx(), platform.CreateTaskInput{Goal: "other task", Scope: []string{"example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ps.UpdateTask(testCtx(), other.ID, platform.UpdateTaskInput{AllowedPlugins: &[]string{"ctx-playbook"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.SetAllowedTasks("ctx-playbook", []string{task.ID}); err != nil {
		t.Fatal(err)
	}
	if skills, _ := PlaybookSkillsForTaskRef(other.IssueKey); len(skills) != 0 {
		t.Fatalf("restricted task saw playbooks: %+v", skills)
	}
	// Unknown task / no DB => fail closed (nil, error or empty).
	if skills, _ := PlaybookSkillsForTaskRef("PWN-9999"); len(skills) != 0 {
		t.Fatalf("unknown task returned playbooks: %+v", skills)
	}
	t.Setenv("PWNTERM_HOME", t.TempDir())
	if skills, _ := PlaybookSkillsForTaskRef(task.IssueKey); len(skills) != 0 {
		t.Fatalf("no-DB workspace returned playbooks: %+v", skills)
	}
}

// TestOfficialLabelOnOperatorSignatureIsTamper proves the official flag is
// still protected after dropping the official-only install gate: flipping
// signatureOfficial=true on an operator-signed plugin's lock entry must fail
// verification (the compiled-in official keys do not verify the signature).
func TestOfficialLabelOnOperatorSignatureIsTamper(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	pub, priv, _ := GenerateSigningKey()
	trusted := TrustedKeyFromEd25519(pub)

	bm := execManifest("bin-label-mcp", KindStdioMCP, Entrypoint{Type: EntrypointBinary, Path: "adapter/config.json"})
	dir, digest, manifestBytes := stagePackage(t, bm, execFiles())
	sig := signManifest(t, manifestBytes, priv)
	res, err := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest, Signature: sig, TrustedKeys: []TrustedKey{trusted}})
	if err != nil {
		t.Fatalf("operator-signed binary install: %v", err)
	}
	if res.Entry.SignatureOfficial {
		t.Fatalf("operator-signed binary unexpectedly recorded official=true: %+v", res.Entry)
	}
	if report, verr := store.Verify("bin-label-mcp"); verr != nil || !report.OK || !report.SignatureOK {
		t.Fatalf("operator-signed binary verify: %+v err=%v", report, verr)
	}

	// Tamper: claim the operator signature was made by a compiled-in official key.
	lock, err := store.LoadLock()
	if err != nil {
		t.Fatal(err)
	}
	e := lock.Plugins["bin-label-mcp"]
	e.SignatureOfficial = true
	lock.Plugins["bin-label-mcp"] = e
	raw, _ := json.MarshalIndent(lock, "", "  ")
	if err := os.WriteFile(store.LockPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	report, verr := store.Verify("bin-label-mcp")
	if verr == nil || report.OK || report.SignatureOK || !containsAny(report.Problems, "official") {
		t.Fatalf("forged official label accepted: report=%+v err=%v", report, verr)
	}
}
