package plugin

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/plugin/bundledassets"
)

// TestEmbeddedPluginAssetsMatchExamples keeps the embedded demo catalog
// byte-for-byte in sync with examples/plugins/**. Run `cp -R` when an example
// changes; this test fails on any drift in either direction.
func TestEmbeddedPluginAssetsMatchExamples(t *testing.T) {
	examplesRoot := filepath.Join("..", "..", "examples", "plugins")
	entries, err := os.ReadDir(examplesRoot)
	if err != nil {
		t.Fatalf("read examples/plugins: %v", err)
	}
	exampleIDs := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id := e.Name()
		dir := filepath.Join(examplesRoot, id)
		if _, serr := os.Stat(filepath.Join(dir, ManifestFileName)); serr != nil {
			continue
		}
		exampleIDs[id] = true
		if _, ok := catalogMetaByID[id]; !ok {
			t.Errorf("example %s has no catalogMetaByID entry (requirements/next-prompt hint)", id)
		}
		onDisk := map[string][]byte{}
		werr := filepath.WalkDir(dir, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			rel, rerr := filepath.Rel(dir, p)
			if rerr != nil {
				return rerr
			}
			data, rerr := os.ReadFile(p)
			if rerr != nil {
				return rerr
			}
			onDisk[filepath.ToSlash(rel)] = data
			return nil
		})
		if werr != nil {
			t.Fatalf("walk example %s: %v", id, werr)
		}
		embedded := map[string][]byte{}
		root := EmbeddedPluginRoot + "/" + id
		werr = fs.WalkDir(bundledassets.Plugins, root, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			rel, rerr := filepath.Rel(root, p)
			if rerr != nil {
				return rerr
			}
			data, rerr := fs.ReadFile(bundledassets.Plugins, p)
			if rerr != nil {
				return rerr
			}
			embedded[filepath.ToSlash(rel)] = data
			return nil
		})
		if werr != nil {
			t.Fatalf("walk embedded demo %s: %v", id, werr)
		}
		for rel, want := range onDisk {
			got, ok := embedded[rel]
			if !ok {
				t.Errorf("embedded demo %s is missing %s (copy examples/plugins/%s into internal/plugin/bundledassets/plugins/)", id, rel, id)
				continue
			}
			if !bytes.Equal(got, want) {
				t.Errorf("embedded demo %s file %s differs from examples/plugins/%s/%s", id, rel, id, rel)
			}
		}
		for rel := range embedded {
			if _, ok := onDisk[rel]; !ok {
				t.Errorf("embedded demo %s has extra file %s not present in examples/plugins/%s", id, rel, id)
			}
		}
	}
	// Embedded dirs that are not in examples (or vice versa) are drift too.
	embDirs, err := fs.ReadDir(bundledassets.Plugins, EmbeddedPluginRoot)
	if err != nil {
		t.Fatalf("read embedded demo root: %v", err)
	}
	for _, e := range embDirs {
		if e.IsDir() && !exampleIDs[e.Name()] {
			t.Errorf("embedded demo %s has no examples/plugins/%s source directory", e.Name(), e.Name())
		}
	}
	for _, want := range []string{"c2-caldera", "c2-mock", "c2-sliver", "mcp-cve-kb", "playbook-authz-review", "report-executive-brief"} {
		if !exampleIDs[want] {
			t.Errorf("expected example package %s under examples/plugins", want)
		}
	}
	if len(exampleIDs) != 6 {
		t.Errorf("examples/plugins has %d demo packages, want 6", len(exampleIDs))
	}
}

func TestEmbeddedDemoCatalog(t *testing.T) {
	all, err := ListCatalog(true)
	if err != nil {
		t.Fatalf("ListCatalog(true): %v", err)
	}
	if len(all) != 6 {
		t.Fatalf("ListCatalog(true) returned %d entries, want 6", len(all))
	}
	defaults, err := ListCatalog(false)
	if err != nil {
		t.Fatalf("ListCatalog(false): %v", err)
	}
	if len(defaults) != 5 {
		t.Fatalf("ListCatalog(false) returned %d entries, want 5 (c2-mock hidden)", len(defaults))
	}
	for _, d := range defaults {
		if d.TestOnly || d.ID == "c2-mock" {
			t.Fatalf("default catalog advertises test-only %s: %+v", d.ID, d)
		}
	}
	byID := map[string]CatalogEntry{}
	for i, d := range all {
		if i > 0 && all[i-1].ID >= d.ID {
			t.Fatalf("catalog not sorted by id: %q then %q", all[i-1].ID, d.ID)
		}
		byID[d.ID] = d
		if len(d.Requirements) == 0 {
			t.Errorf("%s: no requirements listed", d.ID)
		}
		if d.NextPrompt == "" {
			t.Errorf("%s: no next prompt suggestion", d.ID)
		}
		if d.Action == "" || d.Command == "" || d.TUICommand == "" {
			t.Errorf("%s: missing action/command: %+v", d.ID, d)
		}
		if !strings.Contains(d.Command, "--task") || !strings.Contains(d.TUICommand, "--task") {
			t.Errorf("%s: commands lack --task placeholder: %q / %q", d.ID, d.Command, d.TUICommand)
		}
		if strings.Contains(strings.ToLower(d.Command), "demo") || strings.Contains(strings.ToLower(d.TUICommand), "demo") {
			t.Errorf("%s: command mentions demo: %q / %q", d.ID, d.Command, d.TUICommand)
		}
		if d.Description == "" || d.Name == "" {
			t.Errorf("%s: missing name/description", d.ID)
		}
	}
	if got := byID["c2-caldera"]; got.Action != CatalogActionSetup || !strings.Contains(got.Command, "plugin setup c2-caldera --url") || !strings.Contains(strings.Join(got.Requirements, " "), "Caldera") {
		t.Errorf("c2-caldera catalog entry = %+v", got)
	}
	if got := byID["c2-sliver"]; got.Action != CatalogActionSetup || !strings.Contains(got.Command, "plugin setup c2-sliver --config") || !strings.Contains(got.Command, "--bridge-url") {
		t.Errorf("c2-sliver catalog entry = %+v", got)
	}
	if got := byID["c2-mock"]; !got.TestOnly || got.Action != CatalogActionTestOnly || !strings.Contains(got.Command, "--test-only") || !strings.Contains(strings.Join(got.Requirements, " "), "test-only") {
		t.Errorf("c2-mock catalog entry = %+v, want hidden test-only", got)
	}
	if got := byID["mcp-cve-kb"]; got.Action != CatalogActionAdd || !strings.Contains(got.Command, "plugin add mcp-cve-kb") || !strings.Contains(got.NextPrompt, "mcp__mcp-cve-kb__lookup-cve") {
		t.Errorf("mcp-cve-kb catalog entry = %+v", got)
	}
	for _, id := range []string{"playbook-authz-review", "report-executive-brief"} {
		if got := byID[id]; got.Action != CatalogActionAdd || !strings.Contains(got.Command, "plugin add "+id) {
			t.Errorf("%s catalog entry = %+v", id, got)
		}
	}
	if _, ok := GetCatalogEntry("c2-mock"); !ok {
		t.Fatal("GetCatalogEntry(c2-mock) = false")
	}
	if _, ok := GetCatalogEntry("does-not-exist"); ok {
		t.Fatal("GetCatalogEntry(does-not-exist) = true")
	}
	if got := CatalogInstallHint("c2-caldera"); !strings.Contains(got, "plugin setup c2-caldera") {
		t.Errorf("CatalogInstallHint(c2-caldera) = %q", got)
	}
	if got := CatalogInstallHint("mcp-cve-kb"); !strings.Contains(got, "plugin add mcp-cve-kb") {
		t.Errorf("CatalogInstallHint(mcp-cve-kb) = %q", got)
	}
	if got := CatalogInstallHint("not-bundled"); !strings.Contains(got, "plugin use") {
		t.Errorf("CatalogInstallHint(not-bundled) = %q", got)
	}
	if got := CatalogInstallHint("c2-mock"); strings.Contains(got, "test-only") || strings.Contains(got, "c2-mock") {
		t.Errorf("CatalogInstallHint(c2-mock) must not advertise the hidden test-only add: %q", got)
	}
	// Without --test-only, c2-mock looks like any unknown bundled id (no hint).
	if _, err := EnsureAdd(testCtx(), AddOptions{Store: NewStore(t.TempDir()), ID: "c2-mock"}); err == nil || !strings.Contains(err.Error(), "unknown bundled plugin") || strings.Contains(err.Error(), "--test-only") {
		t.Errorf("EnsureAdd(c2-mock without TestOnly) error = %v, want unknown bundled plugin without hidden-flag hint", err)
	}
}

// TestDemoInstallVerifyIdempotentAndTaskValidation drives the one-step demo
// flow against the real store, with the CWD changed to an empty directory to
// prove no repo files are consulted.
func TestDemoInstallVerifyIdempotentAndTaskValidation(t *testing.T) {
	home := t.TempDir()
	t.Chdir(t.TempDir())
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "demo one-step")
	ctx := testCtx()

	res, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true})
	if err != nil {
		t.Fatalf("EnsureDemo c2-mock: %v", err)
	}
	if !res.InstalledNow || res.Reused || !res.EnabledNow || !res.TaskGranted {
		t.Fatalf("fresh demo result = installedNow:%v reused:%v enabledNow:%v taskGranted:%v", res.InstalledNow, res.Reused, res.EnabledNow, res.TaskGranted)
	}
	if res.Entry.SignatureStatus != SignatureVerified || res.Entry.SignatureOfficial {
		t.Fatalf("demo signature = %s official=%v, want verified local (official=false)", res.Entry.SignatureStatus, res.Entry.SignatureOfficial)
	}
	if res.Entry.SignerKeyID == "" || res.Entry.SignerPublicKey == "" {
		t.Fatalf("demo lock entry missing signer key: %+v", res.Entry)
	}
	if res.Entry.Enabled != true || res.Entry.SourceType != "bundled" || res.Entry.Source != "bundled:c2-mock" {
		t.Fatalf("entry enabled=%v sourceType=%q source=%q", res.Entry.Enabled, res.Entry.SourceType, res.Entry.Source)
	}
	// Bundled add signs with the persistent local operator "default" key
	// (auto-created on first use), never an ephemeral/official key.
	if !res.KeyCreated || res.KeyPath == "" || res.KeyID == "" {
		t.Fatalf("add key info = path:%q id:%q created:%v", res.KeyPath, res.KeyID, res.KeyCreated)
	}
	if res.Entry.SignerKeyID != res.KeyID {
		t.Fatalf("lock signer %q != operator key %q", res.Entry.SignerKeyID, res.KeyID)
	}
	kp, kerr := ResolveSigningKeyPath(home, "default")
	if kerr != nil || kp != res.KeyPath {
		t.Fatalf("default key path = %q (err=%v), want %q", kp, kerr, res.KeyPath)
	}
	if pubRaw, rerr := os.ReadFile(PublicKeyPathForKey(res.KeyPath)); rerr != nil || len(pubRaw) != 32 {
		t.Fatalf("operator .pub = %d bytes err=%v, want 32", len(pubRaw), rerr)
	}
	if !res.Verify.OK || !res.Verify.SignatureOK {
		t.Fatalf("demo post-install verify = %+v", res.Verify)
	}
	if report, verr := store.Verify("c2-mock"); verr != nil || !report.OK || !report.SignatureOK {
		t.Fatalf("Verify(c2-mock) = %+v err=%v", report, verr)
	}
	refreshed, err := ps.GetTask(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(refreshed.AllowedPlugins) != 1 || refreshed.AllowedPlugins[0] != "c2-mock" {
		t.Fatalf("task allowedPlugins = %v, want [c2-mock]", refreshed.AllowedPlugins)
	}
	if err := store.PluginAuthorizedForTask("c2-mock", refreshed); err != nil {
		t.Fatalf("demo not authorized for task: %v", err)
	}
	first := res.Entry

	// Idempotent: no reinstall/replace; verify + re-enable/verify; no duplicate grant.
	res2, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true})
	if err != nil {
		t.Fatalf("second EnsureDemo: %v", err)
	}
	if res2.InstalledNow || !res2.Reused || res2.EnabledNow || res2.TaskGranted || !res2.AlreadyAuthorized {
		t.Fatalf("idempotent demo result = installedNow:%v reused:%v enabledNow:%v taskGranted:%v alreadyAuthorized:%v", res2.InstalledNow, res2.Reused, res2.EnabledNow, res2.TaskGranted, res2.AlreadyAuthorized)
	}
	if !res2.Entry.InstalledAt.Equal(first.InstalledAt) || res2.Entry.ManifestSHA256 != first.ManifestSHA256 || res2.Entry.SignerPublicKey != first.SignerPublicKey {
		t.Fatalf("second demo changed the installed package:\nfirst=%+v\nsecond=%+v", first, res2.Entry)
	}

	// Disabled demo is re-enabled without reinstall.
	if _, err := store.SetEnabled("c2-mock", false); err != nil {
		t.Fatal(err)
	}
	res3, err := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, TestOnly: true})
	if err != nil {
		t.Fatalf("EnsureDemo after disable: %v", err)
	}
	if res3.InstalledNow || !res3.Reused || !res3.EnabledNow || !res3.Entry.Enabled {
		t.Fatalf("re-enable result = installedNow:%v reused:%v enabledNow:%v enabled:%v", res3.InstalledNow, res3.Reused, res3.EnabledNow, res3.Entry.Enabled)
	}
	if !res3.Entry.InstalledAt.Equal(first.InstalledAt) {
		t.Fatal("re-enable reinstalled the demo package")
	}

	// No --task: install+enable only, with the exact next command printed.
	homeNoTask := t.TempDir()
	storeNoTask := NewStore(homeNoTask)
	noTask, err := EnsureAdd(ctx, AddOptions{Store: storeNoTask, ID: "mcp-cve-kb"})
	if err != nil {
		t.Fatalf("EnsureDemo without task: %v", err)
	}
	if !noTask.InstalledNow || !noTask.Entry.Enabled {
		t.Fatalf("no-task demo result = %+v", noTask)
	}
	if noTask.TaskGranted || noTask.AlreadyAuthorized {
		t.Fatalf("no-task demo granted a task: %+v", noTask)
	}
	if got, want := noTask.NextCommand, "pwnterm plugin use mcp-cve-kb --task <task-ref>"; got != want {
		t.Fatalf("no-task NextCommand = %q, want %q", got, want)
	}
	if len(noTask.Surfaces) == 0 || !strings.Contains(strings.Join(noTask.Surfaces, " "), "mcp__mcp-cve-kb__lookup-cve") {
		t.Fatalf("no-task surfaces = %v", noTask.Surfaces)
	}

	// Bad --task must fail BEFORE any mutation: nothing installed, no lockfile.
	homeBadTask := t.TempDir()
	storeBad := NewStore(homeBadTask)
	psBad, _ := newPlatformTask(t, homeBadTask, "bad task")
	_, err = EnsureAdd(ctx, AddOptions{Store: storeBad, Platform: psBad, ID: "mcp-cve-kb", TaskRef: "PWN-999999"})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("EnsureDemo with unknown task error = %v, want task-not-found", err)
	}
	if _, gerr := storeBad.Get("mcp-cve-kb"); !errors.Is(gerr, ErrNotInstalled) {
		t.Fatalf("bad task still installed the demo: %v", gerr)
	}
	if _, serr := os.Stat(filepath.Join(homeBadTask, "plugin-lock.json")); !os.IsNotExist(serr) {
		t.Fatalf("bad task wrote plugin-lock.json: %v", serr)
	}

	// Unknown demo id has a clear hint.
	if _, err := EnsureAdd(ctx, AddOptions{Store: store, ID: "nope"}); err == nil || !strings.Contains(err.Error(), "plugin catalog") {
		t.Fatalf("unknown bundled plugin error = %v, want catalog hint", err)
	}
}

// TestAllEmbeddedDemosInstallForTask sweeps every embedded demo through the
// real one-step flow and verifies signature, lockfile, task authorization and
// the "what's available" next steps.
func TestAllEmbeddedDemosInstallForTask(t *testing.T) {
	demos, err := ListCatalog(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, demo := range demos {
		if demo.Action == CatalogActionSetup {
			continue // c2-caldera/c2-sliver are configured via SetupC2* (setup_test.go)
		}
		t.Run(demo.ID, func(t *testing.T) {
			home := t.TempDir()
			store := NewStore(home)
			ps, task := newPlatformTask(t, home, "add "+demo.ID)
			res, err := EnsureAdd(testCtx(), AddOptions{Store: store, Platform: ps, ID: demo.ID, TaskRef: task.IssueKey, TestOnly: demo.TestOnly})
			if err != nil {
				t.Fatalf("EnsureDemo %s: %v", demo.ID, err)
			}
			if !res.InstalledNow || !res.Verify.OK || res.Entry.SignatureStatus != SignatureVerified {
				t.Fatalf("demo %s result = installedNow:%v verify:%+v signature:%s", demo.ID, res.InstalledNow, res.Verify, res.Entry.SignatureStatus)
			}
			if res.Entry.SignatureOfficial {
				t.Fatalf("demo %s signature recorded as official", demo.ID)
			}
			refreshed, rerr := ps.GetTask(testCtx(), task.ID)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if err := store.PluginAuthorizedForTask(demo.ID, refreshed); err != nil {
				t.Fatalf("demo %s not authorized for task: %v", demo.ID, err)
			}
			if len(res.Surfaces) == 0 || res.NextPrompt == "" {
				t.Fatalf("demo %s missing surfaces/next prompt: %v / %q", demo.ID, res.Surfaces, res.NextPrompt)
			}
			switch res.Entry.Kind {
			case KindC2Adapter:
				joined := strings.Join(res.Surfaces, " ")
				for _, want := range []string{"c2_list_sessions", "c2_task_execute", "c2_task_stop", "live interactive operator approval"} {
					if !strings.Contains(joined, want) {
						t.Errorf("demo %s surfaces missing %q: %v", demo.ID, want, res.Surfaces)
					}
				}
			case KindStdioMCP:
				joined := strings.Join(res.Surfaces, " ")
				if !strings.Contains(joined, "mcp__mcp-cve-kb__lookup-cve") || !strings.Contains(joined, "mcp__mcp-cve-kb__search-cves") {
					t.Errorf("demo %s surfaces = %v", demo.ID, res.Surfaces)
				}
			case KindPlaybook:
				if !strings.Contains(strings.Join(res.Surfaces, " "), "plugin:playbook-authz-review") {
					t.Errorf("demo %s surfaces = %v", demo.ID, res.Surfaces)
				}
			case KindReport:
				if res.NextCommand != "pwnterm plugin render report-executive-brief --task "+task.IssueKey {
					t.Errorf("demo %s NextCommand = %q", demo.ID, res.NextCommand)
				}
				if _, rerr := RenderInstalledReport(testCtx(), store, ps, demo.ID, task.IssueKey); rerr != nil {
					t.Errorf("demo %s report render failed: %v", demo.ID, rerr)
				}
			}
		})
	}
}

// TestDemoTamperedInstalledPackageFails proves tampering with an installed demo
// (manifest or retained signature) fails verification and the demo flow fails
// closed instead of silently reinstalling or bypassing the check.
func TestDemoTamperedInstalledPackageFails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(t *testing.T, home string, store *Store)
	}{
		{
			name: "manifest",
			tamper: func(t *testing.T, home string, store *Store) {
				pkgDir, err := store.PackageDir("mcp-cve-kb", "1.0.0")
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(pkgDir, ManifestFileName)
				data, rerr := os.ReadFile(path)
				if rerr != nil {
					t.Fatal(rerr)
				}
				if werr := os.WriteFile(path, append(data, []byte("\n")...), 0o600); werr != nil {
					t.Fatal(werr)
				}
			},
		},
		{
			name: "retained-signature",
			tamper: func(t *testing.T, home string, store *Store) {
				path := filepath.Join(home, "plugins", "archives", "mcp-cve-kb-1.0.0.sig")
				if _, serr := os.Stat(path); serr != nil {
					t.Fatalf("retained signature missing: %v", serr)
				}
				if werr := os.WriteFile(path, []byte(strings.Repeat("A", 64)), 0o600); werr != nil {
					t.Fatal(werr)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			store := NewStore(home)
			ps, task := newPlatformTask(t, home, "tamper "+tc.name)
			if _, err := EnsureAdd(testCtx(), AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey}); err != nil {
				t.Fatalf("EnsureDemo: %v", err)
			}
			tc.tamper(t, home, store)
			if _, verr := store.Verify("mcp-cve-kb"); verr == nil {
				t.Fatal("Verify succeeded on a tampered demo package")
			}
			// The demo flow must fail closed (no silent reinstall/replace).
			_, derr := EnsureAdd(testCtx(), AddOptions{Store: store, Platform: ps, ID: "mcp-cve-kb", TaskRef: task.IssueKey})
			if derr == nil {
				t.Fatal("EnsureDemo succeeded on a tampered installed package")
			}
			if !strings.Contains(derr.Error(), "remove") {
				t.Fatalf("tampered demo error = %v, want remove/reinstall hint", derr)
			}
		})
	}
}

// TestEmbeddedDemoSHA256MatchesExtracted keeps EmbeddedDemoSHA256 and the real
// temp-dir extraction digest in agreement for every embedded demo.
func TestEmbeddedDemoSHA256MatchesExtracted(t *testing.T) {
	demos, err := ListCatalog(true)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range demos {
		want, err := EmbeddedPluginSHA256(d.ID)
		if err != nil {
			t.Fatalf("EmbeddedPluginSHA256(%s): %v", d.ID, err)
		}
		if len(want) != 64 {
			t.Fatalf("EmbeddedPluginSHA256(%s) = %q, want 64 hex", d.ID, want)
		}
		dir := filepath.Join(t.TempDir(), d.ID)
		if err := ExtractBundledPlugin(d.ID, dir); err != nil {
			t.Fatalf("ExtractBundledPlugin(%s): %v", d.ID, err)
		}
		got, err := ComputeDirSHA256(dir)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("EmbeddedPluginSHA256(%s) = %s, extracted dir digest = %s", d.ID, want, got)
		}
	}
	if _, err := EmbeddedPluginSHA256("no-such-demo"); err == nil {
		t.Fatal("EmbeddedDemoSHA256 accepted an unknown id")
	}
}

// TestDemoReuseRefusesDifferentSameIDPackage: `plugin demo` must not claim
// embedded-catalog provenance for (or replace) a pre-installed same-id package
// whose verified package tree differs from the embedded demo.
func TestDemoReuseRefusesDifferentSameIDPackage(t *testing.T) {
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "demo provenance mismatch")
	ctx := testCtx()

	// Pre-install a DIFFERENT package that reuses the c2-mock id/version.
	custom := Manifest{
		SchemaVersion: ManifestSchemaVersion,
		ID:            "c2-mock", Version: "1.0.0", Name: "Custom c2-mock (not the embedded demo)",
		Description: "custom same-id package for provenance test",
		Kind:        KindC2Adapter, Compat: Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities: []string{"c2"},
		Entrypoint:   &Entrypoint{Type: EntrypointBuiltin},
		Permissions:  &Permissions{Spawn: true},
		C2:           &C2Spec{Provider: "mock", Operations: []string{"list_sessions"}},
		Files:        map[string]string{},
	}
	dir, digest, manifestBytes := stagePackage(t, custom, nil)
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	orig, err := store.Install(ctx, InstallOptions{
		Source: dir, SHA256: digest,
		Signature:   SignManifestEd25519(priv, manifestBytes),
		TrustedKeys: []TrustedKey{TrustedKeyFromEd25519(pub)},
	})
	if err != nil {
		t.Fatalf("install custom same-id package: %v", err)
	}
	if _, err := store.SetEnabled("c2-mock", true); err != nil {
		t.Fatal(err)
	}
	embeddedDigest, err := EmbeddedPluginSHA256("c2-mock")
	if err != nil {
		t.Fatal(err)
	}
	if strings.EqualFold(embeddedDigest, digest) {
		t.Fatal("test fixture accidentally matches the embedded demo digest")
	}

	// Both the real and dry-run demo flows refuse and leave the package alone.
	for _, dry := range []bool{false, true} {
		res, derr := EnsureAdd(ctx, AddOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey, DryRun: dry, TestOnly: true})
		if derr == nil {
			t.Fatalf("EnsureAdd(dry=%v) accepted a different same-id package as the embedded demo", dry)
		}
		for _, want := range []string{"NOT the bundled first-party package", "bundled sha256", "plugin remove c2-mock", "plugin use <dir|zip|.pwnterm-plugin>", "plugin use c2-mock"} {
			if !strings.Contains(derr.Error(), want) {
				t.Errorf("EnsureAdd(dry=%v) error missing %q: %v", dry, want, derr)
			}
		}
		if strings.Contains(derr.Error(), "--test-only") || strings.Contains(derr.Error(), "plugin add c2-mock") {
			t.Errorf("provenance error must not advertise the hidden test-only add path: %v", derr)
		}
		if res.InstalledNow || res.Reused || res.Entry.ID != "" {
			t.Errorf("EnsureAdd(dry=%v) claimed reuse/install of a different package: %+v", dry, res)
		}
	}
	after, _ := store.Get("c2-mock")
	if after.ManifestSHA256 != orig.Entry.ManifestSHA256 || after.ArchiveSHA256 != orig.Entry.ArchiveSHA256 ||
		after.SignerKeyID != orig.Entry.SignerKeyID || !after.InstalledAt.Equal(orig.Entry.InstalledAt) {
		t.Fatalf("demo provenance refusal changed the installed package:\nbefore=%+v\nafter=%+v", orig.Entry, after)
	}
	freshTask, _ := ps.GetTask(ctx, task.ID)
	if len(freshTask.AllowedPlugins) != 0 {
		t.Fatalf("refused demo still granted the task: %v", freshTask.AllowedPlugins)
	}

	// The existing package is not broken: `plugin use` (non-demo path) can still
	// verify/enable/grant it, with surfaces from its own manifest.
	ures, uerr := UseInstalled(ctx, UseOptions{Store: store, Platform: ps, ID: "c2-mock", TaskRef: task.IssueKey})
	if uerr != nil {
		t.Fatalf("UseInstalled on the existing same-id package: %v", uerr)
	}
	if len(ures.Surfaces) == 0 || !strings.Contains(strings.Join(ures.Surfaces, " "), "c2_list_sessions") {
		t.Fatalf("use surfaces = %v", ures.Surfaces)
	}
	afterUse, _ := store.Get("c2-mock")
	if afterUse.ManifestSHA256 != orig.Entry.ManifestSHA256 {
		t.Fatal("plugin use changed the pre-installed package")
	}
}
