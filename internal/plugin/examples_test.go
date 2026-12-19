package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExampleContentPacksInstallAndLoad keeps examples/plugins/* honest:
// every shipped example must hash, install, verify, enable, authorize and load
// end to end with the real plugin store.
func TestExampleContentPacksInstallAndLoad(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "plugins")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Skipf("examples/plugins not present: %v", err)
	}
	home := t.TempDir()
	store := NewStore(home)
	ps, task := newPlatformTask(t, home, "example packs")

	seen := 0
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		id := e.Name()
		dir := filepath.Join(root, id)
		if _, statErr := os.Stat(filepath.Join(dir, ManifestFileName)); statErr != nil {
			continue
		}
		// Executable examples (stdio-mcp/http-mcp/c2-adapter) need an
		// operator/test signing key and are exercised by their own E2E tests
		// (internal/plugin/mcplauncher, internal/cli, cmd/pwnterm); this sweep
		// only covers unsigned content packs. Inspect the manifest before
		// installing so an executable example does not fail here on its
		// mandatory signature.
		rawManifest, rerr := os.ReadFile(filepath.Join(dir, ManifestFileName))
		if rerr != nil {
			t.Fatalf("%s: read example manifest: %v", id, rerr)
		}
		exampleManifest, perr := ParseManifest(rawManifest)
		if perr != nil {
			t.Fatalf("%s: parse example manifest: %v", id, perr)
		}
		if exampleManifest.Kind != KindPlaybook && exampleManifest.Kind != KindReport {
			if exampleManifest.Kind != KindStdioMCP && exampleManifest.Kind != KindHTTPMCP && exampleManifest.Kind != KindC2Adapter {
				t.Fatalf("%s: unknown example kind %q", id, exampleManifest.Kind)
			}
			continue
		}
		seen++
		digest, herr := ComputeDirSHA256(dir)
		if herr != nil {
			t.Fatalf("%s: ComputeDirSHA256: %v", id, herr)
		}
		res, ierr := store.Install(testCtx(), InstallOptions{Source: dir, SHA256: digest})
		if ierr != nil {
			t.Fatalf("%s: install example pack: %v", id, ierr)
		}
		if res.Entry.Kind != KindPlaybook && res.Entry.Kind != KindReport {
			t.Fatalf("%s: example pack must be a content pack, got kind %s", id, res.Entry.Kind)
		}
		if _, verr := store.Verify(id); verr != nil {
			t.Fatalf("%s: verify example pack: %v", id, verr)
		}
		if _, eerr := store.SetEnabled(id, true); eerr != nil {
			t.Fatalf("%s: enable example pack: %v", id, eerr)
		}
		if _, gerr := GrantPluginForTask(testCtx(), ps, store, id, task.IssueKey); gerr != nil {
			t.Fatalf("%s: grant example pack: %v", id, gerr)
		}
		if refreshed, rerr := ps.GetTask(testCtx(), task.ID); rerr == nil {
			task = refreshed
		}
		switch res.Entry.Kind {
		case KindPlaybook:
			skills, serr := store.PlaybookSkillsForTask(task)
			if serr != nil {
				t.Fatalf("%s: PlaybookSkillsForTask: %v", id, serr)
			}
			found := false
			for _, sk := range skills {
				if sk.ID == "plugin:"+id {
					found = true
					if len(strings.TrimSpace(sk.Content)) < 100 {
						t.Errorf("%s: example playbook body unexpectedly short", id)
					}
				}
			}
			if !found {
				t.Fatalf("%s: example playbook not loadable as plugin:%s", id, id)
			}
		case KindReport:
			out, rerr := RenderInstalledReport(testCtx(), store, ps, id, task.IssueKey)
			if rerr != nil {
				t.Fatalf("%s: render example report: %v", id, rerr)
			}
			if !strings.Contains(out, task.IssueKey) || !strings.Contains(out, "Findings recorded: 0") {
				t.Errorf("%s: unexpected rendered example report:\n%s", id, out)
			}
		}
	}
	if seen == 0 {
		t.Fatal("no example content packs found under examples/plugins")
	}
}
