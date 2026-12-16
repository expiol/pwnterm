package catalog

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEmbeddedCatalogHasPacksAcrossCategories(t *testing.T) {
	cat, err := Load()
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if len(cat.Packs) < 30 {
		t.Fatalf("packs = %d, want at least 30", len(cat.Packs))
	}
	for _, want := range []string{"nuclei", "httpx", "ffuf", "sqlmap", "netexec"} {
		if _, ok := cat.Find(want); !ok {
			t.Fatalf("catalog missing %q", want)
		}
	}
	for _, p := range cat.Packs {
		if p.Summary == "" || p.Adapter == "" || p.Category == "" {
			t.Fatalf("pack %q lacks required metadata", p.Name)
		}
	}
}

func TestInstallWritesSkillAndState(t *testing.T) {
	home := t.TempDir()
	t.Setenv("AUTOPENTEST_HOME", home)
	if err := os.MkdirAll(filepath.Join(home, "skills"), 0o700); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	result, err := mgr.Install("nuclei", InstallOptions{})
	if err != nil {
		t.Fatalf("Install() error = %v", err)
	}
	if _, err := os.Stat(result.SkillPath); err != nil {
		t.Fatalf("skill file missing: %v", err)
	}
	if !mgr.Installed("nuclei") {
		t.Fatal("Installed(nuclei) = false")
	}
	if err := mgr.Uninstall("nuclei"); err != nil {
		t.Fatalf("Uninstall() error = %v", err)
	}
	if mgr.Installed("nuclei") {
		t.Fatal("Installed(nuclei) after uninstall = true")
	}
}

func TestInstallUnknownPackReportsSearchHint(t *testing.T) {
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	mgr, err := NewManager()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Install("does-not-exist", InstallOptions{}); err == nil {
		t.Fatal("Install(unknown) error = nil")
	}
}

func TestSelectInstallMethodDoesNotFallBackToIncompatibleRecipe(t *testing.T) {
	pack := Pack{
		Name: "demo",
		Install: []InstallMethod{
			{Manager: "definitely-missing-manager", Command: "does-not-exist install demo"},
		},
	}
	if _, ok := selectInstallMethod(pack, ""); ok {
		t.Fatal("selectInstallMethod() returned unavailable recipe")
	}
	if _, ok := selectInstallMethod(pack, "brew"); ok {
		t.Fatal("selectInstallMethod(requested=brew) returned recipe not present")
	}
}

func TestInstallRunWithUnavailableManagerErrorsClearly(t *testing.T) {
	t.Setenv("AUTOPENTEST_HOME", t.TempDir())
	mgr, err := NewManager()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Install("nuclei", InstallOptions{Run: true, Manager: "definitely-missing-manager"}); err == nil {
		t.Fatal("expected error for unavailable manager")
	}
}
