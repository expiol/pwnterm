package plugin

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// stagePackage materializes a manifest + payload files into a directory and
// returns the directory, its deterministic digest and the exact manifest bytes.
func stagePackage(t *testing.T, m Manifest, files map[string][]byte) (dir, digest string, manifestBytes []byte) {
	t.Helper()
	dir = t.TempDir()
	m.Files = map[string]string{}
	for p, data := range files {
		m.Files[p] = SHA256Bytes(data)
	}
	manifestBytes, err := json.MarshalIndent(&m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	writePackageFiles(t, dir, manifestBytes, files)
	digest, err = ComputeDirSHA256(dir)
	if err != nil {
		t.Fatalf("ComputeDirSHA256: %v", err)
	}
	return dir, digest, manifestBytes
}

func writePackageFiles(t *testing.T, dir string, manifestBytes []byte, files map[string][]byte) {
	t.Helper()
	for p, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", p, err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFileName), manifestBytes, 0o600); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
}

// zipDir writes every regular file under dir into a zip archive at zipPath.
func zipDir(t *testing.T, dir, zipPath string) string {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	zw := zip.NewWriter(f)
	entries, err := collectDirFiles(dir)
	if err != nil {
		t.Fatalf("collectDirFiles: %v", err)
	}
	for _, e := range entries {
		data, rerr := os.ReadFile(e.abs)
		if rerr != nil {
			t.Fatalf("read %s: %v", e.rel, rerr)
		}
		w, werr := zw.Create(e.rel)
		if werr != nil {
			t.Fatalf("zip create %s: %v", e.rel, werr)
		}
		if _, werr := w.Write(data); werr != nil {
			t.Fatalf("zip write %s: %v", e.rel, werr)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("file close: %v", err)
	}
	return zipPath
}

// zipPackage stages a package, zips it and returns the zip path + sha.
func zipPackage(t *testing.T, m Manifest, files map[string][]byte) (zipPath, sha string) {
	t.Helper()
	dir, _, _ := stagePackage(t, m, files)
	zipPath = filepath.Join(t.TempDir(), m.ID+".zip")
	zipDir(t, dir, zipPath)
	sum, err := SHA256File(zipPath)
	if err != nil {
		t.Fatalf("SHA256File: %v", err)
	}
	return zipPath, sum
}

func playbookManifest(id string) Manifest {
	return Manifest{
		SchemaVersion: ManifestSchemaVersion,
		ID:            id,
		Version:       "1.0.0",
		Name:          "Test playbook pack",
		Description:   "A deterministic test playbook",
		License:       "MIT",
		Kind:          KindPlaybook,
		RiskLevel:     "low",
		Compat:        Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"playbook"},
		Playbook:      &PlaybookSpec{Skill: "SKILL.md"},
	}
}

func playbookFiles(id string) map[string][]byte {
	skill := "---\nname: " + id + "\ndescription: Test plugin playbook\ntriggers: alpha, beta\n---\n\n# " + id + "\n\nPLUGIN_PLAYBOOK_BODY\n"
	return map[string][]byte{
		"SKILL.md":            []byte(skill),
		"references/notes.md": []byte("reference notes\n"),
	}
}

func reportManifest(id string) Manifest {
	return Manifest{
		SchemaVersion: ManifestSchemaVersion,
		ID:            id,
		Version:       "1.0.0",
		Name:          "Test report pack",
		Description:   "A deterministic test report template",
		Kind:          KindReport,
		RiskLevel:     "low",
		Compat:        Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"report"},
		Report:        &ReportSpec{Template: "templates/report.md", Format: "markdown"},
	}
}

func reportFiles() map[string][]byte {
	tpl := "# {{report.title}}\n\nTask: {{task.name}} ({{task.issue_key}}) generated {{report.generated_at}}\n\nFindings: {{findings.count}} / Assets: {{assets.count}} / Evidence: {{evidence.count}}\n\n{{findings}}\n\n{{assets}}\n"
	return map[string][]byte{"templates/report.md": []byte(tpl)}
}

func execManifest(id string, kind Kind, ep Entrypoint, extra ...func(*Manifest)) Manifest {
	m := Manifest{
		Files:         map[string]string{"adapter/config.json": SHA256Bytes([]byte(`{"mode":"readonly"}`))},
		SchemaVersion: ManifestSchemaVersion,
		ID:            id,
		Version:       "1.0.0",
		Name:          "Test adapter",
		Description:   "A deterministic test adapter",
		Kind:          kind,
		RiskLevel:     "medium",
		Compat:        Compat{PwnTerm: ">=3.3.0 <4"},
		Capabilities:  []string{"tools"},
		Entrypoint:    &ep,
		Permissions:   &Permissions{Spawn: true},
		Tools: []ToolSpec{
			{Name: "scan-target", Description: "Read-only scan", ReadOnly: true, Risk: "read", ScopeArgs: []string{"target"}, Approval: "task"},
		},
	}
	if kind == KindC2Adapter {
		m.Capabilities = []string{"c2"}
		m.Tools = nil
		m.C2 = &C2Spec{Provider: "mock", Operations: []string{"list_sessions", "task_execute"}}
	}
	for _, fn := range extra {
		fn(&m)
	}
	return m
}

func execFiles() map[string][]byte {
	return map[string][]byte{"adapter/config.json": []byte(`{"mode":"readonly"}`)}
}

func signManifest(t *testing.T, manifestBytes []byte, priv ed25519.PrivateKey) []byte {
	t.Helper()
	return SignManifestEd25519(priv, manifestBytes)
}

func installPlaybook(t *testing.T, s *Store, id string) LockEntry {
	t.Helper()
	dir, digest, _ := stagePackage(t, playbookManifest(id), playbookFiles(id))
	res, err := s.Install(context.Background(), InstallOptions{Source: dir, SHA256: digest})
	if err != nil {
		t.Fatalf("install playbook %s: %v", id, err)
	}
	return res.Entry
}
