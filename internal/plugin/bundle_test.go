package plugin

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// copyEmbeddedDemo extracts an embedded demo package into a writable temp dir
// (the embedded FS and examples/ must never be modified by tests).
func copyEmbeddedDemo(t *testing.T, id string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), id)
	if err := ExtractDemo(id, dir); err != nil {
		t.Fatalf("ExtractDemo(%s): %v", id, err)
	}
	return dir
}

func readZipEntries(t *testing.T, path string) map[string][]byte {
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
			t.Fatalf("open entry %s: %v", f.Name, oerr)
		}
		data, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil {
			t.Fatalf("read entry %s: %v", f.Name, rerr)
		}
		out[f.Name] = data
	}
	return out
}

func writeZipEntries(t *testing.T, path string, entries map[string][]byte) {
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
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close file: %v", err)
	}
}

func writeZipWithSymlink(t *testing.T, path string, entries map[string][]byte, linkName, linkTarget string) {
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
	h := &zip.FileHeader{Name: linkName, Method: zip.Store}
	h.SetMode(os.ModeSymlink | 0o777)
	w, werr := zw.CreateHeader(h)
	if werr != nil {
		t.Fatalf("zip create symlink: %v", werr)
	}
	if _, werr := w.Write([]byte(linkTarget)); werr != nil {
		t.Fatalf("zip write symlink: %v", werr)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close file: %v", err)
	}
}

func bundleFixture(t *testing.T) (home, pkgDir, bundlePath string, kp KeyPair) {
	t.Helper()
	home = t.TempDir()
	kp, err := Keygen(home, "default", false)
	if err != nil {
		t.Fatalf("Keygen: %v", err)
	}
	pkgDir = copyEmbeddedDemo(t, "report-executive-brief")
	res, err := PackBundle(PackOptions{Source: pkgDir, Home: home})
	if err != nil {
		t.Fatalf("PackBundle: %v", err)
	}
	return home, pkgDir, res.BundlePath, kp
}

func TestKeygenFileModesAndOverwriteRules(t *testing.T) {
	home := t.TempDir()
	kp, err := Keygen(home, "", false)
	if err != nil {
		t.Fatalf("Keygen default: %v", err)
	}
	if kp.Name != DefaultKeyName {
		t.Fatalf("default key name = %q", kp.Name)
	}
	wantPriv := filepath.Join(home, "plugin-keys", "default.key")
	wantPub := filepath.Join(home, "plugin-keys", "default.pub")
	if kp.PrivateKeyPath != wantPriv || kp.PublicKeyPath != wantPub {
		t.Fatalf("key paths = %s / %s, want %s / %s", kp.PrivateKeyPath, kp.PublicKeyPath, wantPriv, wantPub)
	}
	for _, p := range []string{wantPriv, wantPub} {
		info, serr := os.Stat(p)
		if serr != nil {
			t.Fatalf("stat %s: %v", p, serr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", p, info.Mode().Perm())
		}
	}
	privPEM, err := os.ReadFile(wantPriv)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(privPEM, []byte("BEGIN PRIVATE KEY")) || !bytes.Contains(privPEM, []byte("END PRIVATE KEY")) {
		t.Fatalf("private key is not PKCS#8 PEM: %q", privPEM)
	}
	priv, err := LoadSigningKeyFile(wantPriv)
	if err != nil {
		t.Fatalf("LoadSigningKeyFile: %v", err)
	}
	if len(priv) != 64 {
		t.Fatalf("private key length = %d", len(priv))
	}
	pubRaw, err := os.ReadFile(wantPub)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubRaw) != 32 {
		t.Fatalf(".pub length = %d, want raw 32-byte Ed25519", len(pubRaw))
	}
	tk, err := ParseTrustedKey(pubRaw)
	if err != nil {
		t.Fatalf("ParseTrustedKey(.pub): %v", err)
	}
	if tk.KeyID != kp.KeyID || tk.KeyID != kp.Fingerprint {
		t.Fatalf("key ids: trusted=%s kp=%s fingerprint=%s", tk.KeyID, kp.KeyID, kp.Fingerprint)
	}

	// Refuse overwrite without --force; --force rotates.
	if _, err := Keygen(home, "default", false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("second Keygen without force error = %v, want --force hint", err)
	}
	kp2, err := Keygen(home, "default", true)
	if err != nil {
		t.Fatalf("Keygen --force: %v", err)
	}
	if kp2.KeyID == kp.KeyID {
		t.Fatal("Keygen --force reused the old key")
	}
	// Invalid names cannot escape the key directory.
	for _, bad := range []string{"../evil", "a/b", "..", ".hidden", "has space", ""} {
		if bad == "" {
			continue
		}
		if _, err := Keygen(home, bad, false); err == nil {
			t.Errorf("Keygen accepted invalid key name %q", bad)
		}
	}
	// Missing key errors are actionable.
	if _, err := ResolveSigningKeyPath(home, "missing"); err == nil || !strings.Contains(err.Error(), "keygen") {
		t.Fatalf("ResolveSigningKeyPath(missing) = %v, want keygen hint", err)
	}
}

func TestSignSourceDirAndZip(t *testing.T) {
	home := t.TempDir()
	if _, err := Keygen(home, "signer", false); err != nil {
		t.Fatal(err)
	}
	dir := copyEmbeddedDemo(t, "playbook-authz-review")
	digest, err := ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}

	// Default output is a sibling .sig, never inside the package.
	res, err := SignSource(SignOptions{Source: dir, KeyRef: "signer", Home: home})
	if err != nil {
		t.Fatalf("SignSource dir: %v", err)
	}
	if res.SignaturePath != dir+".sig" {
		t.Fatalf("default signature path = %q, want %q", res.SignaturePath, dir+".sig")
	}
	if res.SourceSHA256 != digest || res.PackageSHA256 != digest {
		t.Fatalf("sign hashes = source %s package %s, want %s", res.SourceSHA256, res.PackageSHA256, digest)
	}
	if res.SignerKeyID == "" || res.PublicKeyPath == "" {
		t.Fatalf("missing signer key id/public key path: %+v", res)
	}
	if _, serr := os.Stat(filepath.Join(dir, filepath.Base(res.SignaturePath))); !os.IsNotExist(serr) {
		t.Fatalf("signature was written inside the package: %v", serr)
	}
	sig, err := os.ReadFile(res.SignaturePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 64 {
		t.Fatalf("signature length = %d, want 64", len(sig))
	}
	manifestBytes, m, err := readAndValidateStagedManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := PublicKeyPathForKey(filepath.Join(home, "plugin-keys", "signer.key"))
	pubRaw, err := os.ReadFile(pubPath)
	if err != nil {
		t.Fatal(err)
	}
	tk, err := ParseTrustedKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	info, verr := VerifyManifestSignature(manifestBytes, sig, SignatureVerifyOptions{OfficialKeys: []TrustedKey{}, ExtraKeys: []TrustedKey{tk}})
	if verr != nil || info.Status != SignatureVerified || info.KeyID != res.SignerKeyID {
		t.Fatalf("detached signature does not verify: %+v err=%v", info, verr)
	}
	if m.ID != res.ID || m.Version != res.Version {
		t.Fatalf("sign result identity mismatch: %s v%s vs manifest %s v%s", res.ID, res.Version, m.ID, m.Version)
	}

	// --out inside the package directory is rejected (would make the package tampered).
	if _, err := SignSource(SignOptions{Source: dir, KeyRef: "signer", Out: filepath.Join(dir, "evil.sig"), Home: home}); err == nil || !strings.Contains(err.Error(), "OUTSIDE") {
		t.Fatalf("sign --out inside dir error = %v, want OUTSIDE rejection", err)
	}

	// Explicit --out works.
	custom := filepath.Join(t.TempDir(), "custom.sig")
	res2, err := SignSource(SignOptions{Source: dir, KeyRef: "signer", Out: custom, Home: home})
	if err != nil || res2.SignaturePath != custom {
		t.Fatalf("SignSource --out = %+v err=%v", res2, err)
	}

	// Zip source: pin is the zip bytes hash; default sig is <zip>.sig.
	zipPath := filepath.Join(t.TempDir(), "playbook.zip")
	zipDir(t, dir, zipPath)
	zipSHA, err := SHA256File(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zres, err := SignSource(SignOptions{Source: zipPath, KeyRef: "signer", Home: home})
	if err != nil {
		t.Fatalf("SignSource zip: %v", err)
	}
	if zres.SignaturePath != zipPath+".sig" || zres.SourceSHA256 != zipSHA {
		t.Fatalf("zip sign result = %+v, want sig %s sha %s", zres, zipPath+".sig", zipSHA)
	}
	if zres.SourceType != "zip" {
		t.Fatalf("zip SourceType = %q", zres.SourceType)
	}

	// A bundle is not a sign source.
	if _, err := SignSource(SignOptions{Source: dir + ".pwnterm-plugin", KeyRef: "signer", Home: home}); err == nil {
		t.Fatal("SignSource accepted a nonexistent bundle")
	}
}

func TestPackBundleInstallVerifyAndForce(t *testing.T) {
	home, pkgDir, bundlePath, kp := bundleFixture(t)
	digest, err := ComputeDirSHA256(pkgDir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(bundlePath, ".pwnterm-plugin") {
		t.Fatalf("bundle path = %q", bundlePath)
	}
	entries := readZipEntries(t, bundlePath)
	for _, want := range []string{bundleMetaName, bundleSignatureName, bundlePublicKeyName, "plugin/" + ManifestFileName, "plugin/templates/report.md"} {
		if _, ok := entries[want]; !ok {
			t.Errorf("bundle missing entry %q (entries: %v)", want, sortedMapKeys(entries))
		}
	}
	var meta BundleManifest
	if err := json.Unmarshal(entries[bundleMetaName], &meta); err != nil {
		t.Fatalf("bundle.json: %v", err)
	}
	if meta.Format != BundleFormat || meta.FormatVersion != BundleFormatVersion || meta.ID != "report-executive-brief" || meta.Version != "1.0.0" {
		t.Fatalf("bundle meta = %+v", meta)
	}
	if meta.PackageSHA256 != digest || meta.SignerKeyID != kp.KeyID || meta.SignatureAlgorithm != "ed25519" {
		t.Fatalf("bundle meta hashes/signer = %+v", meta)
	}
	if len(entries[bundleSignatureName]) != 64 || len(entries[bundlePublicKeyName]) != 32 {
		t.Fatalf("bundle sig/pub sizes = %d/%d", len(entries[bundleSignatureName]), len(entries[bundlePublicKeyName]))
	}
	if want := pkgDir + ".pwnterm-plugin"; bundlePath != want {
		t.Fatalf("default bundle path = %q, want sibling %q", bundlePath, want)
	}
	if _, serr := os.Stat(filepath.Join(pkgDir, filepath.Base(bundlePath))); !os.IsNotExist(serr) {
		t.Fatalf("bundle was written inside the package dir: %v", serr)
	}

	b, err := OpenBundle(bundlePath)
	if err != nil {
		t.Fatalf("OpenBundle: %v", err)
	}
	defer b.Cleanup()
	if b.Manifest.ID != meta.ID || b.PackageSHA256 != digest || b.PublicKey.KeyID != kp.KeyID {
		t.Fatalf("opened bundle = %+v", b)
	}
	if b.SignatureInfo.Official || b.SignatureInfo.Status != SignatureVerified {
		t.Fatalf("bundle signature info = %+v", b.SignatureInfo)
	}
	if b.Files != 2 {
		t.Fatalf("bundle files = %d, want 2", b.Files)
	}

	// Pack refuses to overwrite without --force; --force succeeds.
	if _, err := PackBundle(PackOptions{Source: pkgDir, Home: home}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("PackBundle overwrite error = %v, want --force hint", err)
	}
	if _, err := PackBundle(PackOptions{Source: pkgDir, Home: home, Force: true}); err != nil {
		t.Fatalf("PackBundle --force: %v", err)
	}
	// --out inside the package is refused.
	if _, err := PackBundle(PackOptions{Source: pkgDir, Home: home, Out: filepath.Join(pkgDir, "x.pwnterm-plugin"), Force: true}); err == nil || !strings.Contains(err.Error(), "OUTSIDE") {
		t.Fatalf("PackBundle --out inside dir error = %v, want OUTSIDE rejection", err)
	}

	// Pack from a zip: default out replaces the .zip suffix.
	zipPath := filepath.Join(t.TempDir(), "report.zip")
	zipDir(t, pkgDir, zipPath)
	zres, err := PackBundle(PackOptions{Source: zipPath, Home: home})
	if err != nil {
		t.Fatalf("PackBundle zip: %v", err)
	}
	if zres.BundlePath != strings.TrimSuffix(zipPath, ".zip")+".pwnterm-plugin" {
		t.Fatalf("zip bundle path = %q", zres.BundlePath)
	}
	if zb, berr := OpenBundle(zres.BundlePath); berr != nil {
		t.Fatalf("OpenBundle(zip bundle): %v", berr)
	} else {
		zb.Cleanup()
	}

	// Install the bundle through Store.InstallBundle: real signature/lockfile path.
	installHome := t.TempDir()
	store := NewStore(installHome)
	ires, err := store.InstallBundle(testCtx(), bundlePath)
	if err != nil {
		t.Fatalf("InstallBundle: %v", err)
	}
	if ires.Entry.SourceType != "bundle" {
		t.Fatalf("entry SourceType = %q, want bundle", ires.Entry.SourceType)
	}
	if ires.Entry.Source != bundlePath {
		t.Fatalf("entry Source = %q, want %q", ires.Entry.Source, bundlePath)
	}
	if ires.Entry.SignatureStatus != SignatureVerified || ires.Entry.SignatureOfficial {
		t.Fatalf("entry signature = %s official=%v", ires.Entry.SignatureStatus, ires.Entry.SignatureOfficial)
	}
	if ires.Entry.SignerKeyID != kp.KeyID || ires.Entry.SourceType != "bundle" {
		t.Fatalf("entry signer = %q, want %q", ires.Entry.SignerKeyID, kp.KeyID)
	}
	report, verr := store.Verify("report-executive-brief")
	if verr != nil || !report.OK || !report.SignatureOK || report.ArchiveChecked {
		t.Fatalf("Verify after bundle install = %+v err=%v", report, verr)
	}
	if _, err := store.SetEnabled("report-executive-brief", true); err != nil {
		t.Fatalf("enable bundle-installed plugin: %v", err)
	}
	// No auto-upgrade / no in-place replace.
	if _, err := store.InstallBundle(testCtx(), bundlePath); err == nil || !strings.Contains(err.Error(), "already installed") {
		t.Fatalf("second InstallBundle error = %v, want already-installed", err)
	}
	// Tampering the installed package fails verification.
	pkgInstalled, err := store.PackageDir("report-executive-brief", "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgInstalled, "templates", "report.md"), []byte("EVIL"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Verify("report-executive-brief"); err == nil {
		t.Fatal("Verify succeeded after tampering a bundle-installed package")
	}
}

func TestBundleTamperRejected(t *testing.T) {
	home, _, bundlePath, _ := bundleFixture(t)
	base := readZipEntries(t, bundlePath)

	otherHome := t.TempDir()
	otherKP, err := Keygen(otherHome, "other", false)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, err := os.ReadFile(otherKP.PublicKeyPath)
	if err != nil {
		t.Fatal(err)
	}

	clone := func() map[string][]byte {
		out := make(map[string][]byte, len(base))
		for k, v := range base {
			out[k] = append([]byte(nil), v...)
		}
		return out
	}
	setFormatVersion := func(entries map[string][]byte, v int) {
		var m BundleManifest
		if err := json.Unmarshal(entries[bundleMetaName], &m); err != nil {
			t.Fatal(err)
		}
		m.FormatVersion = v
		raw, _ := json.Marshal(m)
		entries[bundleMetaName] = raw
	}
	setMeta := func(entries map[string][]byte, fn func(*BundleManifest)) {
		var m BundleManifest
		if err := json.Unmarshal(entries[bundleMetaName], &m); err != nil {
			t.Fatal(err)
		}
		fn(&m)
		raw, _ := json.Marshal(m)
		entries[bundleMetaName] = raw
	}

	cases := []struct {
		name    string
		mutate  func() string // returns path of the tampered bundle
		wantSub string
	}{
		{
			name: "manifest bytes changed",
			mutate: func() string {
				e := clone()
				e["plugin/"+ManifestFileName] = append(e["plugin/"+ManifestFileName], []byte(" ")...)
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "signature",
		},
		{
			name: "payload file changed",
			mutate: func() string {
				e := clone()
				e["plugin/templates/report.md"] = []byte("# EVIL\n")
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "sha256",
		},
		{
			name: "packageSha256 mismatch",
			mutate: func() string {
				e := clone()
				setMeta(e, func(m *BundleManifest) { m.PackageSHA256 = strings.Repeat("0", 64) })
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "packageSha256 mismatch",
		},
		{
			name: "unsupported format version",
			mutate: func() string {
				e := clone()
				setFormatVersion(e, 99)
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "formatVersion",
		},
		{
			name: "unsupported format",
			mutate: func() string {
				e := clone()
				setMeta(e, func(m *BundleManifest) { m.Format = "something-else" })
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "format",
		},
		{
			name: "missing signature",
			mutate: func() string {
				e := clone()
				delete(e, bundleSignatureName)
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "missing pwnterm-plugin.sig",
		},
		{
			name: "missing public key",
			mutate: func() string {
				e := clone()
				delete(e, bundlePublicKeyName)
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "missing pwnterm-plugin.pub",
		},
		{
			name: "wrong public key",
			mutate: func() string {
				e := clone()
				e[bundlePublicKeyName] = otherPub
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "signerKeyId",
		},
		{
			name: "extra undeclared plugin file",
			mutate: func() string {
				e := clone()
				e["plugin/evil.txt"] = []byte("evil")
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "evil.txt",
		},
		{
			name: "extra undeclared top-level entry",
			mutate: func() string {
				e := clone()
				e["credentials.txt"] = []byte("secret")
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "undeclared bundle entry",
		},
		{
			name: "path traversal entry",
			mutate: func() string {
				e := clone()
				e["plugin/../escape.txt"] = []byte("escape")
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "escape.txt",
		},
		{
			name: "ignored extra metadata field",
			mutate: func() string {
				e := clone()
				var raw map[string]any
				if err := json.Unmarshal(e[bundleMetaName], &raw); err != nil {
					t.Fatal(err)
				}
				raw["surprise"] = true
				b, _ := json.Marshal(raw)
				e[bundleMetaName] = b
				p := filepath.Join(t.TempDir(), "t.pwnterm-plugin")
				writeZipEntries(t, p, e)
				return p
			},
			wantSub: "unknown field",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.mutate()
			b, err := OpenBundle(path)
			if err == nil {
				b.Cleanup()
				t.Fatalf("OpenBundle accepted tampered bundle (%s)", tc.name)
			}
			if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantSub)) {
				t.Fatalf("OpenBundle error = %v, want substring %q", err, tc.wantSub)
			}
			store := NewStore(t.TempDir())
			if _, ierr := store.InstallBundle(testCtx(), path); ierr == nil {
				t.Fatalf("InstallBundle accepted tampered bundle (%s)", tc.name)
			}
			if _, gerr := store.Get("report-executive-brief"); !errors.Is(gerr, ErrNotInstalled) {
				t.Fatalf("tampered bundle left a lockfile entry: %v", gerr)
			}
		})
	}

	t.Run("symlink entry", func(t *testing.T) {
		e := clone()
		p := filepath.Join(t.TempDir(), "symlink.pwnterm-plugin")
		writeZipWithSymlink(t, p, e, "plugin/link", "/etc/passwd")
		if b, err := OpenBundle(p); err == nil {
			b.Cleanup()
			t.Fatal("OpenBundle accepted a bundle with a symlink entry")
		} else if !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("symlink bundle error = %v", err)
		}
	})
	t.Run("not a zip", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "garbage.pwnterm-plugin")
		if err := os.WriteFile(p, []byte("not a zip"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenBundle(p); err == nil {
			t.Fatal("OpenBundle accepted a non-zip bundle")
		}
	})
	t.Run("empty zip", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "empty.pwnterm-plugin")
		writeZipEntries(t, p, map[string][]byte{})
		if _, err := OpenBundle(p); err == nil {
			t.Fatal("OpenBundle accepted an empty bundle")
		}
	})
	_ = home
}

func TestPreflightLocalSource(t *testing.T) {
	home := t.TempDir()
	if _, err := Keygen(home, "default", false); err != nil {
		t.Fatal(err)
	}
	dir := copyEmbeddedDemo(t, "mcp-cve-kb")
	digest, err := ComputeDirSHA256(dir)
	if err != nil {
		t.Fatal(err)
	}
	manifestBytes, _, err := readAndValidateStagedManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	priv, err := LoadSigningKeyFile(filepath.Join(home, "plugin-keys", "default.key"))
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, err := os.ReadFile(filepath.Join(home, "plugin-keys", "default.pub"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := ParseTrustedKey(pubRaw)
	if err != nil {
		t.Fatal(err)
	}
	sig := SignManifestEd25519(priv, manifestBytes)

	// Unsigned executable kind fails the preflight (before any mutation).
	if _, err := PreflightLocalSource(dir, digest, nil, nil); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("unsigned preflight error = %v, want ErrSignatureRequired", err)
	}
	// Wrong pin.
	if _, err := PreflightLocalSource(dir, strings.Repeat("0", 64), sig, []TrustedKey{key}); !errors.Is(err, ErrHashMismatch) {
		t.Fatalf("wrong-pin preflight error = %v, want ErrHashMismatch", err)
	}
	// Valid signed dir preflight does not write the plugin home.
	before, _ := os.ReadDir(home)
	src, err := PreflightLocalSource(dir, digest, sig, []TrustedKey{key})
	if err != nil {
		t.Fatalf("PreflightLocalSource: %v", err)
	}
	if src.Manifest.ID != "mcp-cve-kb" || src.SourceType != "dir" || src.SHA256 != digest || src.Signature.Status != SignatureVerified {
		t.Fatalf("preflight source = %+v", src)
	}
	src.Cleanup()
	after, _ := os.ReadDir(home)
	if len(before) != len(after) {
		t.Fatalf("preflight wrote to the plugin home: before=%v after=%v", before, after)
	}
	if _, gerr := NewStore(home).Get("mcp-cve-kb"); !errors.Is(gerr, ErrNotInstalled) {
		t.Fatalf("preflight installed a plugin: %v", gerr)
	}
	// Zip preflight extracts to a temp dir and rejects a tampered hash.
	zipPath := filepath.Join(t.TempDir(), "mcp.zip")
	zipDir(t, dir, zipPath)
	zipSHA, err := SHA256File(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zsrc, err := PreflightLocalSource(zipPath, zipSHA, sig, []TrustedKey{key})
	if err != nil {
		t.Fatalf("PreflightLocalSource(zip): %v", err)
	}
	if zsrc.SourceType != "zip" || zsrc.Manifest.ID != "mcp-cve-kb" {
		t.Fatalf("zip preflight = %+v", zsrc)
	}
	zsrc.Cleanup()
	if _, serr := os.Stat(zsrc.PackageDir); !os.IsNotExist(serr) {
		t.Fatalf("zip preflight temp dir not cleaned up: %v", serr)
	}
}

func sortedMapKeys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
