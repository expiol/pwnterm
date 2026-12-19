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
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Single-file `.pwnterm-plugin` bundle format (v1).
//
// A bundle is a zip containing exactly these entries:
//
//	bundle.json              strict format metadata (format/version/id/version/sha256)
//	pwnterm-plugin.sig       detached raw Ed25519 signature over the raw manifest bytes
//	pwnterm-plugin.pub       raw 32-byte Ed25519 public key of the signer
//	plugin/<rel>             the package tree (pwnterm-plugin.json + declared files)
//
// Every other entry is rejected (no undeclared files, traversal, symlinks or
// directory entries). The bundle-provided key is NOT automatically trusted: it
// is never an official PwnTerm key (the signer fingerprint is always printed and
// the lockfile records official=false). CheckBundleTrust accepts it at zero
// friction only when it matches a local <home>/plugin-keys/*.pub (or a
// compiled-in official key); executable kinds otherwise require an explicit
// --pubkey pin, while content packs may proceed with the fingerprint reported.
// The package digest in bundle.json is cross-checked against the extracted
// plugin tree; the manifest signature is cross-checked against the manifest
// bytes; the package is then installed through Store.Install with the same
// hash/file/compat/signature gates as any other package (the bundle only
// supplies the --sha256/--signature/--pubkey values the operator would otherwise
// pass by hand).
const (
	// BundleFormat is the only accepted bundle format identifier.
	BundleFormat = "pwnterm-plugin-bundle"
	// BundleFormatVersion is the only accepted bundle format version.
	BundleFormatVersion = 1
	// BundleExtension is the single-file bundle file extension.
	BundleExtension = ".pwnterm-plugin"

	bundleMetaName      = "bundle.json"
	bundleSignatureName = "pwnterm-plugin.sig"
	bundlePublicKeyName = "pwnterm-plugin.pub"
	bundlePluginPrefix  = "plugin/"
	bundleManifestEntry = bundlePluginPrefix + ManifestFileName
	bundleMaxMetaBytes  = 64 * 1024
	bundleMaxKeyBytes   = 1024
)

// BundleManifest is the strict bundle.json document.
type BundleManifest struct {
	Format             string `json:"format"`
	FormatVersion      int    `json:"formatVersion"`
	CreatedAt          string `json:"createdAt"`
	ID                 string `json:"id"`
	Version            string `json:"version"`
	PackageSHA256      string `json:"packageSha256"`
	ManifestSHA256     string `json:"manifestSha256,omitempty"`
	SignerKeyID        string `json:"signerKeyId,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
}

// Bundle is an opened, fully verified `.pwnterm-plugin` bundle. The embedded
// package tree has been extracted to PackageDir (call Cleanup when done).
type Bundle struct {
	Path          string
	Info          BundleManifest
	Manifest      Manifest
	ManifestBytes []byte
	PackageDir    string
	PackageSHA256 string
	Signature     []byte
	PublicKey     TrustedKey
	SignatureInfo SignatureInfo
	Files         int
	cleanup       func()
}

// Cleanup removes the temporary extracted package directory.
func (b *Bundle) Cleanup() {
	if b != nil && b.cleanup != nil {
		b.cleanup()
		b.cleanup = nil
	}
}

// IsBundlePath reports whether path names a `.pwnterm-plugin` bundle.
func IsBundlePath(path string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(path)), BundleExtension) && isRegularFile(path)
}

// PackOptions configures PackBundle.
type PackOptions struct {
	// Source is a plugin package directory or package .zip.
	Source string
	// KeyRef is a key name under <home>/plugin-keys or a key file path;
	// empty selects "default".
	KeyRef string
	// Out is the output bundle path; default "<source>.pwnterm-plugin"
	// (a ".zip" suffix is replaced).
	Out   string
	Force bool
	Home  string
	// Now overrides the bundle createdAt / zip timestamps (tests).
	Now time.Time
}

// PackResult reports a completed bundle.
type PackResult struct {
	ID             string `json:"id"`
	Version        string `json:"version"`
	BundlePath     string `json:"bundlePath"`
	PackageSHA256  string `json:"packageSha256"`
	ManifestSHA256 string `json:"manifestSha256"`
	SignerKeyID    string `json:"signerKeyId"`
	Fingerprint    string `json:"fingerprint"`
	Files          int    `json:"files"`
	SizeBytes      int64  `json:"sizeBytes"`
}

// PackBundle signs the package manifest and writes a single-file
// `.pwnterm-plugin` bundle: bundle.json + pwnterm-plugin.sig +
// pwnterm-plugin.pub + plugin/... (the package tree). It never writes inside
// the source package directory and refuses to overwrite an existing bundle
// unless Force is true.
func PackBundle(opts PackOptions) (PackResult, error) {
	var res PackResult
	home := opts.Home
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return res, fmt.Errorf("plugin package directory or .zip is required")
	}
	if IsBundlePath(src) {
		return res, fmt.Errorf("%s is already a .pwnterm-plugin bundle; `plugin pack` expects the package dir or .zip", src)
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		return res, err
	}
	staged, sourceType, cleanup, err := stagePackageSource(abs)
	if err != nil {
		return res, err
	}
	defer cleanup()

	manifestBytes, manifest, err := readAndValidateStagedManifest(staged)
	if err != nil {
		return res, err
	}
	if err := verifyStagedFiles(staged, manifest); err != nil {
		return res, err
	}
	if err := ValidatePackageContent(staged, &manifest); err != nil {
		return res, err
	}
	files, err := collectDirFiles(staged)
	if err != nil {
		return res, err
	}
	digest, err := ComputeDirSHA256(staged)
	if err != nil {
		return res, err
	}

	keyPath, err := ResolveSigningKeyPath(home, opts.KeyRef)
	if err != nil {
		return res, err
	}
	priv, err := LoadSigningKeyFile(keyPath)
	if err != nil {
		return res, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	key := TrustedKeyFromEd25519(pub)
	sig := SignManifestEd25519(priv, manifestBytes)
	if info, verr := VerifyManifestSignature(manifestBytes, sig, SignatureVerifyOptions{OfficialKeys: []TrustedKey{}, ExtraKeys: []TrustedKey{key}}); verr != nil || info.Status != SignatureVerified {
		return res, fmt.Errorf("internal error: freshly created signature failed self-verification: %w", verr)
	}

	out := strings.TrimSpace(opts.Out)
	if out == "" {
		base := abs
		if sourceType == "zip" {
			base = strings.TrimSuffix(abs, filepath.Ext(abs))
		}
		out = base + BundleExtension
	}
	outAbs, aerr := filepath.Abs(out)
	if aerr != nil {
		return res, aerr
	}
	if sourceType == "dir" {
		if rel, rerr := filepath.Rel(abs, outAbs); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return res, fmt.Errorf("--out %s is inside the plugin package directory %s: write the bundle OUTSIDE the package (a bundle inside the package would become an undeclared package file)", outAbs, abs)
		}
	}
	if !opts.Force {
		if _, serr := os.Lstat(outAbs); serr == nil {
			return res, fmt.Errorf("bundle %s already exists; use --force to overwrite it", outAbs)
		}
	}
	if info, serr := os.Stat(outAbs); serr == nil && info.IsDir() {
		return res, fmt.Errorf("--out %s is a directory; pass a file path", outAbs)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	now = now.UTC()
	info := BundleManifest{
		Format:             BundleFormat,
		FormatVersion:      BundleFormatVersion,
		CreatedAt:          now.Format(time.RFC3339),
		ID:                 manifest.ID,
		Version:            manifest.Version,
		PackageSHA256:      digest,
		ManifestSHA256:     SHA256Bytes(manifestBytes),
		SignerKeyID:        key.KeyID,
		SignatureAlgorithm: "ed25519",
	}
	metaBytes, merr := json.MarshalIndent(info, "", "  ")
	if merr != nil {
		return res, merr
	}
	metaBytes = append(metaBytes, '\n')

	if err := os.MkdirAll(filepath.Dir(outAbs), 0o700); err != nil {
		return res, err
	}
	tmp, terr := os.CreateTemp(filepath.Dir(outAbs), "."+filepath.Base(outAbs)+".tmp-*")
	if terr != nil {
		return res, fmt.Errorf("create bundle temp file: %w", terr)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return res, err
	}
	zw := zip.NewWriter(tmp)
	writeEntry := func(name string, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.Modified = now
		h.SetMode(0o600)
		w, werr := zw.CreateHeader(h)
		if werr != nil {
			return werr
		}
		_, werr = w.Write(data)
		return werr
	}
	if werr := writeEntry(bundleMetaName, metaBytes); werr != nil {
		return res, fmt.Errorf("write %s: %w", bundleMetaName, werr)
	}
	if werr := writeEntry(bundleSignatureName, sig); werr != nil {
		return res, fmt.Errorf("write %s: %w", bundleSignatureName, werr)
	}
	if werr := writeEntry(bundlePublicKeyName, append([]byte(nil), pub...)); werr != nil {
		return res, fmt.Errorf("write %s: %w", bundlePublicKeyName, werr)
	}
	for _, f := range files {
		data, rerr := os.ReadFile(f.abs)
		if rerr != nil {
			return res, fmt.Errorf("read %s: %w", f.rel, rerr)
		}
		if werr := writeEntry(bundlePluginPrefix+f.rel, data); werr != nil {
			return res, fmt.Errorf("write plugin/%s: %w", f.rel, werr)
		}
	}
	if cerr := zw.Close(); cerr != nil {
		return res, fmt.Errorf("finalize bundle zip: %w", cerr)
	}
	if serr := tmp.Sync(); serr != nil {
		return res, serr
	}
	if cerr := tmp.Close(); cerr != nil {
		return res, cerr
	}
	if rerr := os.Rename(tmpName, outAbs); rerr != nil {
		return res, fmt.Errorf("write bundle %s: %w", outAbs, rerr)
	}
	_ = os.Chmod(outAbs, 0o600)
	ok = true

	// Self-check: re-open and fully verify what we just wrote.
	verified, verr := OpenBundle(outAbs)
	if verr != nil {
		_ = os.Remove(outAbs)
		return res, fmt.Errorf("internal error: written bundle failed its own verification: %w", verr)
	}
	fcount := verified.Files
	verified.Cleanup()
	size := int64(0)
	if st, serr := os.Stat(outAbs); serr == nil {
		size = st.Size()
	}
	return PackResult{
		ID:             manifest.ID,
		Version:        manifest.Version,
		BundlePath:     outAbs,
		PackageSHA256:  digest,
		ManifestSHA256: SHA256Bytes(manifestBytes),
		SignerKeyID:    key.KeyID,
		Fingerprint:    key.KeyID,
		Files:          fcount,
		SizeBytes:      size,
	}, nil
}

// OpenBundle opens a `.pwnterm-plugin` bundle and verifies it end to end:
// strict zip entry allowlist (no traversal/symlink/undeclared entries), strict
// bundle.json format/version, bundle-provided Ed25519 public key, detached
// signature over the raw manifest bytes, package digest, exact manifest file
// set and declared file hashes, content rules and compat range. On success the
// verified package tree is extracted to Bundle.PackageDir (call Cleanup).
func OpenBundle(bundlePath string) (*Bundle, error) {
	abs, err := filepath.Abs(strings.TrimSpace(bundlePath))
	if err != nil {
		return nil, err
	}
	st, serr := os.Stat(abs)
	if serr != nil {
		return nil, fmt.Errorf("open bundle %s: %w", abs, serr)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("bundle %s is not a regular file", abs)
	}
	if st.Size() > MaxPackageBytes+256*1024 {
		return nil, fmt.Errorf("bundle %s is too large (%d bytes)", abs, st.Size())
	}
	zr, zerr := zip.OpenReader(abs)
	if zerr != nil {
		return nil, fmt.Errorf("open bundle %s: %w (expected a .pwnterm-plugin zip bundle created by `pwnterm plugin pack`)", abs, zerr)
	}
	defer zr.Close()
	if len(zr.File) == 0 {
		return nil, fmt.Errorf("bundle %s is empty", abs)
	}
	if len(zr.File) > MaxPackageFiles+4 {
		return nil, fmt.Errorf("bundle %s has too many entries (%d)", abs, len(zr.File))
	}

	seen := map[string]bool{}
	seenFold := map[string]string{}
	var ( // entries
		metaFile, sigFile, pubFile, manifestFile *zip.File
		pluginFiles                              []*zip.File
	)
	var total uint64
	badEntry := func(name, format string, args ...any) error {
		return fmt.Errorf("invalid bundle %s: entry %q: "+format, append([]any{abs, name}, args...)...)
	}
	for _, f := range zr.File {
		name := f.Name
		if name == "" || strings.ContainsAny(name, "\\\x00") {
			return nil, badEntry(name, "empty name or backslash/NUL")
		}
		if f.Flags&0x1 != 0 {
			return nil, badEntry(name, "encrypted entries are not allowed")
		}
		if strings.HasPrefix(name, "/") || (len(name) > 1 && name[1] == ':') {
			return nil, badEntry(name, "absolute path")
		}
		if strings.HasSuffix(name, "/") {
			return nil, badEntry(name, "directory entries are not allowed in a bundle")
		}
		mode := f.Mode()
		if mode&os.ModeSymlink != 0 {
			return nil, badEntry(name, "symlinks are not allowed")
		}
		if mode != 0 && !mode.IsRegular() {
			return nil, badEntry(name, "irregular file mode %s", mode)
		}
		if seen[name] {
			return nil, badEntry(name, "duplicate entry")
		}
		seen[name] = true
		// Zip-bomb guard (same rule as ExtractZipToDir): entries that expand
		// beyond 1 MiB must not exceed MaxZipCompression:1.
		if f.UncompressedSize64 > 1<<20 && f.CompressedSize64 > 0 {
			if ratio := f.UncompressedSize64 / f.CompressedSize64; ratio > MaxZipCompression {
				return nil, badEntry(name, "suspicious compression ratio %d:1 (max %d:1)", ratio, MaxZipCompression)
			}
		}
		key := strings.ToLower(name)
		if prev, ok := seenFold[key]; ok && prev != name {
			return nil, badEntry(name, "collides case-insensitively with %q", prev)
		}
		seenFold[key] = name

		switch {
		case name == bundleMetaName:
			if f.UncompressedSize64 > bundleMaxMetaBytes {
				return nil, badEntry(name, "bundle metadata too large (%d bytes)", f.UncompressedSize64)
			}
			metaFile = f
		case name == bundleSignatureName:
			if f.UncompressedSize64 > bundleMaxKeyBytes {
				return nil, badEntry(name, "signature entry too large (%d bytes)", f.UncompressedSize64)
			}
			sigFile = f
		case name == bundlePublicKeyName:
			if f.UncompressedSize64 > bundleMaxKeyBytes {
				return nil, badEntry(name, "public key entry too large (%d bytes)", f.UncompressedSize64)
			}
			pubFile = f
		case strings.HasPrefix(name, bundlePluginPrefix):
			rel := strings.TrimPrefix(name, bundlePluginPrefix)
			if rel == "" {
				return nil, badEntry(name, "empty plugin path")
			}
			if err := ValidateRelativePath(rel); err != nil {
				return nil, badEntry(name, "%v", err)
			}
			if f.UncompressedSize64 > MaxFileBytes {
				return nil, badEntry(name, "file too large (%d bytes, max %d)", f.UncompressedSize64, MaxFileBytes)
			}
			pluginFiles = append(pluginFiles, f)
		default:
			return nil, badEntry(name, "undeclared bundle entry (allowed: %s, %s, %s, %s<path>)", bundleMetaName, bundleSignatureName, bundlePublicKeyName, bundlePluginPrefix)
		}
		total += f.UncompressedSize64
		if total > MaxPackageBytes+uint64(bundleMaxMetaBytes)+2*bundleMaxKeyBytes {
			return nil, fmt.Errorf("invalid bundle %s: expands to too many bytes (%d)", abs, total)
		}
	}
	if metaFile == nil {
		return nil, fmt.Errorf("invalid bundle %s: missing %s", abs, bundleMetaName)
	}
	if sigFile == nil {
		return nil, fmt.Errorf("invalid bundle %s: missing %s", abs, bundleSignatureName)
	}
	if pubFile == nil {
		return nil, fmt.Errorf("invalid bundle %s: missing %s", abs, bundlePublicKeyName)
	}
	if manifestFile == nil {
		for _, f := range pluginFiles {
			if f.Name == bundleManifestEntry {
				manifestFile = f
				break
			}
		}
	}
	if manifestFile == nil {
		return nil, fmt.Errorf("invalid bundle %s: package tree is missing %s", abs, bundleManifestEntry)
	}

	metaBytes, err := readZipEntryLimited(metaFile, bundleMaxMetaBytes)
	if err != nil {
		return nil, fmt.Errorf("read bundle metadata: %w", err)
	}
	meta, err := parseBundleManifest(metaBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid bundle %s: %w", abs, err)
	}
	sigBytes, err := readZipEntryLimited(sigFile, bundleMaxKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("read bundle signature: %w", err)
	}
	pubBytes, err := readZipEntryLimited(pubFile, bundleMaxKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("read bundle public key: %w", err)
	}
	pubKey, err := ParseTrustedKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid bundle %s: %s: %w", abs, bundlePublicKeyName, err)
	}
	if pubKey.Algorithm != "ed25519" {
		return nil, fmt.Errorf("invalid bundle %s: %s must be a raw 32-byte Ed25519 public key (got algorithm %q)", abs, bundlePublicKeyName, pubKey.Algorithm)
	}
	if meta.SignerKeyID != "" && !strings.EqualFold(meta.SignerKeyID, pubKey.KeyID) {
		return nil, fmt.Errorf("invalid bundle %s: bundle.json signerKeyId %s does not match %s key id %s", abs, meta.SignerKeyID, bundlePublicKeyName, pubKey.KeyID)
	}
	manifestBytes, err := readZipEntryLimited(manifestFile, MaxManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("read bundle manifest: %w", err)
	}
	// Signature verification uses ONLY the bundle-provided key (no implicit
	// official trust), and the result is never marked official.
	sigInfo, verr := VerifyManifestSignature(manifestBytes, sigBytes, SignatureVerifyOptions{OfficialKeys: []TrustedKey{}, ExtraKeys: []TrustedKey{pubKey}})
	if verr != nil || sigInfo.Status != SignatureVerified {
		if verr == nil {
			verr = fmt.Errorf("signature did not verify")
		}
		return nil, fmt.Errorf("%w: bundle %s: %w", ErrSignatureInvalid, abs, verr)
	}
	if meta.SignatureAlgorithm != "" && meta.SignatureAlgorithm != "ed25519" {
		return nil, fmt.Errorf("invalid bundle %s: unsupported signatureAlgorithm %q (only ed25519)", abs, meta.SignatureAlgorithm)
	}
	manifest, perr := ParseManifest(manifestBytes)
	if perr != nil {
		return nil, fmt.Errorf("invalid bundle %s manifest: %w", abs, perr)
	}
	if manifest.ID != meta.ID || manifest.Version != meta.Version {
		return nil, fmt.Errorf("invalid bundle %s: bundle.json identity %s v%s does not match manifest %s v%s", abs, meta.ID, meta.Version, manifest.ID, manifest.Version)
	}
	if meta.ManifestSHA256 != "" && !strings.EqualFold(meta.ManifestSHA256, SHA256Bytes(manifestBytes)) {
		return nil, fmt.Errorf("invalid bundle %s: manifestSha256 mismatch", abs)
	}
	if err := manifest.CheckCompat(CurrentPwnTermVersion()); err != nil {
		return nil, fmt.Errorf("invalid bundle %s: %w", abs, err)
	}

	// Extract ONLY the allowlisted plugin/ entries to a private temp dir using
	// the same zip-bomb/size checks as package extraction.
	pkgDir, terr := os.MkdirTemp("", "pwnterm-bundle-pkg-*")
	if terr != nil {
		return nil, terr
	}
	cleanup := func() { _ = os.RemoveAll(pkgDir) }
	fail := func(err error) (*Bundle, error) {
		cleanup()
		return nil, err
	}
	for _, f := range pluginFiles {
		rel := strings.TrimPrefix(f.Name, bundlePluginPrefix)
		target, jerr := safeJoin(pkgDir, rel)
		if jerr != nil {
			return fail(fmt.Errorf("invalid bundle %s: entry %q: %w", abs, f.Name, jerr))
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return fail(err)
		}
		if err := extractZipFile(f, target); err != nil {
			return fail(fmt.Errorf("extract bundle %s: %w", abs, err))
		}
	}
	// Re-validate the extracted package exactly as Install would.
	if _, stagedManifest, err := readAndValidateStagedManifest(pkgDir); err != nil {
		return fail(fmt.Errorf("invalid bundle %s package: %w", abs, err))
	} else {
		manifest = stagedManifest
	}
	if err := verifyStagedFiles(pkgDir, manifest); err != nil {
		return fail(fmt.Errorf("invalid bundle %s package: %w", abs, err))
	}
	if err := ValidatePackageContent(pkgDir, &manifest); err != nil {
		return fail(fmt.Errorf("invalid bundle %s package: %w", abs, err))
	}
	digest, err := ComputeDirSHA256(pkgDir)
	if err != nil {
		return fail(err)
	}
	if !strings.EqualFold(meta.PackageSHA256, digest) {
		return fail(fmt.Errorf("invalid bundle %s: packageSha256 mismatch (bundle.json %s, actual package tree %s)", abs, meta.PackageSHA256, digest))
	}
	return &Bundle{
		Path:          abs,
		Info:          meta,
		Manifest:      manifest,
		ManifestBytes: manifestBytes,
		PackageDir:    pkgDir,
		PackageSHA256: digest,
		Signature:     sigBytes,
		PublicKey:     pubKey,
		SignatureInfo: sigInfo,
		Files:         len(pluginFiles),
		cleanup:       cleanup,
	}, nil
}

func parseBundleManifest(data []byte) (BundleManifest, error) {
	if len(data) == 0 {
		return BundleManifest{}, fmt.Errorf("empty %s", bundleMetaName)
	}
	if err := checkJSONNoDuplicateKeys(data); err != nil {
		return BundleManifest{}, fmt.Errorf("invalid %s JSON: %w", bundleMetaName, err)
	}
	var m BundleManifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return BundleManifest{}, fmt.Errorf("parse %s: %w", bundleMetaName, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return BundleManifest{}, fmt.Errorf("%s has trailing data", bundleMetaName)
	}
	if m.Format != BundleFormat {
		return BundleManifest{}, fmt.Errorf("unsupported bundle format %q (expected %q)", m.Format, BundleFormat)
	}
	if m.FormatVersion != BundleFormatVersion {
		return BundleManifest{}, fmt.Errorf("unsupported bundle formatVersion %d (supported: %d)", m.FormatVersion, BundleFormatVersion)
	}
	if err := ValidateID(m.ID); err != nil {
		return BundleManifest{}, fmt.Errorf("%s id: %w", bundleMetaName, err)
	}
	if _, err := parseSemver(m.Version); err != nil {
		return BundleManifest{}, fmt.Errorf("%s version: %w", bundleMetaName, err)
	}
	if err := ValidateSHA256(strings.ToLower(strings.TrimSpace(m.PackageSHA256))); err != nil {
		return BundleManifest{}, fmt.Errorf("%s packageSha256: %w", bundleMetaName, err)
	}
	m.PackageSHA256 = strings.ToLower(strings.TrimSpace(m.PackageSHA256))
	if m.ManifestSHA256 != "" {
		if err := ValidateSHA256(strings.ToLower(strings.TrimSpace(m.ManifestSHA256))); err != nil {
			return BundleManifest{}, fmt.Errorf("%s manifestSha256: %w", bundleMetaName, err)
		}
		m.ManifestSHA256 = strings.ToLower(strings.TrimSpace(m.ManifestSHA256))
	}
	if m.CreatedAt != "" {
		if _, err := time.Parse(time.RFC3339, m.CreatedAt); err != nil {
			return BundleManifest{}, fmt.Errorf("%s createdAt %q is not RFC3339: %w", bundleMetaName, m.CreatedAt, err)
		}
	}
	return m, nil
}

func readZipEntryLimited(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, rerr := io.ReadAll(io.LimitReader(rc, limit+1))
	if rerr != nil {
		return nil, rerr
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("entry %q exceeds %d bytes", f.Name, limit)
	}
	if f.UncompressedSize64 <= uint64(limit) && uint64(len(data)) != f.UncompressedSize64 {
		return nil, fmt.Errorf("entry %q declared %d bytes but yielded %d", f.Name, f.UncompressedSize64, len(data))
	}
	return data, nil
}

// InstallBundle verifies a `.pwnterm-plugin` bundle end to end, enforces the
// operator trust policy (see CheckBundleTrust: local-key match, optional
// --pubkey/--sha256 pins, executable kinds reject unknown signers) and installs
// it through Store.Install (same SHA-256/manifest/file/compat/signature checks
// as a loose package). The lockfile records sourceType=bundle and the bundle
// signer fingerprint (official=false — bundle keys are never official).
//
// Without opts the store home's local plugin-keys/*.pub are the trust roots;
// executable bundles signed by a non-local key fail with a --pubkey hint.
func (s *Store) InstallBundle(ctx context.Context, bundlePath string, opts ...BundleTrustOptions) (InstallResult, error) {
	trustOpts := BundleTrustOptions{}
	if len(opts) > 0 {
		trustOpts = opts[0]
	}
	if strings.TrimSpace(trustOpts.Home) == "" {
		trustOpts.Home = s.layout.Home
	}
	b, _, terr := OpenTrustedBundle(bundlePath, trustOpts)
	if terr != nil {
		return InstallResult{}, terr
	}
	defer b.Cleanup()
	return s.Install(ctx, InstallOptions{
		Source:          b.PackageDir,
		SHA256:          b.PackageSHA256,
		Signature:       b.Signature,
		TrustedKeys:     []TrustedKey{b.PublicKey},
		SourceLabel:     b.Path,
		SourceTypeLabel: "bundle",
	})
}
