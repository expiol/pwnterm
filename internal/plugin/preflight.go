package plugin

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LocalSource is a local plugin package directory or .zip that has passed the
// full read-only install validation (digest pin, safe zip extraction,
// manifest/file/content/compat checks and manifest signature verification).
// For zip sources the package tree is extracted to PackageDir; call Cleanup.
type LocalSource struct {
	// Source is the absolute original path (dir or zip).
	Source string
	// SourceType is "dir" or "zip".
	SourceType string
	// SHA256 is the install pin: dir digest for dir, zip bytes hash for zip.
	SHA256 string
	// PackageSHA256 is the deterministic directory digest of the staged tree.
	PackageSHA256 string
	// PackageDir is the staged package tree (source dir for dir sources, a
	// private temp dir for zip sources).
	PackageDir string
	Manifest   Manifest
	// ManifestBytes are the raw pwnterm-plugin.json bytes the signature covers.
	ManifestBytes []byte
	Signature     SignatureInfo
	cleanup       func()
}

// Cleanup removes any temporary extraction directory.
func (l *LocalSource) Cleanup() {
	if l != nil && l.cleanup != nil {
		l.cleanup()
		l.cleanup = nil
	}
}

// PreflightLocalSource performs the read-only half of Store.Install for a
// local directory or .zip: it checks the supplied SHA-256 pin, safely extracts
// zips to a private temp dir, validates manifest/files/content/compat and
// verifies the supplied signature (enforcing SignatureRequired for executable
// kinds). It never writes to the PwnTerm home, the plugin lockfile, or the
// source package.
func PreflightLocalSource(source, expectedSHA256 string, signature []byte, trusted []TrustedKey) (*LocalSource, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		return nil, fmt.Errorf("plugin source is required")
	}
	expected := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if err := ValidateSHA256(expected); err != nil {
		return nil, fmt.Errorf("--sha256 <hex> is required: %w", err)
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		return nil, err
	}
	st, serr := os.Stat(abs)
	if serr != nil {
		return nil, fmt.Errorf("plugin source %s: %w", abs, serr)
	}
	if IsBundlePath(abs) {
		return nil, fmt.Errorf("%s is a .pwnterm-plugin bundle: bundles are verified from their own bundle.json/signature/pubkey; use `pwnterm plugin use %s` (optional --sha256 pins the embedded package digest, --pubkey pins the signer)", abs, abs)
	}
	var (
		staged     string
		sourceType string
		cleanup    = func() {}
		pin        string
	)
	if st.IsDir() {
		staged = abs
		sourceType = "dir"
		digest, derr := ComputeDirSHA256(abs)
		if derr != nil {
			return nil, fmt.Errorf("hash plugin directory: %w", derr)
		}
		pin = digest
		if !strings.EqualFold(digest, expected) {
			return nil, fmt.Errorf("%w: directory digest is %s, expected %s (use `pwnterm plugin hash <dir>`)", ErrHashMismatch, digest, expected)
		}
	} else {
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("plugin source %s is not a directory or regular file", abs)
		}
		sourceType = "zip"
		sum, herr := SHA256File(abs)
		if herr != nil {
			return nil, herr
		}
		pin = sum
		if !strings.EqualFold(sum, expected) {
			return nil, fmt.Errorf("%w: archive is %s, expected %s", ErrHashMismatch, sum, expected)
		}
		tmp, terr := os.MkdirTemp("", "pwnterm-plugin-preflight-*")
		if terr != nil {
			return nil, terr
		}
		cleanup = func() { _ = os.RemoveAll(tmp) }
		// ExtractZipToDir requires a destination that does not exist yet.
		staged = filepath.Join(tmp, "package")
		if xerr := ExtractZipToDir(abs, staged); xerr != nil {
			cleanup()
			return nil, fmt.Errorf("extract plugin archive: %w", xerr)
		}
	}
	fail := func(err error) (*LocalSource, error) {
		cleanup()
		return nil, err
	}
	manifestBytes, manifest, info, verr := validateStagedPackage(staged, signature, trusted)
	if verr != nil {
		return fail(verr)
	}
	pkgDigest, derr := ComputeDirSHA256(staged)
	if derr != nil {
		return fail(derr)
	}
	return &LocalSource{
		Source:        abs,
		SourceType:    sourceType,
		SHA256:        pin,
		PackageSHA256: pkgDigest,
		PackageDir:    staged,
		Manifest:      manifest,
		ManifestBytes: manifestBytes,
		Signature:     info,
		cleanup:       cleanup,
	}, nil
}
