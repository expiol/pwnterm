package plugin

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/expiol/pwnterm/internal/storage"
)

// LockfileSchemaVersion is the only plugin-lock.json schema version.
const LockfileSchemaVersion = 1

// LockEntry is one installed plugin record in ~/.pwnterm/plugin-lock.json.
// It records the immutable identity (archive/manifest hashes), signature
// verification outcome, global enabled switch, install source and the
// operator-maintained plugin-side allowedTasks restriction.
type LockEntry struct {
	ID                 string          `json:"id"`
	Version            string          `json:"version"`
	Kind               Kind            `json:"kind"`
	Name               string          `json:"name,omitempty"`
	ArchiveSHA256      string          `json:"archiveSha256"`
	ManifestSHA256     string          `json:"manifestSha256"`
	SignatureStatus    SignatureStatus `json:"signatureStatus"`
	SignatureAlgorithm string          `json:"signatureAlgorithm,omitempty"`
	SignerKeyID        string          `json:"signerKeyId,omitempty"`
	SignerPublicKey    string          `json:"signerPublicKey,omitempty"`
	TrustedComment     string          `json:"trustedComment,omitempty"`
	SignatureOfficial  bool            `json:"signatureOfficial,omitempty"`
	Enabled            bool            `json:"enabled"`
	Source             string          `json:"source"`
	SourceType         string          `json:"sourceType,omitempty"` // dir | zip | url | bundle | bundled
	// AllowedTasks is the operator-maintained plugin-side task restriction.
	// It is only meaningful while TaskRestricted is true: the plugin may then
	// be used only by tasks matching one of these refs (canonical task ID or
	// PWN-N issue key), in addition to listing the plugin id in
	// tasks.allowed_plugins_json. An EMPTY list with TaskRestricted=true means
	// NO task may use the plugin (never "unrestricted").
	//
	// TaskRestricted is toggled only by `plugin task restrict` /
	// ClearAllowedTasks. `plugin task allow|deny` and configure_engagement
	// allowed_plugins manage tasks.allowed_plugins_json only; they never touch
	// this plugin-side restriction (which used to silently narrow or invert it).
	AllowedTasks   []string  `json:"allowedTasks,omitempty"`
	TaskRestricted bool      `json:"taskRestricted,omitempty"`
	InstalledAt    time.Time `json:"installedAt"`
	UpdatedAt      time.Time `json:"updatedAt"`
}

// Lock is the complete ~/.pwnterm/plugin-lock.json document.
type Lock struct {
	Version int                  `json:"version"`
	Plugins map[string]LockEntry `json:"plugins"`
}

func newEmptyLock() Lock {
	return Lock{Version: LockfileSchemaVersion, Plugins: map[string]LockEntry{}}
}

// Store owns the operator-side plugin registry under one PwnTerm home.
//
// Layout:
//
//	<home>/plugins/packages/<id>/<version>/   immutable extracted package (0700/0600)
//	<home>/plugins/archives/<id>-<version>.zip original zip (0600, audit/verify)
//	<home>/plugins/archives/<id>-<version>.sig detached manifest signature (0600)
//	<home>/plugin-lock.json                   lockfile (0600, atomic rename)
//
// The store is safe for concurrent goroutine use within one process. It does
// not coordinate across processes (CLI exits between commands; MCP/C2 callers
// should share one Store).
type Store struct {
	layout storage.Layout
	mu     sync.Mutex
	now    func() time.Time
}

// NewStore builds a Store rooted at home. Empty home resolves
// storage.Current() (honours PWNTERM_HOME).
func NewStore(home string) *Store {
	if strings.TrimSpace(home) == "" {
		return &Store{layout: storage.Current(), now: time.Now}
	}
	return &Store{layout: storage.New(home), now: time.Now}
}

// DefaultStore returns a Store for the process PWNTERM_HOME.
func DefaultStore() *Store { return NewStore("") }

// Layout exposes the filesystem layout backing this store.
func (s *Store) Layout() storage.Layout { return s.layout }

// LockPath is the operator lockfile path (<home>/plugin-lock.json).
func (s *Store) LockPath() string { return s.layout.PluginLockFile }

// PackagesDir is the immutable package root (<home>/plugins/packages).
func (s *Store) PackagesDir() string { return s.layout.PluginPackagesDir }

// ArchivesDir is where original zip archives + signatures are retained.
func (s *Store) ArchivesDir() string { return s.layout.PluginArchivesDir }

func (s *Store) ensureDirs() error {
	for _, dir := range []string{s.layout.Home, s.layout.PluginsDir, s.layout.PluginPackagesDir, s.layout.PluginArchivesDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("prepare plugin directory %s: %w", dir, err)
		}
	}
	return nil
}

// PackageDir returns the install directory for plugin id/version. Inputs are
// validated so a crafted lockfile/CLI argument cannot traverse paths.
func (s *Store) PackageDir(id, version string) (string, error) {
	id = NormalizePluginID(id)
	if err := ValidateID(id); err != nil {
		return "", err
	}
	if _, err := parseSemver(version); err != nil {
		return "", fmt.Errorf("invalid plugin version %q: %w", version, err)
	}
	return filepath.Join(s.layout.PluginPackagesDir, id, version), nil
}

func (s *Store) archivePath(id, version string) (string, error) {
	id = NormalizePluginID(id)
	if err := ValidateID(id); err != nil {
		return "", err
	}
	if _, err := parseSemver(version); err != nil {
		return "", fmt.Errorf("invalid plugin version %q: %w", version, err)
	}
	return filepath.Join(s.layout.PluginArchivesDir, id+"-"+version+".zip"), nil
}

func (s *Store) signaturePath(id, version string) (string, error) {
	id = NormalizePluginID(id)
	if err := ValidateID(id); err != nil {
		return "", err
	}
	if _, err := parseSemver(version); err != nil {
		return "", fmt.Errorf("invalid plugin version %q: %w", version, err)
	}
	return filepath.Join(s.layout.PluginArchivesDir, id+"-"+version+".sig"), nil
}

// LoadLock reads and validates the lockfile. A missing file returns an empty
// lock; malformed content or invalid records fail closed.
func (s *Store) LoadLock() (Lock, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLockLocked()
}

func (s *Store) loadLockLocked() (Lock, error) {
	data, err := os.ReadFile(s.layout.PluginLockFile)
	if errors.Is(err, os.ErrNotExist) {
		return newEmptyLock(), nil
	}
	if err != nil {
		return Lock{}, fmt.Errorf("read plugin lockfile: %w", err)
	}
	if len(data) > 8*1024*1024 {
		return Lock{}, fmt.Errorf("plugin lockfile is unreasonably large")
	}
	var lock Lock
	if err := json.Unmarshal(data, &lock); err != nil {
		return Lock{}, fmt.Errorf("parse plugin lockfile: %w", err)
	}
	if lock.Version == 0 {
		lock.Version = LockfileSchemaVersion
	}
	if lock.Version != LockfileSchemaVersion {
		return Lock{}, fmt.Errorf("unsupported plugin lockfile version %d", lock.Version)
	}
	if lock.Plugins == nil {
		lock.Plugins = map[string]LockEntry{}
	}
	for key, entry := range lock.Plugins {
		id := NormalizePluginID(key)
		if id != key {
			return Lock{}, fmt.Errorf("plugin lockfile key %q is not canonical", key)
		}
		if err := ValidateID(entry.ID); err != nil {
			return Lock{}, fmt.Errorf("plugin lockfile entry %q: %w", key, err)
		}
		if entry.ID != id {
			return Lock{}, fmt.Errorf("plugin lockfile entry %q id mismatch (%q)", key, entry.ID)
		}
		if _, err := s.PackageDir(entry.ID, entry.Version); err != nil {
			return Lock{}, fmt.Errorf("plugin lockfile entry %q: %w", key, err)
		}
		if err := ValidateSHA256(entry.ManifestSHA256); err != nil {
			return Lock{}, fmt.Errorf("plugin lockfile entry %q manifestSha256: %w", key, err)
		}
		if err := ValidateSHA256(entry.ArchiveSHA256); err != nil {
			return Lock{}, fmt.Errorf("plugin lockfile entry %q archiveSha256: %w", key, err)
		}
		switch entry.Kind {
		case KindPlaybook, KindReport, KindStdioMCP, KindHTTPMCP, KindC2Adapter:
		default:
			return Lock{}, fmt.Errorf("plugin lockfile entry %q has unknown kind %q", key, entry.Kind)
		}
		if entry.SignatureStatus == "" {
			entry.SignatureStatus = SignatureUnsigned
		}
		if entry.SignatureStatus != SignatureUnsigned && entry.SignatureStatus != SignatureVerified {
			return Lock{}, fmt.Errorf("plugin lockfile entry %q has unknown signatureStatus %q", key, entry.SignatureStatus)
		}
		entry.AllowedTasks = NormalizeTaskRefList(entry.AllowedTasks)
		// Back-compat: lockfiles written before TaskRestricted existed treated a
		// non-empty allowedTasks list as an active restriction. Preserve that.
		// (An empty legacy list stays unrestricted; explicit "restrict to none"
		// always writes taskRestricted=true.)
		if !entry.TaskRestricted && len(entry.AllowedTasks) > 0 {
			entry.TaskRestricted = true
		}
		lock.Plugins[key] = entry
	}
	return lock, nil
}

// saveLockLocked atomically replaces the lockfile with 0600 permissions.
func (s *Store) saveLockLocked(lock Lock) error {
	if lock.Plugins == nil {
		lock.Plugins = map[string]LockEntry{}
	}
	lock.Version = LockfileSchemaVersion
	for key, entry := range lock.Plugins {
		entry.ID = key
		entry.AllowedTasks = NormalizeTaskRefList(entry.AllowedTasks)
		lock.Plugins[key] = entry
	}
	data, err := json.MarshalIndent(lock, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(s.layout.Home, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.layout.Home, ".plugin-lock.json.tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.layout.PluginLockFile); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(s.layout.PluginLockFile, 0o600)
	return nil
}

// InstallOptions configures a local directory / zip file / direct zip URL
// installation. SHA256 is mandatory. Signature is mandatory for executable
// kinds (stdio-mcp/http-mcp/c2-adapter); content packs may be unsigned.
type InstallOptions struct {
	// Source is a local directory, a local .zip file, or a direct https (or
	// loopback http) .zip URL. No marketplace/index lookup is performed.
	Source string
	// SHA256 is the expected digest: the zip archive bytes hash for zip/URL
	// sources, or ComputeDirSHA256(dir) for local directories.
	SHA256 string
	// Signature is an optional detached signature over the raw
	// pwnterm-plugin.json bytes: a minisign signature file, or a raw/base64
	// 64-byte Ed25519 signature.
	Signature []byte
	// TrustedKeys are operator-supplied `--pubkey` trust roots. Official
	// compiled-in keys are always trusted. Since v3.4 either trust source
	// satisfies a binary entrypoint, which only ever launches inside the OS
	// sandbox (see Store.PrepareLaunch).
	TrustedKeys []TrustedKey
	// HTTPClient is the egress-aware client used for direct zip URL sources.
	// URL installs FAIL CLOSED when it is nil (ErrDownloadClientRequired): the
	// CLI builds one with NewDownloadClient from --proxy /
	// PWNTERM_EGRESS_PROXY / persisted settings, so the download can never
	// bypass the operator's pinned egress proxy. Ignored for local sources.
	HTTPClient *http.Client
	// Now overrides the install timestamp (tests).
	Now time.Time
	// SourceLabel/SourceTypeLabel optionally override the recorded lockfile
	// Source/SourceType for callers that install from a staged directory on
	// behalf of a higher-level source (e.g. a verified .pwnterm-plugin bundle
	// records the original bundle path and sourceType "bundle").
	SourceLabel     string
	SourceTypeLabel string
}

// InstallResult reports a completed installation.
type InstallResult struct {
	Entry       LockEntry
	Manifest    Manifest
	Signature   SignatureInfo
	SourceType  string
	PackagePath string
}

// Install verifies and installs a plugin package. Installation is immutable
// (no upgrade): an already-installed id must be removed first. The plugin is
// installed disabled; enabling and task authorization are separate operator
// gates. No install/postinstall hooks are ever executed.
func (s *Store) Install(ctx context.Context, opts InstallOptions) (InstallResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return InstallResult{}, fmt.Errorf("plugin source is required (local directory, zip file, or direct zip URL)")
	}
	expected := strings.ToLower(strings.TrimSpace(opts.SHA256))
	if err := ValidateSHA256(expected); err != nil {
		return InstallResult{}, fmt.Errorf("--sha256 <hex> is required: %w", err)
	}
	if err := s.ensureDirs(); err != nil {
		return InstallResult{}, err
	}
	tmpRoot, err := os.MkdirTemp(s.layout.PluginPackagesDir, ".staging-")
	if err != nil {
		return InstallResult{}, fmt.Errorf("create staging directory: %w", err)
	}
	defer os.RemoveAll(tmpRoot)

	staged := filepath.Join(tmpRoot, "package")
	sourceType := ""
	archiveSrc := ""
	displaySource := src

	switch {
	case strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://"):
		sourceType = "url"
		if err := ValidateDownloadURL(src); err != nil {
			return InstallResult{}, err
		}
		dl := filepath.Join(tmpRoot, "download.zip")
		if _, err := DownloadZipWithClient(ctx, src, dl, opts.HTTPClient); err != nil {
			return InstallResult{}, err
		}
		sum, err := SHA256File(dl)
		if err != nil {
			return InstallResult{}, err
		}
		if !strings.EqualFold(sum, expected) {
			return InstallResult{}, fmt.Errorf("%w: archive is %s, expected %s", ErrHashMismatch, sum, expected)
		}
		if err := ExtractZipToDir(dl, staged); err != nil {
			return InstallResult{}, fmt.Errorf("extract plugin archive: %w", err)
		}
		archiveSrc = dl
	case isDir(src):
		sourceType = "dir"
		resolved, rerr := filepath.EvalSymlinks(src)
		if rerr != nil {
			return InstallResult{}, fmt.Errorf("resolve plugin directory: %w", rerr)
		}
		abs, aerr := filepath.Abs(resolved)
		if aerr != nil {
			return InstallResult{}, aerr
		}
		displaySource = abs
		digest, derr := ComputeDirSHA256(abs)
		if derr != nil {
			return InstallResult{}, fmt.Errorf("hash plugin directory: %w", derr)
		}
		if !strings.EqualFold(digest, expected) {
			return InstallResult{}, fmt.Errorf("%w: directory digest is %s, expected %s (use `pwnterm plugin hash <dir>`)", ErrHashMismatch, digest, expected)
		}
		if cerr := CopyDirToStaging(abs, staged); cerr != nil {
			return InstallResult{}, fmt.Errorf("stage plugin directory: %w", cerr)
		}
		// Guard against the source directory changing between hash and copy.
		stagedDigest, serr := ComputeDirSHA256(staged)
		if serr != nil {
			return InstallResult{}, serr
		}
		if !strings.EqualFold(stagedDigest, expected) {
			return InstallResult{}, fmt.Errorf("%w: directory changed while copying", ErrHashMismatch)
		}
	default:
		sourceType = "zip"
		if !isRegularFile(src) {
			return InstallResult{}, fmt.Errorf("plugin source %q is not a directory, a .zip file, or an https URL", src)
		}
		abs, aerr := filepath.Abs(src)
		if aerr != nil {
			return InstallResult{}, aerr
		}
		displaySource = abs
		sum, herr := SHA256File(abs)
		if herr != nil {
			return InstallResult{}, herr
		}
		if !strings.EqualFold(sum, expected) {
			return InstallResult{}, fmt.Errorf("%w: archive is %s, expected %s", ErrHashMismatch, sum, expected)
		}
		if err := ExtractZipToDir(abs, staged); err != nil {
			return InstallResult{}, fmt.Errorf("extract plugin archive: %w", err)
		}
		archiveSrc = abs
	}

	manifestBytes, manifest, info, err := validateStagedPackage(staged, opts.Signature, opts.TrustedKeys)
	if err != nil {
		return InstallResult{}, err
	}
	// A binary entrypoint ships an executable file; permission bits are not
	// taken from the archive. It is only ever launched inside the OS sandbox.
	if m := manifest; m.Entrypoint != nil && m.Entrypoint.Type == EntrypointBinary {
		if p, _ := safeJoin(staged, m.Entrypoint.Path); p != "" {
			_ = os.Chmod(p, 0o700)
		}
	}
	// v3.4: binary entrypoints are accepted with any verified signature
	// (compiled-in official key OR operator --pubkey trusted key). The
	// official flag is a trust label only; the OS sandbox is what keeps the
	// binary from running unsandboxed (Store.PrepareLaunch fails closed when
	// no backend is usable).
	if strings.TrimSpace(opts.SourceLabel) != "" {
		displaySource = opts.SourceLabel
	}
	if strings.TrimSpace(opts.SourceTypeLabel) != "" {
		sourceType = opts.SourceTypeLabel
	}

	lock, lerr := s.loadLockLocked()
	if lerr != nil {
		return InstallResult{}, lerr
	}
	if existing, ok := lock.Plugins[manifest.ID]; ok {
		return InstallResult{}, fmt.Errorf("plugin %s is already installed at version %s; remove it first (`pwnterm plugin remove %s`) — there is no in-place upgrade / auto-upgrade", manifest.ID, existing.Version, manifest.ID)
	}
	targetDir, err := s.PackageDir(manifest.ID, manifest.Version)
	if err != nil {
		return InstallResult{}, err
	}
	if _, statErr := os.Lstat(targetDir); statErr == nil {
		return InstallResult{}, fmt.Errorf("plugin package directory %s already exists; refusing to overwrite", targetDir)
	}
	if err := os.MkdirAll(filepath.Dir(targetDir), 0o700); err != nil {
		return InstallResult{}, err
	}
	if err := os.Rename(staged, targetDir); err != nil {
		return InstallResult{}, fmt.Errorf("activate plugin package: %w", err)
	}
	rollback := func() {
		_ = os.RemoveAll(targetDir)
		if p, _ := s.archivePath(manifest.ID, manifest.Version); p != "" {
			_ = os.Remove(p)
		}
		if p, _ := s.signaturePath(manifest.ID, manifest.Version); p != "" {
			_ = os.Remove(p)
		}
	}

	// Retain the original archive (zip/URL sources) and detached signature in
	// the operator-only archives dir for later verify/audit.
	if archiveSrc != "" {
		archPath, aerr := s.archivePath(manifest.ID, manifest.Version)
		if aerr != nil {
			rollback()
			return InstallResult{}, aerr
		}
		if err := copyFileAtomic(archiveSrc, archPath, 0o600); err != nil {
			rollback()
			return InstallResult{}, fmt.Errorf("retain plugin archive: %w", err)
		}
	}
	if len(opts.Signature) > 0 {
		sigPath, serr := s.signaturePath(manifest.ID, manifest.Version)
		if serr != nil {
			rollback()
			return InstallResult{}, serr
		}
		if err := writeFileAtomic(sigPath, opts.Signature, 0o600); err != nil {
			rollback()
			return InstallResult{}, fmt.Errorf("store plugin signature: %w", err)
		}
	}

	now := opts.Now
	if now.IsZero() {
		now = s.now()
	}
	entry := LockEntry{
		ID:                 manifest.ID,
		Version:            manifest.Version,
		Kind:               manifest.Kind,
		Name:               manifest.Name,
		ArchiveSHA256:      expected,
		ManifestSHA256:     SHA256Bytes(manifestBytes),
		SignatureStatus:    info.Status,
		SignatureAlgorithm: info.Algorithm,
		SignerKeyID:        info.KeyID,
		SignerPublicKey:    info.SignerPublicKey,
		TrustedComment:     info.TrustedComment,
		SignatureOfficial:  info.Official,
		Enabled:            false,
		Source:             displaySource,
		SourceType:         sourceType,
		InstalledAt:        now.UTC(),
		UpdatedAt:          now.UTC(),
	}
	lock.Plugins[manifest.ID] = entry
	if err := s.saveLockLocked(lock); err != nil {
		rollback()
		return InstallResult{}, fmt.Errorf("write plugin lockfile: %w", err)
	}
	return InstallResult{Entry: entry, Manifest: manifest, Signature: info, SourceType: sourceType, PackagePath: targetDir}, nil
}

func readAndValidateStagedManifest(staged string) ([]byte, Manifest, error) {
	manifestPath := filepath.Join(staged, ManifestFileName)
	info, err := os.Lstat(manifestPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, Manifest{}, fmt.Errorf("plugin package is missing %s", ManifestFileName)
		}
		return nil, Manifest{}, err
	}
	if !info.Mode().IsRegular() {
		return nil, Manifest{}, fmt.Errorf("%s must be a regular file", ManifestFileName)
	}
	if info.Size() > MaxManifestBytes {
		return nil, Manifest{}, fmt.Errorf("%s is too large (%d bytes, max %d)", ManifestFileName, info.Size(), MaxManifestBytes)
	}
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return nil, Manifest{}, err
	}
	manifest, err := ParseManifest(data)
	if err != nil {
		return nil, Manifest{}, err
	}
	return data, manifest, nil
}

// validateStagedPackage runs the full read-only install validation for a
// staged package directory: manifest schema, compat range, exact file set and
// declared file hashes, content-pack rules and manifest signature (including
// the mandatory-signature rule for executable kinds). Install and the
// `plugin use --dry-run` preflight share it so both enforce the same gates.
func validateStagedPackage(staged string, signature []byte, trusted []TrustedKey) ([]byte, Manifest, SignatureInfo, error) {
	manifestBytes, manifest, err := readAndValidateStagedManifest(staged)
	if err != nil {
		return nil, Manifest{}, SignatureInfo{}, err
	}
	if err := manifest.CheckCompat(CurrentPwnTermVersion()); err != nil {
		return nil, Manifest{}, SignatureInfo{}, err
	}
	if err := verifyStagedFiles(staged, manifest); err != nil {
		return nil, Manifest{}, SignatureInfo{}, err
	}
	if err := ValidatePackageContent(staged, &manifest); err != nil {
		return nil, Manifest{}, SignatureInfo{}, err
	}
	info, verr := VerifyManifestSignature(manifestBytes, signature, SignatureVerifyOptions{ExtraKeys: trusted})
	if verr != nil {
		return nil, Manifest{}, SignatureInfo{}, verr
	}
	if SignatureRequired(manifest.Kind) && info.Status != SignatureVerified {
		return nil, Manifest{}, SignatureInfo{}, fmt.Errorf("%w: kind %s requires a detached manifest signature (--signature) verified by an official or --pubkey trusted key", ErrSignatureRequired, manifest.Kind)
	}
	return manifestBytes, manifest, info, nil
}

// verifyStagedFiles enforces an exact file-set match: every manifest.files
// entry must exist with the declared SHA-256, and no undeclared file may be
// present in the package.
func verifyStagedFiles(staged string, manifest Manifest) error {
	actual, err := packageFileSet(staged)
	if err != nil {
		return fmt.Errorf("inspect staged package: %w", err)
	}
	seenManifest := false
	for _, rel := range actual {
		if rel == ManifestFileName {
			seenManifest = true
			continue
		}
		want, ok := manifest.Files[rel]
		if !ok {
			return fmt.Errorf("%w: undeclared file %q in package", ErrPackageTampered, rel)
		}
		got, herr := SHA256File(filepath.Join(staged, filepath.FromSlash(rel)))
		if herr != nil {
			return herr
		}
		if got != want {
			return fmt.Errorf("%w: file %q sha256 %s != declared %s", ErrPackageTampered, rel, got, want)
		}
	}
	if !seenManifest {
		return fmt.Errorf("%w: %s missing from package", ErrPackageTampered, ManifestFileName)
	}
	for rel := range manifest.Files {
		full, jerr := safeJoin(staged, rel)
		if jerr != nil {
			return jerr
		}
		if _, serr := os.Lstat(full); serr != nil {
			return fmt.Errorf("%w: declared file %q is missing", ErrPackageTampered, rel)
		}
	}
	return nil
}

// List returns all installed plugin entries sorted by id.
func (s *Store) List() ([]LockEntry, error) {
	lock, err := s.LoadLock()
	if err != nil {
		return nil, err
	}
	out := make([]LockEntry, 0, len(lock.Plugins))
	for _, e := range lock.Plugins {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Get returns one installed plugin lock entry.
func (s *Store) Get(id string) (LockEntry, error) {
	lock, err := s.LoadLock()
	if err != nil {
		return LockEntry{}, err
	}
	entry, ok := lock.Plugins[NormalizePluginID(id)]
	if !ok {
		return LockEntry{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	return entry, nil
}

// VerifyReport is the result of a full on-disk package verification.
type VerifyReport struct {
	ID              string   `json:"id"`
	Version         string   `json:"version"`
	Kind            Kind     `json:"kind"`
	OK              bool     `json:"ok"`
	ManifestSHA256  string   `json:"manifestSha256"`
	ActualManifest  string   `json:"actualManifestSha256"`
	ArchiveSHA256   string   `json:"archiveSha256"`
	ArchiveChecked  bool     `json:"archiveChecked"`
	ArchiveOK       bool     `json:"archiveOk"`
	SignatureStatus string   `json:"signatureStatus"`
	SignerKeyID     string   `json:"signerKeyId,omitempty"`
	SignatureOK     bool     `json:"signatureOk"`
	CheckedFiles    int      `json:"checkedFiles"`
	Problems        []string `json:"problems,omitempty"`
	Warnings        []string `json:"warnings,omitempty"`
}

// Verify re-verifies an installed package: manifestSha256, exact file set and
// every file SHA-256, the retained archive (when present) and the recorded
// signature. It is called at enable time and again at launch.
func (s *Store) Verify(id string) (VerifyReport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return VerifyReport{}, err
	}
	entry, ok := lock.Plugins[NormalizePluginID(id)]
	if !ok {
		return VerifyReport{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	report := s.verifyLocked(entry)
	if !report.OK {
		return report, fmt.Errorf("%w: %s", ErrPackageTampered, strings.Join(report.Problems, "; "))
	}
	return report, nil
}

// verifyLocked performs verification for a lock entry without taking the lock.
func (s *Store) verifyLocked(entry LockEntry) VerifyReport {
	report := VerifyReport{
		ID:              entry.ID,
		Version:         entry.Version,
		Kind:            entry.Kind,
		ManifestSHA256:  entry.ManifestSHA256,
		ArchiveSHA256:   entry.ArchiveSHA256,
		SignatureStatus: string(entry.SignatureStatus),
		SignerKeyID:     entry.SignerKeyID,
	}
	problem := func(format string, args ...any) {
		report.Problems = append(report.Problems, fmt.Sprintf(format, args...))
	}
	pkgDir, err := s.PackageDir(entry.ID, entry.Version)
	if err != nil {
		problem("invalid package path: %v", err)
		report.OK = false
		return report
	}
	if info, statErr := os.Lstat(pkgDir); statErr != nil || !info.IsDir() {
		problem("package directory %s is missing", pkgDir)
		report.OK = false
		return report
	}
	manifestPath := filepath.Join(pkgDir, ManifestFileName)
	manifestInfo, merr := os.Lstat(manifestPath)
	if merr != nil || !manifestInfo.Mode().IsRegular() {
		problem("%s is missing or not a regular file", ManifestFileName)
		report.OK = false
		return report
	}
	manifestBytes, rerr := os.ReadFile(manifestPath)
	if rerr != nil {
		problem("read manifest: %v", rerr)
		report.OK = false
		return report
	}
	report.ActualManifest = SHA256Bytes(manifestBytes)
	if report.ActualManifest != entry.ManifestSHA256 {
		problem("manifest sha256 %s != lockfile %s", report.ActualManifest, entry.ManifestSHA256)
	}
	manifest, perr := ParseManifest(manifestBytes)
	if perr != nil {
		problem("manifest no longer validates: %v", perr)
	}
	if perr == nil {
		if manifest.ID != entry.ID || manifest.Version != entry.Version || manifest.Kind != entry.Kind {
			problem("manifest identity (%s %s %s) does not match lockfile (%s %s %s)", manifest.ID, manifest.Version, manifest.Kind, entry.ID, entry.Version, entry.Kind)
		}
		if err := manifest.CheckCompat(CurrentPwnTermVersion()); err != nil {
			problem("%v", err)
		}
		files, ferr := packageFileSet(pkgDir)
		if ferr != nil {
			problem("inspect package: %v", ferr)
		} else {
			declared := map[string]bool{ManifestFileName: true}
			for rel := range manifest.Files {
				declared[rel] = true
			}
			for _, rel := range files {
				if rel == ManifestFileName {
					continue
				}
				want, ok := manifest.Files[rel]
				if !ok {
					problem("undeclared file %q present", rel)
					continue
				}
				got, herr := SHA256File(filepath.Join(pkgDir, filepath.FromSlash(rel)))
				if herr != nil {
					problem("hash file %q: %v", rel, herr)
					continue
				}
				report.CheckedFiles++
				if got != want {
					problem("file %q sha256 %s != declared %s", rel, got, want)
				}
			}
			for rel := range manifest.Files {
				if !declared[rel] {
					continue
				}
				full, jerr := safeJoin(pkgDir, rel)
				if jerr != nil || !isRegularFile(full) {
					problem("declared file %q is missing", rel)
				}
			}
		}
		if err := ValidatePackageContent(pkgDir, &manifest); err != nil {
			problem("package content no longer validates: %v", err)
		}
	}
	// Archive recheck (best effort when the retained archive exists).
	if archPath, aerr := s.archivePath(entry.ID, entry.Version); aerr == nil {
		if isRegularFile(archPath) {
			report.ArchiveChecked = true
			if sum, herr := SHA256File(archPath); herr == nil && strings.EqualFold(sum, entry.ArchiveSHA256) {
				report.ArchiveOK = true
			} else {
				problem("retained archive sha256 does not match lockfile archiveSha256")
			}
		} else if entry.SourceType != "dir" && entry.SourceType != "bundle" && entry.SourceType != "bundled" {
			report.Warnings = append(report.Warnings, "retained archive is missing; archiveSha256 could not be rechecked")
		}
	}
	// Signature recheck.
	switch entry.SignatureStatus {
	case SignatureVerified:
		sigPath, serr := s.signaturePath(entry.ID, entry.Version)
		if serr != nil {
			problem("invalid signature path: %v", serr)
			break
		}
		sig, rerr := os.ReadFile(sigPath)
		if rerr != nil {
			problem("recorded signature is missing: %v", rerr)
			break
		}
		keys := append([]TrustedKey(nil), OfficialKeys...)
		if entry.SignerPublicKey != "" {
			raw, derr := base64.StdEncoding.DecodeString(entry.SignerPublicKey)
			if derr != nil || len(raw) != ed25519.PublicKeySize {
				problem("recorded signer public key is invalid")
				break
			}
			key := TrustedKeyFromEd25519(raw)
			key.KeyID = entry.SignerKeyID
			// Minisign signatures require a minisign-typed trust entry (key-id
			// matching + trusted-comment/global-signature checks), whereas raw
			// Ed25519 detached signatures use the derived Ed25519 key.
			if strings.HasPrefix(entry.SignatureAlgorithm, "minisign") {
				key.Algorithm = "minisign"
			}
			keys = append(keys, key)
		}
		info, verr := VerifyManifestSignature(manifestBytes, sig, SignatureVerifyOptions{OfficialKeys: append([]TrustedKey(nil), OfficialKeys...), ExtraKeys: keys})
		if verr != nil {
			problem("signature re-verification failed: %v", verr)
			break
		}
		report.SignatureOK = true
		if entry.SignerKeyID != "" && !strings.EqualFold(info.KeyID, entry.SignerKeyID) {
			report.SignatureOK = false
			problem("signature key id %s no longer matches lockfile %s", info.KeyID, entry.SignerKeyID)
		}
		if entry.SignatureOfficial && !info.Official {
			report.SignatureOK = false
			problem("lockfile records an official signature but no compiled-in official key verifies it")
		}
		// v3.4: a binary entrypoint is valid with any verified trusted-key
		// signature (official OR operator --pubkey). The official label is
		// still protected above: an entry recorded as official must verify
		// against a compiled-in official key.
	case SignatureUnsigned:
		if SignatureRequired(entry.Kind) {
			problem("executable plugin kind %s requires a verified signature", entry.Kind)
		}
	default:
		problem("unknown recorded signatureStatus %q", entry.SignatureStatus)
	}
	report.OK = len(report.Problems) == 0
	return report
}

// SetEnabled flips the global enabled switch. Enabling re-verifies the package
// hash/files/signature first; disabling always succeeds once the entry exists.
func (s *Store) SetEnabled(id string, enabled bool) (LockEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return LockEntry{}, err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return LockEntry{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	if enabled && !entry.Enabled {
		report := s.verifyLocked(entry)
		if !report.OK {
			return LockEntry{}, fmt.Errorf("%w: %s", ErrPackageTampered, strings.Join(report.Problems, "; "))
		}
	}
	entry.Enabled = enabled
	entry.UpdatedAt = s.now().UTC()
	lock.Plugins[key] = entry
	if err := s.saveLockLocked(lock); err != nil {
		return LockEntry{}, err
	}
	return entry, nil
}

// SetAllowedTasks sets an ACTIVE operator plugin-side allowedTasks
// restriction. An empty tasks slice is a valid restrictive set: NO task may
// use the plugin ("empty = none", never "empty = unrestricted"). Use
// ClearAllowedTasks to remove the plugin-side restriction entirely.
func (s *Store) SetAllowedTasks(id string, tasks []string) (LockEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return LockEntry{}, err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return LockEntry{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	entry.AllowedTasks = NormalizeTaskRefList(tasks)
	entry.TaskRestricted = true
	for _, ref := range entry.AllowedTasks {
		if strings.ContainsAny(ref, " \t\r\n") || len(ref) > 80 {
			return LockEntry{}, fmt.Errorf("invalid task reference %q", ref)
		}
	}
	entry.UpdatedAt = s.now().UTC()
	lock.Plugins[key] = entry
	if err := s.saveLockLocked(lock); err != nil {
		return LockEntry{}, err
	}
	return entry, nil
}

// ClearAllowedTasks removes the plugin-side allowedTasks restriction entirely
// (TaskRestricted=false). A plugin then depends only on being enabled and on
// the per-task tasks.allowed_plugins_json allowlist.
func (s *Store) ClearAllowedTasks(id string) (LockEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return LockEntry{}, err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return LockEntry{}, fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	entry.AllowedTasks = nil
	entry.TaskRestricted = false
	entry.UpdatedAt = s.now().UTC()
	lock.Plugins[key] = entry
	if err := s.saveLockLocked(lock); err != nil {
		return LockEntry{}, err
	}
	return entry, nil
}

// Remove uninstalls a plugin: its immutable package directory, retained
// archive/signature and lockfile entry. It never touches tasks'
// allowedPlugins (a stale id there is simply ignored).
func (s *Store) Remove(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	lock, err := s.loadLockLocked()
	if err != nil {
		return err
	}
	key := NormalizePluginID(id)
	entry, ok := lock.Plugins[key]
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotInstalled, id)
	}
	idDir := filepath.Join(s.layout.PluginPackagesDir, key)
	if rel, rerr := filepath.Rel(s.layout.PluginPackagesDir, idDir); rerr != nil || rel != key {
		return fmt.Errorf("refusing to remove unexpected path %s", idDir)
	}
	if err := os.RemoveAll(idDir); err != nil {
		return fmt.Errorf("remove plugin package: %w", err)
	}
	if p, aerr := s.archivePath(key, entry.Version); aerr == nil {
		_ = os.Remove(p)
	}
	if p, serr := s.signaturePath(key, entry.Version); serr == nil {
		_ = os.Remove(p)
	}
	// Remove the per-plugin operator secret env file too: uninstalling a
	// plugin must not leave its stored secrets behind.
	if err := RemovePluginEnv(s.layout.Home, key); err != nil {
		return fmt.Errorf("remove plugin env file: %w", err)
	}
	delete(lock.Plugins, key)
	return s.saveLockLocked(lock)
}

// AppendAudit appends one operator plugin audit record (JSON line) to
// <home>/audit.log (0600). It records plugin identity, version, archive and
// manifest hashes, signer key id and actor without any secret material.
func (s *Store) AppendAudit(action string, entry LockEntry, extra map[string]any) error {
	if err := os.MkdirAll(s.layout.Home, 0o700); err != nil {
		return err
	}
	record := map[string]any{
		"ts":              time.Now().UTC().Format(time.RFC3339Nano),
		"kind":            "plugin",
		"action":          action,
		"actor":           "operator",
		"pluginId":        entry.ID,
		"pluginVersion":   entry.Version,
		"pluginKind":      entry.Kind,
		"archiveSha256":   entry.ArchiveSHA256,
		"manifestSha256":  entry.ManifestSHA256,
		"signatureStatus": entry.SignatureStatus,
		"signerKeyId":     entry.SignerKeyID,
		"enabled":         entry.Enabled,
		"source":          entry.Source,
	}
	for k, v := range extra {
		record[k] = v
	}
	line, err := json.Marshal(record)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.layout.AuditLogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Chmod(0o600)
	if _, err := f.Write(append(line, '\n')); err != nil {
		return err
	}
	return f.Sync()
}

// ---------------------------------------------------------------------------
// file helpers

func copyFileAtomic(src, dest string, perm os.FileMode) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomic(dest, data, perm)
}

func writeFileAtomic(dest string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dest)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(perm); err != nil {
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(dest, perm)
	return nil
}
