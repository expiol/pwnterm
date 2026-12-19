package plugin

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

// DefaultKeyName is the key name used when --key/--name is omitted.
const DefaultKeyName = "default"

// keyNamePattern is deliberately narrower than a filename: no path
// separators, no leading dot, no whitespace.
var keyNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// KeysDir returns the operator signing-key directory (<home>/plugin-keys).
func KeysDir(home string) string {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	return filepath.Join(home, "plugin-keys")
}

// ValidateKeyName validates a --name/--key key name (not a path).
func ValidateKeyName(name string) error {
	if !keyNamePattern.MatchString(name) || strings.Contains(name, "..") {
		return fmt.Errorf("invalid key name %q: use letters, digits, '.', '_' or '-' (no path separators or '..')", name)
	}
	return nil
}

// KeyPair describes an operator signing keypair written by Keygen.
type KeyPair struct {
	Name           string `json:"name"`
	PrivateKeyPath string `json:"privateKeyPath"`
	PublicKeyPath  string `json:"publicKeyPath"`
	KeyID          string `json:"keyId"`
	Fingerprint    string `json:"fingerprint"`
}

// Keygen generates an Ed25519 keypair under <home>/plugin-keys:
//
//	<name>.key  PKCS#8 PEM private key (0600)
//	<name>.pub  raw 32-byte Ed25519 public key (0600; accepted by --pubkey)
//
// It refuses to overwrite existing key files unless force is true. There is no
// official PwnTerm signing key here: these are operator-local keys.
func Keygen(home, name string, force bool) (KeyPair, error) {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = DefaultKeyName
	}
	if err := ValidateKeyName(name); err != nil {
		return KeyPair{}, err
	}
	dir := KeysDir(home)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return KeyPair{}, fmt.Errorf("prepare plugin key directory %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o700)
	privPath := filepath.Join(dir, name+".key")
	pubPath := filepath.Join(dir, name+".pub")
	if !force {
		for _, p := range []string{privPath, pubPath} {
			if _, err := os.Lstat(p); err == nil {
				return KeyPair{}, fmt.Errorf("signing key file %s already exists; use --force to overwrite it (existing signatures made with the old key will no longer verify)", p)
			}
		}
	}
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		return KeyPair{}, fmt.Errorf("generate Ed25519 keypair: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return KeyPair{}, fmt.Errorf("encode private key: %w", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeFileAtomic(privPath, pemBytes, 0o600); err != nil {
		return KeyPair{}, fmt.Errorf("write private key %s: %w", privPath, err)
	}
	if err := writeFileAtomic(pubPath, append([]byte(nil), pub...), 0o600); err != nil {
		return KeyPair{}, fmt.Errorf("write public key %s: %w", pubPath, err)
	}
	keyID := TrustedKeyFromEd25519(pub).KeyID
	return KeyPair{
		Name:           name,
		PrivateKeyPath: privPath,
		PublicKeyPath:  pubPath,
		KeyID:          keyID,
		Fingerprint:    keyID,
	}, nil
}

// LoadSigningKeyFile reads a PKCS#8 PEM Ed25519 private key (as written by
// Keygen). It rejects non-Ed25519 keys and non-PEM content.
func LoadSigningKeyFile(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing key %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("signing key %s is not a PKCS#8 PEM private key (expected `PRIVATE KEY`; create one with `pwnterm plugin keygen`)", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse signing key %s: %w", path, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("signing key %s is not an Ed25519 key", path)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("signing key %s has invalid length %d", path, len(priv))
	}
	return priv, nil
}

// PublicKeyPathForKey returns the conventional sibling .pub path for a .key
// file (best effort; callers must check existence).
func PublicKeyPathForKey(privateKeyPath string) string {
	if strings.HasSuffix(privateKeyPath, ".key") {
		return strings.TrimSuffix(privateKeyPath, ".key") + ".pub"
	}
	return privateKeyPath + ".pub"
}

// ResolveSigningKeyPath resolves a --key value: a key name under
// <home>/plugin-keys/<name>.key (default "default"), or an explicit key file
// path (anything containing a path separator, an existing file, or a name
// ending in .key that exists in the key directory).
func ResolveSigningKeyPath(home, ref string) (string, error) {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	ref = strings.TrimSpace(ref)
	if ref == "" {
		ref = DefaultKeyName
	}
	// Explicit path (absolute, relative with separators, or existing file).
	if strings.ContainsAny(ref, `/\`) || strings.HasPrefix(ref, ".") || isRegularFile(ref) {
		if isRegularFile(ref) {
			abs, err := filepath.Abs(ref)
			if err != nil {
				return "", err
			}
			return abs, nil
		}
		// Tolerate a bare "<name>.key" in the key directory.
		if !strings.ContainsAny(ref, `/\`) && strings.HasSuffix(ref, ".key") {
			name := strings.TrimSuffix(ref, ".key")
			if ValidateKeyName(name) == nil {
				p := filepath.Join(KeysDir(home), name+".key")
				if isRegularFile(p) {
					return p, nil
				}
			}
		}
		return "", fmt.Errorf("signing key file %q not found; create a key with `pwnterm plugin keygen --name <name>` or pass --key <path>", ref)
	}
	if err := ValidateKeyName(ref); err != nil {
		return "", err
	}
	p := filepath.Join(KeysDir(home), ref+".key")
	if !isRegularFile(p) {
		return "", fmt.Errorf("signing key %q not found at %s; create one with `pwnterm plugin keygen --name %s`", ref, p, ref)
	}
	return p, nil
}

// LoadTrustedKeyFile reads and parses an operator --pubkey file (minisign
// public key or raw/hex/base64 32-byte Ed25519 public key).
func LoadTrustedKeyFile(path string) (TrustedKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return TrustedKey{}, fmt.Errorf("read public key %s: %w", path, err)
	}
	key, err := ParseTrustedKey(data)
	if err != nil {
		return TrustedKey{}, fmt.Errorf("parse public key %s: %w", path, err)
	}
	return key, nil
}

// SignOptions configures SignSource.
type SignOptions struct {
	// Source is a plugin package directory or a package .zip (NOT a bundle).
	Source string
	// KeyRef is a key name under <home>/plugin-keys or a key file path;
	// empty selects "default".
	KeyRef string
	// Out is the detached signature file path; empty writes "<source>.sig"
	// as a SIBLING of the package (never inside the package directory).
	Out  string
	Home string
}

// SignResult reports a completed detached manifest signature.
type SignResult struct {
	ID              string `json:"id"`
	Version         string `json:"version"`
	ManifestSHA256  string `json:"manifestSha256"`
	SourceSHA256    string `json:"sha256"`        // --sha256 pin for installing the source
	PackageSHA256   string `json:"packageSha256"` // deterministic dir digest
	SignaturePath   string `json:"signaturePath"`
	SignatureSHA256 string `json:"signatureSha256"`
	SignerKeyID     string `json:"signerKeyId"`
	SignerKey       string `json:"signerKey"`
	PublicKeyPath   string `json:"publicKeyPath,omitempty"`
	SourceType      string `json:"sourceType"`
}

// SignSource reads the package manifest, signs its raw pwnterm-plugin.json
// bytes with the selected operator key, and writes a detached raw 64-byte
// Ed25519 signature OUTSIDE the package. It never modifies the package tree.
func SignSource(opts SignOptions) (SignResult, error) {
	var res SignResult
	home := opts.Home
	src := strings.TrimSpace(opts.Source)
	if src == "" {
		return res, fmt.Errorf("plugin source (directory or .zip) is required")
	}
	if IsBundlePath(src) {
		return res, fmt.Errorf("%s is already a .pwnterm-plugin bundle (signed at pack time); `plugin sign` expects the package dir or .zip", src)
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
	// Sign only a structurally valid package: reject symlinks/undeclared files,
	// missing or hash-mismatched declared files and invalid content-pack rules
	// before the manifest bytes are signed.
	if err := verifyStagedFiles(staged, manifest); err != nil {
		return res, err
	}
	if err := ValidatePackageContent(staged, &manifest); err != nil {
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
	// Self-check before writing: the signature must verify under the key we
	// are about to tell the operator to trust.
	info, verr := VerifyManifestSignature(manifestBytes, sig, SignatureVerifyOptions{OfficialKeys: []TrustedKey{}, ExtraKeys: []TrustedKey{key}})
	if verr != nil || info.Status != SignatureVerified {
		return res, fmt.Errorf("internal error: freshly created signature failed self-verification: %w", verr)
	}

	out := strings.TrimSpace(opts.Out)
	if out == "" {
		out = abs + ".sig"
	}
	outAbs, aerr := filepath.Abs(out)
	if aerr != nil {
		return res, aerr
	}
	if sourceType == "dir" {
		if rel, rerr := filepath.Rel(abs, outAbs); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return res, fmt.Errorf("--out %s is inside the plugin package directory %s: a detached signature must be written OUTSIDE the package (writing it inside would become an undeclared/tampered package file)", outAbs, abs)
		}
	}
	if info, serr := os.Stat(outAbs); serr == nil && info.IsDir() {
		return res, fmt.Errorf("--out %s is a directory; pass a file path", outAbs)
	}
	if err := writeFileAtomic(outAbs, sig, 0o600); err != nil {
		return res, fmt.Errorf("write signature %s: %w", outAbs, err)
	}

	pin, herr := sourceSHA256(abs, sourceType)
	if herr != nil {
		return res, herr
	}
	pkgDigest, derr := ComputeDirSHA256(staged)
	if derr != nil {
		return res, derr
	}
	pubPath := PublicKeyPathForKey(keyPath)
	if !isRegularFile(pubPath) {
		pubPath = ""
	}
	return SignResult{
		ID:              manifest.ID,
		Version:         manifest.Version,
		ManifestSHA256:  SHA256Bytes(manifestBytes),
		SourceSHA256:    pin,
		PackageSHA256:   pkgDigest,
		SignaturePath:   outAbs,
		SignatureSHA256: SHA256Bytes(sig),
		SignerKeyID:     key.KeyID,
		SignerKey:       keyPath,
		PublicKeyPath:   pubPath,
		SourceType:      sourceType,
	}, nil
}

// sourceSHA256 returns the --sha256 install pin for a local source: the zip
// archive hash for a zip, the deterministic directory digest for a directory.
func sourceSHA256(abs, sourceType string) (string, error) {
	if sourceType == "dir" {
		return ComputeDirSHA256(abs)
	}
	return SHA256File(abs)
}

// stagePackageSource returns a directory containing the package tree for a
// local dir or zip source. Zips are extracted to a temp dir (caller must call
// cleanup). The returned dir for a zip source is private to the caller.
func stagePackageSource(abs string) (staged, sourceType string, cleanup func(), err error) {
	info, serr := os.Stat(abs)
	if serr != nil {
		return "", "", nil, fmt.Errorf("plugin source %s: %w", abs, serr)
	}
	if info.IsDir() {
		return abs, "dir", func() {}, nil
	}
	if !info.Mode().IsRegular() {
		return "", "", nil, fmt.Errorf("plugin source %s is not a directory or regular file", abs)
	}
	tmp, terr := os.MkdirTemp("", "pwnterm-pkgsrc-*")
	if terr != nil {
		return "", "", nil, terr
	}
	cleanup = func() { _ = os.RemoveAll(tmp) }
	// ExtractZipToDir requires a destination that does not exist yet.
	staged = filepath.Join(tmp, "package")
	if xerr := ExtractZipToDir(abs, staged); xerr != nil {
		cleanup()
		return "", "", nil, fmt.Errorf("open plugin zip %s: %w", abs, xerr)
	}
	return staged, "zip", cleanup, nil
}

// OperatorKey is a resolved local operator signing key (never an official key).
type OperatorKey struct {
	Ref         string
	Path        string
	KeyID       string
	Created     bool
	WouldCreate bool
	PrivateKey  ed25519.PrivateKey
	PublicKey   TrustedKey
}

// PrepareOperatorSigningKey resolves the local operator signing key used by
// bundled installs (`plugin add` / `plugin setup`). An empty keyRef selects the
// persistent "default" key under <home>/plugin-keys; with create=true it is
// auto-created via Keygen when missing (and Created is true). With create=false
// (dry-run) a missing default key only reports WouldCreate and no file is
// written. An explicit keyRef must resolve to an existing key — it is never
// auto-created by name.
func PrepareOperatorSigningKey(home, keyRef string, create bool) (OperatorKey, error) {
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	ref := strings.TrimSpace(keyRef)
	if ref != "" {
		path, err := ResolveSigningKeyPath(home, ref)
		if err != nil {
			return OperatorKey{}, err
		}
		priv, err := LoadSigningKeyFile(path)
		if err != nil {
			return OperatorKey{}, err
		}
		pub := TrustedKeyFromEd25519(priv.Public().(ed25519.PublicKey))
		return OperatorKey{Ref: ref, Path: path, KeyID: pub.KeyID, PrivateKey: priv, PublicKey: pub}, nil
	}
	path := filepath.Join(KeysDir(home), DefaultKeyName+".key")
	created := false
	info, lerr := os.Lstat(path)
	if lerr != nil {
		if !errors.Is(lerr, os.ErrNotExist) {
			return OperatorKey{}, fmt.Errorf("inspect default signing key: %w", lerr)
		}
		if !create {
			return OperatorKey{Ref: DefaultKeyName, Path: path, WouldCreate: true}, nil
		}
		kp, kerr := Keygen(home, DefaultKeyName, false)
		if kerr != nil {
			return OperatorKey{}, kerr
		}
		path = kp.PrivateKeyPath
		created = true
		if info, lerr = os.Lstat(path); lerr != nil {
			return OperatorKey{}, lerr
		}
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return OperatorKey{}, fmt.Errorf("default signing key %s is not a regular file; refusing to sign with it (run `pwnterm plugin keygen --name default --force` to replace it)", path)
	}
	priv, lerr := LoadSigningKeyFile(path)
	if lerr != nil {
		return OperatorKey{}, lerr
	}
	pub := TrustedKeyFromEd25519(priv.Public().(ed25519.PublicKey))
	return OperatorKey{Ref: DefaultKeyName, Path: path, KeyID: pub.KeyID, Created: created, PrivateKey: priv, PublicKey: pub}, nil
}
