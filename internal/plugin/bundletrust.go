package plugin

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/expiol/pwnterm/internal/storage"
)

// BundleTrustOptions configures the operator trust decision for a
// `.pwnterm-plugin` bundle's embedded signer and package digest.
//
// A bundle's signer key is bundle-provided; it is NOT automatically trusted.
// The operator can pin it with --pubkey (which must equal the bundle's
// embedded pwnterm-plugin.pub). Without --pubkey a signer is trusted at zero
// friction only when its public key matches one of the operator's local
// <home>/plugin-keys/*.pub files (or a compiled-in official key). Any other
// signer is rejected for executable kinds and allowed only for content packs,
// where the signer fingerprint is reported.
type BundleTrustOptions struct {
	// Home is the PwnTerm home whose plugin-keys/*.pub are treated as local
	// operator trust roots. Empty resolves storage.Current().Home.
	Home string
	// PinPublicKey is an explicit operator --pubkey pin. When non-nil it MUST
	// match the bundle's embedded signer public key (bytes and key id).
	PinPublicKey *TrustedKey
	// ExpectedSHA256 is an optional --sha256 pin. When non-empty it MUST match
	// the bundle's embedded package digest (the same value `plugin hash
	// <bundle>` prints).
	ExpectedSHA256 string
}

// BundleTrustResult reports how a bundle's signer was trusted.
type BundleTrustResult struct {
	Trusted         bool   `json:"trusted"`
	UnknownSigner   bool   `json:"unknownSigner,omitempty"`
	SignerKeyID     string `json:"signerKeyId,omitempty"`
	Reason          string `json:"reason,omitempty"`
	MatchedLocalKey string `json:"matchedLocalKey,omitempty"`
}

// CheckBundleTrust enforces the operator trust policy for an opened bundle:
//
//   - --sha256, when supplied, must equal the embedded package digest;
//   - --pubkey, when supplied, must equal the embedded pwnterm-plugin.pub
//     (the signature was already verified against that embedded key by
//     OpenBundle, so the pin cannot be detached from the signature);
//   - without --pubkey the signer must match a local operator key
//     (<home>/plugin-keys/*.pub) or a compiled-in official key;
//   - otherwise an executable kind fails with the signer fingerprint and a
//     --pubkey hint (no silent trust-on-first-use), while a content pack is
//     allowed with UnknownSigner=true and its fingerprint reported.
func CheckBundleTrust(b *Bundle, opts BundleTrustOptions) (BundleTrustResult, error) {
	res := BundleTrustResult{}
	if b == nil {
		return res, fmt.Errorf("nil bundle")
	}
	res.SignerKeyID = b.PublicKey.KeyID

	if pin := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256)); pin != "" {
		if err := ValidateSHA256(pin); err != nil {
			return res, fmt.Errorf("--sha256 pin: %w", err)
		}
		if pin != strings.ToLower(b.PackageSHA256) {
			return res, fmt.Errorf("--sha256 pin %s does not match the bundle package digest %s (signer key %s); refusing to install a different package", pin, b.PackageSHA256, b.PublicKey.KeyID)
		}
	}
	if opts.PinPublicKey != nil {
		pin := opts.PinPublicKey
		if len(pin.PublicKey) != ed25519.PublicKeySize || !bytes.Equal(pin.PublicKey, b.PublicKey.PublicKey) {
			return res, fmt.Errorf("--pubkey pin (key id %s) does not match the bundle signer (key id %s): the bundle is signed by a different key; refusing", firstNonEmpty(pin.KeyID, "<unknown>"), b.PublicKey.KeyID)
		}
		if pin.KeyID != "" && !strings.EqualFold(pin.KeyID, b.PublicKey.KeyID) {
			return res, fmt.Errorf("--pubkey pin key id %s does not match the bundle signer key id %s; refusing", pin.KeyID, b.PublicKey.KeyID)
		}
		res.Trusted = true
		res.Reason = "explicit --pubkey pin matches the bundle signer"
		return res, nil
	}

	home := opts.Home
	if strings.TrimSpace(home) == "" {
		home = storage.Current().Home
	}
	if name, ok := matchLocalPluginKey(home, b.PublicKey); ok {
		res.Trusted = true
		res.MatchedLocalKey = name
		res.Reason = fmt.Sprintf("signer matches local operator key %s under %s", name, KeysDir(home))
		return res, nil
	}
	if isOfficialTrustedKey(b.PublicKey) {
		res.Trusted = true
		res.Reason = "signer matches a compiled-in official PwnTerm key"
		return res, nil
	}

	res.UnknownSigner = true
	if IsExecutableKind(b.Manifest.Kind) {
		return res, fmt.Errorf("bundle signer key %s is not a local operator key under %s and was not pinned with --pubkey: executable kind %s requires an explicitly trusted signer. Pass --pubkey <file> with the signer's public key (fingerprint %s), or create a local key with `pwnterm plugin keygen` and pack with it; no silent trust-on-first-use", b.PublicKey.KeyID, KeysDir(home), b.Manifest.Kind, b.PublicKey.KeyID)
	}
	res.Reason = fmt.Sprintf("unknown signer %s (content pack: allowed without --pubkey; pass --pubkey to pin this signer)", b.PublicKey.KeyID)
	return res, nil
}

// OpenTrustedBundle opens a bundle, verifies its structure/signature/package
// digest and applies the operator trust policy. The caller must call Cleanup on
// a non-nil bundle.
func OpenTrustedBundle(bundlePath string, opts BundleTrustOptions) (*Bundle, BundleTrustResult, error) {
	b, err := OpenBundle(bundlePath)
	if err != nil {
		return nil, BundleTrustResult{}, err
	}
	trust, terr := CheckBundleTrust(b, opts)
	if terr != nil {
		b.Cleanup()
		return nil, trust, terr
	}
	return b, trust, nil
}

// matchLocalPluginKey reports whether signer matches one of the operator's
// local <home>/plugin-keys/*.pub files, returning that file's basename.
func matchLocalPluginKey(home string, signer TrustedKey) (string, bool) {
	dir := KeysDir(home)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".pub") {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(dir, e.Name()))
		if rerr != nil {
			continue
		}
		key, kerr := ParseTrustedKey(data)
		if kerr != nil {
			continue
		}
		if len(key.PublicKey) == ed25519.PublicKeySize && bytes.Equal(key.PublicKey, signer.PublicKey) {
			return e.Name(), true
		}
	}
	return "", false
}

// isOfficialTrustedKey reports whether signer matches a compiled-in official key.
func isOfficialTrustedKey(signer TrustedKey) bool {
	for _, k := range OfficialKeys {
		if len(k.PublicKey) == ed25519.PublicKeySize && bytes.Equal(k.PublicKey, signer.PublicKey) {
			return true
		}
	}
	return false
}
