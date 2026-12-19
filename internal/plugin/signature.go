package plugin

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// SignatureStatus is the recorded verification outcome of a plugin manifest.
type SignatureStatus string

const (
	// SignatureUnsigned means no signature was supplied (only allowed for
	// content packs; executable kinds require a verified signature).
	SignatureUnsigned SignatureStatus = "unsigned"
	// SignatureVerified means the manifest bytes verified against a trusted key.
	SignatureVerified SignatureStatus = "verified"
)

// SignatureInfo is the verification result persisted in the lockfile.
type SignatureInfo struct {
	Status          SignatureStatus `json:"status"`
	Algorithm       string          `json:"algorithm,omitempty"` // ed25519 | minisign-ed25519 | minisign-blake2b512
	KeyID           string          `json:"keyId,omitempty"`
	SignerPublicKey string          `json:"signerPublicKey,omitempty"` // base64 raw 32-byte Ed25519 key
	TrustedComment  string          `json:"trustedComment,omitempty"`
	Official        bool            `json:"official,omitempty"`
}

// TrustedKey is one accepted signing key. Official keys are compiled into the
// binary; operator keys come from `--pubkey` at install time.
type TrustedKey struct {
	Algorithm string
	KeyID     string
	PublicKey ed25519.PublicKey
	Official  bool
}

// OfficialKeys is the compiled-in trust root for executable plugin signatures.
//
// It ships EMPTY on purpose: there is no release signing key yet. Operator
// supplied --pubkey trusts are accepted for every executable kind, including
// entrypoint.type=binary, which only ever launches inside the OS sandbox. The
// official flag remains a trust label recorded in the lockfile and displayed by
// plugin list/show (and protected against lockfile tampering by Verify).
var OfficialKeys []TrustedKey

// SignatureVerifyOptions controls manifest signature verification.
type SignatureVerifyOptions struct {
	// OfficialKeys overrides OfficialKeys when non-nil (tests / future key sets).
	OfficialKeys []TrustedKey
	// ExtraKeys are operator-supplied trust roots (--pubkey).
	ExtraKeys []TrustedKey
}

func (o SignatureVerifyOptions) official() []TrustedKey {
	if o.OfficialKeys != nil {
		return o.OfficialKeys
	}
	return OfficialKeys
}

// GenerateSigningKey creates a fresh Ed25519 keypair for plugin signing.
func GenerateSigningKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// TrustedKeyFromEd25519 builds a trust entry from a raw Ed25519 public key. The
// derived KeyID is the first 8 bytes of SHA-256(pubkey), uppercase hex.
func TrustedKeyFromEd25519(pub ed25519.PublicKey) TrustedKey {
	sum := sha256.Sum256(pub)
	return TrustedKey{
		Algorithm: "ed25519",
		KeyID:     strings.ToUpper(hex.EncodeToString(sum[:8])),
		PublicKey: append(ed25519.PublicKey(nil), pub...),
	}
}

// SignManifestEd25519 produces a raw 64-byte detached Ed25519 signature over
// the manifest bytes. Pass the returned bytes as InstallOptions.Signature and
// TrustedKeyFromEd25519(pub) as a trusted key.
func SignManifestEd25519(priv ed25519.PrivateKey, manifest []byte) []byte {
	return ed25519.Sign(priv, manifest)
}

// SignManifestMinisign produces a minisign-compatible signature file for the
// manifest bytes. prehashed=true uses the BLAKE2b-512 "ED" algorithm (minisign's
// default); prehashed=false uses the legacy raw "Ed" algorithm.
func SignManifestMinisign(priv ed25519.PrivateKey, keyID [8]byte, trustedComment string, manifest []byte, prehashed bool) []byte {
	alg := "Ed"
	msg := manifest
	if prehashed {
		alg = "ED"
		digest := blake2b512(manifest)
		msg = digest[:]
	}
	sig := ed25519.Sign(priv, msg)
	packet := make([]byte, 0, 74)
	packet = append(packet, alg...)
	packet = append(packet, keyID[:]...)
	packet = append(packet, sig...)

	globalMsg := make([]byte, 0, 64+len(trustedComment))
	globalMsg = append(globalMsg, sig...)
	globalMsg = append(globalMsg, []byte(trustedComment)...)
	global := ed25519.Sign(priv, globalMsg)

	var b strings.Builder
	b.WriteString("untrusted comment: pwnterm plugin signature\n")
	b.WriteString(base64.StdEncoding.EncodeToString(packet))
	b.WriteString("\ntrusted comment: ")
	b.WriteString(trustedComment)
	b.WriteString("\n")
	b.WriteString(base64.StdEncoding.EncodeToString(global))
	b.WriteString("\n")
	return []byte(b.String())
}

// MinisignPublicKeyText renders a minisign public key file for the given
// Ed25519 public key and 8-byte key id.
func MinisignPublicKeyText(pub ed25519.PublicKey, keyID [8]byte) []byte {
	packet := make([]byte, 0, 42)
	packet = append(packet, "Ed"...)
	packet = append(packet, keyID[:]...)
	packet = append(packet, pub...)
	return []byte("untrusted comment: minisign public key " + strings.ToUpper(hex.EncodeToString(keyID[:])) +
		"\n" + base64.StdEncoding.EncodeToString(packet) + "\n")
}

// ParseTrustedKey parses a --pubkey file. Accepted encodings:
//   - minisign public key text ("untrusted comment:" + base64 42-byte packet)
//   - bare base64 of the 42-byte minisign packet
//   - raw 32-byte Ed25519 public key
//   - 64-char hex Ed25519 public key
//   - base64 of a raw 32-byte Ed25519 public key
func ParseTrustedKey(data []byte) (TrustedKey, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return TrustedKey{}, fmt.Errorf("empty public key")
	}
	if strings.HasPrefix(trimmed, "untrusted comment:") {
		lines := nonEmptyLines(trimmed)
		if len(lines) < 2 {
			return TrustedKey{}, fmt.Errorf("malformed minisign public key: missing base64 line")
		}
		return parseMinisignPublicKeyPacket(lines[1])
	}
	if len(data) == 32 {
		return TrustedKeyFromEd25519(append(ed25519.PublicKey(nil), data...)), nil
	}
	if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) == 32 {
		return TrustedKeyFromEd25519(decoded), nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		switch len(decoded) {
		case 42:
			return parseMinisignPublicKeyPacket(strings.TrimSpace(trimmed))
		case 32:
			return TrustedKeyFromEd25519(decoded), nil
		}
	}
	return TrustedKey{}, fmt.Errorf("unrecognized public key format: expected minisign public key or 32-byte Ed25519 key")
}

func parseMinisignPublicKeyPacket(encoded string) (TrustedKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return TrustedKey{}, fmt.Errorf("invalid minisign public key base64: %w", err)
	}
	if len(raw) != 42 {
		return TrustedKey{}, fmt.Errorf("invalid minisign public key length %d (expected 42)", len(raw))
	}
	alg := string(raw[:2])
	if alg != "Ed" && alg != "ED" {
		return TrustedKey{}, fmt.Errorf("unsupported minisign public key algorithm %q", alg)
	}
	keyID := raw[2:10]
	return TrustedKey{
		Algorithm: "minisign",
		KeyID:     strings.ToUpper(hex.EncodeToString(keyID)),
		PublicKey: append(ed25519.PublicKey(nil), raw[10:42]...),
	}, nil
}

// VerifyManifestSignature verifies an optional detached signature over the raw
// manifest bytes. An empty signature yields SignatureUnsigned with nil error;
// callers decide whether a signature is mandatory (SignatureRequired).
func VerifyManifestSignature(manifest, signature []byte, opts SignatureVerifyOptions) (SignatureInfo, error) {
	if len(strings.TrimSpace(string(signature))) == 0 {
		return SignatureInfo{Status: SignatureUnsigned}, nil
	}
	keys := make([]TrustedKey, 0, len(opts.official())+len(opts.ExtraKeys))
	for _, k := range opts.official() {
		k.Official = true
		keys = append(keys, k)
	}
	keys = append(keys, opts.ExtraKeys...)

	trimmed := strings.TrimSpace(string(signature))

	// 1) minisign text signature.
	if strings.HasPrefix(trimmed, "untrusted comment:") {
		return verifyMinisignSignature(manifest, trimmed, keys)
	}

	// 2) raw (or base64-encoded) detached Ed25519 signature.
	rawSig := signature
	if len(rawSig) != ed25519.SignatureSize {
		decoded, err := base64.StdEncoding.DecodeString(trimmed)
		if err != nil || len(decoded) != ed25519.SignatureSize {
			return SignatureInfo{}, fmt.Errorf("%w: unrecognized signature format", ErrSignatureInvalid)
		}
		rawSig = decoded
	}
	for _, key := range keys {
		if len(key.PublicKey) != ed25519.PublicKeySize {
			continue
		}
		// Raw detached Ed25519 signatures are accepted only from raw Ed25519
		// trust entries. A minisign key ("minisign") must verify a
		// minisign-format signature (packet + trusted comment + global
		// signature); accepting a raw signature under a minisign key would
		// silently skip the trusted-comment/global-signature checks (downgrade).
		if key.Algorithm != "" && key.Algorithm != "ed25519" {
			continue
		}
		if ed25519.Verify(key.PublicKey, manifest, rawSig) {
			return SignatureInfo{
				Status:          SignatureVerified,
				Algorithm:       "ed25519",
				KeyID:           key.KeyID,
				SignerPublicKey: base64.StdEncoding.EncodeToString(key.PublicKey),
				Official:        key.Official,
			}, nil
		}
	}
	return SignatureInfo{}, fmt.Errorf("%w: no trusted key matched the Ed25519 signature", ErrSignatureInvalid)
}

type minisignSignature struct {
	alg            string
	keyID          [8]byte
	signature      []byte
	trustedComment string
	globalSig      []byte
}

func parseMinisignSignature(text string) (minisignSignature, error) {
	lines := nonEmptyLines(text)
	if len(lines) != 4 {
		return minisignSignature{}, fmt.Errorf("malformed minisign signature: expected 4 lines, got %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], "untrusted comment:") {
		return minisignSignature{}, fmt.Errorf("malformed minisign signature: missing untrusted comment")
	}
	packet, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[1]))
	if err != nil || len(packet) != 74 {
		return minisignSignature{}, fmt.Errorf("malformed minisign signature packet")
	}
	if !strings.HasPrefix(lines[2], "trusted comment:") {
		return minisignSignature{}, fmt.Errorf("malformed minisign signature: missing trusted comment")
	}
	trusted := strings.TrimPrefix(lines[2], "trusted comment:")
	trusted = strings.TrimPrefix(trusted, " ")
	global, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[3]))
	if err != nil || len(global) != ed25519.SignatureSize {
		return minisignSignature{}, fmt.Errorf("malformed minisign global signature")
	}
	out := minisignSignature{
		alg:            string(packet[:2]),
		signature:      append([]byte(nil), packet[10:74]...),
		trustedComment: trusted,
		globalSig:      global,
	}
	copy(out.keyID[:], packet[2:10])
	return out, nil
}

func verifyMinisignSignature(manifest []byte, text string, keys []TrustedKey) (SignatureInfo, error) {
	sig, err := parseMinisignSignature(text)
	if err != nil {
		return SignatureInfo{}, fmt.Errorf("%w: %w", ErrSignatureInvalid, err)
	}
	var candidates []TrustedKey
	for _, key := range keys {
		if key.Algorithm != "minisign" || len(key.PublicKey) != ed25519.PublicKeySize {
			continue
		}
		if !strings.EqualFold(key.KeyID, strings.ToUpper(hex.EncodeToString(sig.keyID[:]))) {
			continue
		}
		candidates = append(candidates, key)
	}
	if len(candidates) == 0 {
		return SignatureInfo{}, fmt.Errorf("%w: no trusted minisign key matches key id %s", ErrSignatureInvalid, strings.ToUpper(hex.EncodeToString(sig.keyID[:])))
	}

	var algorithm string
	var message []byte
	switch sig.alg {
	case "Ed":
		algorithm = "minisign-ed25519"
		message = manifest
	case "ED":
		algorithm = "minisign-blake2b512"
		digest := blake2b512(manifest)
		message = digest[:]
	default:
		return SignatureInfo{}, fmt.Errorf("%w: unsupported minisign signature algorithm %q", ErrSignatureInvalid, sig.alg)
	}

	globalMsg := make([]byte, 0, len(sig.signature)+len(sig.trustedComment))
	globalMsg = append(globalMsg, sig.signature...)
	globalMsg = append(globalMsg, []byte(sig.trustedComment)...)

	for _, key := range candidates {
		if !ed25519.Verify(key.PublicKey, message, sig.signature) {
			continue
		}
		if !ed25519.Verify(key.PublicKey, globalMsg, sig.globalSig) {
			continue
		}
		return SignatureInfo{
			Status:          SignatureVerified,
			Algorithm:       algorithm,
			KeyID:           key.KeyID,
			SignerPublicKey: base64.StdEncoding.EncodeToString(key.PublicKey),
			TrustedComment:  sig.trustedComment,
			Official:        key.Official,
		}, nil
	}
	return SignatureInfo{}, fmt.Errorf("%w: minisign signature verification failed", ErrSignatureInvalid)
}

// SignatureRequired reports whether kind must carry a verified signature at
// install time. All executable kinds do; content packs do not.
func SignatureRequired(kind Kind) bool { return IsExecutableKind(kind) }

// SignatureRequiredBinary reports whether the package ships a third-party
// binary entrypoint. Since v3.4 such a binary is accepted with a verified
// signature from any trusted key (compiled-in official OR operator --pubkey);
// launch is always gated on the OS sandbox (see Store.PrepareLaunch).
func SignatureRequiredBinary(m *Manifest) bool {
	return m != nil && m.Kind != KindHTTPMCP && m.Entrypoint != nil && m.Entrypoint.Type == EntrypointBinary
}

func nonEmptyLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}
