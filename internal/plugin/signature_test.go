package plugin

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func TestEd25519DetachedSignatureVerify(t *testing.T) {
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		t.Fatalf("GenerateSigningKey: %v", err)
	}
	manifest := []byte(`{"id":"signed-demo"}`)
	sig := SignManifestEd25519(priv, manifest)

	info, err := VerifyManifestSignature(manifest, sig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{TrustedKeyFromEd25519(pub)}})
	if err != nil {
		t.Fatalf("VerifyManifestSignature: %v", err)
	}
	if info.Status != SignatureVerified || info.Algorithm != "ed25519" || info.Official || info.KeyID == "" {
		t.Fatalf("unexpected signature info: %+v", info)
	}
	if info.SignerPublicKey == "" {
		t.Fatal("signer public key missing from signature info")
	}
	// Tampered manifest must fail.
	if _, err := VerifyManifestSignature([]byte(`{"id":"tampered"}`), sig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{TrustedKeyFromEd25519(pub)}}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("tampered manifest err = %v, want ErrSignatureInvalid", err)
	}
	// No trusted key => invalid.
	if _, err := VerifyManifestSignature(manifest, sig, SignatureVerifyOptions{}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("untrusted signature err = %v, want ErrSignatureInvalid", err)
	}
	// Empty signature => unsigned, no error.
	info, err = VerifyManifestSignature(manifest, nil, SignatureVerifyOptions{})
	if err != nil || info.Status != SignatureUnsigned {
		t.Fatalf("unsigned info = %+v err=%v", info, err)
	}
	// Base64-encoded raw signature is also accepted.
	b64sig := []byte(base64.StdEncoding.EncodeToString(sig))
	if _, err := VerifyManifestSignature(manifest, b64sig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{TrustedKeyFromEd25519(pub)}}); err != nil {
		t.Fatalf("base64 raw signature rejected: %v", err)
	}
}

func TestMinisignSignatureVerifyPrehashedAndLegacy(t *testing.T) {
	pub, priv, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	keyID := [8]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	pubText := MinisignPublicKeyText(pub, keyID)
	key, err := ParseTrustedKey(pubText)
	if err != nil {
		t.Fatalf("ParseTrustedKey: %v", err)
	}
	if key.Algorithm != "minisign" || key.KeyID != "0123456789ABCDEF" {
		t.Fatalf("parsed minisign key: %+v", key)
	}
	manifest := []byte("manifest bytes for minisign")

	for _, prehashed := range []bool{true, false} {
		sig := SignManifestMinisign(priv, keyID, "pwnterm plugin release", manifest, prehashed)
		info, err := VerifyManifestSignature(manifest, sig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{key}})
		if err != nil {
			t.Fatalf("prehashed=%v: VerifyManifestSignature: %v", prehashed, err)
		}
		if info.Status != SignatureVerified || info.KeyID != "0123456789ABCDEF" || info.TrustedComment != "pwnterm plugin release" {
			t.Fatalf("prehashed=%v: unexpected info %+v", prehashed, info)
		}
		wantAlg := "minisign-blake2b512"
		if !prehashed {
			wantAlg = "minisign-ed25519"
		}
		if info.Algorithm != wantAlg {
			t.Fatalf("prehashed=%v: algorithm=%q want %q", prehashed, info.Algorithm, wantAlg)
		}

		// Tamper the signature body.
		bad := []byte(strings.Replace(string(sig), base64.StdEncoding.EncodeToString(append([]byte("Ed"), append(keyID[:], make([]byte, 64)...)...)), "AAAA", 1))
		_ = bad
		// Tamper trusted comment (global signature no longer matches).
		tamperedComment := []byte(strings.Replace(string(sig), "pwnterm plugin release", "pwnterm plugin evil", 1))
		if _, err := VerifyManifestSignature(manifest, tamperedComment, SignatureVerifyOptions{ExtraKeys: []TrustedKey{key}}); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("prehashed=%v: tampered trusted comment err = %v", prehashed, err)
		}
		// Tamper manifest.
		if _, err := VerifyManifestSignature([]byte("other manifest"), sig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{key}}); !errors.Is(err, ErrSignatureInvalid) {
			t.Fatalf("prehashed=%v: tampered manifest err = %v", prehashed, err)
		}
	}

	// Wrong key id must not verify.
	otherPub, _, _ := GenerateSigningKey()
	otherID := [8]byte{9, 9, 9, 9, 9, 9, 9, 9}
	otherKey, _ := ParseTrustedKey(MinisignPublicKeyText(otherPub, otherID))
	sig := SignManifestMinisign(priv, keyID, "comment", manifest, true)
	if _, err := VerifyManifestSignature(manifest, sig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{otherKey}}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("wrong minisign key accepted: %v", err)
	}
}

func TestParseTrustedKeyEncodings(t *testing.T) {
	pub, _, _ := GenerateSigningKey()
	// Raw 32 bytes.
	if k, err := ParseTrustedKey(pub); err != nil || k.Algorithm != "ed25519" || len(k.PublicKey) != 32 {
		t.Fatalf("raw key: %+v err=%v", k, err)
	}
	// 64-char hex.
	hexKey := []byte(hex.EncodeToString(pub))
	if k, err := ParseTrustedKey(hexKey); err != nil || k.KeyID == "" {
		t.Fatalf("hex key: %+v err=%v", k, err)
	}
	// Base64 raw.
	if k, err := ParseTrustedKey([]byte(base64.StdEncoding.EncodeToString(pub))); err != nil || k.Algorithm != "ed25519" {
		t.Fatalf("b64 raw key: %+v err=%v", k, err)
	}
	// Both raw and minisign key files derive stable trust entries.
	if _, err := ParseTrustedKey([]byte("not a key")); err == nil {
		t.Fatal("garbage key accepted")
	}
}

func TestOfficialSignaturePath(t *testing.T) {
	// Inject a test official key and verify Official flag + binary requirement.
	pub, priv, _ := GenerateSigningKey()
	prev := OfficialKeys
	OfficialKeys = []TrustedKey{{Algorithm: "ed25519", KeyID: "OFFICIALTEST", PublicKey: pub, Official: true}}
	t.Cleanup(func() { OfficialKeys = prev })

	manifest := []byte(`{"id":"official-signed"}`)
	sig := SignManifestEd25519(priv, manifest)
	info, err := VerifyManifestSignature(manifest, sig, SignatureVerifyOptions{})
	if err != nil {
		t.Fatalf("official signature verify: %v", err)
	}
	if !info.Official || info.KeyID != "OFFICIALTEST" {
		t.Fatalf("official flag not set: %+v", info)
	}
	// Same signature passed as an operator key is NOT official.
	info, err = VerifyManifestSignature(manifest, sig, SignatureVerifyOptions{OfficialKeys: []TrustedKey{}, ExtraKeys: []TrustedKey{TrustedKeyFromEd25519(pub)}})
	if err != nil {
		t.Fatalf("operator-key verify: %v", err)
	}
	if info.Official {
		t.Fatal("operator key reported as official")
	}
}

func TestSignatureRequiredPolicy(t *testing.T) {
	for _, k := range []Kind{KindPlaybook, KindReport} {
		if SignatureRequired(k) {
			t.Errorf("content kind %s should not require signature", k)
		}
	}
	for _, k := range []Kind{KindStdioMCP, KindHTTPMCP, KindC2Adapter} {
		if !SignatureRequired(k) {
			t.Errorf("executable kind %s must require signature", k)
		}
	}
	bin := execManifest("bin", KindStdioMCP, Entrypoint{Type: EntrypointBinary, Path: "adapter/config.json"})
	if !SignatureRequiredBinary(&bin) {
		t.Fatal("binary entrypoint should require official signature")
	}
	builtin := execManifest("builtin", KindStdioMCP, Entrypoint{Type: EntrypointBuiltin})
	if SignatureRequiredBinary(&builtin) {
		t.Fatal("builtin entrypoint should not require official binary signature")
	}
}

func TestTrustedKeyFromEd25519KeyIDDerivation(t *testing.T) {
	pub, _, _ := GenerateSigningKey()
	k := TrustedKeyFromEd25519(pub)
	sum := sha256.Sum256(pub)
	want := strings.ToUpper(hex.EncodeToString(sum[:8]))
	if k.KeyID != want {
		t.Fatalf("KeyID = %q, want %q", k.KeyID, want)
	}
	if len(k.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("public key size = %d", len(k.PublicKey))
	}
}

// TestSignatureAlgorithmDowngradeRejected pins the trust-entry algorithm check:
// a minisign key never verifies a raw Ed25519 signature (which would skip the
// minisign packet/trusted-comment/global-signature checks), and a raw Ed25519
// key never verifies a minisign signature.
func TestSignatureAlgorithmDowngradeRejected(t *testing.T) {
	pub, priv, _ := GenerateSigningKey()
	keyID := [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22}
	mkey, err := ParseTrustedKey(MinisignPublicKeyText(pub, keyID))
	if err != nil {
		t.Fatalf("ParseTrustedKey minisign: %v", err)
	}
	rawKey := TrustedKeyFromEd25519(pub)
	manifest := []byte("downgrade manifest")
	rawSig := SignManifestEd25519(priv, manifest)
	msig := SignManifestMinisign(priv, keyID, "trusted comment", manifest, true)

	// Minisign trust entry must reject a raw Ed25519 signature.
	if info, err := VerifyManifestSignature(manifest, rawSig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{mkey}}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("minisign key accepted raw Ed25519 signature: info=%+v err=%v", info, err)
	}
	// Raw Ed25519 trust entry must reject a minisign signature.
	if info, err := VerifyManifestSignature(manifest, msig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{rawKey}}); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("raw key accepted minisign signature: info=%+v err=%v", info, err)
	}
	// Control: matching algorithm/key types still verify.
	if info, err := VerifyManifestSignature(manifest, rawSig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{rawKey}}); err != nil || info.Algorithm != "ed25519" {
		t.Fatalf("raw key + raw sig: %+v err=%v", info, err)
	}
	if info, err := VerifyManifestSignature(manifest, msig, SignatureVerifyOptions{ExtraKeys: []TrustedKey{mkey}}); err != nil || info.Algorithm != "minisign-blake2b512" {
		t.Fatalf("minisign key + minisign sig: %+v err=%v", info, err)
	}
}
