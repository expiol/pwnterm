package verify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// capsuleFixture is a realistic verified BOLA / unauth-exposure oracle run
// against a real httptest server plus the trusted-material source it was built
// from (so tests can mutate individual pieces and re-run BuildCapsule).
type capsuleFixture struct {
	capsule *Capsule
	receipt Receipt
	task    platform.Task
	source  CapsuleSource
	server  *httptest.Server
}

func newCapsuleFixture(t *testing.T, oracleID string, withQuery bool) *capsuleFixture {
	t.Helper()
	return newCapsuleFixtureWithHandler(t, oracleID, withQuery, kestrelLikeHandler(false))
}

func newCapsuleFixtureWithHandler(t *testing.T, oracleID string, withQuery bool, handler http.Handler) *capsuleFixture {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	var in Input
	target := srv.URL
	switch oracleID {
	case OracleBolaDiff:
		target += "/api/v1/invoices/1001"
		in = Input{
			TaskID: "tsk_unit", FindingID: "fnd_unit", Oracle: oracleID, URL: target,
			Roles: Roles{Owner: "admin", Attacker: "analyst"}, OwnerField: "owner",
		}
	case OracleUnauthExposure:
		target += "/api/v1/backup/users.json"
		in = Input{
			TaskID: "tsk_unit", FindingID: "fnd_unit", Oracle: oracleID, URL: target,
			SensitiveMarkers: []string{"passwordHash", "email"}, BaselineRole: "admin",
		}
	default:
		t.Fatalf("unsupported fixture oracle %q", oracleID)
	}
	if withQuery {
		in.URL += "?token=supersecret-token&view=full"
	}
	receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run(%s): %v", oracleID, err)
	}
	if receipt.Verdict != VerdictVulnerable {
		t.Fatalf("fixture oracle %s verdict = %q, want vulnerable: %+v", oracleID, receipt.Verdict, receipt.Assertions)
	}
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	created := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	task := platform.Task{ID: "tsk_unit", ScopePolicy: platform.ScopePolicy{Include: []string{srv.URL}}}
	finding := platform.Finding{ID: "fnd_unit", TaskID: task.ID}
	evidence := platform.Evidence{
		ID: "evd_unit", TaskID: task.ID, FindingID: finding.ID,
		Category:   platform.EvidenceCategoryFindingProof,
		SourceTool: platform.OracleEvidenceSourcePrefix + oracleID,
		Content:    string(receiptJSON), SHA256: sha256Hex(receiptJSON),
	}
	verification := platform.EvidenceVerification{
		ID: "ver_unit", TaskID: task.ID, EvidenceID: evidence.ID,
		VerifiedBy: platform.VerifierDeterministicRule,
		Method:     platform.OracleMethod(oracleID),
		Result:     "verified",
		Details:    string(receiptJSON),
		CreatedAt:  created,
	}
	src := CapsuleSource{
		Task: task, Finding: finding, Evidence: evidence, Verification: verification,
		Receipt: receipt, ReceiptJSON: receiptJSON,
		RoE:       CapsuleRoE{Version: 1, Hash: strings.Repeat("a", 64)},
		CreatedAt: created,
	}
	c, err := BuildCapsule(src)
	if err != nil {
		t.Fatalf("BuildCapsule(%s): %v", oracleID, err)
	}
	return &capsuleFixture{capsule: c, receipt: receipt, task: task, source: src, server: srv}
}

func TestCapsuleBuildDeterministicDigestAndTamper(t *testing.T) {
	f := newCapsuleFixture(t, OracleBolaDiff, false)
	c := f.capsule

	if c.SchemaVersion != CapsuleSchemaVersion {
		t.Fatalf("schemaVersion = %q", c.SchemaVersion)
	}
	if !strings.HasPrefix(c.CapsuleID, "pcap_") || len(c.CapsuleID) != len("pcap_")+CapsuleIDHexLen {
		t.Fatalf("capsuleId = %q", c.CapsuleID)
	}
	if !isLowerHex(c.CapsuleDigest, 64) {
		t.Fatalf("capsuleDigest = %q", c.CapsuleDigest)
	}
	if !CapsuleAllSafeMethods(c) || CapsuleHasWriteMethods(c) {
		t.Fatalf("exported BOLA capsule must be read-only safe methods")
	}
	// The digest is deterministic: re-sealing the same content yields the same
	// id/digest and identical bytes.
	raw1, err := MarshalCapsuleIndent(c)
	if err != nil {
		t.Fatalf("marshal capsule: %v", err)
	}
	again := *c
	again.CapsuleID, again.CapsuleDigest = "", ""
	if err := SealCapsule(&again); err != nil {
		t.Fatalf("re-seal: %v", err)
	}
	if again.CapsuleID != c.CapsuleID || again.CapsuleDigest != c.CapsuleDigest {
		t.Fatalf("SealCapsule is not deterministic: %q/%q vs %q/%q", again.CapsuleID, again.CapsuleDigest, c.CapsuleID, c.CapsuleDigest)
	}
	raw2, _ := MarshalCapsuleIndent(&again)
	if string(raw1) != string(raw2) {
		t.Fatalf("deterministic seal produced different JSON bytes")
	}
	parsed, err := ParseCapsule(raw1)
	if err != nil {
		t.Fatalf("ParseCapsule roundtrip: %v", err)
	}
	if parsed.CapsuleDigest != c.CapsuleDigest || len(parsed.Requests) != 4 {
		t.Fatalf("roundtrip changed capsule: %+v", parsed)
	}

	// Digest covers the whole document: editing any field without resealing
	// must fail validation; modifying and resealing a structurally inconsistent
	// capsule must also fail.
	mutations := []struct {
		name string
		mut  func(*Capsule)
		seal bool
	}{
		{"target without reseal", func(x *Capsule) {
			x.Target = strings.Replace(x.Target, "/api/v1/invoices/1001", "/api/v2/invoices/1001", 1)
		}, false},
		{"digest corrupted", func(x *Capsule) { x.CapsuleDigest = strings.Repeat("0", 64) }, false},
		{"capsuleId corrupted", func(x *Capsule) { x.CapsuleID = "pcap_" + strings.Repeat("0", CapsuleIDHexLen) }, false},
		{"roles replaced then resealed", func(x *Capsule) {
			x.Roles = append([]string{}, x.Roles...)
			x.Roles[0] = "root"
			_ = SealCapsule(x)
		}, false},
		{"assertion failed then resealed", func(x *Capsule) {
			x.Oracle.Assertions = append([]Assertion{}, x.Oracle.Assertions...)
			x.Oracle.Assertions[0].Pass = false
			_ = SealCapsule(x)
		}, false},
		{"target/request mismatch then resealed", func(x *Capsule) {
			x.Target = "http://127.0.0.1:9/api/v1/invoices/1001"
			_ = SealCapsule(x)
		}, false},
		{"request removed then resealed", func(x *Capsule) {
			x.Requests = append([]CapsuleRequest{}, x.Requests[:len(x.Requests)-1]...)
			_ = SealCapsule(x)
		}, false},
		{"negative-control nonce changed then resealed", func(x *Capsule) {
			nc := *x.Oracle.NegativeControl
			nc.Nonce = "ffffffffffffffff"
			x.Oracle.NegativeControl = &nc
			_ = SealCapsule(x)
		}, false},
		{"oracle whitelist auth-boundary then resealed", func(x *Capsule) {
			x.Oracle.ID = OracleAuthBoundary
			_ = SealCapsule(x)
		}, false},
	}
	for _, m := range mutations {
		cp := *c
		m.mut(&cp)
		if m.seal {
			_ = SealCapsule(&cp)
		}
		if err := ValidateCapsule(&cp); err == nil {
			t.Fatalf("%s: ValidateCapsule accepted a tampered capsule", m.name)
		}
	}
	// A write-method capsule is structurally valid for the defensive replay
	// gate (the gate itself is tested in replay_test.go): it is NOT exportable,
	// so the positive control here is that CapsuleHasWriteMethods sees it.
	writeCap := *c
	writeCap.Requests = append([]CapsuleRequest{}, c.Requests...)
	for i := range writeCap.Requests {
		writeCap.Requests[i].Method = "POST"
	}
	writeCap.Oracle.Method = "POST"
	if err := SealCapsule(&writeCap); err != nil {
		t.Fatalf("seal write capsule: %v", err)
	}
	if err := ValidateCapsule(&writeCap); err != nil {
		t.Fatalf("structurally valid write capsule should pass offline validation (replay gate refuses it): %v", err)
	}
	if !CapsuleHasWriteMethods(&writeCap) || CapsuleAllSafeMethods(&writeCap) {
		t.Fatalf("write capsule method detection wrong")
	}
}

func TestCapsuleRedactionAndQuerySecretInjection(t *testing.T) {
	f := newCapsuleFixture(t, OracleBolaDiff, true)
	c := f.capsule

	raw, _ := MarshalCapsuleIndent(c)
	if strings.Contains(string(raw), "supersecret-token") {
		t.Fatalf("capsule leaked the live sensitive query value")
	}
	if !strings.Contains(c.Target, "token=REDACTED") || !strings.Contains(c.Target, "view=full") {
		t.Fatalf("target redaction wrong: %q", c.Target)
	}
	for _, r := range c.Requests {
		if platform.RedactURL(r.URL) != r.URL {
			t.Fatalf("capsule URL %q is not redaction-safe", r.URL)
		}
	}
	reqs := map[string]CapsuleRequest{}
	for _, r := range c.Requests {
		reqs[r.ID] = r
	}
	for _, id := range []string{"owner", "attacker", "unauth"} {
		if got := reqs[id].RedactedQueryKeys; len(got) != 1 || got[0] != "token" {
			t.Fatalf("request %s redactedQueryKeys = %v, want [token]", id, got)
		}
	}
	if got := reqs["attacker_nc"].RedactedQueryKeys; len(got) != 0 {
		t.Fatalf("negative control (query dropped) should not need query secrets: %v", got)
	}
	if !CapsuleNeedsQuerySecrets(c) {
		t.Fatalf("CapsuleNeedsQuerySecrets should be true for token query")
	}

	owner := reqs["owner"]
	actual, err := InjectQuerySecrets(owner.URL, owner.RedactedQueryKeys, map[string]string{"token": "s3cr3t value"})
	if err != nil {
		t.Fatalf("InjectQuerySecrets: %v", err)
	}
	if !strings.Contains(actual, "s3cr3t+value") && !strings.Contains(actual, "s3cr3t%20value") {
		t.Fatalf("injected secret missing from actual URL: %q", actual)
	}
	if !strings.Contains(actual, "view=full") {
		t.Fatalf("non-secret query parameter lost: %q", actual)
	}
	if _, err := InjectQuerySecrets(owner.URL, owner.RedactedQueryKeys, map[string]string{}); err == nil {
		t.Fatalf("InjectQuerySecrets must refuse a missing secret value")
	}

	// Unredacted sensitive query value => invalid capsule (after reseal).
	bad := *c
	bad.Requests = append([]CapsuleRequest{}, c.Requests...)
	bad.Requests[0].URL = strings.Replace(c.Requests[0].URL, "token=REDACTED", "token=live-secret", 1)
	if err := SealCapsule(&bad); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCapsule(&bad); err == nil {
		t.Fatalf("capsule with unredacted sensitive query value must be invalid")
	}

	// Credential headers must never be stored in a capsule (after reseal).
	for _, hdr := range []map[string]string{
		{"Authorization": "Bearer live-secret"},
		{"Cookie": "sid=live-secret"},
		{"X-Api-Key": "live-secret"},
	} {
		bad = *c
		bad.Requests = append([]CapsuleRequest{}, c.Requests...)
		bad.Requests[0].Headers = hdr
		if err := SealCapsule(&bad); err != nil {
			t.Fatal(err)
		}
		if err := ValidateCapsule(&bad); err == nil {
			t.Fatalf("capsule storing credential header %v must be invalid", hdr)
		}
	}
	// Non-secret headers are fine.
	bad = *c
	bad.Requests = append([]CapsuleRequest{}, c.Requests...)
	bad.Requests[0].Headers = map[string]string{"Accept": "application/json"}
	if err := SealCapsule(&bad); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCapsule(&bad); err != nil {
		t.Fatalf("capsule with a non-secret Accept header should validate: %v", err)
	}

	// The capsule redaction key policy must mirror platform.RedactURL exactly.
	for _, key := range []string{
		"token", "access_token", "api_key", "apikey", "password", "passwd", "pwd",
		"session", "signature", "credential", "jwt", "sig", "key", "auth", "secret",
		"foo", "view", "page", "sid", "id",
	} {
		u := "http://example.test/a?" + key + "=value"
		wantRedacted := platform.RedactURL(u) != u
		if sensitiveQueryKey(key) != wantRedacted {
			t.Fatalf("query key policy diverges from platform.RedactURL for %q (mirror=%t platform=%t)", key, sensitiveQueryKey(key), wantRedacted)
		}
	}
	if _, err := redactedQueryKeysForURL("http://example.test/a?token=live"); err == nil {
		t.Fatalf("redactedQueryKeysForURL must reject a non-REDACTED sensitive value")
	}
	keys, err := redactedQueryKeysForURL("http://example.test/a?token=REDACTED&foo=bar")
	if err != nil || len(keys) != 1 || keys[0] != "token" {
		t.Fatalf("redactedQueryKeysForURL = %v (err %v)", keys, err)
	}
}

func TestCapsuleRefusesNonFindingProofs(t *testing.T) {
	f := newCapsuleFixture(t, OracleBolaDiff, false)

	// Operator verification is trusted for the finding but is not an oracle
	// receipt, so it can never be exported as a capsule.
	src := f.source
	src.Verification.VerifiedBy = platform.VerifierOperator
	src.Verification.Method = "operator_cli"
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "deterministic oracle") {
		t.Fatalf("operator-verified source should be refused, got %v", err)
	}

	// Evidence category must be finding_proof (control_verified refused).
	src = f.source
	src.Evidence.Category = platform.EvidenceCategoryControlVerified
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "category") {
		t.Fatalf("control_verified evidence should be refused, got %v", err)
	}

	// Non-positive verdict => refused.
	src = f.source
	src.Receipt.Verdict = VerdictInsufficient
	src.Receipt.Digest = ReceiptDigest(src.Receipt)
	raw, _ := json.Marshal(src.Receipt)
	src.ReceiptJSON = raw
	src.Evidence.Content = string(raw)
	src.Evidence.SHA256 = sha256Hex(raw)
	src.Verification.Details = string(raw)
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "verdict") {
		t.Fatalf("non-positive verdict should be refused, got %v", err)
	}

	// Any failed assertion => refused.
	src = f.source
	src.Receipt.Assertions = append([]Assertion{}, f.receipt.Assertions...)
	src.Receipt.Assertions[0].Pass = false
	src.Receipt.Digest = ReceiptDigest(src.Receipt)
	raw, _ = json.Marshal(src.Receipt)
	src.ReceiptJSON = raw
	src.Evidence.Content = string(raw)
	src.Evidence.SHA256 = sha256Hex(raw)
	src.Verification.Details = string(raw)
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "did not pass") {
		t.Fatalf("failed assertion should be refused, got %v", err)
	}

	// Tampered receipt digest => refused.
	src = f.source
	src.Receipt.Digest = strings.Repeat("0", 64)
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered oracle receipt digest should be refused, got %v", err)
	}

	// Wrong verification method for the receipt oracle => refused.
	src = f.source
	src.Verification.Method = platform.OracleMethod(OracleUnauthExposure)
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "method") {
		t.Fatalf("verification method/receipt mismatch should be refused, got %v", err)
	}

	// auth-boundary is a control oracle and is never exportable, even with a
	// positive boundary_enforced verdict and a control_verified evidence row.
	srv := httptest.NewServer(kestrelLikeHandler(false))
	defer srv.Close()
	in := Input{
		TaskID: "tsk_unit", FindingID: "fnd_unit", Oracle: OracleAuthBoundary,
		URL: srv.URL + "/api/v1/admin/users", ControlURL: srv.URL + "/api/v1/me",
		Roles: Roles{Admin: "admin", Restricted: []string{"analyst", "unauth"}},
	}
	receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("auth-boundary Run: %v", err)
	}
	if receipt.Verdict != VerdictBoundaryEnforced {
		t.Fatalf("auth-boundary fixture verdict = %q", receipt.Verdict)
	}
	raw, _ = json.Marshal(receipt)
	created := f.source.CreatedAt
	src = CapsuleSource{
		Task:     platform.Task{ID: "tsk_unit", ScopePolicy: platform.ScopePolicy{Include: []string{srv.URL}}},
		Finding:  platform.Finding{ID: "fnd_unit", TaskID: "tsk_unit"},
		Evidence: platform.Evidence{ID: "evd_ctl", TaskID: "tsk_unit", Category: platform.EvidenceCategoryControlVerified, SourceTool: "run_oracle:" + OracleAuthBoundary, Content: string(raw), SHA256: sha256Hex(raw)},
		Verification: platform.EvidenceVerification{
			ID: "ver_ctl", TaskID: "tsk_unit", EvidenceID: "evd_ctl",
			VerifiedBy: platform.VerifierDeterministicRule, Method: platform.OracleMethod(OracleAuthBoundary),
			Result: "verified", Details: string(raw), CreatedAt: created,
		},
		Receipt: receipt, ReceiptJSON: raw, RoE: f.source.RoE, CreatedAt: created,
	}
	if _, err := BuildCapsule(src); err == nil || !strings.Contains(err.Error(), "not exportable") {
		t.Fatalf("auth-boundary control should be refused as a finding proof, got %v", err)
	}
}

func TestIdentitiesParseExpandResolveAndQuery(t *testing.T) {
	f := newCapsuleFixture(t, OracleBolaDiff, true) // owner/attacker/unauth need ?token=REDACTED
	env := map[string]string{
		"PROOF_ADMIN":       "admin-secret-1",
		"PROOF_ANALYST":     "analyst-secret-2",
		"PROOF_QUERY":       "query-secret-3",
		"PROOF_SID":         "sid-secret-4",
		"PROOF_ADMIN_QUERY": "admin-query-secret-5",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	direct := `{
	  "admin": {"headers": {"Authorization": "Bearer ${PROOF_ADMIN}"}, "cookies": "sid=${PROOF_SID}"},
	  "analyst": {"Authorization": "Bearer ${PROOF_ANALYST}"},
	  "query": {"token": "${PROOF_QUERY}"},
	  "unauth": {"headers": {"Authorization": "Bearer should-be-ignored"}}
	}`
	file, err := ParseIdentitiesFile([]byte(direct))
	if err != nil {
		t.Fatalf("ParseIdentitiesFile(direct): %v", err)
	}
	if len(file.Roles) != 3 {
		t.Fatalf("parsed roles = %d, want 3 (admin, analyst, unauth)", len(file.Roles))
	}
	res, err := ResolveIdentities(f.capsule, file, lookup)
	if err != nil {
		t.Fatalf("ResolveIdentities: %v", err)
	}
	if got := res.Roles["admin"].Headers["Authorization"]; got != "Bearer admin-secret-1" {
		t.Fatalf("admin Authorization = %q", got)
	}
	if got := res.Roles["admin"].Cookies; got != "sid=sid-secret-4" {
		t.Fatalf("admin cookies = %q", got)
	}
	if got := res.Roles["analyst"].Headers["Authorization"]; got != "Bearer analyst-secret-2" {
		t.Fatalf("analyst shorthand Authorization = %q", got)
	}
	if _, ok := res.Roles["unauth"]; ok {
		t.Fatalf("unauth must be implicit; its entry must be ignored")
	}
	// Global query value resolves for the owner (admin) request.
	byID := map[string]CapsuleRequest{}
	for _, r := range f.capsule.Requests {
		byID[r.ID] = r
	}
	vals, err := QueryValuesForRequest(f.capsule, res, byID["owner"])
	if err != nil || vals["token"] != "query-secret-3" {
		t.Fatalf("owner query values = %v (err %v)", vals, err)
	}
	// unauth request also uses the global query map (single oracle URL).
	vals, err = QueryValuesForRequest(f.capsule, res, byID["unauth"])
	if err != nil || vals["token"] != "query-secret-3" {
		t.Fatalf("unauth query values = %v (err %v)", vals, err)
	}
	// Role-specific query override applies to that role only.
	override := *file
	override.Roles = map[string]IdentitySpec{}
	for k, v := range file.Roles {
		override.Roles[k] = v
	}
	adminSpec := override.Roles["admin"]
	adminSpec.Query = map[string]string{"token": "${PROOF_ADMIN_QUERY}"}
	override.Roles["admin"] = adminSpec
	res2, err := ResolveIdentities(f.capsule, &override, lookup)
	if err != nil {
		t.Fatalf("ResolveIdentities(override): %v", err)
	}
	vals, err = QueryValuesForRequest(f.capsule, res2, byID["owner"])
	if err != nil || vals["token"] != "admin-query-secret-5" {
		t.Fatalf("admin override query values = %v (err %v)", vals, err)
	}
	vals, err = QueryValuesForRequest(f.capsule, res2, byID["attacker"])
	if err != nil || vals["token"] != "query-secret-3" {
		t.Fatalf("attacker should use global query, got %v (err %v)", vals, err)
	}
	vals, err = QueryValuesForRequest(f.capsule, res2, byID["unauth"])
	if err != nil || vals["token"] != "query-secret-3" {
		t.Fatalf("unauth must not receive the admin role query override: %v (err %v)", vals, err)
	}

	// Wrapper form {"roles": {...}, "query": {...}} parses identically.
	wrapper := `{"schemaVersion":"pwnterm.proof-identities/1","query":{"token":"${PROOF_QUERY}"},"roles":{
	  "admin": {"headers": {"Authorization": "Bearer ${PROOF_ADMIN}"}},
	  "analyst": {"headers": {"Authorization": "Bearer ${PROOF_ANALYST}"}}
	}}`
	if _, err := ParseIdentitiesFile([]byte(wrapper)); err != nil {
		t.Fatalf("ParseIdentitiesFile(wrapper): %v", err)
	}
	// Unknown structured field is rejected.
	if _, err := ParseIdentitiesFile([]byte(`{"admin":{"headers":{},"bogus":"x"}}`)); err == nil {
		t.Fatalf("unknown identity field must be rejected")
	}

	// Missing required role => error names the role, no secrets.
	onlyAdmin := `{"admin": {"headers": {"Authorization": "Bearer ${PROOF_ADMIN}"}}, "query": {"token": "${PROOF_QUERY}"}}`
	fileOnlyAdmin, err := ParseIdentitiesFile([]byte(onlyAdmin))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveIdentities(f.capsule, fileOnlyAdmin, lookup); err == nil || !strings.Contains(err.Error(), "analyst") {
		t.Fatalf("missing required role error = %v", err)
	}

	// Unset ${ENV} => error names the env var, never the value (including any
	// literal secret prefix around the placeholder).
	literal := `{
	  "admin": {"headers": {"Authorization": "Bearer literal-secret-prefix-${PROOF_MISSING}"}},
	  "analyst": {"headers": {"Authorization": "Bearer ${PROOF_ANALYST}"}}
	}`
	fileLiteral, err := ParseIdentitiesFile([]byte(literal))
	if err != nil {
		t.Fatalf("parse literal file: %v", err)
	}
	_, err = ResolveIdentities(f.capsule, fileLiteral, lookup)
	if err == nil || !strings.Contains(err.Error(), "PROOF_MISSING") {
		t.Fatalf("unset env error = %v", err)
	}
	if strings.Contains(err.Error(), "literal-secret-prefix") {
		t.Fatalf("unset env error echoed a value: %v", err)
	}

	// Missing query secret => error names the parameter and role. Credentials
	// resolve fine (no query map), but the redacted token cannot be injected.
	noQuery := `{
	  "admin": {"headers": {"Authorization": "Bearer ${PROOF_ADMIN}"}},
	  "analyst": {"headers": {"Authorization": "Bearer ${PROOF_ANALYST}"}}
	}`
	fileNoQuery, err := ParseIdentitiesFile([]byte(noQuery))
	if err != nil {
		t.Fatal(err)
	}
	res3, err := ResolveIdentities(f.capsule, fileNoQuery, lookup)
	if err != nil {
		t.Fatalf("ResolveIdentities(no query map): %v", err)
	}
	if _, err := QueryValuesForRequest(f.capsule, res3, byID["owner"]); err == nil || !strings.Contains(err.Error(), "token") {
		t.Fatalf("missing query secret error = %v", err)
	}

	// ScrubSecrets masks every resolved secret (and its URL-escaped variants).
	scrubbed := ScrubSecrets("connect failed for token=query-secret-3 with Bearer admin-secret-1", res)
	for _, secret := range []string{"query-secret-3", "admin-secret-1"} {
		if strings.Contains(scrubbed, secret) {
			t.Fatalf("ScrubSecrets did not mask %q: %s", secret, scrubbed)
		}
	}
	if !strings.Contains(scrubbed, "<redacted>") {
		t.Fatalf("ScrubSecrets produced no marker: %s", scrubbed)
	}
}
