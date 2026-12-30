package verify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestMatchFindingURLBinding(t *testing.T) {
	cases := []struct {
		name    string
		finding string
		oracle  string
		wantErr string
	}{
		{"exact match", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8080/api/v1/invoices/1001", ""},
		{"query variation allowed", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8080/api/v1/invoices/1001?view=full&token=x", ""},
		{"trailing slash normalized", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8080/api/v1/invoices/1001/", ""},
		{"fragment ignored", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8080/api/v1/invoices/1001#frag", ""},
		{"dot segments normalized", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8080/api/v1/invoices/../invoices/1001", ""},
		{"default port normalized", "http://example.test/api/v1/x", "http://example.test:80/api/v1/x", ""},
		{"host case normalized", "http://Example.Test/api/x", "http://example.test/api/x", ""},
		{"different path rejected", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8080/api/v1/invoices/1002", "does not match the finding URL"},
		{"path prefix graft rejected", "http://127.0.0.1:8080/api/v1/backup/users.json", "http://127.0.0.1:8080/api/v1/backup/users.json/extra", "does not match the finding URL"},
		{"different host rejected", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://localhost:8080/api/v1/invoices/1001", "does not match the finding URL"},
		{"different port rejected", "http://127.0.0.1:8080/api/v1/invoices/1001", "http://127.0.0.1:8081/api/v1/invoices/1001", "does not match the finding URL"},
		{"different scheme rejected", "http://example.test/api/x", "https://example.test/api/x", "does not match the finding URL"},
		{"case-sensitive path rejected", "http://example.test/Api/x", "http://example.test/api/x", "does not match the finding URL"},
		// WAF path-filter bypass: an encoded unreserved character is the same
		// endpoint as its literal form, so the 200-vs-403 control can bind.
		{"encoded unreserved path matches literal", "http://127.0.0.1:8080/%66lag", "http://127.0.0.1:8080/flag", ""},
		{"literal path matches encoded unreserved oracle", "http://127.0.0.1:8080/flag", "http://127.0.0.1:8080/%66lag", ""},
		{"encoded unreserved path matches literal with query", "http://127.0.0.1:8080/%66lag", "http://127.0.0.1:8080/flag?probe=1", ""},
		{"encoded unreserved hex is case-insensitive", "http://127.0.0.1:8080/%66lag", "http://127.0.0.1:8080/%66%6Cag", ""},
		{"encoded unreserved trailing slash normalized", "http://127.0.0.1:8080/%66lag", "http://127.0.0.1:8080/flag/", ""},
		{"encoded unreserved keeps path case-sensitive", "http://127.0.0.1:8080/%66lag", "http://127.0.0.1:8080/Flag", "does not match the finding URL"},
		// A percent-encoded slash is a reserved character and must stay encoded:
		// it is never a path separator, so it cannot alias a different endpoint.
		{"encoded slash is not a path separator", "http://127.0.0.1:8080/a%2Fb", "http://127.0.0.1:8080/a/b", "does not match the finding URL"},
		{"encoded slash path trailing slash normalized", "http://127.0.0.1:8080/a%2Fb", "http://127.0.0.1:8080/a%2Fb/", ""},
		{"literal slash finding does not match encoded slash oracle", "http://127.0.0.1:8080/a/b", "http://127.0.0.1:8080/a%2Fb", "does not match the finding URL"},
		// Encoded dot segments decode before path.Clean, matching how literal dot
		// segments already normalize; they never collapse into the parent sibling.
		{"encoded dot segments normalize like literal", "http://127.0.0.1:8080/b", "http://127.0.0.1:8080/a/%2e%2e/b", ""},
		{"encoded dot segments do not alias sibling", "http://127.0.0.1:8080/a/b", "http://127.0.0.1:8080/a/%2e%2e/b", "does not match the finding URL"},
		{"encoded traversal does not alias unrelated path", "http://127.0.0.1:8080/flag", "http://127.0.0.1:8080/x/%2e%2e/y", "does not match the finding URL"},
		// Decoding is single-pass: double-encoded unreserved bytes stay distinct.
		{"double-encoded unreserved is not decoded twice", "http://127.0.0.1:8080/%2566lag", "http://127.0.0.1:8080/flag", "does not match the finding URL"},
		{"empty finding URL rejected", "", "http://example.test/api/x", "finding has no URL"},
		{"empty finding URL with query rejected", "  ", "http://example.test/api/x", "finding has no URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := MatchFindingURL(tc.finding, tc.oracle)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("MatchFindingURL(%q, %q) = %v, want nil", tc.finding, tc.oracle, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("MatchFindingURL error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestBolaRejectsPrivilegedAttackerAndVolatileOwnerOverlap(t *testing.T) {
	base := Input{
		TaskID: "tsk_h", FindingID: "fnd_h", Oracle: OracleBolaDiff,
		URL: "http://127.0.0.1:8080/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	if _, err := base.Normalize(); err != nil {
		t.Fatalf("normal owner=admin attacker=analyst must be valid: %v", err)
	}

	// A privileged owner is fine (admin legitimately owns invoice 1001); a
	// privileged ATTACKER is a superset role and must be rejected.
	for _, attacker := range []string{"admin", "Admin", "superadmin", "super_admin", "root", "sysadmin", "administrator", "tenant_admin", "superuser"} {
		in := base
		in.Roles = Roles{Owner: "analyst", Attacker: attacker}
		if _, err := in.Normalize(); err == nil || !strings.Contains(err.Error(), "privileged") {
			t.Fatalf("attacker %q should be rejected as privileged, got %v", attacker, err)
		}
	}

	// volatile_fields must never overlap owner_field (equal, ancestor or descendant).
	overlaps := []struct {
		ownerField string
		volatile   []string
	}{
		{"owner", []string{"owner"}},
		{"user.role", []string{"user"}},
		{"user.role", []string{"user.role.email"}},
		{"user.role", []string{"USER.role"}},
		{"owner", []string{"timestamp", "owner"}},
	}
	for _, tc := range overlaps {
		in := base
		in.OwnerField = tc.ownerField
		in.VolatileFields = tc.volatile
		if _, err := in.Normalize(); err == nil || !strings.Contains(err.Error(), "must not overlap owner_field") {
			t.Fatalf("volatile_fields %v with owner_field %q should be rejected, got %v", tc.volatile, tc.ownerField, err)
		}
	}

	// A non-overlapping allowlisted metadata leaf is accepted by Normalize.
	ok := base
	ok.VolatileFields = []string{"requestId", "meta.generatedAt"}
	if _, err := ok.Normalize(); err != nil {
		t.Fatalf("safe volatile fields should normalize: %v", err)
	}
}

func bodyPairServer(t *testing.T, ownerBody, attackerBody string, unauthStatus int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "/nc-") {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":"not found"}`)
			return
		}
		switch bearerRole(r) {
		case "admin":
			_, _ = io.WriteString(w, ownerBody)
		case "analyst":
			_, _ = io.WriteString(w, attackerBody)
		default:
			w.WriteHeader(unauthStatus)
			_, _ = io.WriteString(w, `{"error":"denied"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestBolaDiffVolatileFieldHardening(t *testing.T) {
	base := func(url string) Input {
		return Input{
			TaskID: "tsk_h", FindingID: "fnd_h", Oracle: OracleBolaDiff, URL: url,
			OwnerField: "owner", Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}
	}

	// Masked shell: owner sees the real data object, the attacker only gets
	// {"data":null}. Stripping "data" would fake hash equality; the field is a
	// business payload field and must never be stripped.
	t.Run("masked data shell never verifies", func(t *testing.T) {
		srv := bodyPairServer(t,
			`{"invoiceId":"1001","owner":"admin","data":{"bankLast4":"7731"},"requestId":"r1"}`,
			`{"invoiceId":"1001","owner":"admin","data":null,"requestId":"r2"}`, 401)
		for _, volatile := range [][]string{
			{"data"},
			{"data", "requestId"},
		} {
			in := base(srv.URL + "/api/v1/invoices/1001")
			in.VolatileFields = volatile
			receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
			if err != nil {
				t.Fatalf("Run(volatile=%v): %v", volatile, err)
			}
			if receipt.Verdict == VerdictVulnerable {
				t.Fatalf("masked shell with volatile_fields=%v must NOT verify: %+v", volatile, receipt.Assertions)
			}
			assertFail(t, receipt.Assertions, "volatile_field_safe:data")
			assertFail(t, receipt.Assertions, "attacker_canonical_body_matches_owner")
		}
	})

	t.Run("object or array value of an allowlisted name is not stripped", func(t *testing.T) {
		srv := bodyPairServer(t,
			`{"invoiceId":"1001","owner":"admin","requestId":{"trace":"a"}}`,
			`{"invoiceId":"1001","owner":"admin","requestId":{"trace":"b"}}`, 401)
		in := base(srv.URL + "/api/v1/invoices/1001")
		in.VolatileFields = []string{"requestId"}
		receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict == VerdictVulnerable {
			t.Fatalf("object-valued requestId must not verify: %+v", receipt.Assertions)
		}
		a := assertByID(t, receipt.Assertions, "volatile_field_safe:requestId")
		if a.Pass || !strings.Contains(a.Detail, "object/array") {
			t.Fatalf("object-valued volatile field should be rejected as non-scalar: %+v", a)
		}
	})

	t.Run("scalar timestamp/request-id fields are still strippable", func(t *testing.T) {
		srv := bodyPairServer(t,
			`{"invoiceId":"1001","owner":"admin","requestId":"r1","updatedAt":"2026-01-01T00:00:00Z"}`,
			`{"invoiceId":"1001","owner":"admin","requestId":"r2","updatedAt":"2026-01-02T00:00:00Z"}`, 401)
		in := base(srv.URL + "/api/v1/invoices/1001")
		in.VolatileFields = []string{"requestId", "updatedAt"}
		receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("scalar requestId/updatedAt should be strippable and verify: %+v", receipt.Assertions)
		}
		for _, id := range []string{"volatile_field_safe:requestId", "volatile_field_safe:updatedAt"} {
			assertPass(t, receipt.Assertions, id)
		}
	})
}

func TestBolaDiffAcceptsUnauth404(t *testing.T) {
	srv := bodyPairServer(t,
		`{"invoiceId":"1001","owner":"admin","amount":184000}`,
		`{"invoiceId":"1001","owner":"admin","amount":184000}`, http.StatusNotFound)
	in := Input{
		TaskID: "tsk_h", FindingID: "fnd_h", Oracle: OracleBolaDiff,
		URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if receipt.Verdict != VerdictVulnerable {
		t.Fatalf("unauth 404 should count as denied (consistent with auth-boundary): %+v", receipt.Assertions)
	}
	a := assertByID(t, receipt.Assertions, "unauth_denied")
	if !a.Pass || !strings.Contains(a.Detail, "404") {
		t.Fatalf("unauth_denied detail should show the accepted 404: %+v", a)
	}
}

func TestUnauthExposureMarkerValueSemanticsAndSchemaDocs(t *testing.T) {
	runServer := func(t *testing.T, handler http.Handler, markerList ...string) Receipt {
		t.Helper()
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		in := Input{
			TaskID: "tsk_h", FindingID: "fnd_h", Oracle: OracleUnauthExposure,
			URL: srv.URL + "/api/v1/doc.json", SensitiveMarkers: markerList,
		}
		receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		return receipt
	}

	t.Run("OpenAPI document with email schema must not verify", func(t *testing.T) {
		schemaDoc := `{"openapi":"3.0.3","info":{"title":"T"},"paths":{"/api/users":{"get":{"summary":"list"}}},` +
			`"components":{"schemas":{"User":{"type":"object","properties":{"email":{"type":"string"},"passwordHash":{"type":"string"}}}}}}`
		receipt := runServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(404)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
				return
			}
			_, _ = io.WriteString(w, schemaDoc)
		}), "email", "passwordHash")
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("OpenAPI schema doc must be insufficient, got %q: %+v", receipt.Verdict, receipt.Assertions)
		}
		assertFail(t, receipt.Assertions, "not_schema_document")
		assertFail(t, receipt.Assertions, "marker_present:email")
		assertFail(t, receipt.Assertions, "marker_present:passwordHash")
	})

	t.Run("null empty object and array marker values do not verify", func(t *testing.T) {
		body := `{"email":null,"passwordHash":"","token":{"type":"string"},"secret":["s"],"address":"   "}`
		receipt := runServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(404)
				return
			}
			_, _ = io.WriteString(w, body)
		}), "email", "passwordHash", "token", "secret", "address")
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("schema-shaped marker values must be insufficient, got %q: %+v", receipt.Verdict, receipt.Assertions)
		}
		assertPass(t, receipt.Assertions, "not_schema_document")
		for _, marker := range []string{"email", "passwordHash", "token", "secret", "address"} {
			assertFail(t, receipt.Assertions, "marker_present:"+marker)
		}
	})

	t.Run("nested non-empty scalar marker value still verifies", func(t *testing.T) {
		body := `{"users":[{"email":"leak@example.test","passwordHash":"$2b$12$realhash"}]}`
		receipt := runServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(r.URL.Path, "/nc-") {
				w.WriteHeader(404)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
				return
			}
			_, _ = io.WriteString(w, body)
		}), "email", "passwordHash")
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("nested real values should verify: %+v", receipt.Assertions)
		}
		assertPass(t, receipt.Assertions, "marker_present:email")
		assertPass(t, receipt.Assertions, "marker_present:passwordHash")
		assertPass(t, receipt.Assertions, "not_schema_document")
	})
}

func verificationFor(t *testing.T, taskID, evidenceID, method, result string, receipt Receipt) platform.EvidenceVerification {
	t.Helper()
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	return platform.EvidenceVerification{
		TaskID: taskID, EvidenceID: evidenceID,
		VerifiedBy: platform.VerifierDeterministicRule, Method: method,
		Result: result, Details: string(raw),
	}
}

// TestPlatformValidateOracleVerificationReceiptIntegrity is the cross-package
// contract: genuine verify.Run receipts pass platform.ValidateOracleVerification
// (canonical digest mirrors match), while tampered receipts, wrong taskIds and
// self-consistent empty-shell receipts are rejected.
func TestPlatformValidateOracleVerificationReceiptIntegrity(t *testing.T) {
	srv := httptest.NewServer(kestrelLikeHandler(false))
	defer srv.Close()

	bolaIn := Input{
		TaskID: "tsk_verify", FindingID: "fnd_verify", Oracle: OracleBolaDiff,
		URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	bolaReceipt, err := Run(context.Background(), bolaIn, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("bola Run: %v", err)
	}
	bolaV := verificationFor(t, "tsk_verify", "evd_bola", TrustedMethod(OracleBolaDiff), "verified", bolaReceipt)
	if err := platform.ValidateOracleVerification(bolaV); err != nil {
		t.Fatalf("genuine BOLA receipt rejected by platform validation: %v", err)
	}

	// A genuine insufficient receipt validates with result=insufficient.
	insufficientIn := Input{
		TaskID: "tsk_verify", FindingID: "fnd_verify", Oracle: OracleUnauthExposure,
		URL: srv.URL + "/api/v1/admin/users", SensitiveMarkers: []string{"email"},
	}
	insufficientReceipt, err := Run(context.Background(), insufficientIn, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("insufficient Run: %v", err)
	}
	if insufficientReceipt.Verdict != VerdictInsufficient {
		t.Fatalf("precondition: expected insufficient receipt, got %q", insufficientReceipt.Verdict)
	}
	insV := verificationFor(t, "tsk_verify", "evd_ins", TrustedMethod(OracleUnauthExposure), "insufficient", insufficientReceipt)
	if err := platform.ValidateOracleVerification(insV); err != nil {
		t.Fatalf("genuine insufficient receipt rejected by platform validation: %v", err)
	}

	// Genuine auth-boundary control receipt (boundary_enforced) validates.
	authIn := Input{
		TaskID: "tsk_verify", Oracle: OracleAuthBoundary,
		URL: srv.URL + "/api/v1/admin/users", ControlURL: srv.URL + "/api/v1/me",
		Roles: Roles{Admin: "admin", Restricted: []string{"analyst", "unauth"}},
	}
	authReceipt, err := Run(context.Background(), authIn, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("auth-boundary Run: %v", err)
	}
	if authReceipt.Verdict != VerdictBoundaryEnforced {
		t.Fatalf("precondition: expected boundary_enforced, got %q", authReceipt.Verdict)
	}
	authV := verificationFor(t, "tsk_verify", "evd_auth", TrustedMethod(OracleAuthBoundary), "verified", authReceipt)
	if err := platform.ValidateOracleVerification(authV); err != nil {
		t.Fatalf("genuine auth-boundary control receipt rejected: %v", err)
	}

	// Tampering a field without recomputing the digest is rejected.
	tamperedRaw := strings.Replace(bolaV.Details, `"statusCode":200`, `"statusCode":201`, 1)
	if tamperedRaw == bolaV.Details {
		t.Fatal("tamper fixture did not change the receipt")
	}
	tampered := bolaV
	tampered.Details = tamperedRaw
	if err := platform.ValidateOracleVerification(tampered); err == nil || !strings.Contains(err.Error(), "digest is missing or invalid") {
		t.Fatalf("tampered receipt error = %v, want digest rejection", err)
	}

	// A genuine receipt bound to another task is rejected.
	wrongTask := bolaV
	wrongTask.TaskID = "tsk_other"
	if err := platform.ValidateOracleVerification(wrongTask); err == nil || !strings.Contains(err.Error(), "does not match verification task") {
		t.Fatalf("wrong-task receipt error = %v, want taskId rejection", err)
	}
	// A genuine receipt for the wrong oracle method is rejected.
	wrongMethod := bolaV
	wrongMethod.Method = TrustedMethod(OracleUnauthExposure)
	if err := platform.ValidateOracleVerification(wrongMethod); err == nil || !strings.Contains(err.Error(), "receipt oracleId") {
		t.Fatalf("wrong-method receipt error = %v, want oracleId rejection", err)
	}
	// A receipt whose assertions do not all pass cannot carry Result=verified,
	// even when its digest is recomputed over the modified receipt.
	flipped := bolaReceipt
	flipped.Assertions = append([]Assertion(nil), bolaReceipt.Assertions...)
	flippedPass := false
	for i := range flipped.Assertions {
		if flipped.Assertions[i].ID == "negative_control" {
			flipped.Assertions[i].Pass = false
			flippedPass = true
		}
	}
	if !flippedPass {
		t.Fatal("bola receipt has no negative_control assertion to flip")
	}
	flipped.Digest = ReceiptDigest(flipped)
	flippedV := verificationFor(t, "tsk_verify", "evd_bola", TrustedMethod(OracleBolaDiff), "verified", flipped)
	if err := platform.ValidateOracleVerification(flippedV); err == nil || !strings.Contains(err.Error(), "requires every assertion to pass") {
		t.Fatalf("failing-assertion receipt error = %v, want all-assertions-pass rejection", err)
	}

	// A self-consistent empty-shell receipt (valid digest, no assertions / no
	// probes) must not be trusted.
	shell := Receipt{
		OracleID: OracleBolaDiff, Version: Version, TaskID: "tsk_verify", FindingID: "fnd_verify",
		Method: "GET", URL: "https://example.test/api/v1/invoices/1001", Verdict: VerdictVulnerable,
		Assertions: []Assertion{}, Requests: []RequestRecord{},
		Params: Params{Roles: Roles{Owner: "admin", Attacker: "analyst"}, OwnerField: "owner"},
	}
	shell.Digest = ReceiptDigest(shell)
	shellV := verificationFor(t, "tsk_verify", "evd_shell", TrustedMethod(OracleBolaDiff), "verified", shell)
	if err := platform.ValidateOracleVerification(shellV); err == nil || !strings.Contains(err.Error(), "has no assertions") {
		t.Fatalf("empty-shell receipt error = %v, want no-assertions rejection", err)
	}
}
