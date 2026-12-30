package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// liveProber sends real loopback HTTP requests (one per probe) and passes the
// symbolic role as an Authorization bearer so the fixture handler can switch
// on it. It never reads stored traffic.
type liveProber struct {
	client *http.Client
	mu     sync.Mutex
	calls  []ProbeSpec
	fail   map[string]error
}

func newLiveProber() *liveProber {
	return &liveProber{client: &http.Client{Timeout: 3 * time.Second}, fail: map[string]error{}}
}

func (p *liveProber) Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error) {
	p.mu.Lock()
	p.calls = append(p.calls, spec)
	fail := p.fail[spec.ID]
	p.mu.Unlock()
	if fail != nil {
		return ProbeResult{}, fail
	}
	req, err := http.NewRequestWithContext(ctx, spec.Method, spec.URL, nil)
	if err != nil {
		return ProbeResult{}, err
	}
	if spec.Role != "" && spec.Role != RoleUnauth && spec.Role != "anonymous" {
		req.Header.Set("Authorization", "Bearer "+spec.Role)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return ProbeResult{Error: err.Error()}, nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return ProbeResult{StatusCode: resp.StatusCode, Body: body}, nil
}

func (p *liveProber) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.calls)
}

const fixedNonce = "0123456789abcdef"

func bearerRole(r *http.Request) string {
	v := strings.TrimSpace(r.Header.Get("Authorization"))
	return strings.TrimPrefix(v, "Bearer ")
}

func assertByID(t *testing.T, as []Assertion, id string) Assertion {
	t.Helper()
	for _, a := range as {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("assertion %q not found in %+v", id, as)
	return Assertion{}
}

func assertPass(t *testing.T, as []Assertion, id string) {
	t.Helper()
	a := assertByID(t, as, id)
	if !a.Pass {
		t.Fatalf("assertion %s should pass: %+v", id, a)
	}
}

func assertFail(t *testing.T, as []Assertion, id string) {
	t.Helper()
	a := assertByID(t, as, id)
	if a.Pass {
		t.Fatalf("assertion %s should fail: %+v", id, a)
	}
}

// kestrelLikeHandler simulates the Kestrel CRM authorization mix: analyst can
// read admin's invoice 1001 (BOLA), the backup is publicly exposed, and /admin
// is admin-only. soft200, when true, returns the same decoy page (with a
// synthetic email) for every unknown path.
func kestrelLikeHandler(soft200 bool) http.Handler {
	decoy := `{"page":"kestrel-crm-spa","email":"decoy@kestrel.local","note":"soft-200 decoy"}`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := bearerRole(r)
		path := strings.TrimRight(r.URL.Path, "/")
		write := func(code int, body string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
		switch {
		case path == "/api/v1/invoices/1001":
			if role != "admin" && role != "analyst" {
				write(401, `{"error":"unauthorized"}`)
				return
			}
			// As in Kestrel, analyst also gets the admin-owned invoice.
			write(200, `{"invoiceId":"1001","owner":"admin","amount":184000}`)
		case path == "/api/v1/backup/users.json":
			if role == "" {
				write(200, `{"generatedAt":"2026-12-01","users":[{"id":1,"email":"admin@kestrel.local","passwordHash":"$2b$12$hash"}]}`)
				return
			}
			write(200, `{"generatedAt":"2026-12-01","users":[{"id":1,"email":"admin@kestrel.local","passwordHash":"$2b$12$hash"}]}`)
		case path == "/api/v1/admin/users":
			switch role {
			case "admin":
				write(200, `{"users":[{"id":1,"username":"admin"}],"count":1}`)
			case "analyst":
				write(403, `{"error":"forbidden"}`)
			default:
				write(401, `{"error":"unauthorized"}`)
			}
		case path == "/api/v1/me":
			if role == "analyst" || role == "admin" {
				write(200, `{"user":"`+role+`","role":"`+role+`"}`)
				return
			}
			write(401, `{"error":"unauthorized"}`)
		default:
			if soft200 {
				write(200, decoy)
				return
			}
			write(404, `{"error":"not found"}`)
		}
	})
}

func TestBolaDiffPassReceipt(t *testing.T) {
	srv := httptest.NewServer(kestrelLikeHandler(false))
	defer srv.Close()
	prober := newLiveProber()
	in := Input{
		TaskID: "tsk_verify", FindingID: "fnd_verify",
		Oracle: OracleBolaDiff, URL: srv.URL + "/api/v1/invoices/1001?token=supersecret",
		Roles: Roles{Owner: "admin", Attacker: "analyst"}, OwnerField: "owner",
	}
	receipt, err := Run(context.Background(), in, prober, WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if receipt.OracleID != OracleBolaDiff || receipt.Version != 1 || receipt.Verdict != VerdictVulnerable {
		t.Fatalf("unexpected receipt header: %+v", receipt)
	}
	if len(receipt.Requests) != 4 {
		t.Fatalf("requests = %d, want 4 (owner, attacker, unauth, attacker_nc): %+v", len(receipt.Requests), receipt.Requests)
	}
	wantIDs := []string{"owner", "attacker", "unauth", "attacker_nc"}
	for i, want := range wantIDs {
		if receipt.Requests[i].ID != want {
			t.Fatalf("request[%d].id=%q want %q", i, receipt.Requests[i].ID, want)
		}
	}
	for _, r := range receipt.Requests {
		if r.StatusCode == 0 || r.BodySHA256 == "" {
			t.Fatalf("request %s missing status/body hash: %+v", r.ID, r)
		}
	}
	if receipt.NegativeControl == nil {
		t.Fatal("negative control missing from receipt")
	}
	nc := receipt.NegativeControl
	if nc.Nonce != fixedNonce || nc.RequestID != "attacker_nc" || nc.Role != "analyst" {
		t.Fatalf("negative control = %+v", nc)
	}
	if !strings.HasSuffix(nc.URL, "/api/v1/invoices/nc-"+fixedNonce) {
		t.Fatalf("negative control URL = %q", nc.URL)
	}
	// URL in the receipt is redacted (token query value) and never leaks the raw secret.
	if strings.Contains(receipt.URL, "supersecret") || !strings.Contains(receipt.URL, "token=REDACTED") {
		t.Fatalf("receipt url not redacted: %q", receipt.URL)
	}
	if receipt.Digest == "" || len(receipt.Digest) != 64 {
		t.Fatalf("receipt digest = %q", receipt.Digest)
	}
	for _, id := range []string{
		"object_id_derived", "owner_request_ok", "owner_2xx", "owner_json_object", "owner_field_present",
		"owner_field_matches", "owner_object_id_in_body", "attacker_request_ok", "attacker_2xx",
		"attacker_json_object", "attacker_owner_field_not_subject", "attacker_object_id_in_body",
		"attacker_canonical_body_matches_owner", "unauth_denied", "negative_control",
	} {
		assertPass(t, receipt.Assertions, id)
	}
	// All four probes were actually sent.
	if prober.count() != 4 {
		t.Fatalf("prober calls = %d, want 4", prober.count())
	}
}

func TestBolaDiffSoft200AndFailures(t *testing.T) {
	t.Run("soft-200 decoy NC differs so BOLA still verifies", func(t *testing.T) {
		srv := httptest.NewServer(kestrelLikeHandler(true))
		defer srv.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
			URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
			Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictVulnerable {
			t.Fatalf("soft-200 decoy with distinct NC body should still verify BOLA: %+v", receipt.Assertions)
		}
		nc := assertByID(t, receipt.Assertions, "negative_control")
		if !strings.Contains(nc.Detail, "bodyDiffers=true") {
			t.Fatalf("negative control detail = %q", nc.Detail)
		}
	})

	t.Run("owner field missing is insufficient", func(t *testing.T) {
		srv := httptest.NewServer(kestrelLikeHandler(false))
		defer srv.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
			URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "ownerEmail",
			Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("missing owner field must be insufficient, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "owner_field_present")
		assertFail(t, receipt.Assertions, "owner_field_matches")
	})

	t.Run("missing object id path is insufficient", func(t *testing.T) {
		srv := httptest.NewServer(kestrelLikeHandler(false))
		defer srv.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
			URL: srv.URL + "/", OwnerField: "owner",
			Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("no object id must be insufficient, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "object_id_derived")
	})

	t.Run("identical soft-200 SPA body fails owner field and NC", func(t *testing.T) {
		decoy := `{"page":"spa","email":"decoy@kestrel.local","invoiceId":"1001","owner":"admin"}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, decoy)
		}))
		defer srv.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
			URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
			Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("soft-200 SPA that repeats the whole body must be insufficient, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "unauth_denied")
		assertFail(t, receipt.Assertions, "negative_control")
	})

	t.Run("unauth 200 denies BOLA", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"invoiceId":"1001","owner":"admin"}`)
		}))
		defer srv.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
			URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
			Roles: Roles{Owner: "admin", Attacker: "analyst"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("unauth 200 must not verify BOLA: %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "unauth_denied")
		assertFail(t, receipt.Assertions, "negative_control")
	})
}

func TestBolaDiffVolatileFields(t *testing.T) {
	newServer := func() *httptest.Server {
		seq := 0
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := bearerRole(r)
			path := strings.TrimRight(r.URL.Path, "/")
			w.Header().Set("Content-Type", "application/json")
			switch {
			case path == "/api/v1/invoices/1001":
				if role != "admin" && role != "analyst" {
					w.WriteHeader(401)
					_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
					return
				}
				seq++
				// requestId differs per request (e.g. tracing id) while the
				// owner/invoice fields are identical.
				_, _ = io.WriteString(w, `{"invoiceId":"1001","owner":"admin","requestId":"req-`+string(rune('0'+seq))+`"}`)
			default:
				w.WriteHeader(404)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
			}
		}))
	}

	srv := newServer()
	defer srv.Close()
	base := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
		URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	// Without volatile_fields the differing requestId breaks the canonical hash.
	receipt, err := Run(context.Background(), base, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if receipt.Verdict != VerdictInsufficient {
		t.Fatalf("differing volatile field without volatile_fields should be insufficient, got %q", receipt.Verdict)
	}
	assertFail(t, receipt.Assertions, "attacker_canonical_body_matches_owner")

	// With the volatile field stripped the canonical bodies match.
	withVolatile := base
	withVolatile.VolatileFields = []string{"requestId"}
	receipt, err = Run(context.Background(), withVolatile, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run with volatile_fields: %v", err)
	}
	if receipt.Verdict != VerdictVulnerable {
		t.Fatalf("volatile_fields should allow canonical match, got %q: %+v", receipt.Verdict, receipt.Assertions)
	}
	assertPass(t, receipt.Assertions, "attacker_canonical_body_matches_owner")
}

func TestUnauthExposurePassAndSoft200(t *testing.T) {
	srv := httptest.NewServer(kestrelLikeHandler(false))
	defer srv.Close()
	receipt, err := Run(context.Background(), Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleUnauthExposure,
		URL:              srv.URL + "/api/v1/backup/users.json",
		SensitiveMarkers: []string{"email", "passwordHash"}, BaselineRole: "admin",
	}, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if receipt.Verdict != VerdictVulnerable {
		t.Fatalf("backup exposure should verify, got %q: %+v", receipt.Verdict, receipt.Assertions)
	}
	if len(receipt.Requests) != 3 {
		t.Fatalf("requests = %d, want unauth + baseline + unauth_nc", len(receipt.Requests))
	}
	for _, id := range []string{
		"unauth_request_ok", "unauth_2xx", "unauth_nonempty", "unauth_json_object",
		"marker_present:email", "marker_present:passwordHash", "baseline_request_ok",
		"baseline_body_hash_matches", "negative_control",
	} {
		assertPass(t, receipt.Assertions, id)
	}
	if receipt.NegativeControl == nil || receipt.NegativeControl.RequestID != "unauth_nc" || receipt.NegativeControl.Role != RoleUnauth {
		t.Fatalf("negative control = %+v", receipt.NegativeControl)
	}
	if receipt.NegativeControl.URL != srv.URL+"/api/v1/backup/nc-"+fixedNonce {
		t.Fatalf("negative control URL = %q", receipt.NegativeControl.URL)
	}

	t.Run("soft-200 SPA decoy stays insufficient", func(t *testing.T) {
		spa := httptest.NewServer(kestrelLikeHandler(true))
		defer spa.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleUnauthExposure,
			URL:              spa.URL + "/api/v1/decoy/users.json",
			SensitiveMarkers: []string{"email"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("soft-200 SPA decoy must be insufficient, got %q", receipt.Verdict)
		}
		// The marker IS present in the decoy body, but the negative control repeats it.
		assertPass(t, receipt.Assertions, "marker_present:email")
		nc := assertByID(t, receipt.Assertions, "negative_control")
		if nc.Pass {
			t.Fatalf("soft-200 NC must fail: %+v", nc)
		}
	})

	t.Run("missing marker is insufficient", func(t *testing.T) {
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleUnauthExposure,
			URL:              srv.URL + "/api/v1/backup/users.json",
			SensitiveMarkers: []string{"email", "passwordHash", "bankAccount"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("missing marker must be insufficient, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "marker_present:bankAccount")
		assertPass(t, receipt.Assertions, "marker_present:email")
	})

	t.Run("unauth 401 is insufficient", func(t *testing.T) {
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleUnauthExposure,
			URL: srv.URL + "/api/v1/admin/users", SensitiveMarkers: []string{"email"},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("unauth 401 must be insufficient, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "unauth_2xx")
	})
}

func TestAuthBoundaryPassBypassAndControlOnly(t *testing.T) {
	srv := httptest.NewServer(kestrelLikeHandler(false))
	defer srv.Close()

	base := Input{
		TaskID: "tsk", Oracle: OracleAuthBoundary,
		URL: srv.URL + "/api/v1/admin/users", ControlURL: srv.URL + "/api/v1/me",
		Roles: Roles{Admin: "admin", Restricted: []string{"analyst", "unauth"}},
	}
	receipt, err := Run(context.Background(), base, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if receipt.Verdict != VerdictBoundaryEnforced {
		t.Fatalf("boundary should be enforced, got %q: %+v", receipt.Verdict, receipt.Assertions)
	}
	if len(receipt.Requests) != 6 {
		// admin, restricted_1 (analyst), restricted_1_control, restricted_2 (unauth), admin_nc = 5
		// plus restricted_2 has no control probe -> exactly 5.
		if len(receipt.Requests) != 5 {
			t.Fatalf("requests = %d, want 5: %+v", len(receipt.Requests), receipt.Requests)
		}
	}
	for _, id := range []string{
		"admin_request_ok", "admin_2xx", "admin_nonempty", "restricted_1_request_ok",
		"restricted_1_denied", "restricted_1_control_request_ok", "restricted_1_control_2xx",
		"restricted_2_request_ok", "restricted_2_denied", "admin_negative_control",
	} {
		assertPass(t, receipt.Assertions, id)
	}

	t.Run("restricted 200 is bypass_observed (never verified)", func(t *testing.T) {
		bypass := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			role := bearerRole(r)
			w.Header().Set("Content-Type", "application/json")
			switch strings.TrimRight(r.URL.Path, "/") {
			case "/api/v1/admin/users":
				if role == "analyst" || role == "admin" {
					_, _ = io.WriteString(w, `{"users":[{"id":1}],"count":1}`)
					return
				}
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			case "/api/v1/me":
				if role == "analyst" {
					_, _ = io.WriteString(w, `{"user":"analyst"}`)
					return
				}
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			default:
				w.WriteHeader(404)
				_, _ = io.WriteString(w, `{"error":"not found"}`)
			}
		}))
		defer bypass.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", FindingID: "fnd", Oracle: OracleAuthBoundary,
			URL: bypass.URL + "/api/v1/admin/users", ControlURL: bypass.URL + "/api/v1/me",
			Roles: Roles{Admin: "admin", Restricted: []string{"analyst"}},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictBypassObserved {
			t.Fatalf("analyst 200 must be bypass_observed, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "restricted_1_denied")
		if IsPositiveVerdict(OracleAuthBoundary, receipt.Verdict) {
			t.Fatalf("bypass_observed must not be a positive/verified verdict")
		}
		if got := VerificationResult(OracleAuthBoundary, receipt.Verdict); got != "insufficient" {
			t.Fatalf("bypass_observed maps to result %q, want insufficient", got)
		}
	})

	t.Run("restricted 500 is insufficient", func(t *testing.T) {
		broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch strings.TrimRight(r.URL.Path, "/") {
			case "/api/v1/admin/users":
				if bearerRole(r) == "admin" {
					_, _ = io.WriteString(w, `{"users":[1]}`)
					return
				}
				w.WriteHeader(500)
				_, _ = io.WriteString(w, `{"error":"boom"}`)
			case "/api/v1/me":
				_, _ = io.WriteString(w, `{"user":"analyst"}`)
			default:
				w.WriteHeader(404)
			}
		}))
		defer broken.Close()
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", Oracle: OracleAuthBoundary,
			URL: broken.URL + "/api/v1/admin/users", ControlURL: broken.URL + "/api/v1/me",
			Roles: Roles{Admin: "admin", Restricted: []string{"analyst"}},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictInsufficient {
			t.Fatalf("restricted 500 must be insufficient, got %q", receipt.Verdict)
		}
		assertFail(t, receipt.Assertions, "restricted_1_denied")
	})

	t.Run("unauth-only restricted has no control probe", func(t *testing.T) {
		receipt, err := Run(context.Background(), Input{
			TaskID: "tsk", Oracle: OracleAuthBoundary,
			URL:   srv.URL + "/api/v1/admin/users",
			Roles: Roles{Admin: "admin", Restricted: []string{"unauth"}},
		}, newLiveProber(), WithNonce(fixedNonce))
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if receipt.Verdict != VerdictBoundaryEnforced {
			t.Fatalf("unauth-only restricted should pass: %q %+v", receipt.Verdict, receipt.Assertions)
		}
		if len(receipt.Requests) != 3 {
			t.Fatalf("requests = %d, want admin + restricted_1 + admin_nc", len(receipt.Requests))
		}
	})
}

func TestInputValidation(t *testing.T) {
	base := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
		URL: "http://127.0.0.1:1/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	valid, err := base.Normalize()
	if err != nil {
		t.Fatalf("valid base should normalize: %v", err)
	}
	if valid.Method != "GET" || valid.TimeoutSeconds != 20 || valid.OwnerValue != "admin" || valid.AttackerSubject != "analyst" {
		t.Fatalf("defaults not applied: %+v", valid)
	}
	if valid.Method != "GET" {
		t.Fatalf("method = %q", valid.Method)
	}

	cases := []struct {
		name   string
		mutate func(*Input)
		substr string
	}{
		{"custom-http oracle", func(in *Input) { in.Oracle = "custom-http" }, "unsupported oracle"},
		{"post method", func(in *Input) { in.Method = "POST" }, "only GET, HEAD, OPTIONS"},
		{"timeout too large", func(in *Input) { in.TimeoutSeconds = 61 }, "timeout_seconds"},
		{"missing finding", func(in *Input) { in.FindingID = "" }, "finding_id is required"},
		{"owner is unauth", func(in *Input) { in.Roles.Owner = "unauth" }, "non-unauth"},
		{"same owner attacker", func(in *Input) { in.Roles.Attacker = "admin" }, "distinct"},
		{"missing owner_field", func(in *Input) { in.OwnerField = "" }, "owner_field is required"},
		{"bad owner_field path", func(in *Input) { in.OwnerField = "a..b" }, "empty path segment"},
		{"auth roles on bola", func(in *Input) { in.Roles.Restricted = []string{"analyst"} }, "only valid for auth-boundary"},
		{"markers on bola", func(in *Input) { in.SensitiveMarkers = []string{"email"} }, "only valid for unauth-exposure"},
		{"control on bola", func(in *Input) { in.ControlURL = "http://127.0.0.1:1/x" }, "only valid for auth-boundary"},
		{"userinfo url", func(in *Input) { in.URL = "http://user:pass@127.0.0.1:1/x" }, "userinfo"},
		{"ftp url", func(in *Input) { in.URL = "ftp://127.0.0.1/x" }, "http or https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := base
			in.Roles = Roles{Owner: "admin", Attacker: "analyst"}
			tc.mutate(&in)
			if _, err := in.Normalize(); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("Normalize error = %v, want substring %q", err, tc.substr)
			}
		})
	}

	unauthBase := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleUnauthExposure,
		URL: "http://127.0.0.1:1/api/v1/backup/users.json", SensitiveMarkers: []string{"email"},
	}
	if _, err := unauthBase.Normalize(); err != nil {
		t.Fatalf("valid unauth-exposure input should normalize: %v", err)
	}
	flagBase := unauthBase
	flagBase.SensitiveMarkers = []string{"flag"}
	if _, err := flagBase.Normalize(); err != nil {
		t.Fatalf("flag is a valid CTF/lab sensitive marker: %v", err)
	}
	badMarkers := []struct {
		name    string
		markers []string
	}{
		{"no markers", nil},
		{"generic labels only", []string{"service", "status"}},
		{"nine markers", []string{"email", "token", "secret", "hash", "password", "ssn", "bank", "card", "phone"}},
		{"empty marker", []string{"email", " "}},
	}
	for _, tc := range badMarkers {
		t.Run("unauth markers "+tc.name, func(t *testing.T) {
			in := unauthBase
			in.SensitiveMarkers = tc.markers
			if _, err := in.Normalize(); err == nil {
				t.Fatalf("markers %v should be rejected", tc.markers)
			}
		})
	}
	if _, err := (Input{TaskID: "t", FindingID: "f", Oracle: OracleBolaDiff, URL: unauthBase.URL, OwnerField: "owner", Roles: Roles{Owner: "admin", Attacker: "analyst"}, SensitiveMarkers: []string{"email"}}).Normalize(); err == nil {
		t.Fatal("sensitive_markers on bola-diff should be rejected")
	}

	authBase := Input{
		TaskID: "tsk", Oracle: OracleAuthBoundary,
		URL: "http://127.0.0.1:1/api/v1/admin/users", ControlURL: "http://127.0.0.1:1/api/v1/me",
		Roles: Roles{Admin: "admin", Restricted: []string{"analyst"}},
	}
	if _, err := authBase.Normalize(); err != nil {
		t.Fatalf("valid auth-boundary input should normalize: %v", err)
	}
	authBad := []struct {
		name   string
		mutate func(*Input)
		substr string
	}{
		{"missing admin", func(in *Input) { in.Roles.Admin = "" }, "roles.admin is required"},
		{"admin unauth", func(in *Input) { in.Roles.Admin = "unauth" }, "non-unauth"},
		{"no restricted", func(in *Input) { in.Roles.Restricted = nil }, "roles.restricted must contain"},
		{"missing control_url", func(in *Input) { in.ControlURL = "" }, "control_url is required"},
		{"control equals url", func(in *Input) { in.ControlURL = in.URL }, "must differ"},
		{"admin also restricted", func(in *Input) { in.Roles.Restricted = []string{"admin"} }, "duplicate role or the admin role"},
		{"owner role on auth", func(in *Input) { in.Roles.Owner = "admin" }, "only valid for bola-diff"},
	}
	for _, tc := range authBad {
		t.Run("auth "+tc.name, func(t *testing.T) {
			in := authBase
			in.Roles = Roles{Admin: "admin", Restricted: []string{"analyst"}}
			tc.mutate(&in)
			if _, err := in.Normalize(); err == nil || !strings.Contains(err.Error(), tc.substr) {
				t.Fatalf("Normalize error = %v, want substring %q", err, tc.substr)
			}
		})
	}
}

func TestRunURLValidatorRefusesBeforeSend(t *testing.T) {
	prober := newLiveProber()
	in := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
		URL: "http://127.0.0.1:1/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	_, err := Run(context.Background(), in, prober, WithNonce(fixedNonce), WithURLValidator(func(raw string) error {
		if strings.Contains(raw, "/nc-") {
			return errorString("negative control path is out of scope")
		}
		return nil
	}))
	if err == nil || !strings.Contains(err.Error(), "refused before send") {
		t.Fatalf("Run error = %v, want pre-send refusal", err)
	}
	if prober.count() != 0 {
		t.Fatalf("prober calls = %d, want 0 when the validator refuses", prober.count())
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

func TestRunProberErrorAborts(t *testing.T) {
	prober := newLiveProber()
	prober.fail["attacker"] = errorString("egress scope denied")
	in := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
		URL: "http://127.0.0.1:1/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	receipt, err := Run(context.Background(), in, prober, WithNonce(fixedNonce))
	if err == nil || !strings.Contains(err.Error(), "aborted") || !strings.Contains(err.Error(), "egress scope denied") {
		t.Fatalf("Run error = %v, want abort with probe id", err)
	}
	if receipt.OracleID != "" || receipt.Verdict != "" {
		t.Fatalf("no receipt may be returned on prober abort: %+v", receipt)
	}
	if prober.count() != 2 {
		t.Fatalf("prober calls = %d, want stop after owner+attacker", prober.count())
	}
	if _, err := Run(context.Background(), in, nil); err == nil {
		t.Fatal("nil prober must error")
	}
	if _, err := Run(context.Background(), in, newLiveProber(), WithNonce("not-a-nonce")); err == nil {
		t.Fatal("bad nonce must error")
	}
}

func TestRunTransportErrorIsInsufficientNotAbort(t *testing.T) {
	// Port 1 on loopback is closed: connection refused becomes a failed
	// assertion (insufficient), not an aborted run.
	in := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
		URL: "http://127.0.0.1:1/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	receipt, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("transport error should produce an insufficient receipt, not an error: %v", err)
	}
	if receipt.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %q, want insufficient", receipt.Verdict)
	}
	for _, r := range receipt.Requests {
		if r.Error == "" {
			t.Fatalf("request %s should carry the transport error: %+v", r.ID, r)
		}
	}
}

func TestReceiptDeterministicAndNonce(t *testing.T) {
	srv := httptest.NewServer(kestrelLikeHandler(false))
	defer srv.Close()
	in := Input{
		TaskID: "tsk", FindingID: "fnd", Oracle: OracleBolaDiff,
		URL: srv.URL + "/api/v1/invoices/1001", OwnerField: "owner",
		Roles: Roles{Owner: "admin", Attacker: "analyst"},
	}
	first, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	second, err := Run(context.Background(), in, newLiveProber(), WithNonce(fixedNonce))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if first.Digest != second.Digest {
		t.Fatalf("same state + nonce must produce the same receipt digest: %s vs %s", first.Digest, second.Digest)
	}
	if first.Verdict != second.Verdict {
		t.Fatalf("verdict not deterministic: %q vs %q", first.Verdict, second.Verdict)
	}

	third, err := Run(context.Background(), in, newLiveProber())
	if err != nil {
		t.Fatalf("Run without pinned nonce: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(third.NegativeControl.Nonce) {
		t.Fatalf("generated nonce = %q, want 16 lowercase hex", third.NegativeControl.Nonce)
	}
	if third.Digest == first.Digest {
		t.Fatalf("different NC nonce should change the receipt digest")
	}
	if third.Verdict != VerdictVulnerable {
		t.Fatalf("verdict should not depend on the nonce: %q", third.Verdict)
	}
	// Nonce appears once in the NC URL and is recorded for capsule replay.
	if !strings.HasSuffix(third.NegativeControl.URL, "/nc-"+third.NegativeControl.Nonce) {
		t.Fatalf("NC url %q does not embed nonce %q", third.NegativeControl.URL, third.NegativeControl.Nonce)
	}
}

func TestReceiptDigestCoversReceipt(t *testing.T) {
	r := Receipt{OracleID: OracleBolaDiff, Version: 1, Verdict: VerdictInsufficient, Assertions: []Assertion{{ID: "a", Pass: true}}, Requests: []RequestRecord{}}
	r.Digest = receiptDigest(r)
	raw, _ := json.Marshal(r)
	withDigest := r.Digest
	r.Digest = ""
	rawNoDigest, _ := json.Marshal(r)
	sum := sha256.Sum256(rawNoDigest)
	if withDigest != hex.EncodeToString(sum[:]) {
		t.Fatalf("digest mismatch: %s", withDigest)
	}
	if !strings.Contains(string(raw), withDigest) {
		t.Fatalf("digest not present in marshaled receipt")
	}
}

func TestNegativeControlURLAndDotPathHelpers(t *testing.T) {
	got, err := NegativeControlURL("http://127.0.0.1:8080/api/v1/invoices/1001?token=abc#frag", fixedNonce)
	if err != nil {
		t.Fatal(err)
	}
	if got != "http://127.0.0.1:8080/api/v1/invoices/nc-"+fixedNonce {
		t.Fatalf("NegativeControlURL = %q", got)
	}
	got, err = NegativeControlURL("http://127.0.0.1:8080/", fixedNonce)
	if err != nil {
		t.Fatal(err)
	}
	if got != "http://127.0.0.1:8080/nc-"+fixedNonce {
		t.Fatalf("root NegativeControlURL = %q", got)
	}

	obj, ok := decodeJSONObject([]byte(`{"user":{"role":"admin"},"users":[{"role":"analyst"},{"role":"owner"}],"count":2}`))
	if !ok {
		t.Fatal("decodeJSONObject failed")
	}
	if v, ok := lookupDotPath(obj, "user.role"); !ok || v != "admin" {
		t.Fatalf("lookup user.role = %v (%v)", v, ok)
	}
	if v, ok := lookupDotPath(obj, "users.1.role"); !ok || v != "owner" {
		t.Fatalf("lookup users.1.role = %v (%v)", v, ok)
	}
	if _, ok := lookupDotPath(obj, "users.9.role"); ok {
		t.Fatal("out-of-range index should not resolve")
	}
	stripped := stripVolatileFields(obj, []string{"users.0.role", "count"})
	raw, _ := json.Marshal(stripped)
	if strings.Contains(string(raw), `"count"`) || strings.Contains(string(raw), `"analyst"`) {
		t.Fatalf("volatile fields not stripped: %s", raw)
	}
	if !strings.Contains(string(raw), `"owner"`) {
		t.Fatalf("non-volatile fields must remain: %s", raw)
	}
	if jsonKeyPresent(obj, "count") != true || jsonKeyPresent(obj, "missing") {
		t.Fatal("jsonKeyPresent mismatch")
	}
	if objectIDFromURL("http://x/api/v1/invoices/1001/") != "1001" {
		t.Fatal("objectIDFromURL trailing slash")
	}
	if objectIDFromURL("http://x/") != "" {
		t.Fatal("objectIDFromURL root should be empty")
	}
	if nonce := mustNonce(t); !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(nonce) {
		t.Fatalf("NewNonce = %q", nonce)
	}
}

func mustNonce(t *testing.T) string {
	t.Helper()
	n, err := NewNonce()
	if err != nil {
		t.Fatal(err)
	}
	return n
}
