package platform

import (
	"encoding/json"
	"strings"
)

// oracleReceiptFixture builds a genuine-shape trusted oracle receipt for
// platform tests that need a deterministic_rule row without running live HTTP.
// The receipt passes the full ValidateOracleVerification checks: canonical
// digest, taskId, oracleId/version, probe shape, negative control and
// assertions. verified=false yields an insufficient verdict with failing
// assertions (still a self-consistent receipt).
func oracleReceiptFixture(taskID string, verified bool, mutate func(*oracleReceipt)) string {
	verdict := OracleVerdictInsufficient
	pass := false
	if verified {
		verdict = OracleVerdictVulnerable
		pass = true
	}
	baseURL := "https://oracle.test/api/v1/backup/users.json"
	ncURL := "https://oracle.test/api/v1/backup/nc-0123456789abcdef"
	r := oracleReceipt{
		OracleID: OracleUnauthExposure, Version: OracleReceiptVersion,
		TaskID: taskID, FindingID: "fnd_oracle_fixture",
		Method: "GET", URL: baseURL, Verdict: verdict,
		Assertions: []oracleReceiptAssertion{
			{ID: "unauth_2xx", Pass: pass, Detail: "fixture"},
			{ID: "negative_control", Pass: pass, Detail: "fixture"},
		},
		Requests: []oracleReceiptRequest{
			{ID: "unauth", Purpose: "positive", Role: "unauth", Method: "GET", URL: baseURL, StatusCode: 200, BodyBytes: 16, BodySHA256: strings.Repeat("a", 64)},
			{ID: "unauth_nc", Purpose: "negative_control", Role: "unauth", Method: "GET", URL: ncURL, StatusCode: 404, BodySHA256: strings.Repeat("b", 64)},
		},
		NegativeControl: &oracleReceiptNegativeControl{RequestID: "unauth_nc", Nonce: "0123456789abcdef", URL: ncURL, Role: "unauth"},
		Params:          oracleReceiptParams{Roles: oracleReceiptRoles{}, SensitiveMarkers: []string{"email"}},
	}
	if mutate != nil {
		mutate(&r)
	}
	r.Digest = oracleReceiptDigest(r)
	raw, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// validOracleReceiptJSON is the common fixture: verified=true -> vulnerable
// passing receipt; false -> insufficient receipt with failing assertions.
func validOracleReceiptJSON(taskID string, verified bool) string {
	return oracleReceiptFixture(taskID, verified, nil)
}

// unsignedOracleReceiptJSON marshals a receipt with an intentionally missing or
// stale digest (for tamper/digest rejection tests).
func unsignedOracleReceiptJSON(taskID string, verified bool, mutate func(*oracleReceipt), digest string) string {
	verdict := OracleVerdictInsufficient
	pass := false
	if verified {
		verdict = OracleVerdictVulnerable
		pass = true
	}
	baseURL := "https://oracle.test/api/v1/backup/users.json"
	ncURL := "https://oracle.test/api/v1/backup/nc-0123456789abcdef"
	r := oracleReceipt{
		OracleID: OracleUnauthExposure, Version: OracleReceiptVersion,
		TaskID: taskID, FindingID: "fnd_oracle_fixture",
		Method: "GET", URL: baseURL, Verdict: verdict,
		Assertions: []oracleReceiptAssertion{
			{ID: "unauth_2xx", Pass: pass},
			{ID: "negative_control", Pass: pass},
		},
		Requests: []oracleReceiptRequest{
			{ID: "unauth", Purpose: "positive", Role: "unauth", Method: "GET", URL: baseURL, StatusCode: 200, BodyBytes: 1, BodySHA256: strings.Repeat("c", 64)},
			{ID: "unauth_nc", Purpose: "negative_control", Role: "unauth", Method: "GET", URL: ncURL, StatusCode: 404},
		},
		NegativeControl: &oracleReceiptNegativeControl{RequestID: "unauth_nc", Nonce: "0123456789abcdef", URL: ncURL, Role: "unauth"},
		Params:          oracleReceiptParams{Roles: oracleReceiptRoles{}, SensitiveMarkers: []string{"email"}},
	}
	if mutate != nil {
		mutate(&r)
	}
	r.Digest = digest
	raw, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// authBoundaryReceiptFixture builds an auth-boundary control receipt
// (boundary_enforced positive or bypass_observed non-positive).
func authBoundaryReceiptFixture(taskID string, enforced bool, mutate func(*oracleReceipt)) string {
	verdict := OracleVerdictBypassObserved
	pass := false
	if enforced {
		verdict = OracleVerdictBoundaryEnforced
		pass = true
	}
	baseURL := "https://oracle.test/api/v1/admin/users"
	controlURL := "https://oracle.test/api/v1/me"
	ncURL := "https://oracle.test/api/v1/admin/nc-0123456789abcdef"
	r := oracleReceipt{
		OracleID: OracleAuthBoundary, Version: OracleReceiptVersion,
		TaskID: taskID, FindingID: "fnd_oracle_fixture",
		Method: "GET", URL: baseURL, Verdict: verdict,
		Assertions: []oracleReceiptAssertion{
			{ID: "admin_2xx", Pass: true},
			{ID: "restricted_1_denied", Pass: pass},
			{ID: "restricted_1_control_2xx", Pass: true},
			{ID: "admin_negative_control", Pass: true},
		},
		Requests: []oracleReceiptRequest{
			{ID: "admin", Purpose: "positive", Role: "admin", Method: "GET", URL: baseURL, StatusCode: 200, BodyBytes: 1},
			{ID: "restricted_1", Purpose: "positive", Role: "analyst", Method: "GET", URL: baseURL, StatusCode: 403},
			{ID: "restricted_1_control", Purpose: "control", Role: "analyst", Method: "GET", URL: controlURL, StatusCode: 200, BodyBytes: 1},
			{ID: "admin_nc", Purpose: "negative_control", Role: "admin", Method: "GET", URL: ncURL, StatusCode: 404},
		},
		NegativeControl: &oracleReceiptNegativeControl{RequestID: "admin_nc", Nonce: "0123456789abcdef", URL: ncURL, Role: "admin"},
		Params:          oracleReceiptParams{Roles: oracleReceiptRoles{Admin: "admin", Restricted: []string{"analyst"}}, ControlURL: controlURL},
	}
	if mutate != nil {
		mutate(&r)
	}
	r.Digest = oracleReceiptDigest(r)
	raw, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// bolaReceiptFixture builds a BOLA receipt (vulnerable+all pass, or
// insufficient with failing assertions) matching the built-in probe plan.
func bolaReceiptFixture(taskID string, verified bool, mutate func(*oracleReceipt)) string {
	verdict := OracleVerdictInsufficient
	pass := false
	if verified {
		verdict = OracleVerdictVulnerable
		pass = true
	}
	baseURL := "https://oracle.test/api/v1/invoices/1001"
	ncURL := "https://oracle.test/api/v1/invoices/nc-0123456789abcdef"
	r := oracleReceipt{
		OracleID: OracleBolaDiff, Version: OracleReceiptVersion,
		TaskID: taskID, FindingID: "fnd_oracle_fixture",
		Method: "GET", URL: baseURL, Verdict: verdict,
		Assertions: []oracleReceiptAssertion{
			{ID: "owner_field_matches", Pass: true},
			{ID: "attacker_canonical_body_matches_owner", Pass: pass},
			{ID: "negative_control", Pass: pass},
		},
		Requests: []oracleReceiptRequest{
			{ID: "owner", Purpose: "positive", Role: "admin", Method: "GET", URL: baseURL, StatusCode: 200, BodyBytes: 16},
			{ID: "attacker", Purpose: "positive", Role: "analyst", Method: "GET", URL: baseURL, StatusCode: 200, BodyBytes: 16},
			{ID: "unauth", Purpose: "positive", Role: "unauth", Method: "GET", URL: baseURL, StatusCode: 401},
			{ID: "attacker_nc", Purpose: "negative_control", Role: "analyst", Method: "GET", URL: ncURL, StatusCode: 404},
		},
		NegativeControl: &oracleReceiptNegativeControl{RequestID: "attacker_nc", Nonce: "0123456789abcdef", URL: ncURL, Role: "analyst"},
		Params: oracleReceiptParams{
			Roles:      oracleReceiptRoles{Owner: "admin", Attacker: "analyst"},
			OwnerField: "owner", OwnerValue: "admin", AttackerSubject: "analyst",
		},
	}
	if mutate != nil {
		mutate(&r)
	}
	r.Digest = oracleReceiptDigest(r)
	raw, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return string(raw)
}
