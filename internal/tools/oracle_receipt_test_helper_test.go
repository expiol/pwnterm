package tools

import (
	"encoding/json"
	"testing"

	"github.com/expiol/pwnterm/internal/verify"
)

// testBolaReceiptJSON builds a genuine-shape, digest-bound BOLA receipt for
// tools tests that need a trusted deterministic_rule row without running the
// full run_oracle flow. It satisfies platform.ValidateOracleVerification
// (taskId, digest, probe shape, negative control, all-passing assertions).
func testBolaReceiptJSON(t *testing.T, taskID, findingID string) string {
	t.Helper()
	base := "https://example.test/api/v1/invoices/1001"
	ncURL := "https://example.test/api/v1/invoices/nc-0123456789abcdef"
	r := verify.Receipt{
		OracleID: verify.OracleBolaDiff, Version: verify.Version,
		TaskID: taskID, FindingID: findingID,
		Method: "GET", URL: base, Verdict: verify.VerdictVulnerable,
		Assertions: []verify.Assertion{
			{ID: "owner_field_matches", Pass: true},
			{ID: "attacker_canonical_body_matches_owner", Pass: true},
			{ID: "negative_control", Pass: true},
		},
		Requests: []verify.RequestRecord{
			{ID: "owner", Purpose: "positive", Role: "admin", Method: "GET", URL: base, StatusCode: 200, BodyBytes: 16},
			{ID: "attacker", Purpose: "positive", Role: "analyst", Method: "GET", URL: base, StatusCode: 200, BodyBytes: 16},
			{ID: "unauth", Purpose: "positive", Role: "unauth", Method: "GET", URL: base, StatusCode: 401},
			{ID: "attacker_nc", Purpose: "negative_control", Role: "analyst", Method: "GET", URL: ncURL, StatusCode: 404},
		},
		NegativeControl: &verify.NegativeControl{RequestID: "attacker_nc", Nonce: "0123456789abcdef", URL: ncURL, Role: "analyst"},
		Params: verify.Params{
			Roles:           verify.Roles{Owner: "admin", Attacker: "analyst"},
			OwnerField:      "owner",
			OwnerValue:      "admin",
			AttackerSubject: "analyst",
		},
	}
	r.Digest = verify.ReceiptDigest(r)
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal test oracle receipt: %v", err)
	}
	return string(raw)
}
