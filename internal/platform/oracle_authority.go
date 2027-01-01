package platform

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// =============================================================================
// Built-in deterministic oracle authority (v3.2 P0)
//
// The only `deterministic_rule` verification methods the server trusts are the
// three built-in, non-LLM HTTP oracles below (version 1). Model-defined checks
// (for example a "custom-http" oracle) are NOT trusted: only these exact method
// strings may produce a trusted deterministic_rule row, and their Details must
// carry the oracle receipt with a matching oracleId/version/verdict. This is
// enforced in Store.RecordEvidenceVerification and therefore also in
// Service.RecordTrustedEvidenceVerification. There is intentionally no agent
// tool that records arbitrary evidence_verifications rows.
//
// Operator rows (VerifiedBy="operator") are not method-restricted: the local
// operator CLI may record manual reviews under any method name.
// =============================================================================

// Built-in oracle ids (version 1). These are the single source of truth for
// the method whitelist; internal/verify aliases them.
const (
	OracleBolaDiff       = "bola-diff"
	OracleUnauthExposure = "unauth-exposure"
	OracleAuthBoundary   = "auth-boundary"
	OracleOASTCallback   = "oast-callback"
	OracleBflaWrite      = "bfla-write"
	OracleBooleanDiff    = "boolean-diff"
	OracleTimingDiff     = "timing-diff"
	OracleOpenRedirect   = "open-redirect"

	OracleReceiptVersion = 1

	// maxOpenRedirectMarkerLen bounds the attacker-controlled marker string
	// recorded in an open-redirect receipt. The marker is not restricted by
	// scheme/host: relative, protocol-relative, javascript:/data: and same-host
	// markers are all valid navigation targets; only pathological size and line
	// breaks are rejected.
	maxOpenRedirectMarkerLen = 8192
)

// Oracle verdicts. Vulnerability oracles emit vulnerable|insufficient; the
// auth-boundary oracle emits boundary_enforced|bypass_observed|insufficient.
const (
	OracleVerdictVulnerable       = "vulnerable"
	OracleVerdictInsufficient     = "insufficient"
	OracleVerdictBoundaryEnforced = "boundary_enforced"
	OracleVerdictBypassObserved   = "bypass_observed"
)

// OracleSourcePrefix is the Evidence.SourceTool / Traffic.Source prefix used by
// the run_oracle tool: "run_oracle:<oracle-id>" for evidence, "oracle:<id>" for
// traffic.
const (
	OracleEvidenceSourcePrefix = "run_oracle:"
	OracleTrafficSourcePrefix  = "oracle:"
)

// BuiltinOracleIDs returns the built-in oracle ids.
func BuiltinOracleIDs() []string {
	return []string{
		OracleBolaDiff,
		OracleUnauthExposure,
		OracleAuthBoundary,
		OracleOASTCallback,
		OracleBflaWrite,
		OracleBooleanDiff,
		OracleTimingDiff,
		OracleOpenRedirect,
	}
}

// OracleMethod returns the canonical trusted method string for a built-in
// oracle id: oracle:<id>:v1.
func OracleMethod(oracleID string) string {
	return "oracle:" + strings.TrimSpace(oracleID) + ":v1"
}

// OracleMethodWhitelist returns the exact deterministic_rule methods the server
// trusts, in stable order.
func OracleMethodWhitelist() []string {
	return []string{
		OracleMethod(OracleBolaDiff),
		OracleMethod(OracleUnauthExposure),
		OracleMethod(OracleAuthBoundary),
		OracleMethod(OracleOASTCallback),
		OracleMethod(OracleBflaWrite),
		OracleMethod(OracleBooleanDiff),
		OracleMethod(OracleTimingDiff),
		OracleMethod(OracleOpenRedirect),
	}
}

// oracleIDFromTrustedMethod extracts the oracle id from a whitelisted method.
func oracleIDFromTrustedMethod(method string) (string, bool) {
	switch strings.TrimSpace(method) {
	case OracleMethod(OracleBolaDiff):
		return OracleBolaDiff, true
	case OracleMethod(OracleUnauthExposure):
		return OracleUnauthExposure, true
	case OracleMethod(OracleAuthBoundary):
		return OracleAuthBoundary, true
	case OracleMethod(OracleOASTCallback):
		return OracleOASTCallback, true
	case OracleMethod(OracleBflaWrite):
		return OracleBflaWrite, true
	case OracleMethod(OracleBooleanDiff):
		return OracleBooleanDiff, true
	case OracleMethod(OracleTimingDiff):
		return OracleTimingDiff, true
	case OracleMethod(OracleOpenRedirect):
		return OracleOpenRedirect, true
	}
	return "", false
}

// oracleVerdictAllowed reports whether verdict is a valid verdict for the
// oracle and whether that verdict is a positive (claim established) verdict.
func oracleVerdictAllowed(oracleID, verdict string) (allowed, positive bool) {
	switch oracleID {
	case OracleBolaDiff, OracleUnauthExposure, OracleOASTCallback, OracleBflaWrite, OracleBooleanDiff, OracleTimingDiff, OracleOpenRedirect:
		switch verdict {
		case OracleVerdictVulnerable:
			return true, true
		case OracleVerdictInsufficient:
			return true, false
		}
	case OracleAuthBoundary:
		switch verdict {
		case OracleVerdictBoundaryEnforced:
			return true, true
		case OracleVerdictBypassObserved, OracleVerdictInsufficient:
			return true, false
		}
	}
	return false, false
}

// oracleReceipt is the platform-side mirror of internal/verify.Receipt. The
// platform package cannot import internal/verify (verify imports platform), so
// the receipt JSON schema is mirrored here to (a) decode the receipt strictly
// and (b) recompute the canonical digest exactly like verify.ReceiptDigest
// (json.Marshal of the struct with Digest cleared). Field order and json tags
// MUST stay identical to verify.Receipt; internal/verify tests assert that a
// genuine verify.Run receipt passes ValidateOracleVerification.
type oracleReceipt struct {
	OracleID        string                        `json:"oracleId"`
	Version         int                           `json:"version"`
	TaskID          string                        `json:"taskId,omitempty"`
	FindingID       string                        `json:"findingId,omitempty"`
	Method          string                        `json:"method"`
	URL             string                        `json:"url"`
	Verdict         string                        `json:"verdict"`
	Assertions      []oracleReceiptAssertion      `json:"assertions"`
	Requests        []oracleReceiptRequest        `json:"requests"`
	NegativeControl *oracleReceiptNegativeControl `json:"negativeControl,omitempty"`
	Params          oracleReceiptParams           `json:"params"`
	Digest          string                        `json:"digest,omitempty"`
}

type oracleReceiptAssertion struct {
	ID     string `json:"id"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

type oracleReceiptRequest struct {
	ID              string   `json:"id"`
	Purpose         string   `json:"purpose"`
	Role            string   `json:"role"`
	Method          string   `json:"method"`
	URL             string   `json:"url"`
	StatusCode      int      `json:"statusCode"`
	BodyBytes       int      `json:"bodyBytes"`
	DurationMS      int64    `json:"durationMs,omitempty"`
	BodySHA256      string   `json:"bodySha256,omitempty"`
	CanonicalSHA256 string   `json:"canonicalSha256,omitempty"`
	JSONKeys        []string `json:"jsonKeys,omitempty"`
	TrafficID       string   `json:"trafficId,omitempty"`
	Error           string   `json:"error,omitempty"`
}

type oracleReceiptNegativeControl struct {
	RequestID string `json:"requestId"`
	Nonce     string `json:"nonce"`
	URL       string `json:"url"`
	Role      string `json:"role"`
}

type oracleReceiptRoles struct {
	Owner      string   `json:"owner,omitempty"`
	Attacker   string   `json:"attacker,omitempty"`
	Admin      string   `json:"admin,omitempty"`
	Restricted []string `json:"restricted,omitempty"`
}

type oracleReceiptParams struct {
	Roles            oracleReceiptRoles `json:"roles"`
	Body             string             `json:"body,omitempty"`
	ContentType      string             `json:"content_type,omitempty"`
	MutatorID        string             `json:"mutator_id,omitempty"`
	OwnerField       string             `json:"ownerField,omitempty"`
	OwnerValue       string             `json:"ownerValue,omitempty"`
	AttackerSubject  string             `json:"attackerSubject,omitempty"`
	VolatileFields   []string           `json:"volatileFields,omitempty"`
	SensitiveMarkers []string           `json:"sensitiveMarkers,omitempty"`
	BaselineRole     string             `json:"baselineRole,omitempty"`
	ControlURL       string             `json:"controlUrl,omitempty"`
	FalseURL         string             `json:"false_url,omitempty"`
	FalseBody        string             `json:"false_body,omitempty"`
	ExpectedDelayMS  int                `json:"expected_delay_ms,omitempty"`
	SamplePairs      int                `json:"sample_pairs,omitempty"`
	InteractionID    string             `json:"interactionId,omitempty"`
	Marker           string             `json:"marker,omitempty"`
}

// parseOracleReceipt decodes the strict oracle receipt JSON (unknown fields and
// trailing content rejected) into the platform mirror.
func parseOracleReceipt(details string) (oracleReceipt, error) {
	dec := json.NewDecoder(strings.NewReader(details))
	dec.DisallowUnknownFields()
	var r oracleReceipt
	if err := dec.Decode(&r); err != nil {
		return oracleReceipt{}, fmt.Errorf("details must be the JSON oracle receipt: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return oracleReceipt{}, fmt.Errorf("details must be the JSON oracle receipt: unexpected trailing content")
	}
	return r, nil
}

// oracleReceiptDigest recomputes the canonical receipt digest: SHA-256 of the
// receipt JSON marshaled with the Digest field cleared (verify.ReceiptDigest).
func oracleReceiptDigest(r oracleReceipt) string {
	r.Digest = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func isOracleNonce(nonce string) bool {
	if len(nonce) != 16 {
		return false
	}
	for _, c := range nonce {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// expectedOracleNegativeControlID returns the negative-control request id the
// built-in v1 oracle plans use.
func expectedOracleNegativeControlID(oracleID string) string {
	switch oracleID {
	case OracleBolaDiff, OracleBflaWrite:
		return "attacker_nc"
	case OracleUnauthExposure:
		return "unauth_nc"
	case OracleAuthBoundary:
		return "admin_nc"
	case OracleBooleanDiff:
		return "diff_nc"
	case OracleTimingDiff:
		return "timing_nc"
	case OracleOpenRedirect:
		return "redirect_nc"
	}
	return ""
}

func oracleFirstRequestID(oracleID string) string {
	switch oracleID {
	case OracleBolaDiff:
		return "owner"
	case OracleUnauthExposure:
		return "unauth"
	case OracleAuthBoundary, OracleBflaWrite:
		return "admin"
	case OracleBooleanDiff:
		return "true_1"
	case OracleTimingDiff:
		return "base_1"
	case OracleOpenRedirect:
		return "attack"
	}
	return ""
}

// ValidateOracleVerification enforces the deterministic_rule method whitelist
// and full receipt integrity. It returns nil for non-deterministic_rule rows
// (operator rows are validated elsewhere; advisory verifier_agent rows are
// allowed to use any method because they never carry authority). For
// deterministic_rule rows it requires:
//
//   - Method is exactly one of oracle:bola-diff:v1, oracle:unauth-exposure:v1 or
//     oracle:auth-boundary:v1 (custom-http / unknown methods are rejected);
//   - Details is the strict JSON oracle receipt (internal/verify.Receipt) whose
//     oracleId/version/verdict match the method, whose taskId matches the
//     verification task, and whose digest equals the canonical receipt digest
//     (verify.ReceiptDigest) — a tampered or empty-shell receipt is rejected;
//   - The receipt has a built-in probe shape: assertions (non-empty), requests
//     (including exactly one random negative control and its nc-<nonce> URL),
//     read-only methods, and a findingId for the two vulnerability oracles;
//   - A positive verdict has all assertions passing; a non-positive verdict has
//     at least one failing assertion. Result is consistent with the verdict:
//     "verified" only for a positive (vulnerable / boundary_enforced) verdict,
//     insufficient/partial/contradicted only for a non-positive verdict.
func ValidateOracleVerification(v EvidenceVerification) error {
	if !strings.EqualFold(strings.TrimSpace(v.VerifiedBy), VerifierDeterministicRule) {
		return nil
	}
	method := strings.TrimSpace(v.Method)
	oracleID, ok := oracleIDFromTrustedMethod(method)
	if !ok {
		return fmt.Errorf("deterministic_rule method %q is not a built-in oracle (allowed: %s); custom or model-defined checks cannot be trusted",
			method, strings.Join(OracleMethodWhitelist(), ", "))
	}
	details := strings.TrimSpace(v.Details)
	if details == "" {
		return fmt.Errorf("deterministic_rule method %q requires the JSON oracle receipt in verification details", method)
	}
	if len(details) > 64*1024 {
		return fmt.Errorf("deterministic_rule method %q details exceed the 64KiB oracle receipt limit", method)
	}
	receipt, err := parseOracleReceipt(details)
	if err != nil {
		return fmt.Errorf("deterministic_rule method %q %w", method, err)
	}
	if receipt.OracleID != oracleID {
		return fmt.Errorf("deterministic_rule method %q receipt oracleId = %q (want %q)", method, receipt.OracleID, oracleID)
	}
	if receipt.Version != OracleReceiptVersion {
		return fmt.Errorf("deterministic_rule method %q receipt version = %d (want %d)", method, receipt.Version, OracleReceiptVersion)
	}
	allowed, positive := oracleVerdictAllowed(oracleID, receipt.Verdict)
	if !allowed {
		return fmt.Errorf("deterministic_rule method %q receipt verdict %q is not valid for oracle %s", method, receipt.Verdict, oracleID)
	}
	result := strings.ToLower(strings.TrimSpace(v.Result))
	switch result {
	case "verified":
		if !positive {
			return fmt.Errorf("deterministic_rule method %q result=verified requires a positive oracle verdict (got %q)", method, receipt.Verdict)
		}
	case "insufficient", "partial", "contradicted":
		if positive {
			return fmt.Errorf("deterministic_rule method %q result=%s conflicts with positive oracle verdict %q", method, result, receipt.Verdict)
		}
	default:
		return fmt.Errorf("deterministic_rule method %q has unsupported result %q", method, v.Result)
	}
	if strings.TrimSpace(receipt.TaskID) == "" || strings.TrimSpace(receipt.TaskID) != strings.TrimSpace(v.TaskID) {
		return fmt.Errorf("deterministic_rule method %q receipt taskId = %q does not match verification task %q", method, receipt.TaskID, v.TaskID)
	}
	if receipt.Digest == "" || receipt.Digest != oracleReceiptDigest(receipt) {
		return fmt.Errorf("deterministic_rule method %q receipt digest is missing or invalid; the receipt was modified after the oracle run", method)
	}
	if err := validateOracleReceiptShape(oracleID, &receipt, positive); err != nil {
		return fmt.Errorf("deterministic_rule method %q receipt %w", method, err)
	}
	return nil
}

// validateOracleReceiptShape checks the semantic receipt shape a genuine
// built-in oracle run always produces, so a self-consistent but empty-shell
// receipt (no assertions / no probes / no negative control) is never trusted.
func validateOracleReceiptShape(oracleID string, r *oracleReceipt, positive bool) error {
	if len(r.Assertions) == 0 {
		return fmt.Errorf("has no assertions")
	}
	if oracleID == OracleOASTCallback {
		return validateOASTOracleReceiptShape(r, positive)
	}
	wantNCAssertion := "negative_control"
	switch oracleID {
	case OracleAuthBoundary:
		wantNCAssertion = "admin_negative_control"
	case OracleBflaWrite:
		wantNCAssertion = "negative_control_rejected"
	case OracleBooleanDiff:
		wantNCAssertion = "negative_control_disjoint"
	case OracleTimingDiff:
		wantNCAssertion = "strict_rank_separation"
	}
	allPass := true
	hasNegativeControlAssertion := false
	for i, a := range r.Assertions {
		if strings.TrimSpace(a.ID) == "" {
			return fmt.Errorf("assertion %d has an empty id", i)
		}
		if a.ID == wantNCAssertion {
			hasNegativeControlAssertion = true
		}
		if !a.Pass {
			allPass = false
		}
	}
	if !hasNegativeControlAssertion {
		return fmt.Errorf("is missing the %s assertion", wantNCAssertion)
	}
	if positive && !allPass {
		return fmt.Errorf("verdict %q requires every assertion to pass", r.Verdict)
	}
	if !positive && allPass {
		return fmt.Errorf("verdict %q is inconsistent with all %d assertions passing", r.Verdict, len(r.Assertions))
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	switch oracleID {
	case OracleBflaWrite:
		switch method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			return fmt.Errorf("method %q is not a supported bfla-write mutation method (POST, PUT, PATCH, DELETE)", r.Method)
		}
	case OracleBooleanDiff, OracleTimingDiff:
		switch method {
		case http.MethodGet, http.MethodPost, http.MethodHead, http.MethodOptions:
		default:
			return fmt.Errorf("method %q is not supported for %s", r.Method, oracleID)
		}
	case OracleOpenRedirect:
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodOptions,
			http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			return fmt.Errorf("method %q is not supported for open-redirect (want GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE)", r.Method)
		}
	default:
		switch method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			return fmt.Errorf("method %q is not a read method (only GET, HEAD, OPTIONS may be trusted oracle probes)", r.Method)
		}
	}
	if !strings.HasPrefix(r.URL, "http://") && !strings.HasPrefix(r.URL, "https://") {
		return fmt.Errorf("url must be an absolute http(s) URL")
	}
	switch oracleID {
	case OracleBolaDiff, OracleUnauthExposure, OracleBflaWrite, OracleBooleanDiff, OracleTimingDiff, OracleOpenRedirect:
		if strings.TrimSpace(r.FindingID) == "" {
			return fmt.Errorf("is missing the findingId required for %s receipts", oracleID)
		}
	}
	if oracleID == OracleOpenRedirect {
		marker := strings.TrimSpace(r.Params.Marker)
		if marker == "" {
			return fmt.Errorf("is missing params.marker required for open-redirect receipts")
		}
		if len(marker) > maxOpenRedirectMarkerLen {
			return fmt.Errorf("params.marker exceeds the %d character marker limit", maxOpenRedirectMarkerLen)
		}
		if strings.ContainsAny(marker, "\r\n") {
			return fmt.Errorf("params.marker must not contain line breaks")
		}
		if _, perr := url.Parse(marker); perr != nil {
			return fmt.Errorf("params.marker is not a parseable URL-like string: %w", perr)
		}
	}
	minRequests := map[string]int{
		OracleBolaDiff:       4,
		OracleUnauthExposure: 2,
		OracleAuthBoundary:   3,
		OracleBflaWrite:      3,
		OracleBooleanDiff:    7,
		OracleTimingDiff:     9,
		OracleOpenRedirect:   3,
	}[oracleID]
	if len(r.Requests) < minRequests {
		return fmt.Errorf("has %d recorded probes, want at least %d", len(r.Requests), minRequests)
	}
	nc := r.NegativeControl
	if nc == nil {
		return fmt.Errorf("is missing the negativeControl (random nc-<16hex> probe)")
	}
	if !isOracleNonce(nc.Nonce) {
		return fmt.Errorf("negativeControl.nonce is not a 16-character lowercase hex nonce")
	}
	wantNCID := expectedOracleNegativeControlID(oracleID)
	if strings.TrimSpace(nc.RequestID) == "" || nc.RequestID != wantNCID {
		return fmt.Errorf("negativeControl.requestId = %q (want %q)", nc.RequestID, wantNCID)
	}
	if !strings.HasSuffix(nc.URL, "/nc-"+nc.Nonce) {
		return fmt.Errorf("negativeControl.url does not end with /nc-%s", nc.Nonce)
	}
	ncRequests := 0
	ncMatched := false
	for i := range r.Requests {
		req := &r.Requests[i]
		if strings.TrimSpace(req.ID) == "" || strings.TrimSpace(req.Purpose) == "" ||
			strings.TrimSpace(req.Role) == "" || strings.TrimSpace(req.URL) == "" {
			return fmt.Errorf("request %d is missing id/purpose/role/url", i)
		}
		if strings.ToUpper(strings.TrimSpace(req.Method)) != method {
			return fmt.Errorf("request %q method %q does not match receipt method %q", req.ID, req.Method, r.Method)
		}
		if positive && strings.TrimSpace(req.Error) != "" {
			return fmt.Errorf("request %q recorded an error (%s) in a positive receipt", req.ID, truncateOracleDetail(req.Error, 80))
		}
		if req.Purpose == "negative_control" {
			ncRequests++
			if req.ID == nc.RequestID {
				ncMatched = true
			}
		}
	}
	if ncRequests != 1 || !ncMatched {
		return fmt.Errorf("must record exactly one negative_control request matching negativeControl.requestId (got %d, matched=%t)", ncRequests, ncMatched)
	}
	if r.Requests[0].ID != oracleFirstRequestID(oracleID) {
		return fmt.Errorf("first recorded probe is %q (want %q)", r.Requests[0].ID, oracleFirstRequestID(oracleID))
	}
	return nil
}

func validateOASTOracleReceiptShape(r *oracleReceipt, positive bool) error {
	if strings.TrimSpace(r.FindingID) == "" {
		return fmt.Errorf("is missing the findingId required for %s receipts", OracleOASTCallback)
	}
	if strings.TrimSpace(r.Params.InteractionID) == "" {
		return fmt.Errorf("is missing params.interactionId required for %s receipts", OracleOASTCallback)
	}
	if !strings.HasPrefix(r.URL, "http://") && !strings.HasPrefix(r.URL, "https://") {
		return fmt.Errorf("url must be an absolute http(s) URL")
	}
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		return fmt.Errorf("method %q is not a read method", r.Method)
	}
	allPass := true
	hasHMACAssertion := false
	hasBlobAssertion := false
	for i, a := range r.Assertions {
		if strings.TrimSpace(a.ID) == "" {
			return fmt.Errorf("assertion %d has an empty id", i)
		}
		if a.ID == "hmac_signature_valid" {
			hasHMACAssertion = true
		}
		if a.ID == "raw_wire_blob_verified" {
			hasBlobAssertion = true
		}
		if !a.Pass {
			allPass = false
		}
	}
	if !hasHMACAssertion || !hasBlobAssertion {
		return fmt.Errorf("is missing required hmac_signature_valid or raw_wire_blob_verified assertion")
	}
	if positive && !allPass {
		return fmt.Errorf("verdict %q requires every assertion to pass", r.Verdict)
	}
	if !positive && allPass {
		return fmt.Errorf("verdict %q is inconsistent with all %d assertions passing", r.Verdict, len(r.Assertions))
	}
	if len(r.Requests) < 1 {
		return fmt.Errorf("must record at least 1 callback request record")
	}
	first := r.Requests[0]
	if first.ID != "oast_callback" || first.Purpose != "callback" {
		return fmt.Errorf("first recorded callback entry must have id=oast_callback purpose=callback (got id=%q purpose=%q)", first.ID, first.Purpose)
	}
	if positive {
		if strings.TrimSpace(first.Error) != "" {
			return fmt.Errorf("callback record carries error %q in a positive receipt", truncateOracleDetail(first.Error, 80))
		}
		if !sha256HexPattern.MatchString(strings.ToLower(strings.TrimSpace(first.BodySHA256))) || first.BodyBytes <= 0 {
			return fmt.Errorf("positive callback receipt requires a verified 64-hex raw wire sha256 and non-zero bodyBytes")
		}
	}
	return nil
}

// TrustedVerificationRow reports whether a persisted verification row carries
// trusted authority at read time: operator rows always do; deterministic_rule
// rows only when the method is a whitelisted built-in oracle and the Details
// carry a consistent oracle receipt. Advisory verifier_agent / unknown
// authorities never count. Applying the same whitelist on read also protects the
// live ledger and offline evidence bundles from forged/legacy custom-http
// deterministic_rule rows.
func TrustedVerificationRow(v EvidenceVerification) bool {
	if !TrustedVerificationAuthority(v.VerifiedBy) {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(v.VerifiedBy), VerifierDeterministicRule) {
		return ValidateOracleVerification(v) == nil
	}
	return true
}

// OracleEvidenceID returns the deterministic evidence id for one oracle run
// keyed by (task, finding, oracle, method, target url). Rerunning the same
// oracle for the same finding/target reuses this evidence row so the latest
// trusted verification supersedes the earlier one (a fixed target demotes the
// finding instead of leaving stale verified evidence behind). Auth-boundary
// control evidence has an empty finding id and is keyed by task+target only.
func OracleEvidenceID(taskID, findingID, oracleID, method, rawURL string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("pwnterm.oracle-evidence/v1"))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(taskID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(findingID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(oracleID)))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.ToUpper(strings.TrimSpace(method))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimSpace(rawURL)))
	sum := h.Sum(nil)
	return "evd_or_" + hex.EncodeToString(sum[:12])
}

// UpsertOracleEvidence inserts a deterministic-oracle evidence row, or updates
// the existing row when the caller-provided deterministic id already exists in
// the same task. Evidence links are preserved (they are keyed by the evidence
// id), while verification rows stay append-only in evidence_verifications: the
// latest trusted row wins at read time. Reruns therefore reuse one evidence
// item per (task, finding, oracle, target) instead of duplicating or poisoning
// verification history.
func (s *Store) UpsertOracleEvidence(ctx context.Context, evidence Evidence) (Evidence, error) {
	evidence.ID = strings.TrimSpace(evidence.ID)
	evidence.TaskID = strings.TrimSpace(evidence.TaskID)
	if evidence.TaskID == "" {
		return Evidence{}, fmt.Errorf("evidence task is required")
	}
	if evidence.ID == "" {
		return Evidence{}, fmt.Errorf("oracle evidence id is required")
	}
	if err := ValidateEvidenceID(evidence.ID); err != nil {
		return Evidence{}, err
	}
	if evidence.Kind == "" {
		evidence.Kind = EvidenceAuthMatrix
	}
	if cat := NormalizeEvidenceCategory(evidence.Category); cat != "" {
		evidence.Category = cat
	} else {
		evidence.Category = EvidenceCategorySurfaceProof
	}
	if evidence.Trust == "" {
		evidence.Trust = TrustTarget
	}
	if evidence.RedactionState == "" {
		evidence.RedactionState = "redacted"
	}
	if evidence.VerificationStatus == "" {
		evidence.VerificationStatus = "unverified"
	}
	now := time.Now().UTC()
	if evidence.CapturedAt.IsZero() {
		evidence.CapturedAt = now
	}
	evidence.BlobRef = ""
	if evidence.Content != "" {
		raw := []byte(evidence.Content)
		if evidence.SHA256 == "" {
			sum := sha256.Sum256(raw)
			evidence.SHA256 = hex.EncodeToString(sum[:])
		}
		if evidence.Size == 0 {
			evidence.Size = int64(len(raw))
		}
		if len(raw) > InlineBlobMaxBytes {
			blobRef, shaHex, err := s.PutBlob(ctx, raw)
			if err != nil {
				return Evidence{}, err
			}
			evidence.BlobRef = blobRef
			evidence.SHA256 = shaHex
			evidence.Content = truncateRunes(evidence.Content, 4096)
		}
	}

	err := s.WithWriteTx(ctx, func(tx *sql.Tx) error {
		var existingTask string
		var existingCreated int64
		qerr := tx.QueryRowContext(ctx, `SELECT task_id, created_at FROM evidence WHERE id = ?`, evidence.ID).
			Scan(&existingTask, &existingCreated)
		if qerr != nil && !errors.Is(qerr, sql.ErrNoRows) {
			return qerr
		}
		if errors.Is(qerr, sql.ErrNoRows) {
			if evidence.CreatedAt.IsZero() {
				evidence.CreatedAt = now
			}
			_, ierr := tx.ExecContext(ctx, `INSERT INTO evidence
				(id, task_id, finding_id, run_id, session_id, artifact_id, blob_ref, kind, category, title,
				 claim, repro_cmd, content, meta_json, path, sha256, size, source_tool, host, trust,
				 redaction_state, verification_status, verifier_run_id, runtime_id, via_runtime_id, captured_at, created_at)
				VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
				evidence.ID, evidence.TaskID, evidence.FindingID, evidence.RunID, evidence.SessionID,
				evidence.ArtifactID, evidence.BlobRef, evidence.Kind, evidence.Category, evidence.Title,
				evidence.Claim, evidence.ReproCmd, evidence.Content, marshalEvidenceMeta(evidence.Meta),
				evidence.Path, evidence.SHA256, evidence.Size, evidence.SourceTool, evidence.Host,
				evidence.Trust, evidence.RedactionState, evidence.VerificationStatus,
				evidence.VerifierRunID, evidence.RuntimeID, evidence.ViaRuntimeID,
				ms(evidence.CapturedAt), ms(evidence.CreatedAt))
			return ierr
		}
		if strings.TrimSpace(existingTask) != evidence.TaskID {
			return fmt.Errorf("evidence %s belongs to another task", evidence.ID)
		}
		// Preserve the original creation time so evidence ordering stays stable
		// across reruns; content/meta are refreshed to the latest receipt.
		if existingCreated > 0 {
			evidence.CreatedAt = fromMS(existingCreated)
		}
		_, uerr := tx.ExecContext(ctx, `UPDATE evidence SET
			finding_id = ?, run_id = ?, session_id = ?, artifact_id = ?, blob_ref = ?, kind = ?, category = ?,
			title = ?, claim = ?, repro_cmd = ?, content = ?, meta_json = ?, path = ?, sha256 = ?, size = ?,
			source_tool = ?, host = ?, trust = ?, redaction_state = ?, runtime_id = ?, via_runtime_id = ?,
			captured_at = ?
			WHERE id = ? AND task_id = ?`,
			evidence.FindingID, evidence.RunID, evidence.SessionID, evidence.ArtifactID, evidence.BlobRef,
			evidence.Kind, evidence.Category, evidence.Title, evidence.Claim, evidence.ReproCmd,
			evidence.Content, marshalEvidenceMeta(evidence.Meta), evidence.Path, evidence.SHA256, evidence.Size,
			evidence.SourceTool, evidence.Host, evidence.Trust, evidence.RedactionState,
			evidence.RuntimeID, evidence.ViaRuntimeID, ms(evidence.CapturedAt), evidence.ID, evidence.TaskID)
		return uerr
	})
	if err != nil {
		return Evidence{}, err
	}
	_ = s.SyncEvidenceDocument(ctx, evidence.TaskID, evidence.ID)
	_, _ = s.RecordTopologyMutation(ctx, TopologyMutationEvent{
		TaskID:       evidence.TaskID,
		Kind:         "oracle_evidence_upserted",
		EvidenceID:   evidence.ID,
		SessionID:    evidence.SessionID,
		RuntimeID:    evidence.RuntimeID,
		ViaRuntimeID: evidence.ViaRuntimeID,
		Summary:      evidence.Title,
	})
	return evidence, nil
}

// truncateOracleDetail bounds an error string in a validation message.
func truncateOracleDetail(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	if max <= 1 {
		return s[:max]
	}
	return s[:max-1] + "…"
}
