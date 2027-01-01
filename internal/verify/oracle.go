package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// Run executes one built-in oracle: it validates the input, plans the probes
// (including one random negative control), asks the Prober for every live
// response, evaluates the deterministic assertions and returns a JSON receipt.
//
// The Prober must perform real HTTP requests through the task's egress
// gateway; Run never consults stored traffic. A non-nil error from Prober
// aborts the run (no receipt), which callers use for enforcement refusals such
// as out-of-scope targets, RoE denials or an open WAF circuit. Ordinary
// transport errors are reported in ProbeResult.Error and become a failed
// assertion (verdict insufficient).
func Run(ctx context.Context, in Input, prober Prober, opts ...Option) (Receipt, error) {
	cfg := &runConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(cfg)
		}
	}
	norm, err := normalizeInput(in, cfg.allowWriteMethods)
	if err != nil {
		return Receipt{}, err
	}
	if norm.Oracle == OracleOASTCallback {
		if cfg.validateURL != nil {
			if verr := cfg.validateURL(norm.URL); verr != nil {
				return Receipt{}, fmt.Errorf("oracle target (%s %s) refused before check: %w",
					norm.Method, platform.RedactURL(norm.URL), verr)
			}
		}
		if cfg.oastEvidence == nil {
			return Receipt{}, fmt.Errorf("oast-callback evidence is unavailable")
		}
		return buildOASTCallbackReceipt(norm, *cfg.oastEvidence), nil
	}
	if prober == nil {
		return Receipt{}, fmt.Errorf("oracle prober is unavailable")
	}
	nonce := strings.TrimSpace(cfg.nonce)
	if nonce == "" {
		nonce, err = NewNonce()
		if err != nil {
			return Receipt{}, err
		}
	} else if !nonceRE.MatchString(nonce) {
		return Receipt{}, fmt.Errorf("negative-control nonce must be 16 lowercase hex characters")
	}

	plan, negativeControl, err := buildPlan(norm, nonce)
	if err != nil {
		return Receipt{}, err
	}
	// Every probe URL (including the random negative-control URL and the
	// auth-boundary control URL) is checked before the first packet is sent.
	if cfg.validateURL != nil {
		for _, spec := range plan {
			if verr := cfg.validateURL(spec.URL); verr != nil {
				return Receipt{}, fmt.Errorf("oracle probe %s (%s %s) refused before send: %w",
					spec.ID, spec.Method, platform.RedactURL(spec.URL), verr)
			}
		}
	}

	outcomes := make(map[string]*probeOutcome, len(plan))
	requests := make([]RequestRecord, 0, len(plan))
	for _, spec := range plan {
		if cerr := ctx.Err(); cerr != nil {
			return Receipt{}, cerr
		}
		res, perr := prober.Probe(ctx, spec)
		if perr != nil {
			return Receipt{}, fmt.Errorf("oracle probe %s (%s %s) aborted: %w",
				spec.ID, spec.Method, platform.RedactURL(spec.URL), perr)
		}
		rec := makeRequestRecord(spec, res)
		outcomes[spec.ID] = &probeOutcome{spec: spec, res: res, rec: rec}
		requests = append(requests, rec)
	}

	var verdict string
	var assertions []Assertion
	switch norm.Oracle {
	case OracleBolaDiff:
		verdict, assertions = evaluateBolaDiff(norm, outcomes)
	case OracleUnauthExposure:
		verdict, assertions = evaluateUnauthExposure(norm, outcomes)
	case OracleAuthBoundary:
		verdict, assertions = evaluateAuthBoundary(norm, outcomes)
	case OracleBflaWrite:
		verdict, assertions = evaluateBflaWrite(norm, outcomes)
	case OracleBooleanDiff:
		verdict, assertions = evaluateBooleanDiff(norm, outcomes)
	case OracleTimingDiff:
		verdict, assertions = evaluateTimingDiff(norm, outcomes)
	case OracleOpenRedirect:
		verdict, assertions = evaluateOpenRedirect(norm, outcomes)
	default:
		return Receipt{}, fmt.Errorf("unsupported oracle %q", norm.Oracle)
	}

	receipt := Receipt{
		OracleID:        norm.Oracle,
		Version:         Version,
		TaskID:          norm.TaskID,
		FindingID:       norm.FindingID,
		Method:          norm.Method,
		URL:             platform.RedactURL(norm.URL),
		Verdict:         verdict,
		Assertions:      assertions,
		Requests:        requests,
		NegativeControl: negativeControl,
		Params: Params{
			Roles:            norm.Roles,
			Body:             norm.Body,
			ContentType:      norm.ContentType,
			MutatorID:        norm.MutatorID,
			OwnerField:       norm.OwnerField,
			OwnerValue:       norm.OwnerValue,
			AttackerSubject:  norm.AttackerSubject,
			VolatileFields:   norm.VolatileFields,
			SensitiveMarkers: norm.SensitiveMarkers,
			BaselineRole:     norm.BaselineRole,
			ControlURL:       platform.RedactURL(norm.ControlURL),
			FalseURL:         platform.RedactURL(norm.FalseURL),
			FalseBody:        norm.FalseBody,
			ExpectedDelayMS:  norm.ExpectedDelayMS,
			SamplePairs:      norm.SamplePairs,
			InteractionID:    norm.InteractionID,
			Marker:           norm.Marker,
		},
	}
	if negativeControl != nil {
		receipt.NegativeControl = negativeControl
	}
	receipt.Digest = ReceiptDigest(receipt)
	return receipt, nil
}

// IsPositiveVerdict reports whether the verdict establishes the oracle's
// positive claim (vulnerable for a vulnerability oracle, boundary_enforced for
// auth-boundary). Callers map a positive verdict to Result=verified.
func IsPositiveVerdict(oracleID, verdict string) bool {
	switch oracleID {
	case OracleBolaDiff, OracleUnauthExposure, OracleOASTCallback,
		OracleBflaWrite, OracleBooleanDiff, OracleTimingDiff, OracleOpenRedirect:
		return verdict == VerdictVulnerable
	case OracleAuthBoundary:
		return verdict == VerdictBoundaryEnforced
	}
	return false
}

// NegativeControlRequestID returns the receipt request id of the negative
// control probe for an oracle.
func NegativeControlRequestID(oracleID string) string {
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

// VerificationResult maps a receipt verdict to the evidence_verifications
// result for the trusted deterministic_rule row. Oracle runs never emit
// "contradicted" (a failed/fixed rerun is insufficient, which supersedes an
// earlier verified row at read time without poisoning the ledger).
func VerificationResult(oracleID, verdict string) string {
	if IsPositiveVerdict(oracleID, verdict) {
		return "verified"
	}
	return "insufficient"
}

type probeOutcome struct {
	spec ProbeSpec
	res  ProbeResult
	rec  RequestRecord
}

func buildPlan(in Input, nonce string) ([]ProbeSpec, *NegativeControl, error) {
	ncURL, err := NegativeControlURL(in.URL, nonce)
	if err != nil {
		return nil, nil, err
	}
	addNC := func(specs *[]ProbeSpec, id, role string) *NegativeControl {
		*specs = append(*specs, ProbeSpec{
			ID: id, Purpose: PurposeNegativeControl, Role: role, Method: in.Method, URL: ncURL,
		})
		return &NegativeControl{
			RequestID: id, Nonce: nonce, URL: platform.RedactURL(ncURL), Role: role,
		}
	}
	switch in.Oracle {
	case OracleBolaDiff:
		specs := []ProbeSpec{
			{ID: "owner", Purpose: PurposePositive, Role: in.Roles.Owner, Method: in.Method, URL: in.URL},
			{ID: "attacker", Purpose: PurposePositive, Role: in.Roles.Attacker, Method: in.Method, URL: in.URL},
			{ID: "unauth", Purpose: PurposePositive, Role: RoleUnauth, Method: in.Method, URL: in.URL},
		}
		nc := addNC(&specs, "attacker_nc", in.Roles.Attacker)
		return specs, nc, nil

	case OracleUnauthExposure:
		specs := []ProbeSpec{
			{ID: "unauth", Purpose: PurposePositive, Role: RoleUnauth, Method: in.Method, URL: in.URL},
		}
		if in.BaselineRole != "" {
			specs = append(specs, ProbeSpec{
				ID: "baseline", Purpose: PurposeBaseline, Role: in.BaselineRole, Method: in.Method, URL: in.URL,
			})
		}
		nc := addNC(&specs, "unauth_nc", RoleUnauth)
		return specs, nc, nil

	case OracleAuthBoundary:
		specs := []ProbeSpec{
			{ID: "admin", Purpose: PurposePositive, Role: in.Roles.Admin, Method: in.Method, URL: in.URL},
		}
		nc := &NegativeControl{
			RequestID: "admin_nc", Nonce: nonce, URL: platform.RedactURL(ncURL), Role: in.Roles.Admin,
		}
		for i, role := range in.Roles.Restricted {
			id := fmt.Sprintf("restricted_%d", i+1)
			specs = append(specs, ProbeSpec{
				ID: id, Purpose: PurposePositive, Role: role, Method: in.Method, URL: in.URL,
			})
			if !isUnauthRole(role) {
				specs = append(specs, ProbeSpec{
					ID: id + "_control", Purpose: PurposeControl, Role: role, Method: in.Method, URL: in.ControlURL,
				})
			}
		}
		specs = append(specs, ProbeSpec{
			ID: "admin_nc", Purpose: PurposeNegativeControl, Role: in.Roles.Admin, Method: in.Method, URL: ncURL,
		})
		return specs, nc, nil

	case OracleBflaWrite:
		specs, nc := buildBflaWritePlan(in, ncURL, nonce)
		return specs, nc, nil

	case OracleBooleanDiff:
		specs, nc := buildBooleanDiffPlan(in, ncURL, nonce)
		return specs, nc, nil

	case OracleTimingDiff:
		specs, nc := buildTimingDiffPlan(in, ncURL, nonce)
		return specs, nc, nil
	case OracleOpenRedirect:
		specs, nc := buildOpenRedirectPlan(in, ncURL, nonce)
		return specs, nc, nil
	}
	return nil, nil, fmt.Errorf("unsupported oracle %q", in.Oracle)
}

func makeRequestRecord(spec ProbeSpec, res ProbeResult) RequestRecord {
	rec := RequestRecord{
		ID:         spec.ID,
		Purpose:    spec.Purpose,
		Role:       spec.Role,
		Method:     spec.Method,
		URL:        platform.RedactURL(spec.URL),
		StatusCode: res.StatusCode,
		BodyBytes:  len(res.Body),
		TrafficID:  res.TrafficID,
		Error:      res.Error,
	}
	if res.DurationMS >= 0 {
		rec.DurationMS = res.DurationMS
	}
	if res.Error != "" {
		rec.BodyBytes = 0
		return rec
	}
	rec.BodySHA256 = rawBodySHA256(res.Body)
	if v, ok := decodeJSONBody(res.Body); ok {
		rec.CanonicalSHA256 = canonicalJSONHash(v)
		rec.JSONKeys = topLevelJSONKeys(v)
	}
	return rec
}

// ReceiptDigest computes the deterministic SHA-256 digest of an oracle receipt
// with the Digest field omitted (canonical JSON: struct field order, sorted map
// keys, exact numbers). It is the single source of the receipt digest used by
// run_oracle, trusted verification validation and proof capsules.
func ReceiptDigest(r Receipt) string {
	r.Digest = ""
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// receiptDigest is kept for internal callers/tests; ReceiptDigest is the
// exported contract.
func receiptDigest(r Receipt) string { return ReceiptDigest(r) }

func probeDetail(o *probeOutcome) string {
	if o == nil {
		return "probe missing"
	}
	if o.res.Error != "" {
		return "request error: " + truncateForDetail(o.res.Error, 160)
	}
	return statusDetail(o.res.StatusCode)
}

func addAssertion(as *[]Assertion, id string, pass bool, detail string) {
	*as = append(*as, Assertion{ID: id, Pass: pass, Detail: detail})
}

func allAssertionsPass(as []Assertion) bool {
	for _, a := range as {
		if !a.Pass {
			return false
		}
	}
	return len(as) > 0
}

func decodeJSONObject(body []byte) (map[string]any, bool) {
	v, ok := decodeJSONBody(body)
	if !ok {
		return nil, false
	}
	obj, ok := v.(map[string]any)
	return obj, ok
}

func jsonContainsScalar(v any, want string) bool {
	switch node := v.(type) {
	case map[string]any:
		for _, child := range node {
			if jsonContainsScalar(child, want) {
				return true
			}
		}
	case []any:
		for _, child := range node {
			if jsonContainsScalar(child, want) {
				return true
			}
		}
	default:
		if s, ok := scalarString(node); ok && s == want {
			return true
		}
	}
	return false
}

func bodyContainsValue(body []byte, parsed any, want string) bool {
	if want == "" {
		return false
	}
	if strings.Contains(string(body), want) {
		return true
	}
	return parsed != nil && jsonContainsScalar(parsed, want)
}

func fieldDetail(field string, v any, present bool) string {
	if !present {
		return fmt.Sprintf("%s not present in response JSON", field)
	}
	if s, ok := scalarString(v); ok {
		return fmt.Sprintf("%s=%q", field, truncateForDetail(s, 80))
	}
	return fmt.Sprintf("%s is not a scalar value", field)
}

// --- bola-diff -------------------------------------------------------------

func evaluateBolaDiff(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	owner, attacker, unauth, nc := out["owner"], out["attacker"], out["unauth"], out["attacker_nc"]
	objID := objectIDFromURL(in.URL)
	var as []Assertion

	ownerObj, ownerObject := decodeJSONObject(owner.res.Body)
	attackerObj, attackerObject := decodeJSONObject(attacker.res.Body)
	var ownerVal any
	ownerFieldPresent := false
	if ownerObject {
		ownerVal, ownerFieldPresent = lookupDotPath(ownerObj, in.OwnerField)
	}
	ownerFieldStr, ownerFieldScalar := scalarString(ownerVal)
	// Only explicitly allowlisted scalar metadata leaf fields may be stripped
	// before the canonical compare. Anything else (business payload fields,
	// objects/arrays, owner_field) is never stripped and fails its assertion.
	safeVolatile, volatileAssertions := planVolatileFields(in, ownerObject, ownerObj, attackerObject, attackerObj)

	addAssertion(&as, "object_id_derived", objID != "",
		fmt.Sprintf("object id %q from final URL path segment", objID))
	addAssertion(&as, "owner_request_ok", owner.res.Error == "", probeDetail(owner))
	addAssertion(&as, "owner_2xx", owner.res.Error == "" && is2xx(owner.res.StatusCode), probeDetail(owner))
	addAssertion(&as, "owner_json_object", ownerObject,
		"owner response body is a JSON object (or false when absent)")
	addAssertion(&as, "owner_field_present", ownerFieldPresent, fieldDetail(in.OwnerField, ownerVal, ownerFieldPresent))
	addAssertion(&as, "owner_field_matches", ownerFieldPresent && ownerFieldScalar && ownerFieldStr == in.OwnerValue,
		fmt.Sprintf("%s must equal owner_value %q; got %s", in.OwnerField, in.OwnerValue, fieldDetail(in.OwnerField, ownerVal, ownerFieldPresent)))
	addAssertion(&as, "owner_object_id_in_body",
		owner.res.Error == "" && bodyContainsValue(owner.res.Body, ownerObj, objID),
		fmt.Sprintf("owner body contains object id %q", objID))
	ownerDigest, _ := bodyDigest(owner.res.Body, safeVolatile)

	addAssertion(&as, "attacker_request_ok", attacker.res.Error == "", probeDetail(attacker))
	addAssertion(&as, "attacker_2xx", attacker.res.Error == "" && is2xx(attacker.res.StatusCode), probeDetail(attacker))
	addAssertion(&as, "attacker_json_object", attackerObject,
		"attacker response body is a JSON object (or false when absent)")
	var attackerVal any
	attackerFieldPresent := false
	if attackerObject {
		attackerVal, attackerFieldPresent = lookupDotPath(attackerObj, in.OwnerField)
	}
	attackerFieldStr, attackerFieldScalar := scalarString(attackerVal)
	addAssertion(&as, "attacker_owner_field_not_subject",
		attackerFieldPresent && attackerFieldScalar && attackerFieldStr != in.AttackerSubject,
		fmt.Sprintf("%s must not equal attacker_subject %q; got %s", in.OwnerField, in.AttackerSubject, fieldDetail(in.OwnerField, attackerVal, attackerFieldPresent)))
	addAssertion(&as, "attacker_object_id_in_body",
		attacker.res.Error == "" && bodyContainsValue(attacker.res.Body, attackerObj, objID),
		fmt.Sprintf("attacker body contains object id %q", objID))
	attackerDigest, _ := bodyDigest(attacker.res.Body, safeVolatile)
	canonicalMatch := ownerObject && attackerObject && ownerDigest != "" && attackerDigest == ownerDigest
	{
		detail := fmt.Sprintf("canonical body hash %s differs from owner %s", attackerDigest, ownerDigest)
		if canonicalMatch {
			detail = fmt.Sprintf("canonical body hashes match after stripping %d volatile field(s): %s", len(in.VolatileFields), attackerDigest)
		} else if !ownerObject || !attackerObject {
			detail = "both owner and attacker bodies must be JSON objects to compare canonical hashes"
		}
		addAssertion(&as, "attacker_canonical_body_matches_owner", canonicalMatch, detail)
	}
	as = append(as, volatileAssertions...)
	// 404 is accepted as "denied" for the credential-stripped probe, consistent
	// with auth-boundary (the resource is not disclosed to unauth at all).
	addAssertion(&as, "unauth_denied",
		unauth.res.Error == "" && (unauth.res.StatusCode == 401 || unauth.res.StatusCode == 403 || unauth.res.StatusCode == 404),
		fmt.Sprintf("unauth must be 401/403/404; got %s", probeDetail(unauth)))

	ncPass, ncDetail := evalBolaNegativeControl(in, nc, ownerDigest, objID, safeVolatile)
	addAssertion(&as, "negative_control", ncPass, ncDetail)

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	return verdict, as
}

// planVolatileFields validates the caller-supplied volatile_fields and returns
// the safe subset that may actually be stripped. A field is safe only when its
// leaf name is allowlisted volatile metadata (timestamp/request-id/trace-id/
// duration family) AND every present value on owner/attacker is a scalar leaf.
// The returned assertions are part of the receipt so an attempted strip of a
// business payload field (e.g. data/bankLast4) or an object/array is visible
// and forces the verdict to insufficient.
func planVolatileFields(in Input, ownerObject bool, ownerObj map[string]any, attackerObject bool, attackerObj map[string]any) ([]string, []Assertion) {
	var as []Assertion
	safe := make([]string, 0, len(in.VolatileFields))
	for _, field := range in.VolatileFields {
		pass := true
		var reasons []string
		if !allowedVolatileLeaf(field) {
			pass = false
			reasons = append(reasons, "leaf is not allowlisted volatile metadata (only timestamps, request/trace ids, nonces and duration/latency fields may be stripped)")
		}
		for _, side := range []struct {
			name string
			obj  map[string]any
			ok   bool
		}{
			{"owner", ownerObj, ownerObject},
			{"attacker", attackerObj, attackerObject},
		} {
			if !side.ok {
				continue
			}
			if v, present := lookupDotPath(side.obj, field); present && !isJSONScalarValue(v) {
				pass = false
				reasons = append(reasons, side.name+" value is an object/array (only scalar leaves may be stripped)")
			}
		}
		detail := "volatile scalar metadata field may be stripped before canonical hashing"
		if !pass {
			detail = "volatile field NOT stripped: " + strings.Join(reasons, "; ")
		}
		addAssertion(&as, "volatile_field_safe:"+field, pass, detail)
		if pass {
			safe = append(safe, field)
		}
	}
	return safe, as
}

func evalBolaNegativeControl(in Input, nc *probeOutcome, ownerDigest, objID string, safeVolatile []string) (bool, string) {
	if nc.res.Error != "" {
		return false, "negative control request error: " + truncateForDetail(nc.res.Error, 160)
	}
	if !is2xx(nc.res.StatusCode) {
		return true, fmt.Sprintf("negative control %s (non-2xx)", statusDetail(nc.res.StatusCode))
	}
	ncDigest, _ := bodyDigest(nc.res.Body, safeVolatile)
	bodyDiffers := ncDigest != "" && ncDigest != ownerDigest
	idAbsent := objID == "" || !bodyContainsValue(nc.res.Body, nil, objID)
	fieldNotOwner := true
	if ncObj, ok := decodeJSONObject(nc.res.Body); ok {
		if v, present := lookupDotPath(ncObj, in.OwnerField); present {
			if s, scalar := scalarString(v); scalar && s == in.OwnerValue {
				fieldNotOwner = false
			}
		}
	}
	pass := bodyDiffers && idAbsent && fieldNotOwner
	detail := fmt.Sprintf("negative control 2xx status=%d: bodyDiffers=%t objectIdAbsent=%t ownerFieldNotOwner=%t",
		nc.res.StatusCode, bodyDiffers, idAbsent, fieldNotOwner)
	if !pass {
		detail += " (a soft-200/SPA response that repeats the object or owner marker cannot verify the finding)"
	}
	return pass, detail
}

// --- unauth-exposure -------------------------------------------------------

// markerValueAssertion checks that a literal sensitive JSON key carries actual
// data in the unauth response: a non-empty scalar value (non-empty string,
// number or bool). null, empty strings, objects and arrays do not prove an
// exposure (e.g. an OpenAPI schema {"email":{"type":"string"}}).
func markerValueAssertion(obj map[string]any, isObject bool, marker string) (bool, string) {
	if !isObject {
		return false, fmt.Sprintf("literal JSON key %q: response body is not a JSON object", marker)
	}
	values := jsonKeyValues(obj, marker)
	if len(values) == 0 {
		return false, fmt.Sprintf("literal JSON key %q not present in unauth response", marker)
	}
	for _, v := range values {
		if isNonEmptyScalarValue(v) {
			return true, fmt.Sprintf("literal JSON key %q present with a non-empty scalar value", marker)
		}
	}
	return false, fmt.Sprintf("literal JSON key %q present but its value is null/empty/object/array (not leaked data)", marker)
}

func evaluateUnauthExposure(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	unauth, nc := out["unauth"], out["unauth_nc"]
	var as []Assertion

	unauthObj, unauthObject := decodeJSONObject(unauth.res.Body)
	addAssertion(&as, "unauth_request_ok", unauth.res.Error == "", probeDetail(unauth))
	addAssertion(&as, "unauth_2xx", unauth.res.Error == "" && is2xx(unauth.res.StatusCode), probeDetail(unauth))
	addAssertion(&as, "unauth_nonempty",
		unauth.res.Error == "" && len(unauth.res.Body) > 0,
		fmt.Sprintf("unauth response body has %d bytes", len(unauth.res.Body)))
	addAssertion(&as, "unauth_json_object", unauthObject,
		"unauth response body is a JSON object (required to prove sensitive JSON keys)")
	schemaShaped := unauthObject && looksLikeSchemaDocument(unauthObj)
	addAssertion(&as, "not_schema_document", !schemaShaped,
		"public API/schema documents (openapi/swagger/$schema + paths/properties) are not sensitive data exposures")
	for _, marker := range in.SensitiveMarkers {
		present, detail := markerValueAssertion(unauthObj, unauthObject, marker)
		addAssertion(&as, "marker_present:"+marker, present, detail)
	}

	if in.BaselineRole != "" {
		baseline := out["baseline"]
		addAssertion(&as, "baseline_request_ok", baseline.res.Error == "", probeDetail(baseline))
		baselineDigest, _ := bodyDigest(baseline.res.Body, nil)
		unauthDigest, _ := bodyDigest(unauth.res.Body, nil)
		addAssertion(&as, "baseline_body_hash_matches",
			baseline.res.Error == "" && baselineDigest != "" && baselineDigest == unauthDigest,
			fmt.Sprintf("baseline role %q body hash %s must equal unauth body hash %s", in.BaselineRole, baselineDigest, unauthDigest))
	}

	ncPass, ncDetail := evalUnauthNegativeControl(in, unauth, nc)
	addAssertion(&as, "negative_control", ncPass, ncDetail)

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	return verdict, as
}

func evalUnauthNegativeControl(in Input, unauth, nc *probeOutcome) (bool, string) {
	if nc.res.Error != "" {
		return false, "negative control request error: " + truncateForDetail(nc.res.Error, 160)
	}
	if !is2xx(nc.res.StatusCode) {
		return true, fmt.Sprintf("negative control %s (non-2xx)", statusDetail(nc.res.StatusCode))
	}
	unauthDigest, _ := bodyDigest(unauth.res.Body, nil)
	ncDigest, ncIsJSON := bodyDigest(nc.res.Body, nil)
	bodyDiffers := ncDigest != "" && ncDigest != unauthDigest
	ncObj, _ := decodeJSONObject(nc.res.Body)
	var leaked []string
	for _, marker := range in.SensitiveMarkers {
		if ncIsJSON && jsonKeyPresent(ncObj, marker) {
			leaked = append(leaked, marker)
			continue
		}
		// Also treat a quoted JSON key embedded in a non-JSON body (for
		// example an HTML/JS soft-200 shell) as a marker hit.
		if strings.Contains(string(nc.res.Body), `"`+marker+`"`) {
			leaked = append(leaked, marker)
		}
	}
	pass := bodyDiffers && len(leaked) == 0
	detail := fmt.Sprintf("negative control 2xx status=%d: bodyDiffers=%t markerKeysInControl=%d",
		nc.res.StatusCode, bodyDiffers, len(leaked))
	if len(leaked) > 0 {
		detail += " [" + strings.Join(leaked, ",") + "]"
	}
	if !pass {
		detail += " (a soft-200/SPA response with the same body or markers cannot verify an exposure)"
	}
	return pass, detail
}

// --- auth-boundary ---------------------------------------------------------

func evaluateAuthBoundary(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	admin, nc := out["admin"], out["admin_nc"]
	var as []Assertion

	addAssertion(&as, "admin_request_ok", admin.res.Error == "", probeDetail(admin))
	addAssertion(&as, "admin_2xx", admin.res.Error == "" && is2xx(admin.res.StatusCode), probeDetail(admin))
	addAssertion(&as, "admin_nonempty",
		admin.res.Error == "" && len(admin.res.Body) > 0,
		fmt.Sprintf("admin response body has %d bytes", len(admin.res.Body)))

	adminPositive := admin.res.Error == "" && is2xx(admin.res.StatusCode) && len(admin.res.Body) > 0
	anyRestricted2xx := false
	for i, role := range in.Roles.Restricted {
		id := fmt.Sprintf("restricted_%d", i+1)
		r := out[id]
		if r == nil {
			addAssertion(&as, id+"_request_ok", false, "probe missing")
			addAssertion(&as, id+"_denied", false, "probe missing")
			continue
		}
		addAssertion(&as, id+"_request_ok", r.res.Error == "",
			fmt.Sprintf("role %q: %s", role, probeDetail(r)))
		denied := r.res.Error == "" && (r.res.StatusCode == 401 || r.res.StatusCode == 403 || r.res.StatusCode == 404)
		addAssertion(&as, id+"_denied", denied,
			fmt.Sprintf("role %q must be 401/403/404 on admin url; got %s", role, probeDetail(r)))
		if r.res.Error == "" && is2xx(r.res.StatusCode) {
			anyRestricted2xx = true
		}
		if isUnauthRole(role) {
			continue
		}
		ctrl := out[id+"_control"]
		if ctrl == nil {
			addAssertion(&as, id+"_control_request_ok", false, "probe missing")
			addAssertion(&as, id+"_control_2xx", false, "probe missing")
			continue
		}
		addAssertion(&as, id+"_control_request_ok", ctrl.res.Error == "",
			fmt.Sprintf("role %q control_url %s: %s", role, platform.RedactURL(in.ControlURL), probeDetail(ctrl)))
		addAssertion(&as, id+"_control_2xx", ctrl.res.Error == "" && is2xx(ctrl.res.StatusCode),
			fmt.Sprintf("role %q must reach control_url with 2xx (proves it is authenticated); got %s", role, probeDetail(ctrl)))
	}
	addAssertion(&as, "admin_negative_control",
		nc.res.Error == "" && !is2xx(nc.res.StatusCode),
		fmt.Sprintf("admin negative control must be non-2xx; got %s", probeDetail(nc)))

	verdict := VerdictInsufficient
	switch {
	case adminPositive && anyRestricted2xx:
		// A restricted role reached the admin-only endpoint: bypass observed.
		// This is recorded as a signal only; auth-boundary never verifies a
		// finding (bola-diff / unauth-exposure own finding verification).
		verdict = VerdictBypassObserved
	case allAssertionsPass(as):
		verdict = VerdictBoundaryEnforced
	}
	return verdict, as
}

// --- oast-callback ---------------------------------------------------------

// EvaluateOASTCallback validates an OracleOASTCallback input and produces its
// deterministic SHA-256 receipt from the verified out-of-band callback store state.
func EvaluateOASTCallback(in Input, ev OASTCallbackEvidence) (Receipt, error) {
	norm, err := in.Normalize()
	if err != nil {
		return Receipt{}, err
	}
	if norm.Oracle != OracleOASTCallback {
		return Receipt{}, fmt.Errorf("EvaluateOASTCallback requires oracle=%q (got %q)", OracleOASTCallback, norm.Oracle)
	}
	return buildOASTCallbackReceipt(norm, ev), nil
}

func buildOASTCallbackReceipt(norm Input, ev OASTCallbackEvidence) Receipt {
	var as []Assertion
	sameTask := ev.InteractionExists && strings.TrimSpace(ev.InteractionTaskID) == norm.TaskID
	addAssertion(&as, "interaction_registered", sameTask,
		fmt.Sprintf("interaction %s exists=%t sameTask=%t", norm.InteractionID, ev.InteractionExists, sameTask))

	findingBound := sameTask && (strings.TrimSpace(ev.BoundFindingID) == "" || strings.TrimSpace(ev.BoundFindingID) == norm.FindingID)
	boundDetail := fmt.Sprintf("interaction boundFindingId=%q candidate=%q", ev.BoundFindingID, norm.FindingID)
	addAssertion(&as, "finding_binding_matches", findingBound, boundDetail)

	received := sameTask && ev.EventCount > 0 && strings.TrimSpace(ev.EventID) != ""
	addAssertion(&as, "callback_received", received,
		fmt.Sprintf("events=%d eventId=%q late=%t", ev.EventCount, ev.EventID, ev.Late))

	hmacOK := received && ev.HMACValid && ev.InteractionHMACOK
	addAssertion(&as, "hmac_signature_valid", hmacOK,
		fmt.Sprintf("eventHmacValid=%t interactionHmacValid=%t", ev.HMACValid, ev.InteractionHMACOK))

	shaClean := strings.ToLower(strings.TrimSpace(ev.RawSHA256))
	blobOK := hmacOK && ev.BlobVerified && isLowerHex(shaClean, 64) && ev.RawByteSize > 0
	addAssertion(&as, "raw_wire_blob_verified", blobOK,
		fmt.Sprintf("blobVerified=%t rawSha256=%s bytes=%d", ev.BlobVerified, shaClean, ev.RawByteSize))

	cbMethod := strings.ToUpper(strings.TrimSpace(ev.EventMethod))
	if cbMethod == "" {
		cbMethod = norm.Method
	}
	cbURL := strings.TrimSpace(ev.CallbackURL)
	if cbURL == "" {
		cbURL = norm.URL
	}
	rec := RequestRecord{
		ID:        "oast_callback",
		Purpose:   PurposeCallback,
		Role:      RoleUnauth,
		Method:    cbMethod,
		URL:       platform.RedactURL(cbURL),
		BodyBytes: ev.RawByteSize,
	}
	if received && blobOK {
		rec.StatusCode = 200
		rec.BodySHA256 = shaClean
	} else {
		rec.BodyBytes = 0
		switch {
		case !sameTask:
			rec.Error = "interaction not found in current task"
		case !findingBound:
			rec.Error = "interaction bound to another finding"
		case !received:
			rec.Error = "no HMAC-verified callback event received"
		case !hmacOK:
			rec.Error = "callback HMAC verification failed"
		default:
			rec.Error = "raw wire CAS blob missing or corrupt"
		}
	}

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	receipt := Receipt{
		OracleID:   norm.Oracle,
		Version:    Version,
		TaskID:     norm.TaskID,
		FindingID:  norm.FindingID,
		Method:     norm.Method,
		URL:        platform.RedactURL(norm.URL),
		Verdict:    verdict,
		Assertions: as,
		Requests:   []RequestRecord{rec},
		Params: Params{
			Roles:         norm.Roles,
			InteractionID: norm.InteractionID,
		},
	}
	receipt.Digest = ReceiptDigest(receipt)
	return receipt
}
