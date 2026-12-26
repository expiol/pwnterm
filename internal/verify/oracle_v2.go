package verify

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	maxOracleProbeBodyBytes = 64 * 1024

	defaultBooleanSamplePairs = 3
	minBooleanSamplePairs     = 3
	maxBooleanSamplePairs     = 5

	defaultTimingSamplePairs = 4
	minTimingSamplePairs     = 4
	maxTimingSamplePairs     = 6

	defaultExpectedDelayMS = 2000
	minExpectedDelayMS     = 1000
	maxExpectedDelayMS     = 15000
)

// --- input validation ------------------------------------------------------

func validateBflaWriteInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for bfla-write: report the candidate finding first, then run the oracle against it")
	}
	if len(in.Body) > maxOracleProbeBodyBytes {
		return fmt.Errorf("body exceeds maximum oracle probe size (%d bytes)", maxOracleProbeBodyBytes)
	}
	if in.Roles.Admin == "" || in.Roles.Attacker == "" {
		return fmt.Errorf("roles.admin and roles.attacker are required for bfla-write")
	}
	if isUnauthRole(in.Roles.Admin) || isUnauthRole(in.Roles.Attacker) {
		return fmt.Errorf("roles.admin and roles.attacker must be registered (non-unauth) identities for bfla-write")
	}
	if strings.EqualFold(in.Roles.Admin, in.Roles.Attacker) {
		return fmt.Errorf("roles.admin and roles.attacker must be distinct roles (both %q)", in.Roles.Admin)
	}
	if isPrivilegedRoleName(in.Roles.Attacker) {
		return fmt.Errorf("roles.attacker %q looks like a privileged/superset role (admin/admin*/superadmin/root); a privileged role invoking a mutation is expected authorization, not BFLA, so bfla-write rejects it — use a non-privileged attacker role", in.Roles.Attacker)
	}
	if in.Roles.Owner != "" || len(in.Roles.Restricted) > 0 {
		return fmt.Errorf("roles.owner/roles.restricted are not valid for bfla-write; use roles.admin + roles.attacker")
	}
	if in.OwnerField != "" || in.OwnerValue != "" || in.AttackerSubject != "" {
		return fmt.Errorf("owner_field/owner_value/attacker_subject are only valid for bola-diff")
	}
	if len(in.SensitiveMarkers) > 0 || in.BaselineRole != "" {
		return fmt.Errorf("sensitive_markers/baseline_role are not valid for bfla-write")
	}
	if in.ControlURL != "" {
		return fmt.Errorf("control_url is not valid for bfla-write")
	}
	if in.FalseURL != "" || in.FalseBody != "" || in.ExpectedDelayMS != 0 || in.SamplePairs != 0 {
		return fmt.Errorf("false_url/false_body/expected_delay_ms/sample_pairs are not valid for bfla-write")
	}
	return nil
}

func validateSameEndpointURL(baseRaw, peerRaw, fieldName string) error {
	if _, err := validateTargetURL(peerRaw); err != nil {
		return fmt.Errorf("%s: %w", fieldName, err)
	}
	bs, bh, bp, berr := normalizeTargetForMatch(baseRaw)
	if berr != nil {
		return fmt.Errorf("url: %w", berr)
	}
	ps, ph, pp, perr := normalizeTargetForMatch(peerRaw)
	if perr != nil {
		return fmt.Errorf("%s: %w", fieldName, perr)
	}
	if bs != ps || bh != ph || bp != pp {
		return fmt.Errorf("%s %s must match url %s in scheme, host and normalized path (only query parameters may differ)",
			fieldName, platform.RedactURL(peerRaw), platform.RedactURL(baseRaw))
	}
	return nil
}

func validateDifferentialRole(in *Input, oracleName string) error {
	if in.Roles.Owner != "" || in.Roles.Admin != "" || len(in.Roles.Restricted) > 0 {
		return fmt.Errorf("roles.owner/roles.admin/roles.restricted are not valid for %s (use optional roles.attacker or baseline_role)", oracleName)
	}
	if in.Roles.Attacker != "" && in.BaselineRole != "" &&
		!strings.EqualFold(normalizeRole(in.Roles.Attacker), in.BaselineRole) {
		return fmt.Errorf("specify at most one of roles.attacker or baseline_role for %s", oracleName)
	}
	if in.Roles.Attacker != "" {
		in.Roles.Attacker = normalizeRole(in.Roles.Attacker)
	} else if in.BaselineRole == "" {
		in.BaselineRole = RoleUnauth
	}
	return nil
}

func differentialRole(in Input) string {
	if in.Roles.Attacker != "" {
		return normalizeRole(in.Roles.Attacker)
	}
	if in.BaselineRole != "" {
		return normalizeRole(in.BaselineRole)
	}
	return RoleUnauth
}

func validateBooleanDiffInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for boolean-diff: report the candidate finding first, then run the oracle against it")
	}
	if len(in.Body) > maxOracleProbeBodyBytes || len(in.FalseBody) > maxOracleProbeBodyBytes {
		return fmt.Errorf("body/false_body exceeds maximum oracle probe size (%d bytes)", maxOracleProbeBodyBytes)
	}
	if in.FalseURL == "" && in.FalseBody == "" {
		return fmt.Errorf("false_url or false_body is required for boolean-diff")
	}
	if in.Method == http.MethodGet && (in.Body != "" || in.FalseBody != "") {
		return fmt.Errorf("body and false_body require method POST for boolean-diff")
	}
	if in.Method == http.MethodPost && in.Body == "" && in.FalseBody == "" {
		return fmt.Errorf("POST boolean-diff requires body and/or false_body")
	}
	if in.FalseURL != "" {
		if err := validateSameEndpointURL(in.URL, in.FalseURL, "false_url"); err != nil {
			return err
		}
		if in.FalseURL == in.URL && in.FalseBody == in.Body {
			return fmt.Errorf("false_url or false_body must differ from url/body for boolean-diff")
		}
	} else if in.FalseBody == in.Body {
		return fmt.Errorf("false_body must differ from body when false_url is not set")
	}
	if err := validateDifferentialRole(in, OracleBooleanDiff); err != nil {
		return err
	}
	if in.SamplePairs < 0 {
		return fmt.Errorf("sample_pairs must not be negative (got %d)", in.SamplePairs)
	}
	if in.SamplePairs == 0 {
		in.SamplePairs = defaultBooleanSamplePairs
	} else if in.SamplePairs < minBooleanSamplePairs {
		in.SamplePairs = minBooleanSamplePairs
	} else if in.SamplePairs > maxBooleanSamplePairs {
		in.SamplePairs = maxBooleanSamplePairs
	}
	if in.OwnerField != "" || in.OwnerValue != "" || in.AttackerSubject != "" {
		return fmt.Errorf("owner_field/owner_value/attacker_subject are only valid for bola-diff")
	}
	if len(in.SensitiveMarkers) > 0 {
		return fmt.Errorf("sensitive_markers is only valid for unauth-exposure")
	}
	if in.ControlURL != "" {
		return fmt.Errorf("control_url is not valid for boolean-diff (use false_url)")
	}
	if in.ExpectedDelayMS != 0 {
		return fmt.Errorf("expected_delay_ms is only valid for timing-diff")
	}
	return nil
}

func validateTimingDiffInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for timing-diff: report the candidate finding first, then run the oracle against it")
	}
	if len(in.Body) > maxOracleProbeBodyBytes || len(in.FalseBody) > maxOracleProbeBodyBytes {
		return fmt.Errorf("body/false_body exceeds maximum oracle probe size (%d bytes)", maxOracleProbeBodyBytes)
	}
	if in.Method == http.MethodGet && (in.Body != "" || in.FalseBody != "") {
		return fmt.Errorf("body and false_body require method POST for timing-diff")
	}
	if in.ControlURL != "" && in.FalseURL != "" && in.ControlURL != in.FalseURL {
		return fmt.Errorf("specify at most one of control_url or false_url for timing-diff")
	}
	baseURL := in.ControlURL
	baseField := "control_url"
	if baseURL == "" {
		baseURL = in.FalseURL
		baseField = "false_url"
	}
	if baseURL == "" && in.FalseBody == "" {
		return fmt.Errorf("control_url (or false_url / false_body) is required for timing-diff")
	}
	if baseURL != "" {
		if err := validateSameEndpointURL(in.URL, baseURL, baseField); err != nil {
			return err
		}
		if baseURL == in.URL && in.FalseBody == in.Body {
			return fmt.Errorf("%s or false_body must differ from url/body for timing-diff", baseField)
		}
	} else if in.FalseBody == in.Body {
		return fmt.Errorf("false_body must differ from body when control_url/false_url is not set")
	}
	if err := validateDifferentialRole(in, OracleTimingDiff); err != nil {
		return err
	}
	if in.ExpectedDelayMS == 0 {
		in.ExpectedDelayMS = defaultExpectedDelayMS
	} else if in.ExpectedDelayMS < minExpectedDelayMS || in.ExpectedDelayMS > maxExpectedDelayMS {
		return fmt.Errorf("expected_delay_ms must be between %d and %d (got %d)",
			minExpectedDelayMS, maxExpectedDelayMS, in.ExpectedDelayMS)
	}
	if in.SamplePairs < 0 {
		return fmt.Errorf("sample_pairs must not be negative (got %d)", in.SamplePairs)
	}
	if in.SamplePairs == 0 {
		in.SamplePairs = defaultTimingSamplePairs
	} else if in.SamplePairs < minTimingSamplePairs {
		in.SamplePairs = minTimingSamplePairs
	} else if in.SamplePairs > maxTimingSamplePairs {
		in.SamplePairs = maxTimingSamplePairs
	}
	if in.OwnerField != "" || in.OwnerValue != "" || in.AttackerSubject != "" {
		return fmt.Errorf("owner_field/owner_value/attacker_subject are only valid for bola-diff")
	}
	if len(in.SensitiveMarkers) > 0 {
		return fmt.Errorf("sensitive_markers is only valid for unauth-exposure")
	}
	if len(in.VolatileFields) > 0 {
		return fmt.Errorf("volatile_fields is not used by timing-diff")
	}
	return nil
}

// --- probe planning --------------------------------------------------------

func buildBflaWritePlan(in Input, ncURL, nonce string) ([]ProbeSpec, *NegativeControl) {
	specs := []ProbeSpec{
		{
			ID: "admin", Purpose: PurposeBaseline, Role: in.Roles.Admin,
			Method: in.Method, URL: in.URL, Body: in.Body, ContentType: in.ContentType,
		},
		{
			ID: "attacker", Purpose: PurposePositive, Role: in.Roles.Attacker,
			Method: in.Method, URL: in.URL, Body: in.Body, ContentType: in.ContentType,
		},
		{
			ID: "attacker_nc", Purpose: PurposeNegativeControl, Role: in.Roles.Attacker,
			Method: in.Method, URL: ncURL, Body: in.Body, ContentType: in.ContentType,
		},
	}
	nc := &NegativeControl{
		RequestID: "attacker_nc",
		Nonce:     nonce,
		URL:       platform.RedactURL(ncURL),
		Role:      in.Roles.Attacker,
	}
	return specs, nc
}

func buildBooleanDiffPlan(in Input, ncURL, nonce string) ([]ProbeSpec, *NegativeControl) {
	role := differentialRole(in)
	falseURL := in.FalseURL
	if falseURL == "" {
		falseURL = in.URL
	}
	trueBody := in.Body
	falseBody := in.FalseBody
	if falseBody == "" && in.FalseURL != "" && in.FalseURL != in.URL {
		falseBody = in.Body
	}
	specs := make([]ProbeSpec, 0, in.SamplePairs*2+1)
	for i := 1; i <= in.SamplePairs; i++ {
		specs = append(specs,
			ProbeSpec{
				ID: fmt.Sprintf("true_%d", i), Purpose: PurposePositive, Role: role,
				Method: in.Method, URL: in.URL, Body: trueBody, ContentType: in.ContentType,
			},
			ProbeSpec{
				ID: fmt.Sprintf("false_%d", i), Purpose: PurposeControl, Role: role,
				Method: in.Method, URL: falseURL, Body: falseBody, ContentType: in.ContentType,
			},
		)
	}
	specs = append(specs, ProbeSpec{
		ID: "diff_nc", Purpose: PurposeNegativeControl, Role: role,
		Method: in.Method, URL: ncURL, Body: trueBody, ContentType: in.ContentType,
	})
	nc := &NegativeControl{
		RequestID: "diff_nc",
		Nonce:     nonce,
		URL:       platform.RedactURL(ncURL),
		Role:      role,
	}
	return specs, nc
}

func buildTimingDiffPlan(in Input, ncURL, nonce string) ([]ProbeSpec, *NegativeControl) {
	role := differentialRole(in)
	baseURL := in.ControlURL
	if baseURL == "" {
		baseURL = in.FalseURL
	}
	if baseURL == "" {
		baseURL = in.URL
	}
	delayBody := in.Body
	baseBody := in.FalseBody
	if baseBody == "" && baseURL != in.URL {
		baseBody = in.Body
	}
	specs := make([]ProbeSpec, 0, in.SamplePairs*2+1)
	for i := 1; i <= in.SamplePairs; i++ {
		specs = append(specs,
			ProbeSpec{
				ID: fmt.Sprintf("base_%d", i), Purpose: PurposeBaseline, Role: role,
				Method: in.Method, URL: baseURL, Body: baseBody, ContentType: in.ContentType,
			},
			ProbeSpec{
				ID: fmt.Sprintf("delay_%d", i), Purpose: PurposePositive, Role: role,
				Method: in.Method, URL: in.URL, Body: delayBody, ContentType: in.ContentType,
			},
		)
	}
	specs = append(specs, ProbeSpec{
		ID: "timing_nc", Purpose: PurposeNegativeControl, Role: role,
		Method: in.Method, URL: ncURL, Body: delayBody, ContentType: in.ContentType,
	})
	nc := &NegativeControl{
		RequestID: "timing_nc",
		Nonce:     nonce,
		URL:       platform.RedactURL(ncURL),
		Role:      role,
	}
	return specs, nc
}

// --- evaluation helpers ----------------------------------------------------

type namedJSONObject struct {
	name string
	obj  map[string]any
	ok   bool
}

func planVolatileFieldsForObjects(fields []string, peers []namedJSONObject) ([]string, []Assertion) {
	var as []Assertion
	safe := make([]string, 0, len(fields))
	for _, field := range fields {
		pass := true
		var reasons []string
		if !allowedVolatileLeaf(field) {
			pass = false
			reasons = append(reasons, "leaf is not allowlisted volatile metadata (only timestamps, request/trace ids, nonces and duration/latency fields may be stripped)")
		}
		for _, side := range peers {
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

// hasJSONSoftError inspects a JSON object body for a non-empty root "error" or
// "errors" soft-denial envelope (such as GraphQL HTTP 200 {"errors":[...]} or
// RPC {"error":{"code":"FORBIDDEN"}}). Empty/null/false values (e.g.
// {"data":{...},"errors":null} or {"error":false}) are not treated as denials.
func hasJSONSoftError(body []byte) (bool, string) {
	obj, ok := decodeJSONObject(body)
	if !ok {
		return false, ""
	}
	for _, key := range sortedKeys(obj) {
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower != "error" && lower != "errors" {
			continue
		}
		if isNonEmptyErrorPayload(obj[key]) {
			return true, fmt.Sprintf("root JSON %q contains a non-empty error payload", key)
		}
	}
	return false, ""
}

func isNonEmptyErrorPayload(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return strings.TrimSpace(x) != ""
	case json.Number:
		s := strings.TrimSpace(x.String())
		return s != "" && s != "0"
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

// hasGraphQLNullDataDenial detects silent GraphQL authorization failures where
// the server strips "errors" in production and returns {"data":null} or
// {"data":{"mutationField":null}} while the admin baseline returned non-null
// mutation data.
func hasGraphQLNullDataDenial(adminObj, attackerObj map[string]any) bool {
	if len(attackerObj) != 1 {
		return false
	}
	attData, hasAttData := attackerObj["data"]
	if !hasAttData {
		return false
	}
	admData, hasAdmData := adminObj["data"]
	if !hasAdmData || admData == nil {
		return false
	}
	if attData == nil {
		return true
	}
	admFields, admMap := admData.(map[string]any)
	attFields, attMap := attData.(map[string]any)
	if !admMap || !attMap || len(attFields) == 0 {
		return false
	}
	admHasNonNull := false
	for _, v := range admFields {
		if v != nil {
			admHasNonNull = true
			break
		}
	}
	if !admHasNonNull {
		return false
	}
	for _, v := range attFields {
		if v != nil {
			return false
		}
	}
	return true
}

func allTopLevelKeys(obj map[string]any) []string {
	if len(obj) == 0 {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func canonicalJSONKeyset(v any) []string {
	obj, ok := v.(map[string]any)
	if !ok || len(obj) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var walk func(prefix string, m map[string]any)
	walk = func(prefix string, m map[string]any) {
		for k, child := range m {
			path := k
			if prefix != "" {
				path = prefix + "." + k
			}
			seen[path] = true
			if sub, isMap := child.(map[string]any); isMap {
				walk(path, sub)
			}
		}
	}
	walk("", obj)
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func structuralAcceptanceMatch(adminStatus int, adminObj map[string]any, adminIsObj bool, attackerStatus int, attackerObj map[string]any, attackerIsObj bool, safeVolatile []string) (bool, string) {
	if !adminIsObj || !attackerIsObj {
		return false, "both admin and attacker responses must be JSON objects to establish structural acceptance"
	}
	if hasGraphQLNullDataDenial(adminObj, attackerObj) {
		return false, "attacker GraphQL data payload is null while admin returned non-null data"
	}

	strippedAdmin := stripVolatileFields(adminObj, safeVolatile)
	strippedAttacker := stripVolatileFields(attackerObj, safeVolatile)
	adminKeyset := canonicalJSONKeyset(strippedAdmin)
	attackerKeyset := canonicalJSONKeyset(strippedAttacker)
	if len(adminKeyset) > 0 && equalStringSlices(adminKeyset, attackerKeyset) {
		return true, fmt.Sprintf("identical canonical JSON keyset (%d key path(s)) after stripping %d volatile field(s)",
			len(adminKeyset), len(safeVolatile))
	}

	adminTop := allTopLevelKeys(adminObj)
	attackerTop := allTopLevelKeys(attackerObj)
	if len(adminTop) == 0 || len(attackerTop) == 0 {
		return false, "JSON object has no top-level keys"
	}
	adminSet := make(map[string]bool, len(adminTop))
	for _, k := range adminTop {
		adminSet[k] = true
	}
	intersection := 0
	for _, k := range attackerTop {
		if adminSet[k] {
			intersection++
		}
	}
	union := len(adminTop) + len(attackerTop) - intersection
	pct := 0
	if union > 0 {
		pct = (intersection * 100) / union
	}
	if adminStatus == attackerStatus && intersection > 0 && intersection*2 >= union {
		return true, fmt.Sprintf("same status=%d with top-level JSON key overlap %d/%d (%d%% >= 50%%)",
			attackerStatus, intersection, union, pct)
	}
	return false, fmt.Sprintf("structural mismatch: adminStatus=%d attackerStatus=%d topKeyOverlap=%d/%d (%d%%)",
		adminStatus, attackerStatus, intersection, union, pct)
}

// --- bfla-write ------------------------------------------------------------

func evaluateBflaWrite(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	admin, attacker, nc := out["admin"], out["attacker"], out["attacker_nc"]
	var as []Assertion

	var adminBody, attackerBody []byte
	if admin != nil {
		adminBody = admin.res.Body
	}
	if attacker != nil {
		attackerBody = attacker.res.Body
	}
	adminObj, adminIsObj := decodeJSONObject(adminBody)
	attackerObj, attackerIsObj := decodeJSONObject(attackerBody)
	safeVolatile, volatileAssertions := planVolatileFieldsForObjects(in.VolatileFields, []namedJSONObject{
		{name: "admin", obj: adminObj, ok: adminIsObj},
		{name: "attacker", obj: attackerObj, ok: attackerIsObj},
	})

	adminSoftErr, adminSoftDetail := hasJSONSoftError(adminBody)
	adminOK := admin != nil && admin.res.Error == "" && is2xx(admin.res.StatusCode) && !adminSoftErr
	adminDetail := probeDetail(admin)
	if admin != nil && admin.res.Error == "" && is2xx(admin.res.StatusCode) && adminSoftErr {
		adminDetail = fmt.Sprintf("status=%d soft-denial rejected: %s", admin.res.StatusCode, adminSoftDetail)
	}
	addAssertion(&as, "admin_2xx", adminOK, adminDetail)

	attackerSoftErr, attackerSoftDetail := hasJSONSoftError(attackerBody)
	structOK, structDetail := structuralAcceptanceMatch(
		statusOf(admin), adminObj, adminIsObj,
		statusOf(attacker), attackerObj, attackerIsObj,
		safeVolatile,
	)
	attackerOK := attacker != nil && attacker.res.Error == "" && is2xx(attacker.res.StatusCode) && !attackerSoftErr && adminOK && structOK
	var attackerDetail string
	switch {
	case attacker == nil || attacker.res.Error != "" || !is2xx(attacker.res.StatusCode):
		attackerDetail = probeDetail(attacker)
	case attackerSoftErr:
		attackerDetail = fmt.Sprintf("status=%d soft-denial rejected: %s", attacker.res.StatusCode, attackerSoftDetail)
	case !adminOK:
		attackerDetail = "cannot compare structural acceptance because admin baseline did not succeed"
	default:
		attackerDetail = fmt.Sprintf("status=%d: %s", attacker.res.StatusCode, structDetail)
	}
	addAssertion(&as, "attacker_2xx_accepted", attackerOK, attackerDetail)
	as = append(as, volatileAssertions...)

	ncPass, ncDetail := evalBflaNegativeControl(admin, attacker, nc, safeVolatile)
	addAssertion(&as, "negative_control_rejected", ncPass, ncDetail)

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	return verdict, as
}

func statusOf(o *probeOutcome) int {
	if o == nil {
		return 0
	}
	return o.res.StatusCode
}

func evalBflaNegativeControl(admin, attacker, nc *probeOutcome, safeVolatile []string) (bool, string) {
	if nc == nil {
		return false, "negative control probe missing"
	}
	if nc.res.Error != "" {
		return false, "negative control request error: " + truncateForDetail(nc.res.Error, 160)
	}
	if !is2xx(nc.res.StatusCode) {
		return true, fmt.Sprintf("negative control %s (non-2xx)", statusDetail(nc.res.StatusCode))
	}
	if softErr, softDetail := hasJSONSoftError(nc.res.Body); softErr {
		return true, fmt.Sprintf("negative control 2xx status=%d rejected via soft-error envelope (%s)", nc.res.StatusCode, softDetail)
	}
	ncDigest, _ := bodyDigest(nc.res.Body, safeVolatile)
	var adminDigest, attackerDigest string
	if admin != nil && admin.res.Error == "" {
		adminDigest, _ = bodyDigest(admin.res.Body, safeVolatile)
	}
	if attacker != nil && attacker.res.Error == "" {
		attackerDigest, _ = bodyDigest(attacker.res.Body, safeVolatile)
	}
	distinctFromAttacker := attackerDigest == "" || ncDigest != attackerDigest
	distinctFromAdmin := adminDigest == "" || ncDigest != adminDigest
	pass := ncDigest != "" && distinctFromAttacker && distinctFromAdmin && (attackerDigest != "" || adminDigest != "")
	detail := fmt.Sprintf("negative control 2xx status=%d: distinctCanonicalHash=%t (nc=%s)", nc.res.StatusCode, pass, ncDigest)
	if !pass {
		detail += " (generic soft-200 response matches positive mutation body)"
	}
	return pass, detail
}

// --- boolean-diff ----------------------------------------------------------

type statusHashPair struct {
	status int
	hash   string
}

func evaluateBooleanDiff(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	var as []Assertion

	peers := make([]namedJSONObject, 0, in.SamplePairs*2)
	for i := 1; i <= in.SamplePairs; i++ {
		tID := fmt.Sprintf("true_%d", i)
		if o := out[tID]; o != nil && o.res.Error == "" {
			obj, isObj := decodeJSONObject(o.res.Body)
			peers = append(peers, namedJSONObject{name: tID, obj: obj, ok: isObj})
		}
		fID := fmt.Sprintf("false_%d", i)
		if o := out[fID]; o != nil && o.res.Error == "" {
			obj, isObj := decodeJSONObject(o.res.Body)
			peers = append(peers, namedJSONObject{name: fID, obj: obj, ok: isObj})
		}
	}
	safeVolatile, volatileAssertions := planVolatileFieldsForObjects(in.VolatileFields, peers)

	trueConsistent := in.SamplePairs > 0
	var trueStatus int
	var trueHash string
	var trueFailReason string
	observedTrue := map[statusHashPair]bool{}

	for i := 1; i <= in.SamplePairs; i++ {
		id := fmt.Sprintf("true_%d", i)
		o := out[id]
		if o == nil || o.res.Error != "" {
			trueConsistent = false
			if trueFailReason == "" {
				trueFailReason = fmt.Sprintf("%s failed: %s", id, probeDetail(o))
			}
			continue
		}
		h, _ := bodyDigest(o.res.Body, safeVolatile)
		observedTrue[statusHashPair{status: o.res.StatusCode, hash: h}] = true
		if !is2xx(o.res.StatusCode) {
			trueConsistent = false
			if trueFailReason == "" {
				trueFailReason = fmt.Sprintf("%s returned non-2xx (%s)", id, statusDetail(o.res.StatusCode))
			}
			continue
		}
		if i == 1 {
			trueStatus = o.res.StatusCode
			trueHash = h
			continue
		}
		if o.res.StatusCode != trueStatus || h != trueHash {
			trueConsistent = false
			if trueFailReason == "" {
				trueFailReason = fmt.Sprintf("%s (status=%d hash=%s) drifted from true_1 (status=%d hash=%s)",
					id, o.res.StatusCode, h, trueStatus, trueHash)
			}
		}
	}
	trueDetail := fmt.Sprintf("all %d true probes matched status=%d canonicalHash=%s", in.SamplePairs, trueStatus, trueHash)
	if !trueConsistent {
		trueDetail = trueFailReason
	}
	addAssertion(&as, "true_cluster_consistent", trueConsistent, trueDetail)

	falseDisjoint := in.SamplePairs > 0 && len(observedTrue) > 0
	var falseStatus int
	var falseFailReason string
	for i := 1; i <= in.SamplePairs; i++ {
		id := fmt.Sprintf("false_%d", i)
		o := out[id]
		if o == nil || o.res.Error != "" {
			falseDisjoint = false
			if falseFailReason == "" {
				falseFailReason = fmt.Sprintf("%s failed: %s", id, probeDetail(o))
			}
			continue
		}
		if i == 1 {
			falseStatus = o.res.StatusCode
		} else if o.res.StatusCode != falseStatus {
			falseDisjoint = false
			if falseFailReason == "" {
				falseFailReason = fmt.Sprintf("%s status=%d drifted from false_1 status=%d", id, o.res.StatusCode, falseStatus)
			}
		}
		fh, _ := bodyDigest(o.res.Body, safeVolatile)
		if (trueConsistent && o.res.StatusCode == trueStatus && fh == trueHash) ||
			observedTrue[statusHashPair{status: o.res.StatusCode, hash: fh}] {
			falseDisjoint = false
			if falseFailReason == "" {
				falseFailReason = fmt.Sprintf("%s reproduced true response (status=%d hash=%s)", id, o.res.StatusCode, fh)
			}
		}
	}
	falseDetail := fmt.Sprintf("all %d false probes consistent at status=%d and disjoint from true cluster", in.SamplePairs, falseStatus)
	if !falseDisjoint {
		if falseFailReason == "" {
			falseFailReason = "no valid true cluster baseline to compare against"
		}
		falseDetail = falseFailReason
	}
	addAssertion(&as, "false_cluster_disjoint", falseDisjoint, falseDetail)
	as = append(as, volatileAssertions...)

	nc := out["diff_nc"]
	ncPass := false
	var ncDetail string
	switch {
	case nc == nil:
		ncDetail = "negative control probe missing"
	case nc.res.Error != "":
		ncDetail = "negative control request error: " + truncateForDetail(nc.res.Error, 160)
	case len(observedTrue) == 0:
		ncDetail = "cannot verify disjointness without a valid true probe response"
	default:
		ncHash, _ := bodyDigest(nc.res.Body, safeVolatile)
		matchesTrue := (trueConsistent && nc.res.StatusCode == trueStatus && ncHash == trueHash) ||
			observedTrue[statusHashPair{status: nc.res.StatusCode, hash: ncHash}]
		ncPass = !matchesTrue
		ncDetail = fmt.Sprintf("diff_nc status=%d hash=%s disjointFromTrue=%t", nc.res.StatusCode, ncHash, ncPass)
		if !ncPass {
			ncDetail += " (soft-200 negative control reproduced the true cluster response)"
		}
	}
	addAssertion(&as, "negative_control_disjoint", ncPass, ncDetail)

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	return verdict, as
}

// --- timing-diff -----------------------------------------------------------

func evaluateTimingDiff(in Input, out map[string]*probeOutcome) (string, []Assertion) {
	var as []Assertion

	baseDurations := make([]int64, 0, in.SamplePairs)
	delayDurations := make([]int64, 0, in.SamplePairs)
	noErrors := in.SamplePairs > 0
	var errDetail string

	for i := 1; i <= in.SamplePairs; i++ {
		bID := fmt.Sprintf("base_%d", i)
		bo := out[bID]
		if bo == nil || bo.res.Error != "" || bo.res.DurationMS < 0 {
			noErrors = false
			if errDetail == "" {
				errDetail = fmt.Sprintf("%s failed: %s", bID, probeDetail(bo))
			}
		} else {
			baseDurations = append(baseDurations, bo.res.DurationMS)
		}

		dID := fmt.Sprintf("delay_%d", i)
		do := out[dID]
		if do == nil || do.res.Error != "" || do.res.DurationMS < 0 {
			noErrors = false
			if errDetail == "" {
				errDetail = fmt.Sprintf("%s failed: %s", dID, probeDetail(do))
			}
		} else {
			delayDurations = append(delayDurations, do.res.DurationMS)
		}
	}
	if nc := out["timing_nc"]; nc == nil || nc.res.Error != "" {
		noErrors = false
		if errDetail == "" {
			errDetail = fmt.Sprintf("timing_nc failed: %s", probeDetail(nc))
		}
	}

	if noErrors {
		addAssertion(&as, "no_transport_errors", true,
			fmt.Sprintf("all %d interleaved pairs and timing_nc completed without transport errors", in.SamplePairs))
	} else {
		addAssertion(&as, "no_transport_errors", false, errDetail)
	}

	haveSamples := noErrors && len(baseDurations) == in.SamplePairs && len(delayDurations) == in.SamplePairs
	_, maxBase := minMaxInt64(baseDurations)
	minDelay, _ := minMaxInt64(delayDurations)
	medBase := medianInt64(baseDurations)
	medDelay := medianInt64(delayDurations)
	threshold := int64(float64(in.ExpectedDelayMS) * 0.75)
	delta := medDelay - medBase

	rankSep := haveSamples && minDelay > maxBase
	rankDetail := "insufficient error-free latency samples"
	if haveSamples {
		rankDetail = fmt.Sprintf("Mann-Whitney U=0 check: min(delay)=%dms > max(base)=%dms is %t", minDelay, maxBase, rankSep)
	}
	addAssertion(&as, "strict_rank_separation", rankSep, rankDetail)

	medPass := haveSamples && delta >= threshold
	medDetail := "insufficient error-free latency samples"
	if haveSamples {
		medDetail = fmt.Sprintf("median(delay)=%dms - median(base)=%dms = %dms (required >= %dms)", medDelay, medBase, delta, threshold)
	}
	addAssertion(&as, "median_delta_threshold", medPass, medDetail)

	baseFast := haveSamples && maxBase < int64(in.ExpectedDelayMS)
	baseDetail := "insufficient error-free latency samples"
	if haveSamples {
		baseDetail = fmt.Sprintf("max(base)=%dms < expected_delay_ms=%dms is %t", maxBase, in.ExpectedDelayMS, baseFast)
	}
	addAssertion(&as, "baseline_fast", baseFast, baseDetail)

	verdict := VerdictInsufficient
	if allAssertionsPass(as) {
		verdict = VerdictVulnerable
	}
	return verdict, as
}

func minMaxInt64(vals []int64) (int64, int64) {
	if len(vals) == 0 {
		return 0, 0
	}
	minV, maxV := vals[0], vals[0]
	for _, v := range vals[1:] {
		if v < minV {
			minV = v
		}
		if v > maxV {
			maxV = v
		}
	}
	return minV, maxV
}

func medianInt64(vals []int64) int64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]int64(nil), vals...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}
