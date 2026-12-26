package verify

// Proof Capsule v1 (P0).
//
// A proof capsule is a portable, redacted, deterministic description of one
// verified built-in-oracle finding proof: the exact request sequence (positive
// probes + the recorded negative-control probe), the oracle parameters and
// assertions, the verdict and baseline response hashes, and the identity of the
// task/finding/evidence/verification rows it was exported from.
//
// Security properties:
//
//   - The capsule stores ROLE NAMES ONLY. It never contains identities,
//     Authorization/Cookie headers, tokens, cookies or response bodies. At
//     replay time credentials are injected by the operator from an identities
//     file (values may be ${ENV} references) and are never persisted or echoed.
//   - URLs are redaction-safe: every URL stored in the capsule satisfies
//     platform.RedactURL(url) == url. Sensitive query values (the same key
//     policy as platform.RedactURL) are stored as the literal "REDACTED"; the
//     affected parameter names are recorded per request as
//     "redactedQueryKeys". A replay MUST supply those values from the
//     identities file's "query" map (global or per-role) or reject the capsule
//     before any request. The secret value is therefore never on disk in the
//     capsule. A capsule whose URL still carries a non-redacted sensitive query
//     value is rejected.
//   - Only the two built-in FINDING-PROOF oracles (bola-diff, unauth-exposure,
//     version 1) can be exported. auth-boundary control evidence, operator
//     verifications, candidates and model/custom checks are never exportable.
//   - The capsule carries no signature (signing is out of scope for v1). The
//     digest is an integrity checksum, not an authorization: replay still
//     requires the current task scope and active RoE to match, and every URL is
//     re-checked against both the capsule scope snapshot and the live task
//     policy before a single request is sent.
//
// Digest contract (deterministic):
//
//	contentHash  = sha256(canonical JSON of the capsule with capsuleId and
//	               capsuleDigest omitted) where canonical JSON is Go's
//	               encoding/json of this struct (fixed field order, sorted map
//	               keys, compact).
//	capsuleId    = "pcap_" + first 24 lowercase hex chars of contentHash.
//	capsuleDigest = sha256(canonical JSON of the capsule with capsuleDigest
//	               omitted, capsuleId included).
//
// Both values are recomputed and compared during validation, so editing any
// field (including capsuleId) invalidates the capsule unless the editor also
// reseals it with the exact same rule. Resealing does not grant authority: the
// live scope/RoE checks still apply at replay.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	// CapsuleSchemaVersion is the only proof capsule schema accepted by v1.
	CapsuleSchemaVersion = "pwnterm.proof-capsule/1"
	// CapsuleIDPrefix prefixes every deterministic capsule id.
	CapsuleIDPrefix = "pcap_"
	// CapsuleIDHexLen is the number of digest hex chars embedded in capsuleId.
	CapsuleIDHexLen = 24
)

// ErrReplayDenied marks a replay refused by scope/RoE/egress policy before the
// offending request was sent. Callers map it to the SCOPE exit code (30).
var ErrReplayDenied = errors.New("proof replay denied by scope/RoE policy")

// ErrReplayInvalid marks a capsule that is malformed, tampered, reports
// unsupported oracle/method combinations, or cannot be replayed safely. Callers
// map it to the INVALID exit code (40).
var ErrReplayInvalid = errors.New("proof replay capsule invalid")

// CapsuleRoE pins the active Rules of Engagement the capsule was exported
// under: exact version and hash. A different active RoE refuses the replay.
type CapsuleRoE struct {
	Version int    `json:"version"`
	Hash    string `json:"hash"`
}

// CapsuleScope is the scope snapshot the capsule was exported under. Replay
// requires the live task ScopePolicy (same four fields) to match and every
// capsule URL to pass both this snapshot and the live policy.
type CapsuleScope struct {
	Include         []string `json:"include"`
	Exclude         []string `json:"exclude"`
	AllowedPorts    []int    `json:"allowedPorts"`
	AllowPrivateIPs bool     `json:"allowPrivateIps"`
}

// CapsuleBaseline is the observed response baseline for one request at export
// time. It is drift information for replay; only the negative-control result
// determines PASS/FIXED vs INCONCLUSIVE.
type CapsuleBaseline struct {
	Status          int    `json:"status"`
	BodySHA256      string `json:"bodySha256"`
	CanonicalSHA256 string `json:"canonicalSha256,omitempty"`
}

// CapsuleRequest is one recorded probe. Headers may only carry non-secret
// headers; Body is empty for v1 read oracles.
type CapsuleRequest struct {
	ID                string            `json:"id"`
	Purpose           string            `json:"purpose"`
	Role              string            `json:"role"`
	Method            string            `json:"method"`
	URL               string            `json:"url"`
	Headers           map[string]string `json:"headers"`
	Body              string            `json:"body"`
	RedactedQueryKeys []string          `json:"redactedQueryKeys,omitempty"`
	Baseline          CapsuleBaseline   `json:"baseline"`
}

// CapsuleOracle carries the oracle identity, normalized parameters, the
// recorded assertions, verdict, per-request baseline hashes and the recorded
// negative control (nonce + URL) that replay pins instead of generating a fresh
// nonce.
type CapsuleOracle struct {
	ID              string            `json:"id"`
	Version         int               `json:"version"`
	Method          string            `json:"method"`
	Params          Params            `json:"params"`
	Assertions      []Assertion       `json:"assertions"`
	Verdict         string            `json:"verdict"`
	BaselineHashes  map[string]string `json:"baselineHashes"`
	NegativeControl *NegativeControl  `json:"negativeControl"`
}

// CapsuleEvidence binds the capsule to the exact trusted evidence receipt.
type CapsuleEvidence struct {
	// ContentSHA256 is the SHA-256 of the oracle receipt JSON stored as the
	// evidence content (which is also the trusted verification details).
	ContentSHA256 string `json:"contentSha256"`
	// ReceiptDigest is the deterministic oracle receipt digest (Receipt.Digest).
	ReceiptDigest string `json:"receiptDigest"`
}

// Capsule is the pwnterm.proof-capsule/1 JSON document.
type Capsule struct {
	SchemaVersion  string           `json:"schemaVersion"`
	CapsuleID      string           `json:"capsuleId,omitempty"`
	TaskID         string           `json:"taskId"`
	FindingID      string           `json:"findingId"`
	EvidenceID     string           `json:"evidenceId"`
	VerificationID string           `json:"verificationId"`
	Target         string           `json:"target"`
	Scope          CapsuleScope     `json:"scope"`
	RoE            CapsuleRoE       `json:"roe"`
	Roles          []string         `json:"roles"`
	Requests       []CapsuleRequest `json:"requests"`
	Oracle         CapsuleOracle    `json:"oracle"`
	Evidence       CapsuleEvidence  `json:"evidence"`
	CreatedAt      string           `json:"createdAt"`
	CapsuleDigest  string           `json:"capsuleDigest,omitempty"`
}

// CapsuleSource is the trusted material a capsule is built from. The caller is
// responsible for selecting the latest trusted oracle verification for a
// currently-verified finding; BuildCapsule re-validates every invariant.
type CapsuleSource struct {
	Task         platform.Task
	Finding      platform.Finding
	Evidence     platform.Evidence
	Verification platform.EvidenceVerification
	Receipt      Receipt
	// ReceiptJSON is the exact receipt JSON persisted as evidence content and
	// verification details (verification.Details).
	ReceiptJSON []byte
	RoE         CapsuleRoE
	CreatedAt   time.Time
}

// ScopeSnapshot copies the four capsule-relevant fields out of a ScopePolicy.
func ScopeSnapshot(p platform.ScopePolicy) CapsuleScope {
	return CapsuleScope{
		Include:         append([]string{}, p.Include...),
		Exclude:         append([]string{}, p.Exclude...),
		AllowedPorts:    append([]int{}, p.AllowedPorts...),
		AllowPrivateIPs: p.AllowPrivateIPs,
	}
}

// Policy projects the snapshot back into a ScopePolicy for EvaluateScope.
// Rate/WAF knobs are not part of the snapshot; the gateway still uses the live
// active RoE for those.
func (s CapsuleScope) Policy() platform.ScopePolicy {
	return platform.ScopePolicy{
		Include:         append([]string{}, s.Include...),
		Exclude:         append([]string{}, s.Exclude...),
		AllowedPorts:    append([]int{}, s.AllowedPorts...),
		AllowPrivateIPs: s.AllowPrivateIPs,
	}
}

// EqualPolicy compares the snapshot with a live task ScopePolicy ignoring
// slice ordering and duplicates (the policy is a set of rules). It is the
// "scope mismatch" gate: a drifted scope snapshot refuses replay.
func (s CapsuleScope) EqualPolicy(p platform.ScopePolicy) bool {
	return stringSliceSetEqual(s.Include, p.Include) &&
		stringSliceSetEqual(s.Exclude, p.Exclude) &&
		intSliceSetEqual(s.AllowedPorts, p.AllowedPorts) &&
		s.AllowPrivateIPs == p.AllowPrivateIPs
}

func stringSliceSetEqual(a, b []string) bool {
	x := append([]string{}, a...)
	y := append([]string{}, b...)
	sort.Strings(x)
	sort.Strings(y)
	x = compactStrings(x)
	y = compactStrings(y)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

func compactStrings(in []string) []string {
	out := in[:0]
	for i, s := range in {
		if i > 0 && s == in[i-1] {
			continue
		}
		out = append(out, s)
	}
	return out
}

func intSliceSetEqual(a, b []int) bool {
	x := append([]int{}, a...)
	y := append([]int{}, b...)
	sort.Ints(x)
	sort.Ints(y)
	if len(x) != len(y) {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return false
		}
	}
	return true
}

// --- digest / seal / validate ----------------------------------------------

func capsuleHash(c *Capsule, withID bool) (string, error) {
	cp := *c
	cp.CapsuleDigest = ""
	if !withID {
		cp.CapsuleID = ""
	}
	raw, err := json.Marshal(&cp)
	if err != nil {
		return "", fmt.Errorf("marshal capsule for digest: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SealCapsule deterministically recomputes and writes capsuleId and
// capsuleDigest. See the package comment for the exact digest contract.
func SealCapsule(c *Capsule) error {
	if c == nil {
		return fmt.Errorf("nil capsule")
	}
	c.CapsuleDigest = ""
	contentHash, err := capsuleHash(c, false)
	if err != nil {
		return err
	}
	c.CapsuleID = CapsuleIDPrefix + contentHash[:CapsuleIDHexLen]
	digest, err := capsuleHash(c, true)
	if err != nil {
		return err
	}
	c.CapsuleDigest = digest
	return nil
}

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return false
		}
	}
	return true
}

// CapsuleHasWriteMethods reports whether the capsule records any request using
// POST/PUT/PATCH/DELETE. Export never produces such a capsule; a manually
// crafted one needs --confirm-writes and is forced to a single run.
func CapsuleHasWriteMethods(c *Capsule) bool {
	if c == nil {
		return false
	}
	for _, r := range c.Requests {
		if !allowedMethods[strings.ToUpper(strings.TrimSpace(r.Method))] {
			return true
		}
	}
	return false
}

// CapsuleAllSafeMethods reports whether every recorded request uses
// GET/HEAD/OPTIONS (the only methods a v1 oracle evidence run can use).
func CapsuleAllSafeMethods(c *Capsule) bool {
	if c == nil {
		return false
	}
	if len(c.Requests) == 0 {
		return false
	}
	for _, r := range c.Requests {
		if !allowedMethods[strings.ToUpper(strings.TrimSpace(r.Method))] {
			return false
		}
	}
	return true
}

// CapsuleOracleIDs are the built-in finding-proof oracle ids a proof capsule
// may use. auth-boundary is a control oracle and is never a finding proof.
func CapsuleOracleIDs() []string {
	return []string{OracleBolaDiff, OracleUnauthExposure, OracleBflaWrite, OracleBooleanDiff, OracleTimingDiff}
}

func capsuleOracleAllowed(id string) bool {
	switch id {
	case OracleBolaDiff, OracleUnauthExposure, OracleBflaWrite, OracleBooleanDiff, OracleTimingDiff:
		return true
	}
	return false
}

func capsuleOracleAllowsBody(oracleID, method string) bool {
	switch oracleID {
	case OracleBflaWrite:
		return writeMethods[method]
	case OracleBooleanDiff, OracleTimingDiff:
		return method == http.MethodPost
	}
	return false
}

var (
	rawBearerSecretRE = regexp.MustCompile(`(?i)\b(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|Basic\s+[A-Za-z0-9+/=]{8,})`)
	rawJWTSecretRE    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	rawAPIKeyPrefixRE = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{12,}|AKIA[0-9A-Z]{16})\b`)
)

func secretBodyKey(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie",
		"password", "passwd", "pwd", "secret", "client_secret",
		"access_token", "refresh_token", "id_token",
		"api_key", "apikey", "x-api-key",
		"auth_token", "session_token", "private_key", "jwt":
		return true
	}
	return false
}

func isRedactedPlaceholder(val string) bool {
	trimmed := strings.TrimSpace(val)
	return trimmed == "" || strings.EqualFold(trimmed, "REDACTED") || strings.EqualFold(trimmed, "<redacted>")
}

func validateJSONNoSecrets(v any) error {
	switch node := v.(type) {
	case map[string]any:
		for k, child := range node {
			if secretBodyKey(k) {
				if s, ok := child.(string); ok && !isRedactedPlaceholder(s) {
					return fmt.Errorf("body field %q contains an unredacted credential/secret value; credentials must never be stored in a capsule", k)
				}
			}
			if err := validateJSONNoSecrets(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range node {
			if err := validateJSONNoSecrets(child); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateCapsuleBodyNoSecrets refuses probe bodies that embed raw Bearer/Basic
// credentials, JWTs, well-known API keys or unredacted credential fields so a
// proof capsule can never persist secret material on disk.
func validateCapsuleBodyNoSecrets(body string) error {
	if body == "" {
		return nil
	}
	if rawBearerSecretRE.MatchString(body) {
		return fmt.Errorf("body contains a raw Bearer/Basic authorization credential; supply credentials from the identities file or mutator at replay")
	}
	if rawJWTSecretRE.MatchString(body) {
		return fmt.Errorf("body contains a raw JWT token; credentials must never be stored in a capsule")
	}
	if rawAPIKeyPrefixRE.MatchString(body) {
		return fmt.Errorf("body contains a raw API key/secret token; credentials must never be stored in a capsule")
	}
	if parsed, ok := decodeJSONBody([]byte(body)); ok {
		if err := validateJSONNoSecrets(parsed); err != nil {
			return err
		}
		return nil
	}
	if strings.Contains(body, "=") {
		for _, part := range strings.Split(body, "&") {
			k, v, ok := strings.Cut(part, "=")
			if !ok {
				continue
			}
			dk, err := url.QueryUnescape(k)
			if err != nil {
				dk = k
			}
			dv, err := url.QueryUnescape(v)
			if err != nil {
				dv = v
			}
			if secretBodyKey(dk) && !isRedactedPlaceholder(dv) {
				return fmt.Errorf("form body parameter %q contains an unredacted credential/secret value", dk)
			}
		}
	}
	return nil
}

// ValidateCapsule performs the full offline validation of a proof capsule:
// schema version, deterministic capsuleId + digest, no secrets, redaction-safe
// URLs, oracle/version/verdict whitelist (bola-diff | unauth-exposure v1,
// verdict vulnerable), assertion consistency, baseline hash consistency,
// negative-control nonce/URL, and exact plan reconstruction from the recorded
// oracle parameters. Scope/RoE context is validated separately by the replay
// command (current task + active RoE are live state, not capsule properties).
func ValidateCapsule(c *Capsule) error {
	if c == nil {
		return fmt.Errorf("capsule is empty")
	}
	if c.SchemaVersion != CapsuleSchemaVersion {
		return fmt.Errorf("unsupported capsule schemaVersion %q (want %q)", c.SchemaVersion, CapsuleSchemaVersion)
	}
	if c.CapsuleID == "" || c.CapsuleDigest == "" {
		return fmt.Errorf("capsule is not sealed (missing capsuleId or capsuleDigest)")
	}
	contentHash, err := capsuleHash(c, false)
	if err != nil {
		return err
	}
	wantID := CapsuleIDPrefix + contentHash[:CapsuleIDHexLen]
	if c.CapsuleID != wantID {
		return fmt.Errorf("capsuleId %q does not match capsule content (want %q); capsule was modified or not sealed correctly", c.CapsuleID, wantID)
	}
	digest, err := capsuleHash(c, true)
	if err != nil {
		return err
	}
	if c.CapsuleDigest != digest {
		return fmt.Errorf("capsuleDigest %q does not match capsule content (want %q); capsule was tampered with", c.CapsuleDigest, digest)
	}

	if err := validateCapsuleFields(c); err != nil {
		return err
	}
	if err := validateCapsulePlan(c); err != nil {
		return err
	}
	return nil
}

func validateCapsuleFields(c *Capsule) error {
	for _, f := range []struct{ name, value string }{
		{"taskId", c.TaskID}, {"findingId", c.FindingID},
		{"evidenceId", c.EvidenceID}, {"verificationId", c.VerificationID},
	} {
		if strings.TrimSpace(f.value) == "" {
			return fmt.Errorf("capsule %s is required", f.name)
		}
	}
	if err := validateCapsuleURL(c.Target); err != nil {
		return fmt.Errorf("capsule target: %w", err)
	}
	if len(c.Scope.Include) == 0 {
		return fmt.Errorf("capsule scope.include must be a non-empty array")
	}
	if c.Scope.Exclude == nil {
		return fmt.Errorf("capsule scope.exclude must be an array")
	}
	if c.Scope.AllowedPorts == nil {
		return fmt.Errorf("capsule scope.allowedPorts must be an array")
	}
	if c.RoE.Version < 1 {
		return fmt.Errorf("capsule roe.version must be >= 1")
	}
	if !isLowerHex(c.RoE.Hash, 64) {
		return fmt.Errorf("capsule roe.hash must be a 64-character lowercase sha256 hex string")
	}
	if len(c.Roles) == 0 {
		return fmt.Errorf("capsule roles must not be empty")
	}
	seenRoles := map[string]bool{}
	for i, role := range c.Roles {
		if strings.TrimSpace(role) == "" || role != strings.TrimSpace(role) {
			return fmt.Errorf("capsule roles[%d] is empty or has surrounding whitespace", i)
		}
		if seenRoles[role] {
			return fmt.Errorf("capsule roles contains duplicate role %q", role)
		}
		if i > 0 && c.Roles[i-1] > role {
			return fmt.Errorf("capsule roles must be sorted ascending")
		}
		seenRoles[role] = true
	}
	if len(c.Requests) == 0 {
		return fmt.Errorf("capsule requests must not be empty")
	}
	seenReq := map[string]bool{}
	for i, r := range c.Requests {
		if err := validateCapsuleRequest(c.Oracle.ID, r); err != nil {
			return fmt.Errorf("capsule requests[%d] (%s): %w", i, r.ID, err)
		}
		if seenReq[r.ID] {
			return fmt.Errorf("capsule requests contains duplicate id %q", r.ID)
		}
		seenReq[r.ID] = true
	}
	if !capsuleOracleAllowed(c.Oracle.ID) {
		return fmt.Errorf("oracle %q is not exportable as a proof capsule (allowed finding-proof built-ins: %s); auth-boundary is control-only, custom/model checks are never trusted",
			c.Oracle.ID, strings.Join(CapsuleOracleIDs(), ", "))
	}
	if c.Oracle.Params.ControlURL != "" {
		if err := validateCapsuleURL(c.Oracle.Params.ControlURL); err != nil {
			return fmt.Errorf("capsule oracle.params.controlUrl: %w", err)
		}
	}
	if c.Oracle.Params.FalseURL != "" {
		if err := validateCapsuleURL(c.Oracle.Params.FalseURL); err != nil {
			return fmt.Errorf("capsule oracle.params.false_url: %w", err)
		}
	}
	if err := validateCapsuleBodyNoSecrets(c.Oracle.Params.Body); err != nil {
		return fmt.Errorf("capsule oracle.params.body: %w", err)
	}
	if err := validateCapsuleBodyNoSecrets(c.Oracle.Params.FalseBody); err != nil {
		return fmt.Errorf("capsule oracle.params.false_body: %w", err)
	}
	if c.Oracle.ID == OracleTimingDiff {
		if c.Oracle.Method != http.MethodGet && c.Oracle.Method != http.MethodPost {
			return fmt.Errorf("oracle method %q is not allowed for timing-diff (want GET or POST)", c.Oracle.Method)
		}
		if c.Oracle.Params.ExpectedDelayMS < minExpectedDelayMS || c.Oracle.Params.ExpectedDelayMS > maxExpectedDelayMS {
			return fmt.Errorf("capsule oracle.params.expected_delay_ms must be between %d and %d (got %d)",
				minExpectedDelayMS, maxExpectedDelayMS, c.Oracle.Params.ExpectedDelayMS)
		}
		if c.Oracle.Params.SamplePairs < minTimingSamplePairs || c.Oracle.Params.SamplePairs > maxTimingSamplePairs {
			return fmt.Errorf("capsule oracle.params.sample_pairs must be between %d and %d (got %d)",
				minTimingSamplePairs, maxTimingSamplePairs, c.Oracle.Params.SamplePairs)
		}
		if c.Oracle.Params.ControlURL == "" && c.Oracle.Params.FalseURL == "" && c.Oracle.Params.FalseBody == "" {
			return fmt.Errorf("capsule oracle.params requires controlUrl, false_url or false_body for timing-diff")
		}
		if c.Oracle.Params.ControlURL != "" {
			if err := validateSameEndpointURL(c.Target, c.Oracle.Params.ControlURL, "controlUrl"); err != nil {
				return fmt.Errorf("capsule oracle.params: %w", err)
			}
		}
		if c.Oracle.Params.FalseURL != "" {
			if err := validateSameEndpointURL(c.Target, c.Oracle.Params.FalseURL, "false_url"); err != nil {
				return fmt.Errorf("capsule oracle.params: %w", err)
			}
		}
	}
	if c.Oracle.Version != Version {
		return fmt.Errorf("oracle version %d is not supported (want %d)", c.Oracle.Version, Version)
	}
	if c.Oracle.Method == "" || c.Oracle.Method != strings.ToUpper(c.Oracle.Method) ||
		(!allowedMethods[c.Oracle.Method] && !writeMethods[c.Oracle.Method]) {
		return fmt.Errorf("oracle method %q is not allowed (v1 oracles are read-only; write methods are accepted only in manually crafted capsules replayed with --confirm-writes)", c.Oracle.Method)
	}
	if c.Oracle.Verdict != VerdictVulnerable {
		return fmt.Errorf("capsule oracle verdict must be %q (only verified finding proofs are exportable; got %q)", VerdictVulnerable, c.Oracle.Verdict)
	}
	if len(c.Oracle.Assertions) == 0 {
		return fmt.Errorf("capsule oracle.assertions must not be empty")
	}
	seenAssertion := map[string]bool{}
	for i, a := range c.Oracle.Assertions {
		if strings.TrimSpace(a.ID) == "" {
			return fmt.Errorf("capsule oracle.assertions[%d] has an empty id", i)
		}
		if seenAssertion[a.ID] {
			return fmt.Errorf("capsule oracle.assertions contains duplicate id %q", a.ID)
		}
		if !a.Pass {
			return fmt.Errorf("capsule oracle.assertions[%d] (%s) did not pass; only verified oracle receipts are exportable", i, a.ID)
		}
		seenAssertion[a.ID] = true
	}
	if c.Oracle.NegativeControl == nil {
		return fmt.Errorf("capsule oracle.negativeControl is required (recorded negative-control nonce and URL)")
	}
	nc := c.Oracle.NegativeControl
	if !nonceRE.MatchString(nc.Nonce) {
		return fmt.Errorf("capsule negative-control nonce must be 16 lowercase hex characters")
	}
	if strings.TrimSpace(nc.RequestID) == "" || strings.TrimSpace(nc.Role) == "" {
		return fmt.Errorf("capsule negative-control requestId and role are required")
	}
	if err := validateCapsuleURL(nc.URL); err != nil {
		return fmt.Errorf("capsule negative-control url: %w", err)
	}
	ncReq, ok := findCapsuleRequest(c.Requests, nc.RequestID)
	if !ok {
		return fmt.Errorf("capsule negative-control request %q is not present in requests", nc.RequestID)
	}
	if ncReq.Purpose != PurposeNegativeControl {
		return fmt.Errorf("capsule negative-control request %q has purpose %q (want %q)", nc.RequestID, ncReq.Purpose, PurposeNegativeControl)
	}
	if ncReq.Role != nc.Role || ncReq.URL != nc.URL {
		return fmt.Errorf("capsule negative-control fields do not match the recorded request %q", nc.RequestID)
	}
	expectedNC, err := NegativeControlURL(c.Target, nc.Nonce)
	if err != nil {
		return fmt.Errorf("capsule negative-control url: %w", err)
	}
	if platform.RedactURL(expectedNC) != nc.URL {
		return fmt.Errorf("capsule negative-control url does not match the recorded nonce/target (want %q)", platform.RedactURL(expectedNC))
	}
	if c.Oracle.BaselineHashes == nil {
		return fmt.Errorf("capsule oracle.baselineHashes must be an object")
	}
	for id := range c.Oracle.BaselineHashes {
		if _, ok := findCapsuleRequest(c.Requests, id); !ok {
			return fmt.Errorf("capsule oracle.baselineHashes references unknown request %q", id)
		}
	}
	for _, r := range c.Requests {
		h, ok := c.Oracle.BaselineHashes[r.ID]
		if !ok {
			return fmt.Errorf("capsule oracle.baselineHashes is missing request %q", r.ID)
		}
		if h != r.Baseline.BodySHA256 {
			return fmt.Errorf("capsule oracle.baselineHashes[%q] does not match the request baseline bodySha256", r.ID)
		}
	}
	if !isLowerHex(c.Evidence.ContentSHA256, 64) {
		return fmt.Errorf("capsule evidence.contentSha256 must be a 64-character lowercase sha256 hex string")
	}
	if !isLowerHex(c.Evidence.ReceiptDigest, 64) {
		return fmt.Errorf("capsule evidence.receiptDigest must be a 64-character lowercase sha256 hex string")
	}
	if _, err := time.Parse(time.RFC3339, c.CreatedAt); err != nil {
		return fmt.Errorf("capsule createdAt must be RFC3339 UTC: %w", err)
	}
	return nil
}

func findCapsuleRequest(reqs []CapsuleRequest, id string) (CapsuleRequest, bool) {
	for _, r := range reqs {
		if r.ID == id {
			return r, true
		}
	}
	return CapsuleRequest{}, false
}

func validateCapsuleRequest(oracleID string, r CapsuleRequest) error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("id is required")
	}
	switch r.Purpose {
	case PurposePositive, PurposeBaseline, PurposeControl, PurposeNegativeControl:
	default:
		return fmt.Errorf("purpose %q is not a known probe purpose", r.Purpose)
	}
	if strings.TrimSpace(r.Role) == "" {
		return fmt.Errorf("role is required")
	}
	if r.Method != strings.ToUpper(r.Method) || (!allowedMethods[r.Method] && !writeMethods[r.Method]) {
		return fmt.Errorf("method %q is not allowed (GET/HEAD/OPTIONS; write methods only in manually crafted capsules with --confirm-writes)", r.Method)
	}
	if err := validateCapsuleURL(r.URL); err != nil {
		return fmt.Errorf("url: %w", err)
	}
	if r.Headers == nil {
		return fmt.Errorf("headers must be an object (use {} for none)")
	}
	for name, value := range r.Headers {
		if !validHTTPHeaderName(name) {
			return fmt.Errorf("header name %q is not a valid HTTP header name", name)
		}
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("header %q contains a line break", name)
		}
		if capsuleHeaderIsSecret(name) {
			return fmt.Errorf("header %q is a credential and must never be stored in a capsule; supply it from the identities file at replay", name)
		}
	}
	if r.Body != "" {
		if !capsuleOracleAllowsBody(oracleID, r.Method) {
			return fmt.Errorf("body must be empty: oracle %q (%s) capsules only describe body-less probes", oracleID, r.Method)
		}
		if err := validateCapsuleBodyNoSecrets(r.Body); err != nil {
			return err
		}
	}
	keys, err := redactedQueryKeysForURL(r.URL)
	if err != nil {
		return err
	}
	if len(keys) != len(r.RedactedQueryKeys) {
		return fmt.Errorf("redactedQueryKeys %v does not match the sensitive query keys %v of the URL", r.RedactedQueryKeys, keys)
	}
	for i := range keys {
		if keys[i] != r.RedactedQueryKeys[i] {
			return fmt.Errorf("redactedQueryKeys %v does not match the sensitive query keys %v of the URL", r.RedactedQueryKeys, keys)
		}
	}
	if r.Baseline.Status < 100 || r.Baseline.Status > 599 {
		return fmt.Errorf("baseline.status %d is not an HTTP status", r.Baseline.Status)
	}
	if !isLowerHex(r.Baseline.BodySHA256, 64) {
		return fmt.Errorf("baseline.bodySha256 must be a 64-character lowercase sha256 hex string")
	}
	if r.Baseline.CanonicalSHA256 != "" && !isLowerHex(r.Baseline.CanonicalSHA256, 64) {
		return fmt.Errorf("baseline.canonicalSha256 must be a 64-character lowercase sha256 hex string")
	}
	return nil
}

// validateCapsuleURL enforces the redaction-safe URL rule: absolute http(s),
// no userinfo, and platform.RedactURL(url) == url (no live sensitive query
// values; those are stored as REDACTED and injected at replay).
func validateCapsuleURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("url is required")
	}
	if raw != strings.TrimSpace(raw) {
		return fmt.Errorf("url has surrounding whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("url is not valid: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("url must use http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("url must include a host")
	}
	if u.User != nil {
		return fmt.Errorf("url must not embed userinfo credentials")
	}
	if platform.RedactURL(raw) != raw {
		// Do not echo the raw URL: it may carry a live secret.
		return fmt.Errorf("url is not redaction-safe: a sensitive query value is not REDACTED (url=%s); credentials must be supplied at replay from the identities file", platform.RedactURL(raw))
	}
	return nil
}

// capsuleHeaderIsSecret mirrors the platform credential-header policy so a
// capsule can never smuggle Authorization/Cookie/API-key material.
func capsuleHeaderIsSecret(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "set-cookie",
		"x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token",
		"x-session-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token":
		return true
	}
	return false
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '!' || r == '#' || r == '$' || r == '%' || r == '&' || r == '\'' ||
			r == '*' || r == '+' || r == '-' || r == '.' || r == '^' || r == '_' ||
			r == '`' || r == '|' || r == '~':
		default:
			return false
		}
	}
	return true
}

// sensitiveQueryKey mirrors the exact key policy of platform.RedactURL so the
// capsule redaction rule and the platform's URL redaction never diverge.
func sensitiveQueryKey(name string) bool {
	lower := strings.ToLower(name)
	for _, needle := range []string{
		"token", "secret", "password", "passwd", "pwd", "api_key", "apikey",
		"auth", "session", "signature", "credential", "jwt", "key", "sig",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// redactedQueryKeysForURL returns the sorted, unique sensitive query parameter
// names whose value is stored as the literal REDACTED. It errors when a
// sensitive parameter is not REDACTED (the URL is not redaction-safe).
func redactedQueryKeysForURL(raw string) ([]string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url is not valid: %w", err)
	}
	if u.RawQuery == "" {
		return nil, nil
	}
	seen := map[string]bool{}
	var keys []string
	for _, part := range strings.Split(u.RawQuery, "&") {
		if part == "" {
			continue
		}
		key, value, hasValue := strings.Cut(part, "=")
		if !hasValue {
			continue
		}
		decodedKey, derr := url.QueryUnescape(key)
		if derr != nil {
			decodedKey = key
		}
		if !sensitiveQueryKey(decodedKey) {
			continue
		}
		if value != "REDACTED" {
			return nil, fmt.Errorf("url is not redaction-safe: sensitive query parameter %q is not REDACTED", decodedKey)
		}
		if !seen[decodedKey] {
			seen[decodedKey] = true
			keys = append(keys, decodedKey)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// injectQuerySecrets substitutes REDACTED sensitive query values with the
// supplied secrets without persisting them. values must contain every key in
// keys; used by replay after identities resolution and pre-send validation.
func injectQuerySecrets(redactedURL string, keys []string, values map[string]string) (string, error) {
	if len(keys) == 0 {
		return redactedURL, nil
	}
	u, err := url.Parse(redactedURL)
	if err != nil {
		return "", fmt.Errorf("invalid capsule url: %w", err)
	}
	parts := strings.Split(u.RawQuery, "&")
	replaced := map[string]bool{}
	for i, part := range parts {
		if part == "" {
			continue
		}
		key, _, hasValue := strings.Cut(part, "=")
		if !hasValue {
			continue
		}
		decodedKey, derr := url.QueryUnescape(key)
		if derr != nil {
			decodedKey = key
		}
		matches := false
		for _, k := range keys {
			if k == decodedKey {
				matches = true
				break
			}
		}
		if !matches {
			continue
		}
		value, ok := values[decodedKey]
		if !ok || value == "" {
			return "", fmt.Errorf("missing value for redacted query parameter %q", decodedKey)
		}
		parts[i] = key + "=" + url.QueryEscape(value)
		replaced[decodedKey] = true
	}
	for _, k := range keys {
		if !replaced[k] {
			return "", fmt.Errorf("redacted query parameter %q is absent from the capsule url", k)
		}
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.String(), nil
}

// InjectQuerySecrets is the exported replay-time form of the redacted query
// substitution: it replaces the stored REDACTED values with the operator
// supplied secrets and returns the actual URL to request. The result must never
// be persisted or printed.
func InjectQuerySecrets(redactedURL string, keys []string, values map[string]string) (string, error) {
	return injectQuerySecrets(redactedURL, keys, values)
}

// CapsuleNeedsQuerySecrets reports whether any recorded request has redacted
// sensitive query values that must be supplied from the identities file.
func CapsuleNeedsQuerySecrets(c *Capsule) bool {
	if c == nil {
		return false
	}
	for _, r := range c.Requests {
		if len(r.RedactedQueryKeys) > 0 {
			return true
		}
	}
	return false
}

// --- build -----------------------------------------------------------------

// ExportCapsule is an alias for BuildCapsule that exports a verified finding
// proof into a sealed proof capsule.
func ExportCapsule(src CapsuleSource) (*Capsule, error) {
	return BuildCapsule(src)
}

// BuildCapsule constructs and seals a proof capsule from trusted export
// material. It refuses anything that is not a verified, finding-attached,
// built-in vulnerability-oracle proof with a consistent receipt, evidence
// content and verification row. The caller (export) is responsible for picking
// the latest trusted oracle verification for a currently verified finding.
func BuildCapsule(src CapsuleSource) (*Capsule, error) {
	task, finding, evidence, ver, receipt := src.Task, src.Finding, src.Evidence, src.Verification, src.Receipt
	if strings.TrimSpace(task.ID) == "" {
		return nil, fmt.Errorf("task is required")
	}
	if strings.TrimSpace(finding.ID) == "" || finding.TaskID != task.ID {
		return nil, fmt.Errorf("finding does not belong to task %s", task.ID)
	}
	if strings.TrimSpace(evidence.ID) == "" || evidence.TaskID != task.ID {
		return nil, fmt.Errorf("evidence does not belong to task %s", task.ID)
	}
	if strings.TrimSpace(ver.ID) == "" || ver.TaskID != task.ID || ver.EvidenceID != evidence.ID {
		return nil, fmt.Errorf("verification row does not belong to evidence %s", evidence.ID)
	}
	if !strings.EqualFold(strings.TrimSpace(ver.VerifiedBy), platform.VerifierDeterministicRule) {
		return nil, fmt.Errorf("evidence %s is verified by %q, not a built-in deterministic oracle; only deterministic_rule oracle receipts are exportable", evidence.ID, ver.VerifiedBy)
	}
	if !strings.EqualFold(strings.TrimSpace(ver.Result), "verified") {
		return nil, fmt.Errorf("verification %s result is %q, not verified", ver.ID, ver.Result)
	}
	oracleID := strings.TrimSpace(receipt.OracleID)
	if !capsuleOracleAllowed(oracleID) {
		return nil, fmt.Errorf("oracle %q is not exportable as a finding proof (allowed: %s); auth-boundary is control-only",
			oracleID, strings.Join(CapsuleOracleIDs(), ", "))
	}
	if ver.Method != platform.OracleMethod(oracleID) {
		return nil, fmt.Errorf("verification method %q does not match oracle %q (want %q)", ver.Method, oracleID, platform.OracleMethod(oracleID))
	}
	if strings.TrimSpace(ver.Details) == "" {
		return nil, fmt.Errorf("verification %s has no oracle receipt details", ver.ID)
	}
	if len(src.ReceiptJSON) == 0 {
		return nil, fmt.Errorf("receipt JSON is required to bind the capsule evidence content hash")
	}
	if string(src.ReceiptJSON) != ver.Details {
		return nil, fmt.Errorf("verification details do not match the supplied receipt JSON")
	}
	if evidence.Category != platform.EvidenceCategoryFindingProof {
		return nil, fmt.Errorf("evidence %s category is %q, not %q; control evidence cannot be exported as a finding proof",
			evidence.ID, evidence.Category, platform.EvidenceCategoryFindingProof)
	}
	if evidence.SourceTool != platform.OracleEvidenceSourcePrefix+oracleID {
		return nil, fmt.Errorf("evidence %s sourceTool %q does not match oracle %q", evidence.ID, evidence.SourceTool, oracleID)
	}
	if receipt.Version != Version {
		return nil, fmt.Errorf("receipt version %d is not supported (want %d)", receipt.Version, Version)
	}
	if receipt.TaskID != task.ID {
		return nil, fmt.Errorf("receipt taskId %q does not match task %q", receipt.TaskID, task.ID)
	}
	if receipt.FindingID != finding.ID {
		return nil, fmt.Errorf("receipt findingId %q does not match finding %q", receipt.FindingID, finding.ID)
	}
	if receipt.Verdict != VerdictVulnerable {
		return nil, fmt.Errorf("receipt verdict is %q; only a positive %q verdict is exportable", receipt.Verdict, VerdictVulnerable)
	}
	if receipt.Digest == "" || ReceiptDigest(receipt) != receipt.Digest {
		return nil, fmt.Errorf("oracle receipt digest is missing or invalid; the receipt was modified after the oracle run")
	}
	if len(receipt.Assertions) == 0 {
		return nil, fmt.Errorf("oracle receipt has no assertions")
	}
	for _, a := range receipt.Assertions {
		if !a.Pass {
			return nil, fmt.Errorf("oracle receipt assertion %q did not pass; only a fully passing receipt is exportable", a.ID)
		}
	}
	contentHash := sha256Hex(src.ReceiptJSON)
	if evidence.SHA256 != "" && !strings.EqualFold(evidence.SHA256, contentHash) {
		return nil, fmt.Errorf("evidence %s sha256 does not match the trusted oracle receipt content", evidence.ID)
	}
	if evidence.SHA256 == "" && evidence.BlobRef == "" && evidence.Content != "" {
		if sha256Hex([]byte(evidence.Content)) != contentHash {
			return nil, fmt.Errorf("evidence %s content does not match the trusted oracle receipt", evidence.ID)
		}
	}
	if evidence.BlobRef == "" && evidence.Content != "" && evidence.Content != string(src.ReceiptJSON) {
		return nil, fmt.Errorf("evidence %s content is not the trusted oracle receipt JSON", evidence.ID)
	}

	method := strings.ToUpper(strings.TrimSpace(receipt.Method))
	if method == "" {
		switch oracleID {
		case OracleBflaWrite:
			method = http.MethodPost
		case OracleBooleanDiff, OracleTimingDiff:
			if receipt.Params.Body != "" || receipt.Params.FalseBody != "" {
				method = http.MethodPost
			} else {
				method = http.MethodGet
			}
		default:
			method = http.MethodGet
		}
	}
	switch oracleID {
	case OracleBflaWrite:
		if !writeMethods[method] {
			return nil, fmt.Errorf("oracle method %q is not allowed for bfla-write capsule export (want POST, PUT, PATCH or DELETE)", receipt.Method)
		}
	case OracleBooleanDiff, OracleTimingDiff:
		if method != http.MethodGet && method != http.MethodPost {
			return nil, fmt.Errorf("oracle method %q is not allowed for %s capsule export (want GET or POST)", receipt.Method, oracleID)
		}
	default:
		if !allowedMethods[method] {
			return nil, fmt.Errorf("oracle method %q is not a read method; v1 proof capsules never export write requests", receipt.Method)
		}
	}
	target := strings.TrimSpace(receipt.URL)
	if err := validateCapsuleURL(target); err != nil {
		return nil, fmt.Errorf("receipt target: %w", err)
	}
	if receipt.Params.ControlURL != "" {
		if err := validateCapsuleURL(receipt.Params.ControlURL); err != nil {
			return nil, fmt.Errorf("receipt params.controlUrl: %w", err)
		}
	}
	if receipt.Params.FalseURL != "" {
		if err := validateCapsuleURL(receipt.Params.FalseURL); err != nil {
			return nil, fmt.Errorf("receipt params.false_url: %w", err)
		}
	}
	if err := validateCapsuleBodyNoSecrets(receipt.Params.Body); err != nil {
		return nil, fmt.Errorf("receipt params.body: %w", err)
	}
	if err := validateCapsuleBodyNoSecrets(receipt.Params.FalseBody); err != nil {
		return nil, fmt.Errorf("receipt params.false_body: %w", err)
	}
	if oracleID == OracleTimingDiff {
		if receipt.Params.ExpectedDelayMS < minExpectedDelayMS || receipt.Params.ExpectedDelayMS > maxExpectedDelayMS {
			return nil, fmt.Errorf("receipt params.expected_delay_ms must be between %d and %d (got %d)",
				minExpectedDelayMS, maxExpectedDelayMS, receipt.Params.ExpectedDelayMS)
		}
		if receipt.Params.SamplePairs < minTimingSamplePairs || receipt.Params.SamplePairs > maxTimingSamplePairs {
			return nil, fmt.Errorf("receipt params.sample_pairs must be between %d and %d (got %d)",
				minTimingSamplePairs, maxTimingSamplePairs, receipt.Params.SamplePairs)
		}
		if receipt.Params.ControlURL != "" {
			if err := validateSameEndpointURL(target, receipt.Params.ControlURL, "control_url"); err != nil {
				return nil, fmt.Errorf("receipt params: %w", err)
			}
		}
		if receipt.Params.FalseURL != "" {
			if err := validateSameEndpointURL(target, receipt.Params.FalseURL, "false_url"); err != nil {
				return nil, fmt.Errorf("receipt params: %w", err)
			}
		}
	}

	in := Input{
		TaskID:           task.ID,
		FindingID:        finding.ID,
		Oracle:           oracleID,
		URL:              target,
		Method:           method,
		Body:             receipt.Params.Body,
		ContentType:      receipt.Params.ContentType,
		MutatorID:        receipt.Params.MutatorID,
		Roles:            receipt.Params.Roles,
		OwnerField:       receipt.Params.OwnerField,
		OwnerValue:       receipt.Params.OwnerValue,
		AttackerSubject:  receipt.Params.AttackerSubject,
		VolatileFields:   receipt.Params.VolatileFields,
		SensitiveMarkers: receipt.Params.SensitiveMarkers,
		BaselineRole:     receipt.Params.BaselineRole,
		ControlURL:       receipt.Params.ControlURL,
		FalseURL:         receipt.Params.FalseURL,
		FalseBody:        receipt.Params.FalseBody,
		ExpectedDelayMS:  receipt.Params.ExpectedDelayMS,
		SamplePairs:      receipt.Params.SamplePairs,
	}
	norm, err := in.Normalize()
	if err != nil {
		return nil, fmt.Errorf("oracle parameters in receipt are invalid: %w", err)
	}
	nc := receipt.NegativeControl
	if nc == nil {
		return nil, fmt.Errorf("oracle receipt has no negative control; a proof capsule requires the recorded nonce/url")
	}
	if !nonceRE.MatchString(nc.Nonce) {
		return nil, fmt.Errorf("oracle receipt negative-control nonce is invalid")
	}
	plan, _, err := buildPlan(norm, nc.Nonce)
	if err != nil {
		return nil, err
	}
	if len(plan) != len(receipt.Requests) {
		return nil, fmt.Errorf("oracle receipt requests (%d) do not match the planned probes (%d)", len(receipt.Requests), len(plan))
	}
	requests := make([]CapsuleRequest, 0, len(plan))
	baselineHashes := make(map[string]string, len(plan))
	for i, spec := range plan {
		rec := receipt.Requests[i]
		recURL := strings.TrimSpace(rec.URL)
		if rec.ID != spec.ID || rec.Purpose != spec.Purpose || rec.Role != spec.Role || rec.Method != spec.Method || recURL != spec.URL {
			return nil, fmt.Errorf("oracle receipt request %d (%s) does not match the planned probe (%s %s %s %s)", i, rec.ID, spec.Method, spec.Role, spec.Purpose, platform.RedactURL(spec.URL))
		}
		if rec.Error != "" {
			return nil, fmt.Errorf("oracle receipt request %q recorded an error (%s); a positive verdict cannot contain failed probes", rec.ID, truncateForDetail(rec.Error, 120))
		}
		if err := validateCapsuleURL(recURL); err != nil {
			return nil, fmt.Errorf("oracle receipt request %q url: %w", rec.ID, err)
		}
		keys, kerr := redactedQueryKeysForURL(recURL)
		if kerr != nil {
			return nil, fmt.Errorf("oracle receipt request %q url: %w", rec.ID, kerr)
		}
		if rec.BodySHA256 == "" || len(rec.BodySHA256) != 64 {
			return nil, fmt.Errorf("oracle receipt request %q has no body sha256 baseline", rec.ID)
		}
		if rec.StatusCode < 100 || rec.StatusCode > 599 {
			return nil, fmt.Errorf("oracle receipt request %q has an invalid status baseline %d", rec.ID, rec.StatusCode)
		}
		headers := map[string]string{}
		if spec.ContentType != "" {
			headers["Content-Type"] = spec.ContentType
		}
		req := CapsuleRequest{
			ID:                rec.ID,
			Purpose:           rec.Purpose,
			Role:              rec.Role,
			Method:            rec.Method,
			URL:               recURL,
			Headers:           headers,
			Body:              spec.Body,
			RedactedQueryKeys: keys,
			Baseline: CapsuleBaseline{
				Status:          rec.StatusCode,
				BodySHA256:      rec.BodySHA256,
				CanonicalSHA256: rec.CanonicalSHA256,
			},
		}
		requests = append(requests, req)
		baselineHashes[rec.ID] = rec.BodySHA256
	}
	if nc.URL != platform.RedactURL(nc.URL) || nc.URL == "" {
		return nil, fmt.Errorf("oracle receipt negative-control url is not redaction-safe")
	}
	if nc.Role != "" && plan[len(plan)-1].Role != nc.Role {
		return nil, fmt.Errorf("oracle receipt negative-control role does not match the planned probe")
	}
	if nc.RequestID != plan[len(plan)-1].ID || nc.URL != plan[len(plan)-1].URL {
		return nil, fmt.Errorf("oracle receipt negative control does not match the planned negative-control probe")
	}
	if _, ok := findCapsuleRequest(requests, nc.RequestID); !ok {
		return nil, fmt.Errorf("oracle receipt negative control is not part of the request sequence")
	}

	roleSet := map[string]bool{}
	for _, r := range requests {
		roleSet[r.Role] = true
	}
	roles := make([]string, 0, len(roleSet))
	for role := range roleSet {
		roles = append(roles, role)
	}
	sort.Strings(roles)

	scope := ScopeSnapshot(task.ScopePolicy)
	if len(scope.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope; cannot export a proof capsule", task.ID)
	}
	for _, r := range requests {
		if ok, reason := platform.EvaluateScope(scope.Policy(), r.URL); !ok {
			return nil, fmt.Errorf("request %q is outside the task scope snapshot (%s); re-run the oracle under the current scope", r.ID, reason)
		}
	}
	if src.RoE.Version < 1 || !isLowerHex(src.RoE.Hash, 64) {
		return nil, fmt.Errorf("active RoE version/hash is required to export a proof capsule")
	}
	if src.CreatedAt.IsZero() {
		return nil, fmt.Errorf("createdAt is required (use the latest trusted verification timestamp)")
	}

	c := &Capsule{
		SchemaVersion:  CapsuleSchemaVersion,
		TaskID:         task.ID,
		FindingID:      finding.ID,
		EvidenceID:     evidence.ID,
		VerificationID: ver.ID,
		Target:         target,
		Scope:          scope,
		RoE:            src.RoE,
		Roles:          roles,
		Requests:       requests,
		Oracle: CapsuleOracle{
			ID:              oracleID,
			Version:         Version,
			Method:          method,
			Params:          normToParams(norm),
			Assertions:      append([]Assertion{}, receipt.Assertions...),
			Verdict:         receipt.Verdict,
			BaselineHashes:  baselineHashes,
			NegativeControl: &NegativeControl{RequestID: nc.RequestID, Nonce: nc.Nonce, URL: nc.URL, Role: nc.Role},
		},
		Evidence: CapsuleEvidence{
			ContentSHA256: contentHash,
			ReceiptDigest: receipt.Digest,
		},
		CreatedAt: src.CreatedAt.UTC().Truncate(time.Second).Format(time.RFC3339),
	}
	if err := SealCapsule(c); err != nil {
		return nil, err
	}
	if err := ValidateCapsule(c); err != nil {
		return nil, fmt.Errorf("built capsule failed validation: %w", err)
	}
	return c, nil
}

func normToParams(n Input) Params {
	return Params{
		Roles:            n.Roles,
		Body:             n.Body,
		ContentType:      n.ContentType,
		MutatorID:        n.MutatorID,
		OwnerField:       n.OwnerField,
		OwnerValue:       n.OwnerValue,
		AttackerSubject:  n.AttackerSubject,
		VolatileFields:   n.VolatileFields,
		SensitiveMarkers: n.SensitiveMarkers,
		BaselineRole:     n.BaselineRole,
		ControlURL:       n.ControlURL,
		FalseURL:         n.FalseURL,
		FalseBody:        n.FalseBody,
		ExpectedDelayMS:  n.ExpectedDelayMS,
		SamplePairs:      n.SamplePairs,
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// --- replay input / plan reconstruction ------------------------------------

// ReplayInputFromCapsule reconstructs the normalized oracle input from the
// capsule's recorded target and oracle parameters. It is then planned with the
// recorded negative-control nonce; the resulting plan must exactly match the
// recorded request sequence (ValidateCapsule enforces this).
func ReplayInputFromCapsule(c *Capsule) (Input, error) {
	if c == nil {
		return Input{}, fmt.Errorf("capsule is empty")
	}
	p := c.Oracle.Params
	in := Input{
		TaskID:           c.TaskID,
		FindingID:        c.FindingID,
		Oracle:           c.Oracle.ID,
		URL:              c.Target,
		Method:           c.Oracle.Method,
		Body:             p.Body,
		ContentType:      p.ContentType,
		MutatorID:        p.MutatorID,
		Roles:            p.Roles,
		OwnerField:       p.OwnerField,
		OwnerValue:       p.OwnerValue,
		AttackerSubject:  p.AttackerSubject,
		VolatileFields:   p.VolatileFields,
		SensitiveMarkers: p.SensitiveMarkers,
		BaselineRole:     p.BaselineRole,
		ControlURL:       p.ControlURL,
		FalseURL:         p.FalseURL,
		FalseBody:        p.FalseBody,
		ExpectedDelayMS:  p.ExpectedDelayMS,
		SamplePairs:      p.SamplePairs,
	}
	norm, err := in.NormalizeForReplay()
	if err != nil {
		return Input{}, err
	}
	return norm, nil
}

// capsuleProbePlan rebuilds the deterministic probe sequence (including the
// recorded negative control) from the capsule. No validation beyond input
// normalization is done here; ValidateCapsule compares the plan to the recorded
// requests.
func capsuleProbePlan(c *Capsule) ([]ProbeSpec, error) {
	norm, err := ReplayInputFromCapsule(c)
	if err != nil {
		return nil, err
	}
	if c.Oracle.NegativeControl == nil {
		return nil, fmt.Errorf("negativeControl is required")
	}
	nonce := strings.TrimSpace(c.Oracle.NegativeControl.Nonce)
	if !nonceRE.MatchString(nonce) {
		return nil, fmt.Errorf("negative-control nonce must be 16 lowercase hex characters")
	}
	plan, _, err := buildPlan(norm, nonce)
	if err != nil {
		return nil, err
	}
	return plan, nil
}

// CapsuleProbePlan validates the capsule and returns the exact probe sequence a
// replay will execute. Callers use every URL for pre-send scope checks.
func CapsuleProbePlan(c *Capsule) ([]ProbeSpec, error) {
	if err := ValidateCapsule(c); err != nil {
		return nil, err
	}
	plan, err := capsuleProbePlan(c)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReplayInvalid, err)
	}
	return plan, nil
}

func validateCapsulePlan(c *Capsule) error {
	plan, err := capsuleProbePlan(c)
	if err != nil {
		return fmt.Errorf("capsule oracle plan: %w", err)
	}
	if len(plan) != len(c.Requests) {
		return fmt.Errorf("capsule requests (%d) do not match the oracle plan (%d) derived from its parameters", len(c.Requests), len(plan))
	}
	for i := range plan {
		want := plan[i]
		got := c.Requests[i]
		if got.ID != want.ID || got.Purpose != want.Purpose || got.Role != want.Role || got.Method != want.Method || got.URL != want.URL || got.Body != want.Body {
			return fmt.Errorf("capsule request %d (%s) does not match the oracle plan (%s %s %s %s)", i, got.ID, want.Method, want.Role, want.Purpose, platform.RedactURL(want.URL))
		}
	}
	roleSet := map[string]bool{}
	for _, spec := range plan {
		roleSet[spec.Role] = true
	}
	if len(roleSet) != len(c.Roles) {
		return fmt.Errorf("capsule roles do not match the roles used by its request sequence")
	}
	for _, role := range c.Roles {
		if !roleSet[role] {
			return fmt.Errorf("capsule roles includes %q which is not used by the request sequence", role)
		}
	}
	return nil
}

// CapsuleRequiredRoles returns the credential-bearing (non-unauth) roles an
// identities file must provide, sorted. "unauth" is implicit and never needs
// credentials.
func CapsuleRequiredRoles(c *Capsule) []string {
	if c == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, r := range c.Requests {
		if strings.EqualFold(r.Role, RoleUnauth) || strings.EqualFold(r.Role, "anonymous") {
			continue
		}
		seen[r.Role] = true
	}
	out := make([]string, 0, len(seen))
	for role := range seen {
		out = append(out, role)
	}
	sort.Strings(out)
	return out
}

// ParseCapsule strictly parses and validates a proof capsule JSON document.
// Unknown fields and trailing content are rejected.
func ParseCapsule(data []byte) (*Capsule, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var c Capsule
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%w: parse proof capsule: %w", ErrReplayInvalid, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("%w: parse proof capsule: unexpected trailing content", ErrReplayInvalid)
	}
	if err := ValidateCapsule(&c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReplayInvalid, err)
	}
	return &c, nil
}

// MarshalCapsuleIndent renders a capsule as indented JSON (deterministic field
// order) suitable for writing to disk or stdout.
func MarshalCapsuleIndent(c *Capsule) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("capsule is empty")
	}
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal capsule: %w", err)
	}
	return append(raw, '\n'), nil
}
