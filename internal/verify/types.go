// Package verify implements PwnTerm's built-in deterministic HTTP oracles
// (P0 Oracle core, v3.2).
//
// Three non-LLM oracles are supported, each version 1:
//
//   - bola-diff:        object-level authorization diff. The owner and a
//     different attacker role both read the same object; the
//     unauth probe must be denied, and an attacker negative
//     control (the last path segment replaced with a random
//     nc-<16hex> id) must not reproduce the object.
//   - unauth-exposure:  sensitive unauthenticated exposure. Literal sensitive
//     JSON keys must be present in a 2xx unauth response, an
//     optional baseline role must receive the same body, and
//     a random nonexistent-path negative control must not
//     return the same body/markers (rejects soft-200 SPAs).
//   - auth-boundary:    admin-only boundary. The admin reads the endpoint, each
//     restricted role is denied (401/403/404) while a
//     non-unauth restricted role can still reach a control
//     URL (proving the restriction is endpoint-specific), and
//     the admin negative control is non-2xx. Success writes a
//     verified CONTROL, never a finding verification; a
//     restricted 2xx yields bypass_observed (no verification).
//
// This package contains only deterministic types, input validation, probe
// planning, hashing and assertion logic. Live HTTP execution, identity
// resolution and egress scope/RoE enforcement happen in internal/tools (the
// run_oracle tool), which plugs a Prober into Run. The package never reads
// cached traffic: every verdict is computed from the live probe responses
// passed in during this run.
package verify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

// Built-in oracle ids and verdicts (the canonical constants live in
// internal/platform/oracle_authority.go, where the deterministic_rule method
// whitelist is enforced).
const (
	OracleBolaDiff       = platform.OracleBolaDiff
	OracleUnauthExposure = platform.OracleUnauthExposure
	OracleAuthBoundary   = platform.OracleAuthBoundary
	OracleOASTCallback   = platform.OracleOASTCallback
	OracleBflaWrite      = "bfla-write"
	OracleBooleanDiff    = "boolean-diff"
	OracleTimingDiff     = "timing-diff"
	OracleOpenRedirect   = platform.OracleOpenRedirect

	Version = platform.OracleReceiptVersion

	VerdictVulnerable       = platform.OracleVerdictVulnerable
	VerdictInsufficient     = platform.OracleVerdictInsufficient
	VerdictBoundaryEnforced = platform.OracleVerdictBoundaryEnforced
	VerdictBypassObserved   = platform.OracleVerdictBypassObserved
)

// Probe purposes recorded in receipts.
const (
	PurposePositive        = "positive"
	PurposeBaseline        = "baseline"
	PurposeControl         = "control"
	PurposeNegativeControl = "negative_control"
	PurposeCallback        = "callback"
)

// TrustedMethod returns the deterministic_rule method name for an oracle id.
func TrustedMethod(oracleID string) string { return platform.OracleMethod(oracleID) }

// RoleUnauth is the reserved role name for credential-stripped probes.
const RoleUnauth = "unauth"

// Roles carries the symbolic identity role names for an oracle run. Only role
// names are stored in receipts; credentials are resolved at probe time by the
// caller and never included in a receipt.
type Roles struct {
	Owner      string   `json:"owner,omitempty"`
	Attacker   string   `json:"attacker,omitempty"`
	Admin      string   `json:"admin,omitempty"`
	Restricted []string `json:"restricted,omitempty"`
}

// Input is the validated oracle invocation. It mirrors the run_oracle tool
// arguments. TaskID is always populated by the caller (resolved from the bound
// task); FindingID is required for vulnerability oracles and optional for
// auth-boundary.
type Input struct {
	TaskID           string   `json:"task_id,omitempty"`
	FindingID        string   `json:"finding_id,omitempty"`
	Oracle           string   `json:"oracle"`
	URL              string   `json:"url"`
	Method           string   `json:"method,omitempty"`
	Body             string   `json:"body,omitempty"`
	ContentType      string   `json:"content_type,omitempty"`
	MutatorID        string   `json:"mutator_id,omitempty"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty"`
	Roles            Roles    `json:"roles,omitempty"`
	OwnerField       string   `json:"owner_field,omitempty"`
	OwnerValue       string   `json:"owner_value,omitempty"`
	AttackerSubject  string   `json:"attacker_subject,omitempty"`
	VolatileFields   []string `json:"volatile_fields,omitempty"`
	SensitiveMarkers []string `json:"sensitive_markers,omitempty"`
	BaselineRole     string   `json:"baseline_role,omitempty"`
	ControlURL       string   `json:"control_url,omitempty"`
	FalseURL         string   `json:"false_url,omitempty"`
	FalseBody        string   `json:"false_body,omitempty"`
	ExpectedDelayMS  int      `json:"expected_delay_ms,omitempty"`
	SamplePairs      int      `json:"sample_pairs,omitempty"`
	InteractionID    string   `json:"interaction_id,omitempty"`
	Marker           string   `json:"marker,omitempty"`
}

// Assertion is one deterministic oracle check. Detail is safe to persist: it
// contains only statuses, hashes, field names and small scalar values, never
// response bodies or credentials.
type Assertion struct {
	ID     string `json:"id"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

// RequestRecord is the receipt entry for one live probe. URL is redacted and
// no headers/bodies are stored; only status, sizes and hashes.
type RequestRecord struct {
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

// NegativeControl identifies the random negative-control probe so a later proof
// capsule can replay the exact nc-<16hex> path.
type NegativeControl struct {
	RequestID string `json:"requestId"`
	Nonce     string `json:"nonce"`
	URL       string `json:"url"`
	Role      string `json:"role"`
}

// Params records the normalized oracle parameters needed to reproduce a run.
type Params struct {
	Roles            Roles    `json:"roles"`
	Body             string   `json:"body,omitempty"`
	ContentType      string   `json:"content_type,omitempty"`
	MutatorID        string   `json:"mutator_id,omitempty"`
	OwnerField       string   `json:"ownerField,omitempty"`
	OwnerValue       string   `json:"ownerValue,omitempty"`
	AttackerSubject  string   `json:"attackerSubject,omitempty"`
	VolatileFields   []string `json:"volatileFields,omitempty"`
	SensitiveMarkers []string `json:"sensitiveMarkers,omitempty"`
	BaselineRole     string   `json:"baselineRole,omitempty"`
	ControlURL       string   `json:"controlUrl,omitempty"`
	FalseURL         string   `json:"false_url,omitempty"`
	FalseBody        string   `json:"false_body,omitempty"`
	ExpectedDelayMS  int      `json:"expected_delay_ms,omitempty"`
	SamplePairs      int      `json:"sample_pairs,omitempty"`
	InteractionID    string   `json:"interactionId,omitempty"`
	Marker           string   `json:"marker,omitempty"`
}

// OASTCallbackEvidence supplies verified out-of-band callback state from the
// platform store to EvaluateOASTCallback / Run(WithOASTEvidence(...)).
type OASTCallbackEvidence struct {
	InteractionExists bool
	InteractionID     string
	InteractionTaskID string
	BoundFindingID    string
	CallbackURL       string
	EventCount        int
	EventID           string
	EventMethod       string
	EventPath         string
	HMACValid         bool
	InteractionHMACOK bool
	Late              bool
	RawWireBlobRef    string
	RawSHA256         string
	RawByteSize       int
	BlobVerified      bool
}

// Receipt is the deterministic JSON oracle receipt: oracleId/version/verdict,
// assertions, per-probe requests with status and body hashes, the negative
// control (URL + nonce), and the reproduction params. Digest is the SHA-256 of
// the receipt JSON taken with the digest field empty.
type Receipt struct {
	OracleID        string           `json:"oracleId"`
	Version         int              `json:"version"`
	TaskID          string           `json:"taskId,omitempty"`
	FindingID       string           `json:"findingId,omitempty"`
	Method          string           `json:"method"`
	URL             string           `json:"url"`
	Verdict         string           `json:"verdict"`
	Assertions      []Assertion      `json:"assertions"`
	Requests        []RequestRecord  `json:"requests"`
	NegativeControl *NegativeControl `json:"negativeControl,omitempty"`
	Params          Params           `json:"params"`
	Digest          string           `json:"digest,omitempty"`
}

// ProbeSpec describes a single live probe to execute.
type ProbeSpec struct {
	ID          string
	Purpose     string
	Role        string
	Method      string
	URL         string
	Body        string `json:"body,omitempty"`
	ContentType string `json:"content_type,omitempty"`
}

// ProbeResult is what a Prober returns for one probe. Returning a non-nil error
// aborts the whole run without a receipt and must only be used for enforcement
// refusals (scope/RoE/WAF/kill-switch) or local failures; ordinary transport
// errors belong in Error so the oracle records an insufficient assertion.
type ProbeResult struct {
	StatusCode int
	Body       []byte
	DurationMS int64 `json:"durationMs,omitempty"`
	TrafficID  string
	Error      string
	// Location and Refresh carry the response navigation headers observed by
	// the Prober. They are deliberately NOT part of any JSON receipt: the
	// open-redirect evaluator uses them to recognise header-based navigation
	// sinks, while the receipt records only URL/status/body hashes and the
	// boolean assertion outcome. Keeping them here avoids putting raw header
	// values (which may carry tokens or attacker-controlled URLs) into
	// persisted evidence.
	Location string
	Refresh  string
}

// Prober executes one live probe (real HTTP; no cached traffic).
type Prober interface {
	Probe(ctx context.Context, spec ProbeSpec) (ProbeResult, error)
}

// Option customizes a Run (used by tests and by proof replay for a recorded
// deterministic nonce).
type Option func(*runConfig)

type runConfig struct {
	nonce             string
	validateURL       func(rawURL string) error
	allowWriteMethods bool
	oastEvidence      *OASTCallbackEvidence
}

// WithOASTEvidence attaches out-of-band callback store verification details for
// an OracleOASTCallback run.
func WithOASTEvidence(ev OASTCallbackEvidence) Option {
	return func(c *runConfig) {
		cp := ev
		c.oastEvidence = &cp
	}
}

// WithNonce pins the negative-control nonce (16 lowercase hex chars). It is
// intended for deterministic replay/tests; production runs generate the nonce
// once with crypto/rand.
func WithNonce(nonce string) Option {
	return func(c *runConfig) { c.nonce = strings.TrimSpace(nonce) }
}

// WithURLValidator installs a pre-send URL policy check (task scope/RoE). It is
// called for every planned probe URL, including the random negative-control
// URL, before any probe is executed.
func WithURLValidator(validate func(rawURL string) error) Option {
	return func(c *runConfig) { c.validateURL = validate }
}

// WithAllowWriteMethods lets a replay execute a capsule whose recorded requests
// use POST/PUT/PATCH/DELETE. It exists for proof replay only: the operator must
// have passed --confirm-writes (which also forces runs=1). run_oracle never
// sets it, so no built-in oracle receipt can establish a write.
func WithAllowWriteMethods() Option {
	return func(c *runConfig) { c.allowWriteMethods = true }
}

var (
	nonceRE        = regexp.MustCompile(`^[0-9a-f]{16}$`)
	sensitiveKeyRE = regexp.MustCompile(`(?i)(password|passwd|hash|secret|token|email|ssn|bank|card|phone|address|flag)`)
	allowedMethods = map[string]bool{http.MethodGet: true, http.MethodHead: true, http.MethodOptions: true}
	// writeMethods are accepted only by proof replay, and only with an
	// explicit operator confirmation (--confirm-writes, runs forced to 1).
	// The run_oracle tool never enables them: every built-in oracle v1 is
	// read-only, so no trusted oracle receipt can ever establish a write.
	writeMethods = map[string]bool{
		http.MethodPost: true, http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
	}
)

const (
	defaultTimeoutSeconds = 20
	maxTimeoutSeconds     = 60
	maxMarkers            = 8
	maxVolatileFields     = 32
	maxRestrictedRoles    = 8
)

// NewNonce returns a fresh 16-hex-character negative-control nonce from
// crypto/rand. It is generated once per oracle run and recorded in the receipt.
func NewNonce() (string, error) {
	var buf [8]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", fmt.Errorf("generate negative-control nonce: %w", err)
	}
	return hex.EncodeToString(buf[:]), nil
}

// isUnauthRole reports whether a role label asks for the credential-stripped
// "unauth" identity. The aliases match the coverage helpers
// (internal/tools/identity_headers.go) so oracle traffic attribution and the
// endpoint x role ledger agree.
func isUnauthRole(role string) bool {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RoleUnauth, "anonymous", "anon", "unauthenticated", "noauth":
		return true
	}
	return false
}

func normalizeRole(role string) string {
	role = strings.TrimSpace(role)
	if isUnauthRole(role) {
		return RoleUnauth
	}
	return role
}

// isPrivilegedRoleName reports whether a symbolic role name looks like a
// privileged/superset role. A privileged role reading another user's object is
// expected authorization, not BOLA: admin/superadmin/root-named attackers are
// rejected for bola-diff so a superset role can never auto-verify a finding.
func isPrivilegedRoleName(role string) bool {
	lower := strings.ToLower(strings.TrimSpace(role))
	if lower == "" {
		return false
	}
	for _, needle := range []string{"admin", "superuser", "super-user", "super_user", "root"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// isUnreservedPathByte reports whether b is an RFC 3986 unreserved character
// (ALPHA / DIGIT / "-" / "." / "_" / "~").
func isUnreservedPathByte(b byte) bool {
	if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' {
		return true
	}
	return b == '-' || b == '.' || b == '_' || b == '~'
}

// hexByte decodes one hex digit.
func hexByte(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// normalizeMatchPath canonicalizes the escaped path of an http(s) URL for
// finding binding. Percent-encoded RFC 3986 unreserved characters are decoded
// (single pass, case-insensitive hex), so a WAF-bypass finding such as
// "/%66lag" and its literal control "/flag" bind to the same endpoint.
// Percent-encoded reserved characters are preserved verbatim: "%2F" stays an
// encoded slash and is never treated as a path separator, so "/a%2Fb" does not
// match "/a/b". Decoding happens before path.Clean, so encoded dot segments
// normalize exactly like literal ones ("/a/%2e%2e/b" -> "/b", matching
// "/a/../b"); they never collapse into "/a/b". Trailing slashes are removed
// except for the root path. The result is case-sensitive.
func normalizeMatchPath(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	var decoded strings.Builder
	decoded.Grow(len(escapedPath))
	for i := 0; i < len(escapedPath); i++ {
		if escapedPath[i] != '%' || i+2 >= len(escapedPath) {
			decoded.WriteByte(escapedPath[i])
			continue
		}
		hi, okHi := hexByte(escapedPath[i+1])
		lo, okLo := hexByte(escapedPath[i+2])
		if !okHi || !okLo {
			decoded.WriteByte(escapedPath[i])
			continue
		}
		b := hi<<4 | lo
		if isUnreservedPathByte(b) {
			decoded.WriteByte(b)
		} else {
			// Keep reserved and non-ASCII escapes exactly as written.
			decoded.WriteString(escapedPath[i : i+3])
		}
		i += 2
	}
	normPath := path.Clean(decoded.String())
	if normPath == "." {
		normPath = "/"
	}
	if normPath != "/" {
		normPath = strings.TrimRight(normPath, "/")
	}
	return normPath
}

// normalizeTargetForMatch canonicalizes an absolute http(s) URL for finding
// binding: lowercase scheme/host, default port stripped, normalized path
// (percent-encoded unreserved characters decoded, cleaned, trailing slash
// removed, root kept). Query and fragment are ignored so query variations of
// the same endpoint are allowed.
func normalizeTargetForMatch(raw string) (scheme, hostport, normPath string, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", "", "", fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", "", "", fmt.Errorf("url must use http or https")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", "", fmt.Errorf("url must include a host")
	}
	port := u.Port()
	if (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		hostport = "[" + host + "]"
	} else {
		hostport = host
	}
	if port != "" {
		hostport += ":" + port
	}
	normPath = normalizeMatchPath(u.EscapedPath())
	return strings.ToLower(u.Scheme), hostport, normPath, nil
}

// MatchFindingURL binds an oracle probe URL to the finding it is allowed to
// verify. The oracle URL must have the same scheme, host (including port) and
// normalized path as finding.URL; query parameters and fragments may vary.
// Findings without a URL are rejected (a target host alone cannot identify the
// endpoint being verified). Callers must invoke this before any network request.
func MatchFindingURL(findingURL, oracleURL string) error {
	findingURL = strings.TrimSpace(findingURL)
	if findingURL == "" {
		return fmt.Errorf("finding has no URL; run_oracle only verifies the endpoint recorded on the finding — report the finding with the exact URL first")
	}
	fs, fh, fp, ferr := normalizeTargetForMatch(findingURL)
	if ferr != nil {
		return fmt.Errorf("finding URL %q is not usable for target binding: %w", platform.RedactURL(findingURL), ferr)
	}
	os, oh, op, oerr := normalizeTargetForMatch(oracleURL)
	if oerr != nil {
		return fmt.Errorf("oracle URL %q is not usable for target binding: %w", platform.RedactURL(oracleURL), oerr)
	}
	if fs != os || fh != oh || fp != op {
		return fmt.Errorf("oracle URL %s does not match the finding URL %s (same scheme, host and normalized path required; only query parameters may vary)",
			platform.RedactURL(oracleURL), platform.RedactURL(findingURL))
	}
	return nil
}

// allowedVolatileLeafNames is the closed set of scalar volatile field names
// that may be stripped before the canonical owner/attacker body hash compare.
// Only timing/tracing/correlation/expiry-style metadata belongs here; business
// payload fields (data, bankLast4, ...) are deliberately absent so they can
// never be stripped to fake hash equality.
var allowedVolatileLeafNames = map[string]bool{
	"timestamp": true, "timestamps": true, "timestampms": true, "datetime": true,
	"ts": true, "now": true, "servertime": true, "server_time": true, "servertimestamp": true,
	"createdat": true, "created_at": true, "updatedat": true, "updated_at": true,
	"generatedat": true, "generated_at": true, "receivedat": true, "received_at": true,
	"occurredat": true, "occurred_at": true, "requestedat": true, "requested_at": true,
	"respondedat": true, "responded_at": true, "expiresat": true, "expires_at": true,
	"expiry": true, "lastseen": true, "last_seen": true, "firstseen": true, "first_seen": true,
	"requestid": true, "request_id": true, "request-id": true, "reqid": true, "req_id": true,
	"traceid": true, "trace_id": true, "trace-id": true, "spanid": true, "span_id": true,
	"correlationid": true, "correlation_id": true, "x-request-id": true, "xrequestid": true,
	"nonce": true, "etag": true,
	"duration": true, "durationms": true, "duration_ms": true, "elapsed": true,
	"elapsedms": true, "elapsed_ms": true, "latency": true, "latencyms": true, "latency_ms": true,
	"processingtime": true, "processing_time": true,
}

// allowedVolatileLeaf reports whether a volatile field path's final segment is
// an allowlisted scalar metadata field name (case-insensitive; the JSON key
// itself may be camelCase/snake_case/kebab-case).
func allowedVolatileLeaf(path string) bool {
	segments := strings.Split(strings.TrimSpace(path), ".")
	if len(segments) == 0 {
		return false
	}
	leaf := strings.ToLower(strings.TrimSpace(segments[len(segments)-1]))
	if leaf == "" {
		return false
	}
	// Normalize dashes/underscores so request-id / request_id / requestId all
	// compare against the same allowlist family.
	compact := strings.NewReplacer("-", "", "_", "").Replace(leaf)
	if allowedVolatileLeafNames[compact] {
		return true
	}
	return allowedVolatileLeafNames[leaf]
}

// dotPathsOverlap reports whether two JSON dot paths are equal or one is an
// ancestor of the other (segment-wise, case-insensitive).
func dotPathsOverlap(a, b string) bool {
	as := strings.Split(strings.TrimSpace(a), ".")
	bs := strings.Split(strings.TrimSpace(b), ".")
	n := len(as)
	if len(bs) < n {
		n = len(bs)
	}
	if n == 0 {
		return false
	}
	for i := 0; i < n; i++ {
		if !strings.EqualFold(strings.TrimSpace(as[i]), strings.TrimSpace(bs[i])) {
			return false
		}
	}
	return true
}

func validateTargetURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("url is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url %q is not valid: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("url must use http or https (got scheme %q)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("url must include a host")
	}
	if u.User != nil {
		return nil, fmt.Errorf("url must not embed userinfo credentials; register a role with upsert_identity instead")
	}
	return u, nil
}

func validateDotPath(path, field string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return fmt.Errorf("%s must be a non-empty JSON dot path", field)
	}
	for _, seg := range strings.Split(path, ".") {
		if strings.TrimSpace(seg) == "" {
			return fmt.Errorf("%s %q has an empty path segment", field, path)
		}
	}
	return nil
}

// Normalize validates the oracle input and returns a normalized copy with
// defaults applied (method GET, timeout 20s, owner_value/attacker_subject
// defaulting to their role names, anonymous aliased to unauth). It performs no
// network I/O. Only read methods are accepted; use NormalizeForReplay when
// replaying a capsule that explicitly contains write methods.
func (in Input) Normalize() (Input, error) {
	return normalizeInput(in, false)
}

// NormalizeForReplay validates an oracle input that will be replayed from a
// proof capsule. In addition to GET/HEAD/OPTIONS it accepts the write methods
// POST/PUT/PATCH/DELETE; callers MUST have obtained explicit operator
// confirmation (--confirm-writes) and MUST force a single run before calling.
func (in Input) NormalizeForReplay() (Input, error) {
	return normalizeInput(in, true)
}

func builtinOracleIDs() []string {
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

func defaultJSONContentType(bodies ...string) string {
	for _, b := range bodies {
		trimmed := strings.TrimSpace(b)
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return "application/json"
		}
	}
	return ""
}

func normalizeInput(in Input, allowWrites bool) (Input, error) {
	out := in
	out.TaskID = strings.TrimSpace(out.TaskID)
	out.FindingID = strings.TrimSpace(out.FindingID)
	out.Oracle = strings.ToLower(strings.TrimSpace(out.Oracle))
	out.URL = strings.TrimSpace(out.URL)
	out.Method = strings.ToUpper(strings.TrimSpace(out.Method))
	out.ContentType = strings.TrimSpace(out.ContentType)
	out.MutatorID = strings.TrimSpace(out.MutatorID)
	out.OwnerField = strings.TrimSpace(out.OwnerField)
	out.OwnerValue = strings.TrimSpace(out.OwnerValue)
	out.AttackerSubject = strings.TrimSpace(out.AttackerSubject)
	out.BaselineRole = normalizeRole(out.BaselineRole)
	out.ControlURL = strings.TrimSpace(out.ControlURL)
	out.FalseURL = strings.TrimSpace(out.FalseURL)
	out.InteractionID = strings.TrimSpace(out.InteractionID)
	out.Marker = strings.TrimSpace(out.Marker)

	if out.TaskID == "" {
		return out, fmt.Errorf("task_id is required for an oracle receipt")
	}
	switch out.Oracle {
	case OracleBolaDiff, OracleUnauthExposure, OracleAuthBoundary, OracleOASTCallback,
		OracleBflaWrite, OracleBooleanDiff, OracleTimingDiff, OracleOpenRedirect:
	default:
		return out, fmt.Errorf("unsupported oracle %q (built-in v1 oracles: %s); custom-http and model-defined checks are not trusted oracles",
			in.Oracle, strings.Join(builtinOracleIDs(), ", "))
	}
	if strings.ContainsAny(out.ContentType, "\r\n") {
		return out, fmt.Errorf("content_type must not contain line breaks")
	}
	if strings.ContainsAny(out.MutatorID, "\r\n") {
		return out, fmt.Errorf("mutator_id must not contain line breaks")
	}

	switch out.Oracle {
	case OracleBflaWrite:
		if out.Method == "" {
			out.Method = http.MethodPost
		}
		if !writeMethods[out.Method] {
			return out, fmt.Errorf("method %q is not allowed for bfla-write (only POST, PUT, PATCH, DELETE)", in.Method)
		}
		if out.ContentType == "" {
			out.ContentType = defaultJSONContentType(out.Body)
		}
	case OracleBooleanDiff:
		if out.Method == "" {
			if out.Body != "" || out.FalseBody != "" {
				out.Method = http.MethodPost
			} else {
				out.Method = http.MethodGet
			}
		}
		if out.Method != http.MethodGet && out.Method != http.MethodPost {
			return out, fmt.Errorf("method %q is not allowed for boolean-diff (only GET, POST)", in.Method)
		}
		if out.Method == http.MethodPost && out.ContentType == "" {
			out.ContentType = defaultJSONContentType(out.Body, out.FalseBody)
		}
	case OracleTimingDiff:
		if out.Method == "" {
			if out.Body != "" || out.FalseBody != "" {
				out.Method = http.MethodPost
			} else {
				out.Method = http.MethodGet
			}
		}
		if out.Method != http.MethodGet && out.Method != http.MethodPost {
			return out, fmt.Errorf("method %q is not allowed for timing-diff (only GET, POST)", in.Method)
		}
		if out.Method == http.MethodPost && out.ContentType == "" {
			out.ContentType = defaultJSONContentType(out.Body, out.FalseBody)
		}
	case OracleOpenRedirect:
		// open-redirect probes may use any read or write method and carry a
		// body/content_type; the payload can live in query/path/header/body.
		if out.Method == "" {
			out.Method = http.MethodGet
		}
		if !allowedMethods[out.Method] && !writeMethods[out.Method] {
			return out, fmt.Errorf("method %q is not allowed for open-redirect (want GET, HEAD, OPTIONS, POST, PUT, PATCH or DELETE)", in.Method)
		}
		if out.ContentType == "" {
			out.ContentType = defaultJSONContentType(out.Body)
		}
	default:
		if out.Method == "" {
			out.Method = http.MethodGet
		}
		if !allowedMethods[out.Method] && !(allowWrites && writeMethods[out.Method]) {
			return out, fmt.Errorf("method %q is not allowed for oracle v1 (only GET, HEAD, OPTIONS)", in.Method)
		}
		if out.Body != "" || out.ContentType != "" {
			return out, fmt.Errorf("body and content_type are not allowed for read-only oracle %s", out.Oracle)
		}
		if out.FalseURL != "" || out.FalseBody != "" || out.ExpectedDelayMS != 0 || out.SamplePairs != 0 {
			return out, fmt.Errorf("false_url/false_body/expected_delay_ms/sample_pairs are not valid for oracle %s", out.Oracle)
		}
	}

	if out.TimeoutSeconds < 0 || out.TimeoutSeconds > maxTimeoutSeconds {
		return out, fmt.Errorf("timeout_seconds must be between 1 and %d (got %d)", maxTimeoutSeconds, out.TimeoutSeconds)
	}
	if out.TimeoutSeconds == 0 {
		out.TimeoutSeconds = defaultTimeoutSeconds
	}
	if _, err := validateTargetURL(out.URL); err != nil {
		return out, err
	}

	out.Roles.Owner = strings.TrimSpace(out.Roles.Owner)
	out.Roles.Attacker = strings.TrimSpace(out.Roles.Attacker)
	out.Roles.Admin = strings.TrimSpace(out.Roles.Admin)
	if len(out.Roles.Restricted) > 0 {
		restricted := make([]string, 0, len(out.Roles.Restricted))
		for _, role := range out.Roles.Restricted {
			restricted = append(restricted, normalizeRole(role))
		}
		out.Roles.Restricted = restricted
	}
	if out.Oracle == OracleBolaDiff {
		if out.OwnerValue == "" {
			out.OwnerValue = out.Roles.Owner
		}
		if out.AttackerSubject == "" {
			out.AttackerSubject = out.Roles.Attacker
		}
	}

	// Normalize list params: trim + dedupe while preserving order.
	if len(out.VolatileFields) > 0 {
		if len(out.VolatileFields) > maxVolatileFields {
			return out, fmt.Errorf("volatile_fields supports at most %d paths (got %d)", maxVolatileFields, len(out.VolatileFields))
		}
		seen := map[string]bool{}
		fields := make([]string, 0, len(out.VolatileFields))
		for _, field := range out.VolatileFields {
			field = strings.TrimSpace(field)
			if field == "" {
				return out, fmt.Errorf("volatile_fields must not contain empty paths")
			}
			if err := validateDotPath(field, "volatile_fields entry"); err != nil {
				return out, err
			}
			if seen[field] {
				continue
			}
			seen[field] = true
			fields = append(fields, field)
		}
		out.VolatileFields = fields
	}
	if len(out.SensitiveMarkers) > 0 {
		if len(out.SensitiveMarkers) > maxMarkers {
			return out, fmt.Errorf("sensitive_markers supports 1..%d literal JSON keys (got %d)", maxMarkers, len(out.SensitiveMarkers))
		}
		seen := map[string]bool{}
		markers := make([]string, 0, len(out.SensitiveMarkers))
		for _, marker := range out.SensitiveMarkers {
			marker = strings.TrimSpace(marker)
			if marker == "" {
				return out, fmt.Errorf("sensitive_markers must not contain empty keys")
			}
			if len(marker) > 64 {
				return out, fmt.Errorf("sensitive_markers entry %q is too long (max 64 chars)", truncateForDetail(marker, 80))
			}
			if seen[marker] {
				continue
			}
			seen[marker] = true
			markers = append(markers, marker)
		}
		out.SensitiveMarkers = markers
	}

	if out.Oracle != OracleOASTCallback && out.InteractionID != "" {
		return out, fmt.Errorf("interaction_id is only valid for oast-callback")
	}

	switch out.Oracle {
	case OracleBolaDiff:
		if err := validateBolaInput(&out); err != nil {
			return out, err
		}
	case OracleUnauthExposure:
		if err := validateUnauthExposureInput(&out); err != nil {
			return out, err
		}
	case OracleAuthBoundary:
		if err := validateAuthBoundaryInput(&out); err != nil {
			return out, err
		}
	case OracleOASTCallback:
		if err := validateOASTCallbackInput(&out); err != nil {
			return out, err
		}
	case OracleBflaWrite:
		if err := validateBflaWriteInput(&out); err != nil {
			return out, err
		}
	case OracleBooleanDiff:
		if err := validateBooleanDiffInput(&out); err != nil {
			return out, err
		}
	case OracleTimingDiff:
		if err := validateTimingDiffInput(&out); err != nil {
			return out, err
		}
	case OracleOpenRedirect:
		if err := validateOpenRedirectInput(&out); err != nil {
			return out, err
		}
	}
	return out, nil
}

func validateOASTCallbackInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for oast-callback: report the candidate finding first, then run the oracle against it")
	}
	if in.InteractionID == "" {
		return fmt.Errorf("interaction_id is required for oast-callback: allocate an HMAC-signed callback with oast_allocate first")
	}
	if in.Roles.Owner != "" || in.Roles.Attacker != "" || in.Roles.Admin != "" || len(in.Roles.Restricted) > 0 {
		return fmt.Errorf("roles are not used by oast-callback")
	}
	if in.OwnerField != "" || in.OwnerValue != "" || in.AttackerSubject != "" || len(in.VolatileFields) > 0 {
		return fmt.Errorf("owner_field/owner_value/attacker_subject/volatile_fields are only valid for bola-diff")
	}
	if len(in.SensitiveMarkers) > 0 || in.BaselineRole != "" {
		return fmt.Errorf("sensitive_markers/baseline_role are only valid for unauth-exposure")
	}
	if in.ControlURL != "" {
		return fmt.Errorf("control_url is only valid for auth-boundary")
	}
	return nil
}

func validateBolaInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for bola-diff: report the candidate finding first, then run the oracle against it")
	}
	if in.Roles.Owner == "" || in.Roles.Attacker == "" {
		return fmt.Errorf("roles.owner and roles.attacker are required for bola-diff")
	}
	if isUnauthRole(in.Roles.Owner) || isUnauthRole(in.Roles.Attacker) {
		return fmt.Errorf("roles.owner and roles.attacker must be registered (non-unauth) identities; the unauth probe is implicit")
	}
	if strings.EqualFold(in.Roles.Owner, in.Roles.Attacker) {
		return fmt.Errorf("roles.owner and roles.attacker must be distinct roles (both %q)", in.Roles.Owner)
	}
	if isPrivilegedRoleName(in.Roles.Attacker) {
		return fmt.Errorf("roles.attacker %q looks like a privileged/superset role (admin/admin*/superadmin/root); a privileged role reading another user's object is expected authorization, not BOLA, so bola-diff rejects it — use a non-privileged attacker role", in.Roles.Attacker)
	}
	if in.Roles.Admin != "" || len(in.Roles.Restricted) > 0 {
		return fmt.Errorf("roles.admin/roles.restricted are only valid for auth-boundary; bola-diff uses roles.owner + roles.attacker + implicit unauth")
	}
	if err := validateDotPath(in.OwnerField, "owner_field"); err != nil {
		return fmt.Errorf("owner_field is required for bola-diff: %w", err)
	}
	for _, vf := range in.VolatileFields {
		if dotPathsOverlap(vf, in.OwnerField) {
			return fmt.Errorf("volatile_fields entry %q must not overlap owner_field %q: the owner field is the claim being verified and can never be stripped", vf, in.OwnerField)
		}
	}
	if in.OwnerValue == "" {
		return fmt.Errorf("owner_value resolved empty; set owner_value or roles.owner")
	}
	if in.AttackerSubject == "" {
		return fmt.Errorf("attacker_subject resolved empty; set attacker_subject or roles.attacker")
	}
	if len(in.SensitiveMarkers) > 0 {
		return fmt.Errorf("sensitive_markers is only valid for unauth-exposure")
	}
	if in.BaselineRole != "" {
		return fmt.Errorf("baseline_role is only valid for unauth-exposure")
	}
	if in.ControlURL != "" {
		return fmt.Errorf("control_url is only valid for auth-boundary")
	}
	return nil
}

func validateUnauthExposureInput(in *Input) error {
	if in.FindingID == "" {
		return fmt.Errorf("finding_id is required for unauth-exposure: report the candidate finding first, then run the oracle against it")
	}
	if in.Roles.Owner != "" || in.Roles.Attacker != "" || in.Roles.Admin != "" || len(in.Roles.Restricted) > 0 {
		return fmt.Errorf("roles are not used by unauth-exposure (only optional baseline_role); the unauth probe is implicit")
	}
	if in.OwnerField != "" || in.OwnerValue != "" || in.AttackerSubject != "" || len(in.VolatileFields) > 0 {
		return fmt.Errorf("owner_field/owner_value/attacker_subject/volatile_fields are only valid for bola-diff")
	}
	if in.ControlURL != "" {
		return fmt.Errorf("control_url is only valid for auth-boundary")
	}
	if len(in.SensitiveMarkers) == 0 {
		return fmt.Errorf("sensitive_markers is required for unauth-exposure (1..%d literal JSON keys, e.g. [\"passwordHash\",\"email\"])", maxMarkers)
	}
	sensitive := false
	for _, marker := range in.SensitiveMarkers {
		if sensitiveKeyRE.MatchString(marker) {
			sensitive = true
			break
		}
	}
	if !sensitive {
		return fmt.Errorf("sensitive_markers must contain at least one literal JSON key matching the built-in sensitive pattern (password|hash|secret|token|email|ssn|bank|card|phone|address|flag); generic labels like service/status are rejected")
	}
	return nil
}

func validateAuthBoundaryInput(in *Input) error {
	if in.Roles.Admin == "" {
		return fmt.Errorf("roles.admin is required for auth-boundary")
	}
	if isUnauthRole(in.Roles.Admin) {
		return fmt.Errorf("roles.admin must be a registered (non-unauth) identity")
	}
	if len(in.Roles.Restricted) == 0 {
		return fmt.Errorf("roles.restricted must contain at least one role to test against the admin-only endpoint")
	}
	if len(in.Roles.Restricted) > maxRestrictedRoles {
		return fmt.Errorf("roles.restricted supports at most %d roles (got %d)", maxRestrictedRoles, len(in.Roles.Restricted))
	}
	if in.Roles.Owner != "" || in.Roles.Attacker != "" {
		return fmt.Errorf("roles.owner/roles.attacker are only valid for bola-diff; auth-boundary uses roles.admin + roles.restricted[]")
	}
	if in.OwnerField != "" || in.OwnerValue != "" || in.AttackerSubject != "" || len(in.VolatileFields) > 0 {
		return fmt.Errorf("owner_field/owner_value/attacker_subject/volatile_fields are only valid for bola-diff")
	}
	if len(in.SensitiveMarkers) > 0 {
		return fmt.Errorf("sensitive_markers is only valid for unauth-exposure")
	}
	if in.BaselineRole != "" {
		return fmt.Errorf("baseline_role is only valid for unauth-exposure")
	}
	seen := map[string]bool{strings.ToLower(in.Roles.Admin): true}
	needsControl := false
	for _, role := range in.Roles.Restricted {
		if role == "" {
			return fmt.Errorf("roles.restricted must not contain empty role names")
		}
		key := strings.ToLower(role)
		if seen[key] {
			return fmt.Errorf("roles.restricted contains duplicate role or the admin role (%q)", role)
		}
		seen[key] = true
		if !isUnauthRole(role) {
			needsControl = true
		}
	}
	if needsControl {
		if in.ControlURL == "" {
			return fmt.Errorf("control_url is required when roles.restricted contains a non-unauth role (e.g. /api/v1/me, a URL that role can access, proving it is authenticated)")
		}
		cu, err := validateTargetURL(in.ControlURL)
		if err != nil {
			return fmt.Errorf("control_url: %w", err)
		}
		u, _ := validateTargetURL(in.URL)
		if cu.String() == u.String() {
			return fmt.Errorf("control_url must differ from url (a control endpoint the restricted role can reach must not be the endpoint being tested)")
		}
	} else if in.ControlURL != "" {
		if _, err := validateTargetURL(in.ControlURL); err != nil {
			return fmt.Errorf("control_url: %w", err)
		}
	}
	return nil
}

// --- small deterministic JSON helpers -------------------------------------

// decodeJSONBody parses a JSON body preserving exact numbers. It returns false
// when the body is empty, malformed or has trailing non-whitespace content.
func decodeJSONBody(body []byte) (any, bool) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, false
	}
	return v, true
}

// lookupDotPath resolves a JSON dot path (object keys and numeric array
// indices) in a decoded JSON value.
func lookupDotPath(v any, path string) (any, bool) {
	segments := strings.Split(strings.TrimSpace(path), ".")
	cur := v
	for _, seg := range segments {
		if seg == "" {
			return nil, false
		}
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			idx, err := parseIndex(seg)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func parseIndex(seg string) (int, error) {
	if seg == "" {
		return 0, fmt.Errorf("empty index")
	}
	n := 0
	for _, r := range seg {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("not an index")
		}
		n = n*10 + int(r-'0')
		if n > 1_000_000 {
			return 0, fmt.Errorf("index too large")
		}
	}
	return n, nil
}

// deleteDotPath removes a path from a decoded JSON value in place. Missing
// paths are ignored.
func deleteDotPath(v any, path string) {
	segments := strings.Split(strings.TrimSpace(path), ".")
	var walk func(node any, i int)
	walk = func(node any, i int) {
		if i >= len(segments) {
			return
		}
		switch cur := node.(type) {
		case map[string]any:
			if i == len(segments)-1 {
				delete(cur, segments[i])
				return
			}
			if child, ok := cur[segments[i]]; ok {
				walk(child, i+1)
			}
		case []any:
			idx, err := parseIndex(segments[i])
			if err != nil || idx < 0 || idx >= len(cur) {
				return
			}
			walk(cur[idx], i+1)
		}
	}
	walk(v, 0)
}

// stripVolatileFields returns a copy of a decoded JSON value with the given
// dot paths removed. The input value is not mutated.
func stripVolatileFields(v any, fields []string) any {
	if len(fields) == 0 {
		return v
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var cloned any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&cloned); err != nil {
		return v
	}
	for _, field := range fields {
		deleteDotPath(cloned, field)
	}
	return cloned
}

// canonicalJSONHash returns the SHA-256 hex of the canonical JSON encoding
// (sorted object keys, exact numbers) of a decoded JSON value.
func canonicalJSONHash(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func rawBodySHA256(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// bodyDigest returns the canonical JSON hash when body is valid JSON, otherwise
// the raw-body SHA-256. It is used for equality comparisons across responses.
func bodyDigest(body []byte, volatileFields []string) (digest string, isJSON bool) {
	if v, ok := decodeJSONBody(body); ok {
		return canonicalJSONHash(stripVolatileFields(v, volatileFields)), true
	}
	return rawBodySHA256(body), false
}

// jsonKeyPresent reports whether an exact (case-sensitive) object key appears
// anywhere in a decoded JSON value.
func jsonKeyPresent(v any, key string) bool {
	switch node := v.(type) {
	case map[string]any:
		if _, ok := node[key]; ok {
			return true
		}
		for _, child := range node {
			if jsonKeyPresent(child, key) {
				return true
			}
		}
	case []any:
		for _, child := range node {
			if jsonKeyPresent(child, key) {
				return true
			}
		}
	}
	return false
}

// jsonKeyValues returns every value stored under an exact (case-sensitive)
// object key anywhere in a decoded JSON value.
func jsonKeyValues(v any, key string) []any {
	var out []any
	var walk func(any)
	walk = func(node any) {
		switch x := node.(type) {
		case map[string]any:
			if val, ok := x[key]; ok {
				out = append(out, val)
			}
			for _, child := range x {
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(v)
	return out
}

// isJSONScalarValue reports whether v is a JSON scalar (string/number/bool/null)
// rather than an object or array. A scalar leaf is the only kind of field that
// may be stripped as volatile.
func isJSONScalarValue(v any) bool {
	switch v.(type) {
	case nil, string, bool, json.Number:
		return true
	}
	return false
}

// isNonEmptyScalarValue reports whether a sensitive marker's value actually
// carries data: a non-empty string, a non-empty number or a boolean. null,
// empty string, objects and arrays do NOT prove an exposure (a schema such as
// {"email":{"type":"string"}} is a type declaration, not a leaked value).
func isNonEmptyScalarValue(v any) bool {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x) != ""
	case json.Number:
		return strings.TrimSpace(x.String()) != ""
	case bool:
		return true
	}
	return false
}

// looksLikeSchemaDocument recognises public API/schema documents (OpenAPI,
// Swagger, JSON Schema) that are not sensitive data leaks even when they contain
// keys named email/token/password.
func looksLikeSchemaDocument(obj map[string]any) bool {
	if obj == nil {
		return false
	}
	for _, k := range []string{"openapi", "swagger", "$schema"} {
		if _, ok := obj[k]; ok {
			return true
		}
	}
	_, hasPaths := obj["paths"]
	_, hasComponents := obj["components"]
	_, hasDefinitions := obj["definitions"]
	if hasPaths && (hasComponents || hasDefinitions) {
		return true
	}
	_, hasProperties := obj["properties"]
	_, hasType := obj["type"]
	return hasProperties && hasType
}

// topLevelJSONKeys returns sorted top-level JSON object keys (bounded for the
// receipt; nested keys are not expanded).
func topLevelJSONKeys(v any) []string {
	obj, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 12 {
		keys = append(keys[:12], "…")
	}
	return keys
}

func scalarString(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case json.Number:
		return x.String(), true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	default:
		return "", false
	}
}

// objectIDFromURL returns the last non-empty path segment of a URL (the object
// identifier for BOLA diffing).
func objectIDFromURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	path := strings.TrimRight(u.Path, "/")
	if path == "" {
		return ""
	}
	idx := strings.LastIndex(path, "/")
	return path[idx+1:]
}

// NegativeControlURL replaces the last path segment of rawURL with
// nc-<nonce>, dropping the query and fragment so the probe cannot accidentally
// hit the real resource through a query parameter. It is the single source of
// the negative-control path for every oracle (and for proof capsule replay).
func NegativeControlURL(rawURL, nonce string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "", fmt.Errorf("negative control: invalid url: %w", err)
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("negative control: url must be absolute http(s)")
	}
	nonce = strings.ToLower(strings.TrimSpace(nonce))
	if nonce == "" {
		return "", fmt.Errorf("negative control: empty nonce")
	}
	path := strings.TrimRight(u.Path, "/")
	prefix := ""
	if path != "" {
		if idx := strings.LastIndex(path, "/"); idx >= 0 {
			prefix = path[:idx+1]
		}
	}
	newPath := prefix + "nc-" + nonce
	if !strings.HasPrefix(newPath, "/") {
		newPath = "/" + newPath
	}
	u.Path = newPath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func truncateForDetail(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= max {
		return s
	}
	if max <= 1 {
		return s[:max]
	}
	return s[:max-1] + "…"
}

func is2xx(status int) bool { return status >= 200 && status < 300 }

func statusDetail(status int) string {
	return fmt.Sprintf("status=%d", status)
}
