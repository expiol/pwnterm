package verify

// Proof capsule replay (P0).
//
// Replay re-executes the capsule's recorded oracle request sequence with its
// RECORDED negative-control nonce (never a fresh one) and evaluates the same
// deterministic oracle assertions against the live responses. Nothing is read
// from cached traffic. The caller injects a Prober that dials only through the
// standalone scope/RoE egress gateway and a ValidateURL that enforces both the
// capsule scope snapshot and the current task scope (plus live active RoE).
//
// Outcomes and exit codes:
//
//	PASS        0   vulnerable verdict still holds; all runs agree
//	FIXED       10   the vulnerable assertions no longer hold AND the negative
//	                 control passes; all runs agree
//	INCONCLUSIVE 20  runs disagree, negative control failed, transport/server
//	                 error, or an otherwise ambiguous result
//	SCOPE       30   scope/RoE/egress denial (validated before send)
//	INVALID     40   malformed/tampered capsule, unsupported oracle, unresolved
//	                 credentials (validated before send)
//
// "Deterministic" means the default multi-run replay produced the same oracle
// verdict and the same per-request status matrix across runs; baseline body
// hashes are drift information only.

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/expiol/pwnterm/internal/platform"
)

const (
	ReplaySchemaVersion = "pwnterm.proof-replay/1"

	OutcomePass         = "PASS"
	OutcomeFixed        = "FIXED"
	OutcomeInconclusive = "INCONCLUSIVE"
	OutcomeScope        = "SCOPE"
	OutcomeInvalid      = "INVALID"
)

// OutcomeExitCode maps a replay outcome to its stable shell exit code.
func OutcomeExitCode(outcome string) int {
	switch outcome {
	case OutcomePass:
		return 0
	case OutcomeFixed:
		return 10
	case OutcomeInconclusive:
		return 20
	case OutcomeScope:
		return 30
	case OutcomeInvalid:
		return 40
	}
	return 1
}

// ReplayMatrixRow is the per-request status/body summary compared against the
// capsule baseline.
type ReplayMatrixRow struct {
	ID              string `json:"id"`
	Purpose         string `json:"purpose"`
	Role            string `json:"role"`
	Method          string `json:"method"`
	URL             string `json:"url"`
	Status          int    `json:"status"`
	BodySHA256      string `json:"bodySha256,omitempty"`
	Error           string `json:"error,omitempty"`
	BaselineStatus  int    `json:"baselineStatus"`
	BaselineSHA256  string `json:"baselineBodySha256"`
	StatusMatched   bool   `json:"statusMatched"`
	BodyHashMatched bool   `json:"bodyHashMatched"`
}

// ReplayBaselineDrift reports a request whose status or body hash differs from
// the export baseline. Drift is informational (a FIXED replay necessarily
// drifts); it does not decide the outcome by itself.
type ReplayBaselineDrift struct {
	RequestID        string `json:"requestId"`
	StatusBefore     int    `json:"statusBefore"`
	StatusAfter      int    `json:"statusAfter"`
	StatusChanged    bool   `json:"statusChanged"`
	BodySHA256Before string `json:"bodySha256Before"`
	BodySHA256After  string `json:"bodySha256After"`
	BodyChanged      bool   `json:"bodyChanged"`
}

// ReplayNegativeControl summarizes the recorded negative-control probe from the
// first run.
type ReplayNegativeControl struct {
	RequestID  string `json:"requestId"`
	Nonce      string `json:"nonce"`
	URL        string `json:"url"`
	Role       string `json:"role"`
	Status     int    `json:"status"`
	BodySHA256 string `json:"bodySha256,omitempty"`
	Pass       bool   `json:"pass"`
	Detail     string `json:"detail,omitempty"`
}

// ReplayRecord describes the --record side effect (AddRetest). It is absent when
// --record was not requested.
type ReplayRecord struct {
	RetestID      string   `json:"retestId"`
	RetestStatus  string   `json:"retestStatus"`
	FindingID     string   `json:"findingId"`
	FindingStatus string   `json:"findingStatus"`
	TrafficIDs    []string `json:"trafficIds,omitempty"`
	Note          string   `json:"note,omitempty"`
}

// ReplayReport is the machine-readable replay receipt (stdout with --json and
// --receipt-out). It intentionally contains no headers, identities, cookies,
// tokens or response bodies: only statuses, body hashes, assertions, verdicts
// and redacted URLs.
type ReplayReport struct {
	SchemaVersion  string `json:"schemaVersion"`
	Outcome        string `json:"outcome"`
	ExitCode       int    `json:"exitCode"`
	Reason         string `json:"reason,omitempty"`
	CapsuleID      string `json:"capsuleId,omitempty"`
	CapsuleDigest  string `json:"capsuleDigest,omitempty"`
	TaskID         string `json:"taskId,omitempty"`
	FindingID      string `json:"findingId,omitempty"`
	EvidenceID     string `json:"evidenceId,omitempty"`
	VerificationID string `json:"verificationId,omitempty"`
	Target         string `json:"target,omitempty"`
	OracleID       string `json:"oracleId,omitempty"`
	OracleVersion  int    `json:"oracleVersion,omitempty"`
	Runs           int    `json:"runs"`
	RunsForced     bool   `json:"runsForced,omitempty"`
	Deterministic  bool   `json:"deterministic"`
	// Receipts are the full deterministic oracle receipts of each run (they
	// contain redacted URLs, statuses, hashes and assertions only).
	Receipts        []Receipt              `json:"receipts,omitempty"`
	Matrix          []ReplayMatrixRow      `json:"matrix,omitempty"`
	BaselineDrift   []ReplayBaselineDrift  `json:"baselineDrift,omitempty"`
	NegativeControl *ReplayNegativeControl `json:"negativeControl,omitempty"`
	Record          *ReplayRecord          `json:"record,omitempty"`
	Warnings        []string               `json:"warnings,omitempty"`
}

// NewReplayReport builds a report skeleton for a capsule (which may be nil when
// parsing failed).
func NewReplayReport(c *Capsule) *ReplayReport {
	r := &ReplayReport{SchemaVersion: ReplaySchemaVersion}
	if c != nil {
		r.CapsuleID = c.CapsuleID
		r.CapsuleDigest = c.CapsuleDigest
		r.TaskID = c.TaskID
		r.FindingID = c.FindingID
		r.EvidenceID = c.EvidenceID
		r.VerificationID = c.VerificationID
		r.Target = c.Target
		r.OracleID = c.Oracle.ID
		r.OracleVersion = c.Oracle.Version
	}
	return r
}

// ReplayFailureReport returns a report for a pre-send refusal (SCOPE/INVALID).
func ReplayFailureReport(c *Capsule, outcome string, reason string) *ReplayReport {
	r := NewReplayReport(c)
	r.Outcome = outcome
	r.ExitCode = OutcomeExitCode(outcome)
	r.Reason = reason
	return r
}

// ReplayOptions configures verify.Replay.
type ReplayOptions struct {
	// Runs is the requested number of runs (default 2 by the CLI). A capsule
	// with write methods is always forced to a single run.
	Runs int
	// ConfirmWrites must be true for a capsule containing write methods.
	ConfirmWrites bool
	// Prober executes the live probes (gateway-only).
	Prober Prober
	// ValidateURL must refuse any URL outside the capsule scope snapshot or the
	// current task scope, and must wrap refusals with ErrReplayDenied.
	ValidateURL func(rawURL string) error
}

func assertionByID(as []Assertion, id string) (Assertion, bool) {
	for _, a := range as {
		if a.ID == id {
			return a, true
		}
	}
	return Assertion{}, false
}

func negativeControlAssertion(r Receipt) (Assertion, bool) {
	switch r.OracleID {
	case OracleBflaWrite:
		if a, ok := assertionByID(r.Assertions, "negative_control_rejected"); ok {
			return a, true
		}
	case OracleBooleanDiff:
		if a, ok := assertionByID(r.Assertions, "negative_control_disjoint"); ok {
			return a, true
		}
	case OracleTimingDiff:
		noErr, okNoErr := assertionByID(r.Assertions, "no_transport_errors")
		baseFast, okBaseFast := assertionByID(r.Assertions, "baseline_fast")
		if !okNoErr || !okBaseFast {
			return Assertion{}, false
		}
		ncReq, hasNCReq := requestByID(r.Requests, "timing_nc")
		ncFast := true
		if hasNCReq && r.Params.ExpectedDelayMS > 0 && ncReq.DurationMS >= int64(r.Params.ExpectedDelayMS) {
			ncFast = false
		}
		ncOK := hasNCReq && ncReq.Error == "" && ncFast
		pass := noErr.Pass && baseFast.Pass && ncOK
		var detail string
		switch {
		case !noErr.Pass:
			detail = noErr.Detail
		case !baseFast.Pass:
			detail = baseFast.Detail
		case !hasNCReq:
			detail = "timing_nc request missing from receipt"
		case ncReq.Error != "":
			detail = "timing_nc error: " + ncReq.Error
		case !ncFast:
			detail = fmt.Sprintf("timing_nc duration=%dms >= expected_delay_ms=%dms", ncReq.DurationMS, r.Params.ExpectedDelayMS)
		default:
			detail = fmt.Sprintf("no_transport_errors and baseline_fast passed (%s; timing_nc=%dms)", baseFast.Detail, ncReq.DurationMS)
		}
		return Assertion{ID: "timing_negative_control", Pass: pass, Detail: detail}, true
	}
	return assertionByID(r.Assertions, "negative_control")
}

func requestByID(rs []RequestRecord, id string) (RequestRecord, bool) {
	for _, r := range rs {
		if r.ID == id {
			return r, true
		}
	}
	return RequestRecord{}, false
}

func replayRunSignature(r Receipt) string {
	var b strings.Builder
	b.WriteString(r.Verdict)
	for _, req := range r.Requests {
		fmt.Fprintf(&b, "|%s:%d", req.ID, req.StatusCode)
	}
	return b.String()
}

// classifyReplayRuns decides the outcome from the per-run receipts.
//
//   - All runs must agree on (verdict, per-request status matrix); otherwise
//     INCONCLUSIVE.
//   - All runs vulnerable => PASS.
//   - Any request transport error, 5xx or 429 => INCONCLUSIVE (a broken server
//     or a WAF block is not evidence that the vulnerability was fixed).
//   - Every run's negative control passes and the vulnerability verdict no
//     longer holds => FIXED.
//   - Otherwise (negative control failed / ambiguous) => INCONCLUSIVE.
func classifyReplayRuns(receipts []Receipt) (outcome, reason string, deterministic bool) {
	if len(receipts) == 0 {
		return OutcomeInconclusive, "no replay run was executed", false
	}
	firstSig := replayRunSignature(receipts[0])
	for i := 1; i < len(receipts); i++ {
		if replayRunSignature(receipts[i]) != firstSig {
			return OutcomeInconclusive, fmt.Sprintf("runs disagree: run 1 (verdict=%s) and run %d (verdict=%s) produced different verdict/status matrices; increase --runs or investigate target nondeterminism", receipts[0].Verdict, i+1, receipts[i].Verdict), false
		}
	}
	allVulnerable := true
	for _, r := range receipts {
		if r.Verdict != VerdictVulnerable {
			allVulnerable = false
			break
		}
	}
	if allVulnerable {
		return OutcomePass, "vulnerable oracle verdict still holds; negative control passed in every run", true
	}
	for _, r := range receipts {
		for _, req := range r.Requests {
			if req.Error != "" {
				return OutcomeInconclusive, fmt.Sprintf("request %q failed with a transport error; cannot distinguish a fix from an unavailable target", req.ID), true
			}
			if req.StatusCode == 0 || req.StatusCode >= 500 || req.StatusCode == 429 {
				return OutcomeInconclusive, fmt.Sprintf("request %q returned status %d (server/WAF/transport error is not evidence of a fix)", req.ID, req.StatusCode), true
			}
		}
	}
	for _, r := range receipts {
		nc, ok := negativeControlAssertion(r)
		if !ok {
			return OutcomeInconclusive, "negative-control assertion is missing from the replay receipt", true
		}
		if !nc.Pass {
			return OutcomeInconclusive, "negative control did not pass; a soft-200/ambiguous response cannot distinguish a fix from a false positive", true
		}
	}
	return OutcomeFixed, "the vulnerable assertions no longer hold while the negative control passes in every run", true
}

// Replay executes the capsule's recorded oracle probes Runs times and classifies
// the result. It validates the capsule, the write gate and every planned URL
// before the first request. The returned report is always non-nil. An error is
// returned only for SCOPE (wraps ErrReplayDenied), INVALID (wraps
// ErrReplayInvalid) or internal failures; FIXED and INCONCLUSIVE are ordinary
// report outcomes (the CLI maps them to exit codes 10 and 20).
func Replay(ctx context.Context, c *Capsule, opts ReplayOptions) (*ReplayReport, error) {
	report := NewReplayReport(c)
	if err := ValidateCapsule(c); err != nil {
		report.Outcome = OutcomeInvalid
		report.ExitCode = OutcomeExitCode(OutcomeInvalid)
		report.Reason = err.Error()
		return report, fmt.Errorf("%w: %w", ErrReplayInvalid, err)
	}
	if opts.ValidateURL == nil || opts.Prober == nil {
		report.Outcome = OutcomeInvalid
		report.ExitCode = 1
		report.Reason = "internal error: replay requires a URL validator and a prober"
		return report, fmt.Errorf("internal error: replay requires a URL validator and a prober")
	}
	runs := opts.Runs
	if runs < 1 {
		runs = 2
	}
	hasWrite := CapsuleHasWriteMethods(c)
	if hasWrite {
		if !opts.ConfirmWrites {
			reason := "capsule contains write request(s) (" + capsuledWriteMethods(c) + "); replaying writes requires --confirm-writes (GET/HEAD/OPTIONS replay automatically)"
			report.Outcome = OutcomeInvalid
			report.ExitCode = OutcomeExitCode(OutcomeInvalid)
			report.Reason = reason
			return report, fmt.Errorf("%w: %s", ErrReplayInvalid, reason)
		}
		if runs != 1 {
			runs = 1
			report.RunsForced = true
			report.Warnings = append(report.Warnings, "write requests present: --confirm-writes forces a single run")
		}
	}
	report.Runs = runs

	if mutID := strings.TrimSpace(c.Oracle.Params.MutatorID); mutID != "" {
		if hp, ok := opts.Prober.(*HTTPProber); ok && hp.mutator() == nil {
			reason := fmt.Sprintf("capsule requires request_mutator %q which is not configured for replay", mutID)
			report.Outcome = OutcomeInvalid
			report.ExitCode = OutcomeExitCode(OutcomeInvalid)
			report.Reason = reason
			return report, fmt.Errorf("%w: %s", ErrReplayInvalid, reason)
		}
	}

	plan, err := capsuleProbePlan(c)
	if err != nil {
		report.Outcome = OutcomeInvalid
		report.ExitCode = OutcomeExitCode(OutcomeInvalid)
		report.Reason = err.Error()
		return report, fmt.Errorf("%w: %w", ErrReplayInvalid, err)
	}
	// Pre-send validation of every planned URL (including the recorded negative
	// control and any control URL) against the capsule snapshot + live scope.
	for _, spec := range plan {
		if verr := opts.ValidateURL(spec.URL); verr != nil {
			report.Outcome = OutcomeScope
			report.ExitCode = OutcomeExitCode(OutcomeScope)
			report.Reason = fmt.Sprintf("probe %s (%s %s) refused before send: %v", spec.ID, spec.Method, platform.RedactURL(spec.URL), verr)
			return report, fmt.Errorf("%w: %s", ErrReplayDenied, report.Reason)
		}
	}

	in, err := ReplayInputFromCapsule(c)
	if err != nil {
		report.Outcome = OutcomeInvalid
		report.ExitCode = OutcomeExitCode(OutcomeInvalid)
		report.Reason = err.Error()
		return report, fmt.Errorf("%w: %w", ErrReplayInvalid, err)
	}
	validate := func(rawURL string) error {
		if verr := opts.ValidateURL(rawURL); verr != nil {
			return fmt.Errorf("%w: %w", ErrReplayDenied, verr)
		}
		return nil
	}
	runOpts := []Option{WithNonce(c.Oracle.NegativeControl.Nonce), WithURLValidator(validate)}
	if hasWrite {
		runOpts = append(runOpts, WithAllowWriteMethods())
	}

	receipts := make([]Receipt, 0, runs)
	for i := 0; i < runs; i++ {
		if cerr := ctx.Err(); cerr != nil {
			report.Outcome = OutcomeInconclusive
			report.ExitCode = OutcomeExitCode(OutcomeInconclusive)
			report.Reason = "replay cancelled: " + cerr.Error()
			return report, cerr
		}
		receipt, rerr := Run(ctx, in, opts.Prober, runOpts...)
		if rerr != nil {
			switch {
			case errors.Is(rerr, ErrReplayDenied):
				report.Outcome = OutcomeScope
				report.ExitCode = OutcomeExitCode(OutcomeScope)
				report.Reason = "scope/RoE/egress refusal during replay: " + rerr.Error()
				return report, fmt.Errorf("%w: %w", ErrReplayDenied, rerr)
			case errors.Is(rerr, ErrReplayInvalid):
				report.Outcome = OutcomeInvalid
				report.ExitCode = OutcomeExitCode(OutcomeInvalid)
				report.Reason = "invalid replay request: " + rerr.Error()
				return report, fmt.Errorf("%w: %w", ErrReplayInvalid, rerr)
			default:
				report.Outcome = OutcomeInvalid
				report.ExitCode = 1
				report.Reason = "internal replay error: " + rerr.Error()
				return report, rerr
			}
		}
		receipts = append(receipts, receipt)
	}
	report.Receipts = receipts

	outcome, reason, deterministic := classifyReplayRuns(receipts)
	report.Outcome = outcome
	report.ExitCode = OutcomeExitCode(outcome)
	report.Deterministic = deterministic
	report.Reason = reason

	first := receipts[0]
	for _, req := range first.Requests {
		base, ok := findCapsuleRequest(c.Requests, req.ID)
		row := ReplayMatrixRow{
			ID: req.ID, Purpose: req.Purpose, Role: req.Role, Method: req.Method, URL: req.URL,
			Status: req.StatusCode, BodySHA256: req.BodySHA256, Error: req.Error,
		}
		if ok {
			row.BaselineStatus = base.Baseline.Status
			row.BaselineSHA256 = base.Baseline.BodySHA256
			row.StatusMatched = row.Status == row.BaselineStatus
			row.BodyHashMatched = row.BodySHA256 != "" && row.BodySHA256 == row.BaselineSHA256
			if !row.StatusMatched || !row.BodyHashMatched {
				report.BaselineDrift = append(report.BaselineDrift, ReplayBaselineDrift{
					RequestID:        req.ID,
					StatusBefore:     row.BaselineStatus,
					StatusAfter:      row.Status,
					StatusChanged:    !row.StatusMatched,
					BodySHA256Before: row.BaselineSHA256,
					BodySHA256After:  row.BodySHA256,
					BodyChanged:      !row.BodyHashMatched,
				})
			}
		}
		report.Matrix = append(report.Matrix, row)
	}
	sort.SliceStable(report.BaselineDrift, func(i, j int) bool {
		return report.BaselineDrift[i].RequestID < report.BaselineDrift[j].RequestID
	})

	nc := c.Oracle.NegativeControl
	if nc != nil {
		if req, ok := requestByID(first.Requests, nc.RequestID); ok {
			a, hasA := negativeControlAssertion(first)
			report.NegativeControl = &ReplayNegativeControl{
				RequestID: nc.RequestID, Nonce: nc.Nonce, URL: nc.URL, Role: nc.Role,
				Status: req.StatusCode, BodySHA256: req.BodySHA256, Pass: hasA && a.Pass,
			}
			if hasA {
				report.NegativeControl.Detail = a.Detail
			}
		}
	}
	return report, nil
}

func capsuledWriteMethods(c *Capsule) string {
	seen := map[string]bool{}
	var methods []string
	for _, r := range c.Requests {
		m := strings.ToUpper(strings.TrimSpace(r.Method))
		if !allowedMethods[m] && !seen[m] {
			seen[m] = true
			methods = append(methods, m)
		}
	}
	sort.Strings(methods)
	return strings.Join(methods, ", ")
}

// ReplayPrimaryPositiveRequestID returns the request that demonstrates the
// finding (attacker for bola-diff, unauth for unauth-exposure), used for the
// AddRetest traffic reference. It returns "" for an unknown oracle.
func ReplayPrimaryPositiveRequestID(oracleID string) string {
	switch oracleID {
	case OracleBolaDiff, OracleBflaWrite:
		return "attacker"
	case OracleUnauthExposure:
		return "unauth"
	case OracleBooleanDiff:
		return "true_1"
	case OracleTimingDiff:
		return "delay_1"
	}
	return ""
}
