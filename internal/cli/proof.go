package cli

// Proof capsule export / replay (P0).
//
// Export builds a redacted, deterministic pwnterm.proof-capsule/1 document from
// a currently verified finding and its latest trusted built-in-oracle finding
// proof (bola-diff / unauth-exposure only; candidates, operator verification and
// auth-boundary control evidence are refused).
//
// Replay executes the recorded request sequence against the live target through
// a STANDALONE egress.New gateway (enforce=true, fixed to the capsule task; no
// full CLI App and no global a.task), after validating the capsule digest, the
// capsule scope snapshot vs the current task scope, the active RoE version+hash
// and the identities file. Nothing is written to the database unless --record
// is passed (AddRetest + redacted replay traffic); no verification/evidence rows
// are ever created or promoted by replay.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/tools"
	"github.com/expiol/pwnterm/internal/verify"
)

// ProofTrafficSourcePrefix marks traffic rows recorded by `proof replay
// --record` (never written without --record).
const ProofTrafficSourcePrefix = "proof_replay:"

// ProofExportResult is the --json summary of a successful export.
type ProofExportResult struct {
	Outcome        string `json:"outcome"`
	FindingID      string `json:"findingId"`
	TaskID         string `json:"taskId"`
	EvidenceID     string `json:"evidenceId"`
	VerificationID string `json:"verificationId"`
	CapsuleID      string `json:"capsuleId"`
	CapsuleDigest  string `json:"capsuleDigest"`
	OracleID       string `json:"oracleId"`
	Out            string `json:"out,omitempty"`
}

func proofInvalid(format string, args ...any) error {
	return WithExitCode(ExitInvalid, fmt.Errorf(format, args...))
}

func proofScope(format string, args ...any) error {
	return WithExitCode(ExitScopeDenied, fmt.Errorf(format, args...))
}

func proofInternal(format string, args ...any) error {
	return WithExitCode(ExitInternal, fmt.Errorf(format, args...))
}

// BuildProofCapsule selects the latest trusted built-in-oracle finding proof for
// a currently verified finding and builds its sealed Proof Capsule v1. It
// performs no writes.
func BuildProofCapsule(ctx context.Context, store *platform.Store, findingID string) (*verify.Capsule, error) {
	if store == nil {
		return nil, proofInternal("proof export: platform store is unavailable")
	}
	findingID = strings.TrimSpace(findingID)
	if findingID == "" {
		return nil, proofInvalid("proof export: finding id is required")
	}
	finding, err := store.GetFinding(ctx, findingID)
	if err != nil {
		return nil, proofInvalid("proof export refused: finding %q was not found: %v", findingID, err)
	}
	task, err := store.GetTask(ctx, finding.TaskID)
	if err != nil {
		return nil, proofInvalid("proof export refused: task %q for finding %s was not found: %v", finding.TaskID, finding.ID, err)
	}
	truth, err := store.EvaluateFindingVerification(ctx, finding)
	if err != nil {
		return nil, proofInternal("proof export: evaluate finding verification: %v", err)
	}
	if !truth.Verified {
		return nil, proofInvalid("proof export refused: finding %s is not currently verified (level=%s): %s; candidates and unverified findings cannot be exported",
			finding.ID, truth.Level, truth.Reason)
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, proofScope("proof export refused: task %s has no authorized scope", task.ID)
	}
	rv, err := store.GetActiveRoE(ctx, task.ID)
	if err != nil {
		return nil, proofScope("proof export refused: no active RoE for task %s: %v", task.ID, err)
	}
	activeHash := rv.RoE.Hash()
	if rv.Hash == "" || rv.Hash != activeHash {
		return nil, proofScope("proof export refused: the active RoE row hash is inconsistent with its content")
	}

	// Evidence rows (bounded task listing) and supports links.
	evs, err := store.ListEvidence(ctx, task.ID, "", 500)
	if err != nil {
		return nil, proofInternal("proof export: list evidence: %v", err)
	}
	evidenceByID := make(map[string]platform.Evidence, len(evs))
	for _, ev := range evs {
		evidenceByID[ev.ID] = ev
	}
	supports := map[string]bool{}
	if links, lerr := store.ListEvidenceLinksForTarget(ctx, "finding", finding.ID); lerr == nil {
		for _, l := range links {
			if l.Relation == "supports" || l.Relation == "reproduces" {
				supports[l.EvidenceID] = true
			}
		}
	}
	verifiedSet := map[string]bool{}
	for _, id := range truth.VerifiedEvidenceIDs {
		verifiedSet[id] = true
	}

	vers, err := store.ListEvidenceVerifications(ctx, task.ID)
	if err != nil {
		return nil, proofInternal("proof export: list evidence verifications: %v", err)
	}
	// Walk newest -> oldest; the first verified built-in-oracle finding proof is
	// the latest trusted oracle receipt for this finding.
	for i := len(vers) - 1; i >= 0; i-- {
		v := vers[i]
		if !verifiedSet[v.EvidenceID] || !platform.TrustedVerificationRow(v) {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(v.VerifiedBy), platform.VerifierOperator) {
			// Operator evidence is a trusted authority but not an oracle receipt.
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(v.VerifiedBy), platform.VerifierDeterministicRule) {
			continue
		}
		receipt, rerr := decodeOracleReceipt(v.Details)
		if rerr != nil {
			return nil, proofInvalid("proof export refused: latest trusted oracle verification %s has an invalid receipt: %v", v.ID, rerr)
		}
		if receipt.OracleID == verify.OracleAuthBoundary {
			return nil, proofInvalid("proof export refused: evidence %s is an auth-boundary control (control evidence is never a finding proof)", v.EvidenceID)
		}
		exportableOracle := false
		for _, allowedID := range verify.CapsuleOracleIDs() {
			if receipt.OracleID == allowedID {
				exportableOracle = true
				break
			}
		}
		if !exportableOracle {
			return nil, proofInvalid("proof export refused: oracle %q is not an exportable built-in finding-proof oracle (allowed: %s)",
				receipt.OracleID, strings.Join(verify.CapsuleOracleIDs(), ", "))
		}
		evidence, ok := evidenceByID[v.EvidenceID]
		if !ok {
			return nil, proofInvalid("proof export refused: verified evidence %s is missing from task %s", v.EvidenceID, task.ID)
		}
		if evidence.FindingID != finding.ID && !supports[evidence.ID] {
			return nil, proofInvalid("proof export refused: evidence %s is not attached to finding %s", evidence.ID, finding.ID)
		}
		cap, berr := verify.BuildCapsule(verify.CapsuleSource{
			Task:         task,
			Finding:      finding,
			Evidence:     evidence,
			Verification: v,
			Receipt:      receipt,
			ReceiptJSON:  []byte(v.Details),
			RoE:          verify.CapsuleRoE{Version: rv.Version, Hash: rv.Hash},
			CreatedAt:    v.CreatedAt,
		})
		if berr != nil {
			return nil, proofInvalid("proof export refused: %v", berr)
		}
		if receipt.OracleID != verify.OracleBflaWrite &&
			receipt.OracleID != verify.OracleBooleanDiff &&
			receipt.OracleID != verify.OracleTimingDiff &&
			!verify.CapsuleAllSafeMethods(cap) {
			return nil, proofInvalid("proof export refused: capsule contains a non-read method; oracle v1 proofs are read-only")
		}
		if verr := verify.ValidateCapsule(cap); verr != nil {
			return nil, proofInvalid("proof export refused: built capsule is invalid: %v", verr)
		}
		return cap, nil
	}
	return nil, proofInvalid("proof export refused: finding %s is verified but has no trusted exportable built-in oracle finding proof (%s); operator, auth-boundary control, passive oast-callback and custom-verifier evidence cannot be exported as an active proof capsule",
		finding.ID, strings.Join(verify.CapsuleOracleIDs(), ", "))
}

func decodeOracleReceipt(details string) (verify.Receipt, error) {
	dec := json.NewDecoder(strings.NewReader(details))
	dec.DisallowUnknownFields()
	var receipt verify.Receipt
	if err := dec.Decode(&receipt); err != nil {
		return verify.Receipt{}, fmt.Errorf("decode oracle receipt: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return verify.Receipt{}, fmt.Errorf("oracle receipt has unexpected trailing content")
	}
	return receipt, nil
}

// WriteProofCapsule writes a capsule atomically (0600) and re-parses the bytes
// on disk to prove what was saved validates. "-" writes the indented capsule to
// stdout instead.
func WriteProofCapsule(outPath string, c *verify.Capsule, stdout io.Writer) error {
	data, err := verify.MarshalCapsuleIndent(c)
	if err != nil {
		return err
	}
	if outPath == "-" {
		if stdout == nil {
			stdout = os.Stdout
		}
		_, werr := stdout.Write(data)
		return werr
	}
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return fmt.Errorf("resolve output path: %w", err)
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".proof-capsule-*.tmp")
	if err != nil {
		return fmt.Errorf("create capsule temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write capsule: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod capsule: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close capsule: %w", err)
	}
	if err := os.Rename(tmpName, abs); err != nil {
		cleanup()
		return fmt.Errorf("save capsule: %w", err)
	}
	// Re-read and validate exactly what was persisted.
	saved, err := os.ReadFile(abs)
	if err != nil {
		return fmt.Errorf("verify saved capsule: %w", err)
	}
	if _, err := verify.ParseCapsule(saved); err != nil {
		return fmt.Errorf("saved capsule failed validation: %w", err)
	}
	return nil
}

// ExportProofCapsule builds the capsule for findingID and writes it to outPath
// ("-" = stdout). It returns a summary for --json.
func ExportProofCapsule(ctx context.Context, store *platform.Store, findingID, outPath string, stdout io.Writer) (*ProofExportResult, error) {
	if strings.TrimSpace(outPath) == "" {
		return nil, proofInternal("proof export: --out is required")
	}
	c, err := BuildProofCapsule(ctx, store, findingID)
	if err != nil {
		return nil, err
	}
	if err := WriteProofCapsule(outPath, c, stdout); err != nil {
		return nil, proofInternal("proof export: %v", err)
	}
	res := &ProofExportResult{
		Outcome:        "EXPORTED",
		FindingID:      c.FindingID,
		TaskID:         c.TaskID,
		EvidenceID:     c.EvidenceID,
		VerificationID: c.VerificationID,
		CapsuleID:      c.CapsuleID,
		CapsuleDigest:  c.CapsuleDigest,
		OracleID:       c.Oracle.ID,
	}
	if outPath != "-" {
		res.Out = outPath
	}
	return res, nil
}

// ProofReplayOptions configures ReplayProofCapsule.
type ProofReplayOptions struct {
	Runs          int
	ConfirmWrites bool
	Record        bool
	// CleanRoom performs a read-only, claim-blind replay: it does not load the
	// finding/claim row, refuses Record, and withholds finding/evidence/
	// verification identifiers from the receipt.
	CleanRoom      bool
	IdentitiesFile string
}

func proofRefuse(c *verify.Capsule, outcome string, code int, reason string) (*verify.ReplayReport, error) {
	report := verify.NewReplayReport(c)
	report.Outcome = outcome
	report.ExitCode = code
	report.Reason = reason
	return report, WithExitCode(code, fmt.Errorf("%s: %s", outcome, reason))
}

func proofInternalFailure(report *verify.ReplayReport, format string, args ...any) (*verify.ReplayReport, error) {
	reason := fmt.Sprintf("internal error: "+format, args...)
	report.Outcome = verify.OutcomeInvalid
	report.ExitCode = ExitInternal
	report.Reason = reason
	return report, WithExitCode(ExitInternal, errors.New(reason))
}

// newProofEgressGateway builds a standalone egress gateway pinned to one task
// with enforce=true in both resolvers. It never consults the CLI App's active
// task or global hooks.
func newProofEgressGateway(ctx context.Context, store *platform.Store, taskID string) (*egress.Gateway, error) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, fmt.Errorf("proof replay requires a fixed task id")
	}
	if store == nil {
		return nil, fmt.Errorf("proof replay requires a platform store")
	}
	return egress.New(ctx, egress.Config{
		TrafficStore: store,
		Resolver: func(resolveCtx context.Context) (string, platform.ScopePolicy, bool, error) {
			fresh, err := store.GetTask(resolveCtx, taskID)
			if err != nil {
				return "", platform.ScopePolicy{}, false, err
			}
			return fresh.ID, fresh.ScopePolicy, true, nil
		},
		RoEResolver: func(resolveCtx context.Context) (string, *platform.RoEVersion, bool, error) {
			rv, err := store.GetActiveRoE(resolveCtx, taskID)
			if err != nil {
				return taskID, nil, false, err
			}
			return taskID, &rv, true, nil
		},
	})
}

func proofEgressFatal(err error) bool {
	for _, sentinel := range []error{
		egress.ErrScopeDenied,
		egress.ErrOutsideTimeWindow,
		egress.ErrWAFCircuitOpen,
		egress.ErrProxyKillSwitch,
		egress.ErrProfileOverrideDenied,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

func proofHeaderMapText(h map[string]string) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+": "+h[k])
	}
	return strings.Join(lines, "\n")
}

func proofResponseHeaderText(h http.Header) string {
	if len(h) == 0 {
		return ""
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, k+": "+strings.Join(h[k], ", "))
	}
	return platform.RedactHeaderText(strings.Join(lines, "\n"))
}

// ReplayProofCapsule validates the capsule against the live workspace
// (task scope snapshot, active RoE, identities) BEFORE any request and then
// replays it Runs times through a standalone scope/RoE-enforcing gateway.
//
// The returned report is non-nil for every outcome. Pre-send refusals return an
// error wrapping the stable exit code (30 SCOPE / 40 INVALID); FIXED (10) and
// INCONCLUSIVE (20) are report outcomes and are mapped by the caller. With
// Record=true a PASS/FIXED/INCONCLUSIVE result records an AddRetest row and
// redacted replay traffic; nothing is written otherwise.
func ReplayProofCapsule(ctx context.Context, store *platform.Store, c *verify.Capsule, opts ProofReplayOptions) (*verify.ReplayReport, error) {
	report := verify.NewReplayReport(c)
	if store == nil {
		return proofInternalFailure(report, "platform store is unavailable")
	}
	if c == nil {
		return proofRefuse(nil, verify.OutcomeInvalid, ExitInvalid, "capsule is empty")
	}
	runs := opts.Runs
	if runs < 1 {
		runs = 2
	}
	report.Runs = runs

	// 1. Offline capsule validation: schema, digest, oracle whitelist, redaction
	// and exact request-plan reconstruction. Tamper => 40 before anything else.
	if err := verify.ValidateCapsule(c); err != nil {
		return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, err.Error())
	}

	// 2. Current task must exist (fixed task context).
	task, err := store.GetTask(ctx, c.TaskID)
	if err != nil {
		return proofRefuse(c, verify.OutcomeScope, ExitScopeDenied, fmt.Sprintf("capsule task %q is not available in this workspace: %v", c.TaskID, err))
	}

	// --record needs the finding row; check before any request so a missing
	// finding never causes live probes.
	if opts.CleanRoom && opts.Record {
		return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, "clean-room replay is read-only; --record is not allowed")
	}
	if opts.Record {
		f, ferr := store.GetFinding(ctx, c.FindingID)
		if ferr != nil || f.TaskID != task.ID {
			return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, fmt.Sprintf("--record: capsule finding %q was not found in task %s", c.FindingID, task.ID))
		}
	}

	// 3. Scope snapshot must match the current task scope, and every capsule URL
	// must pass BOTH the capsule snapshot and the current task policy. All
	// checks happen before identities are expanded or any request is sent.
	if !c.Scope.EqualPolicy(task.ScopePolicy) {
		return proofRefuse(c, verify.OutcomeScope, ExitScopeDenied,
			"capsule scope snapshot does not match the current task scope; re-export the capsule under the current scope")
	}
	capsulePolicy := c.Scope.Policy()
	scopeCheck := func(label, rawURL string) error {
		if ok, reason := platform.EvaluateScope(capsulePolicy, rawURL); !ok {
			return proofScope("capsule scope snapshot denies %s %q: %s", label, platform.RedactURL(rawURL), reason)
		}
		if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
			return proofScope("current task scope denies %s %q: %s", label, platform.RedactURL(rawURL), reason)
		}
		return nil
	}
	for _, r := range c.Requests {
		if serr := scopeCheck(fmt.Sprintf("request %q", r.ID), r.URL); serr != nil {
			report.Outcome = verify.OutcomeScope
			report.ExitCode = ExitScopeDenied
			report.Reason = serr.Error()
			return report, serr
		}
	}

	// 4. Active RoE must be the exact version+hash the capsule was exported
	// under. Default (synthesized) RoE is derived from the current task, so a
	// scope change also changes its hash.
	rv, err := store.GetActiveRoE(ctx, task.ID)
	if err != nil {
		return proofRefuse(c, verify.OutcomeScope, ExitScopeDenied, fmt.Sprintf("no active RoE for task %s: %v", task.ID, err))
	}
	activeHash := rv.RoE.Hash()
	if rv.Hash == "" || rv.Hash != activeHash {
		return proofRefuse(c, verify.OutcomeScope, ExitScopeDenied, "the active RoE row hash is inconsistent with its content; refusing to replay")
	}
	if c.RoE.Version != rv.Version || c.RoE.Hash != activeHash || c.RoE.Hash != rv.Hash {
		return proofRefuse(c, verify.OutcomeScope, ExitScopeDenied,
			fmt.Sprintf("capsule RoE (version=%d hash=%s) does not match the active RoE (version=%d hash=%s); re-export the capsule under the active RoE",
				c.RoE.Version, c.RoE.Hash, rv.Version, activeHash))
	}

	// 5. Resolve identities (--identities-file or PWNTERM_PROOF_IDENTITIES_FILE)
	// before any request. Missing roles, unset ${ENV} references and missing
	// redacted query secrets are INVALID (40); values are never echoed.
	identitiesPath := strings.TrimSpace(opts.IdentitiesFile)
	if identitiesPath == "" {
		identitiesPath = strings.TrimSpace(os.Getenv(verify.IdentitiesFileEnv))
	}
	var file *verify.IdentityFile
	if identitiesPath != "" {
		data, rerr := os.ReadFile(identitiesPath)
		if rerr != nil {
			return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, fmt.Sprintf("read identities file %q: %v", identitiesPath, rerr))
		}
		parsed, perr := verify.ParseIdentitiesFile(data)
		if perr != nil {
			return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, fmt.Sprintf("identities file %q: %v", identitiesPath, perr))
		}
		file = parsed
	} else if roles := verify.CapsuleRequiredRoles(c); len(roles) > 0 || verify.CapsuleNeedsQuerySecrets(c) {
		detail := "capsule requires credentials"
		if len(roles) > 0 {
			detail = "capsule requires credentials for role(s): " + strings.Join(roles, ", ")
		}
		return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid,
			detail+"; pass --identities-file <json> or set "+verify.IdentitiesFileEnv)
	}
	resolved, rerr := verify.ResolveIdentities(c, file, os.LookupEnv)
	if rerr != nil {
		return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, rerr.Error())
	}

	// 6. Inject redacted query secrets into the actual request URLs (in memory
	// only) and re-check the actual URLs against both scopes before sending.
	actualURLs := make(map[string]string, len(c.Requests))
	for _, r := range c.Requests {
		values, qerr := verify.QueryValuesForRequest(c, resolved, r)
		if qerr != nil {
			return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, qerr.Error())
		}
		actual, ierr := verify.InjectQuerySecrets(r.URL, r.RedactedQueryKeys, values)
		if ierr != nil {
			return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid, fmt.Sprintf("request %q: %v", r.ID, ierr))
		}
		if serr := scopeCheck(fmt.Sprintf("request %q", r.ID), actual); serr != nil {
			report.Outcome = verify.OutcomeScope
			report.ExitCode = ExitScopeDenied
			report.Reason = serr.Error()
			return report, serr
		}
		actualURLs[r.ID] = actual
	}

	var mutateReq verify.RequestMutatorFunc
	if mutID := strings.TrimSpace(c.Oracle.Params.MutatorID); mutID != "" {
		if _, merr := store.GetRequestMutator(ctx, task.ID, mutID); merr != nil {
			return proofRefuse(c, verify.OutcomeInvalid, ExitInvalid,
				fmt.Sprintf("capsule requires request_mutator %q in task %s: %v", mutID, task.ID, merr))
		}
		mutateReq = func(mctx context.Context, spec verify.ProbeSpec, hdrs map[string]string) (string, map[string]string, string, error) {
			newURL, newHdrs, newBody, merr := tools.ApplyTaskRequestMutatorForReplay(mctx, store, task, mutID, spec.Method, spec.URL, hdrs, spec.Body)
			if merr != nil {
				return "", nil, "", fmt.Errorf("%w: apply request_mutator %q: %w", verify.ErrReplayInvalid, mutID, merr)
			}
			return newURL, newHdrs, newBody, nil
		}
	}

	// 7. Standalone egress gateway: fixed task, enforce=true, DialScoped is the
	// only dialer. No global CLI hooks or App state are consulted.
	gw, gerr := newProofEgressGateway(ctx, store, task.ID)
	if gerr != nil {
		return proofInternalFailure(report, "start standalone proof egress gateway: %v", gerr)
	}
	defer func() { _ = gw.Close() }()
	dial := func(dialCtx context.Context, targetForScope, addr string) (net.Conn, error) {
		conn, _, derr := gw.DialScoped(dialCtx, targetForScope, addr)
		if derr != nil {
			if proofEgressFatal(derr) {
				return nil, fmt.Errorf("%w: %w", verify.ErrReplayDenied, derr)
			}
			return nil, derr
		}
		return conn, nil
	}

	headersByRole := make(map[string]map[string]string, len(resolved.Roles))
	cookiesByRole := make(map[string]string, len(resolved.Roles))
	for role, ri := range resolved.Roles {
		headersByRole[role] = ri.Headers
		if ri.Cookies != "" {
			cookiesByRole[role] = ri.Cookies
		}
	}
	safeHeaders := make(map[string]map[string]string, len(c.Requests))
	for _, r := range c.Requests {
		cp := make(map[string]string, len(r.Headers))
		for k, v := range r.Headers {
			cp[k] = v
		}
		safeHeaders[r.ID] = cp
	}

	// --record only: persist redacted replay traffic per response.
	var trafficIDs []string
	var trafficErrs []string
	onExchange := func(ex verify.HTTPExchange) string {
		if !opts.Record {
			return ""
		}
		parsed, perr := url.Parse(ex.URL)
		if perr != nil {
			trafficErrs = append(trafficErrs, fmt.Sprintf("request %s: parse redacted url failed", ex.RequestID))
			return ""
		}
		trf, terr := store.AddTraffic(ctx, platform.Traffic{
			TaskID:          task.ID,
			Method:          ex.Method,
			URL:             platform.RedactURL(ex.URL),
			Host:            parsed.Host,
			Path:            parsed.Path,
			StatusCode:      ex.StatusCode,
			RequestHeaders:  proofHeaderMapText(ex.RequestHeaders),
			RequestBody:     platform.RedactText(ex.RequestBody),
			ResponseHeaders: proofResponseHeaderText(ex.ResponseHeaders),
			ResponseBody:    string(ex.ResponseBody),
			DurationMS:      ex.DurationMS,
			Source:          ProofTrafficSourcePrefix + c.Oracle.ID,
			IdentityRole:    ex.Role,
		})
		if terr != nil {
			trafficErrs = append(trafficErrs, fmt.Sprintf("request %s: %v", ex.RequestID, terr))
			return ""
		}
		trafficIDs = append(trafficIDs, trf.ID)
		return trf.ID
	}

	prober, perr := verify.NewHTTPProber(verify.HTTPProberOptions{
		Timeout:          20 * time.Second,
		HeadersByRole:    headersByRole,
		CookiesByRole:    cookiesByRole,
		SafeHeadersByReq: safeHeaders,
		URLByRequest:     actualURLs,
		ValidateURL: func(rawURL string) error {
			if ok, reason := platform.EvaluateScope(capsulePolicy, rawURL); !ok {
				return fmt.Errorf("capsule scope snapshot denies %s (%s)", platform.RedactURL(rawURL), reason)
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
				return fmt.Errorf("current task scope denies %s (%s)", platform.RedactURL(rawURL), reason)
			}
			return nil
		},
		Dial:          dial,
		Secrets:       resolved,
		OnExchange:    onExchange,
		MutateRequest: mutateReq,
	})
	if perr != nil {
		return proofInternalFailure(report, "create proof replay prober: %v", perr)
	}

	// 8. Replay (default 2 runs, fixed recorded NC nonce, write gate + runs=1).
	report, rerr = verify.Replay(ctx, c, verify.ReplayOptions{
		Runs:          runs,
		ConfirmWrites: opts.ConfirmWrites,
		Prober:        prober,
		ValidateURL: func(rawURL string) error {
			if ok, reason := platform.EvaluateScope(capsulePolicy, rawURL); !ok {
				return fmt.Errorf("%w: capsule scope snapshot denies %s (%s)", verify.ErrReplayDenied, platform.RedactURL(rawURL), reason)
			}
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
				return fmt.Errorf("%w: current task scope denies %s (%s)", verify.ErrReplayDenied, platform.RedactURL(rawURL), reason)
			}
			return nil
		},
	})
	if report == nil {
		report = verify.NewReplayReport(c)
	}
	report.Warnings = append(report.Warnings, trafficErrs...)
	if opts.CleanRoom {
		report.FindingID = ""
		report.EvidenceID = ""
		report.VerificationID = ""
		report.Warnings = append(report.Warnings, "clean-room: finding/evidence/verification identity withheld; claim narrative was not loaded")
	}
	if rerr != nil {
		code := report.ExitCode
		if code == 0 {
			code = ExitInternal
		}
		msg := report.Reason
		if msg == "" {
			msg = rerr.Error()
		}
		return report, WithExitCode(code, fmt.Errorf("%s: %s", report.Outcome, msg))
	}

	// 9. Optional --record: AddRetest (+ the redacted replay traffic already
	// written by onExchange). No evidence or verification rows are written and
	// nothing is ever promoted.
	if opts.Record {
		retestStatus := ""
		switch report.Outcome {
		case verify.OutcomePass:
			retestStatus = "still_vulnerable"
		case verify.OutcomeFixed:
			retestStatus = "fixed"
		case verify.OutcomeInconclusive:
			retestStatus = "inconclusive"
		}
		if retestStatus != "" {
			primaryID := verify.ReplayPrimaryPositiveRequestID(c.Oracle.ID)
			trafficID := ""
			if len(report.Receipts) > 0 {
				for _, req := range report.Receipts[0].Requests {
					if req.ID == primaryID {
						trafficID = req.TrafficID
						break
					}
				}
			}
			note := fmt.Sprintf("proof replay %s (%s): outcome=%s runs=%d oracle=%s", c.CapsuleID, shortDigest(c.CapsuleDigest), report.Outcome, report.Runs, c.Oracle.ID)
			rec, updated, aerr := store.AddRetest(ctx, c.FindingID, retestStatus, note, trafficID)
			if aerr != nil {
				report.Warnings = append(report.Warnings, "record retest failed: "+aerr.Error())
				return report, WithExitCode(ExitInternal, fmt.Errorf("record retest for finding %s: %w", c.FindingID, aerr))
			}
			ids := append([]string{}, trafficIDs...)
			report.Record = &verify.ReplayRecord{
				RetestID:      rec.ID,
				RetestStatus:  rec.Status,
				FindingID:     rec.FindingID,
				FindingStatus: updated.Status,
				TrafficIDs:    ids,
				Note:          note,
			}
		}
	}

	// 10. Map reported outcomes to stable exit codes (PASS => 0 => nil error).
	switch report.Outcome {
	case verify.OutcomePass:
		return report, nil
	case verify.OutcomeFixed:
		return report, WithExitCode(ExitFixed, fmt.Errorf("FIXED: %s", report.Reason))
	case verify.OutcomeInconclusive:
		return report, WithExitCode(ExitInconclusive, fmt.Errorf("INCONCLUSIVE: %s", report.Reason))
	case verify.OutcomeScope:
		return report, WithExitCode(ExitScopeDenied, fmt.Errorf("SCOPE: %s", report.Reason))
	case verify.OutcomeInvalid:
		return report, WithExitCode(ExitInvalid, fmt.Errorf("INVALID: %s", report.Reason))
	}
	return report, WithExitCode(ExitInternal, fmt.Errorf("internal error: unknown replay outcome %q", report.Outcome))
}

func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// ProofReceiptJSON renders the replay report as the receipt document written by
// --receipt-out. It contains no secrets.
func ProofReceiptJSON(r *verify.ReplayReport) ([]byte, error) {
	if r == nil {
		return nil, fmt.Errorf("no replay report")
	}
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal replay receipt: %w", err)
	}
	return append(raw, '\n'), nil
}

// WriteProofReceipt atomically writes the replay report JSON to outPath (0600).
func WriteProofReceipt(outPath string, r *verify.ReplayReport) error {
	data, err := ProofReceiptJSON(r)
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return fmt.Errorf("resolve receipt path: %w", err)
	}
	dir := filepath.Dir(abs)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create receipt directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".proof-receipt-*.tmp")
	if err != nil {
		return fmt.Errorf("create receipt temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write receipt: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("chmod receipt: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close receipt: %w", err)
	}
	if err := os.Rename(tmpName, abs); err != nil {
		cleanup()
		return fmt.Errorf("save receipt: %w", err)
	}
	return nil
}
