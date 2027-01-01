package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/egress"
	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/verify"
)

// toolRunOracle is the single entry point for the three built-in deterministic
// oracles (bola-diff, unauth-exposure, auth-boundary). The model may choose an
// oracle and its parameters, but cannot supply assertions or a custom method:
// only these built-ins can produce a trusted deterministic_rule verification.
const toolRunOracle = "run_oracle"

const oracleToolDescription = "Run a built-in deterministic authorization, differential, or out-of-band callback oracle and print a JSON receipt. " +
	"Oracles (v1): bola-diff (owner vs attacker read the same object; random attacker negative control; verifies a BOLA/IDOR finding), " +
	"unauth-exposure (sensitive literal JSON keys in a 2xx unauth response + optional baseline role + random nonexistent-path negative control; rejects soft-200 SPA false positives), " +
	"auth-boundary (admin-only boundary control: admin 2xx, restricted 401/403/404, restricted control_url 2xx, admin negative control non-2xx; never verifies a finding), " +
	"oast-callback (verifies an async out-of-band vulnerability finding when an HMAC-SHA256 verified callback event with an intact raw-wire CAS blob exists for interaction_id), " +
	"bfla-write (admin vs non-privileged attacker on POST/PUT/PATCH/DELETE or GraphQL mutation + random negative control), " +
	"boolean-diff (3..5 interleaved true/false paired probes + negative control requiring 100% disjoint cluster separation), " +
	"timing-diff (4..6 interleaved baseline/delayed paired probes requiring strict Mann-Whitney U=0 separation and median delta threshold). " +
	"open-redirect (attack vs benign-control paired probes + random negative control verifying the attacker-controlled marker is reflected into a Location/Refresh header, meta refresh, HTML/JS/JSON navigation sink such as refresh_info.url or window.location; it never follows or dials the marker URL and works with any HTTP method/body and any URL-like marker, including same-host, relative, javascript:/data: strings). " +
	"On a positive vulnerability verdict the oracle records evidence, records trusted deterministic_rule verification method oracle:<id>:v1, and promotes the candidate finding to confirmed; failure is insufficient (never contradicted). " +
	"Configure roles with upsert_identity first; optional mutator_id signs each probe after role credentials are attached. custom-http/model-defined assertions are rejected and can never verify a finding. " +
	"The oracle url must match the finding's recorded URL (same scheme, host and normalized path; only query parameters may vary). " +
	"bola-diff and bfla-write reject admin/superadmin/root-named attacker roles and roles that resolve to identical credential headers."

type runOracleTool struct {
	*BaseTool
	set *platformToolset
}

func newRunOracleTool(set *platformToolset) *runOracleTool {
	return &runOracleTool{
		BaseTool: newPlatformBase(toolRunOracle, oracleToolDescription, runOracleSchema()),
		set:      set,
	}
}

func runOracleSchema() map[string]any {
	roleProp := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"task_id":         map[string]any{"type": "string", "description": "task id (defaults to the bound task / session task)"},
			"finding_id":      map[string]any{"type": "string", "description": "candidate finding to verify; required for bola-diff and unauth-exposure, optional (never linked) for auth-boundary. The oracle url must match the finding's recorded URL: same scheme, host and normalized path (only query parameters may vary; a finding without a URL is rejected)"},
			"oracle":          map[string]any{"type": "string", "enum": []string{verify.OracleBolaDiff, verify.OracleUnauthExposure, verify.OracleAuthBoundary, verify.OracleOASTCallback, verify.OracleBflaWrite, verify.OracleBooleanDiff, verify.OracleTimingDiff, verify.OracleOpenRedirect}, "description": "built-in deterministic oracle (v1)"},
			"url":             map[string]any{"type": "string", "description": "in-scope absolute http(s) target URL that must match finding.URL (same scheme/host/normalized path; query may vary); for bola-diff the final path segment is the object id; for open-redirect the crafted probe URL"},
			"method":          map[string]any{"type": "string", "enum": []string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}, "description": "HTTP method (GET/HEAD/OPTIONS for read oracles; POST/PUT/PATCH/DELETE allowed for bfla-write and open-redirect; GET/POST for boolean-diff and timing-diff)"},
			"body":            map[string]any{"type": "string", "description": "Optional request body for bfla-write, boolean-diff, timing-diff, or open-redirect"},
			"content_type":    map[string]any{"type": "string", "description": "Optional Content-Type header for body probes (defaults to application/json for JSON bodies)"},
			"marker":          map[string]any{"type": "string", "description": "open-redirect: the caller-controlled marker to look for in the attack response's navigation sink (any single-line URL-like string: absolute http(s)/javascript/data, protocol-relative //host/path, relative path, or same-host URL). The marker URL is never dialed or followed; only the in-scope url/control_url and the random negative-control path are requested."},
			"mutator_id":      map[string]any{"type": "string", "description": "Optional task-scoped request_mutator name or ID applied to each probe after role credentials are attached"},
			"timeout_seconds": map[string]any{"type": "integer", "description": "per-request timeout seconds (default 20, max 60)"},
			"roles": map[string]any{
				"type":        "object",
				"description": "symbolic role names resolved from the task's registered identities (upsert_identity); never pass raw tokens here",
				"properties": map[string]any{
					"owner":      roleProp("bola-diff: role that legitimately owns the object (non-unauth)"),
					"attacker":   roleProp("bola-diff: different, non-privileged, non-unauth role that should not be able to read the object; admin/superadmin/root-named attackers are rejected (a privileged role reading another user's object is expected authorization, not BOLA) and owner/attacker must resolve to different credential headers/cookies"),
					"admin":      roleProp("auth-boundary: admin role allowed to access the endpoint (non-unauth)"),
					"restricted": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "auth-boundary: roles expected to be denied (401/403/404); may include 'unauth'; non-unauth roles require control_url"},
				},
			},
			"owner_field":      map[string]any{"type": "string", "description": "bola-diff: required JSON dot path to the owner field (e.g. owner, user.role, users.0.role); its value on the owner response must equal owner_value"},
			"owner_value":      map[string]any{"type": "string", "description": "bola-diff: expected owner field value on the owner response (defaults to roles.owner)"},
			"attacker_subject": map[string]any{"type": "string", "description": "bola-diff: attacker identity that owner_field must not equal (defaults to roles.attacker)"},
			"volatile_fields":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "bola-diff: JSON dot paths of volatile SCALAR metadata to strip before canonical body hashing. Only allowlisted timestamp/request-id/trace-id/nonce/duration leaf fields are stripped; business payload fields (data, bankLast4, ...), objects/arrays and owner_field are never stripped and force insufficient"},
			"sensitive_markers": map[string]any{"type": "array", "items": map[string]any{"type": "string"},
				"description": "unauth-exposure: 1..8 literal sensitive JSON keys that must be present in the unauth response (at least one must match password|hash|secret|token|email|ssn|bank|card|phone|address|flag; service/status are rejected)"},
			"baseline_role":     map[string]any{"type": "string", "description": "unauth-exposure / boolean-diff / timing-diff: optional role identity for probes; open-redirect: optional single role identity for both attack/control probes"},
			"control_url":       map[string]any{"type": "string", "description": "auth-boundary: authenticated 2xx URL for restricted roles; timing-diff: baseline fast URL on the same endpoint; open-redirect: optional benign same-endpoint URL (defaults to url with query/fragment stripped when that differs)"},
			"false_url":         map[string]any{"type": "string", "description": "boolean-diff / timing-diff: false/baseline probe URL on the same scheme/host/path"},
			"false_body":        map[string]any{"type": "string", "description": "boolean-diff / timing-diff: false/baseline POST body when testing body differentials on the same URL"},
			"expected_delay_ms": map[string]any{"type": "integer", "description": "timing-diff: expected induced delay in milliseconds (1000..15000, default 2000)"},
			"sample_pairs":      map[string]any{"type": "integer", "description": "boolean-diff (3..5) / timing-diff (4..6): number of interleaved probe pairs"},
			"interaction_id":    map[string]any{"type": "string", "description": "oast-callback: required OAST interaction id allocated by oast_allocate for this task"},
		},
		"required":             []string{"oracle", "url"},
		"additionalProperties": false,
	}
}

type runOracleFinding struct {
	FindingID             string   `json:"findingId"`
	Status                string   `json:"status"`
	Title                 string   `json:"title,omitempty"`
	Verified              bool     `json:"verified"`
	Level                 string   `json:"level"`
	Reason                string   `json:"reason,omitempty"`
	VerifiedEvidenceIDs   []string `json:"verifiedEvidenceIds,omitempty"`
	SupportingEvidenceIDs []string `json:"supportingEvidenceIds,omitempty"`
}

// oracleCriterionUpdate records one criterion that run_oracle auto-promoted
// after a positive oracle verified the finding the criterion is attached to.
type oracleCriterionUpdate struct {
	CriterionID    string `json:"criterionId"`
	Statement      string `json:"statement"`
	PreviousStatus string `json:"previousStatus"`
	Status         string `json:"status"`
	Reason         string `json:"reason,omitempty"`
	EvidenceID     string `json:"evidenceId,omitempty"`
}

// runOracleOutput is the tool output: the complete deterministic receipt at the
// top level plus persistence/finding state and next steps. It is emitted as
// pretty JSON so the receipt can be inspected or copied verbatim.
type runOracleOutput struct {
	verify.Receipt
	EvidenceID         string                  `json:"evidenceId"`
	VerificationID     string                  `json:"verificationId,omitempty"`
	VerificationResult string                  `json:"verificationResult,omitempty"`
	Finding            *runOracleFinding       `json:"finding,omitempty"`
	Criteria           []oracleCriterionUpdate `json:"criteria,omitempty"`
	NextSteps          []string                `json:"nextSteps"`
}

// errOracleScopeBlocked marks a pre-send / redirect scope refusal: the oracle
// aborts without evidence or verification so an enforcement denial can never
// poison the verification ledger.
var errOracleScopeBlocked = errors.New("oracle scope blocked")

// errOracleGatewayUnavailable marks a missing scope-aware egress dialer: the
// oracle refuses to send any live probe outside the gateway.
var errOracleGatewayUnavailable = errors.New("oracle egress scope gateway unavailable")

func (t *runOracleTool) Call(ctx context.Context, args json.RawMessage, toolCtx *types.ToolContext, _ types.CanUseToolFunc, _ *types.Message, _ func(any)) (*types.ToolResult, error) {
	if t == nil || t.set == nil || t.set.service == nil {
		return nil, fmt.Errorf("workspace is not available")
	}
	var in verify.Input
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("invalid run_oracle input: %w (only built-in oracle parameters are accepted; custom assertions/custom-http are not supported)", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("invalid run_oracle input: unexpected trailing content")
	}

	// run_oracle only probes from the local egress gateway: a run pinned to a
	// Fleet node/relay would otherwise be silently executed locally. Refuse.
	if strings.TrimSpace(t.set.pinnedNode) != "" || strings.TrimSpace(t.set.pinnedVia) != "" || ProxyRunScopeFrom(ctx).RemotePinned {
		return nil, fmt.Errorf("run_oracle is local-only: this run is pinned to a Fleet node/relay (node=%q via=%q); node/via oracle execution is not supported in v1 — run the oracle from a local (unpinned) session",
			t.set.pinnedNode, t.set.pinnedVia)
	}

	taskID, err := t.set.resolveTask(in.TaskID)
	if err != nil {
		return nil, err
	}
	ctx = WithProxyTaskScope(ctx, taskID)
	store := t.set.service.Store()
	task, err := store.GetTask(ctx, taskID)
	if err != nil {
		return nil, fmt.Errorf("load task %s: %w", taskID, err)
	}
	if len(task.ScopePolicy.Include) == 0 {
		return nil, fmt.Errorf("task %s has no authorized scope; add scope before running an oracle", task.ID)
	}
	in.TaskID = task.ID
	norm, err := in.Normalize()
	if err != nil {
		return nil, err
	}
	in = norm

	// Same-task finding check. Vulnerability oracles require a finding (checked
	// by Normalize); auth-boundary accepts an optional finding but never links to
	// or verifies it.
	var finding *platform.Finding
	if in.FindingID != "" {
		f, ferr := store.GetFinding(ctx, in.FindingID)
		if ferr != nil {
			return nil, fmt.Errorf("load finding %s: %w", in.FindingID, ferr)
		}
		if strings.TrimSpace(f.TaskID) != task.ID {
			return nil, fmt.Errorf("finding %s does not belong to task %s", f.ID, task.ID)
		}
		// Bind the oracle probe target to the finding's recorded endpoint. The
		// finding must carry a URL; the oracle URL must have the same scheme,
		// host (incl. port) and normalized path (query/fragment may vary). This
		// stops verifying an unrelated finding against a different URL.
		if berr := verify.MatchFindingURL(f.URL, in.URL); berr != nil {
			return nil, fmt.Errorf("finding/target binding rejected: %w", berr)
		}
		finding = &f
	}

	// Pre-send scope checks for the explicit targets. The random negative
	// control URL and auth-boundary control_url are checked by verify.Run's
	// URL validator below before any probe is sent.
	if ok, reason := platform.EvaluateScope(task.ScopePolicy, in.URL); !ok {
		return nil, fmt.Errorf("target %q is outside the authorized scope (%s)", platform.RedactURL(in.URL), reason)
	}
	if in.ControlURL != "" {
		if ok, reason := platform.EvaluateScope(task.ScopePolicy, in.ControlURL); !ok {
			return nil, fmt.Errorf("control_url %q is outside the authorized scope (%s)", platform.RedactURL(in.ControlURL), reason)
		}
	}
	if in.FalseURL != "" {
		if ok, reason := platform.EvaluateScope(task.ScopePolicy, in.FalseURL); !ok {
			return nil, fmt.Errorf("false_url %q is outside the authorized scope (%s)", platform.RedactURL(in.FalseURL), reason)
		}
	}

	// Resolve every required non-unauth role before sending any probe.
	rolesNeeded := oracleRolesNeeded(in)
	headersByRole := make(map[string]map[string]string, len(rolesNeeded))
	for _, role := range rolesNeeded {
		ident, ierr := store.GetIdentityByRole(ctx, task.ID, role)
		if ierr != nil {
			return nil, fmt.Errorf("role %q is not a registered identity for task %s; register it with upsert_identity (roles are symbolic names; raw tokens are not accepted as role names)", role, task.ID)
		}
		headers := make(map[string]string, len(ident.Headers)+1)
		for k, v := range ident.Headers {
			headers[k] = v
		}
		if strings.TrimSpace(ident.CookiesRaw) != "" {
			headers["Cookie"] = ident.CookiesRaw
		}
		headersByRole[role] = headers
	}

	// BOLA needs two different authenticated principals. Two role names that
	// resolve to the same credential/session headers are the same principal and
	// would trivially produce an identical response — reject before any probe.
	if in.Oracle == verify.OracleBolaDiff {
		ownerFP := credentialFingerprint(headersByRole[in.Roles.Owner])
		attackerFP := credentialFingerprint(headersByRole[in.Roles.Attacker])
		if ownerFP == "" || attackerFP == "" {
			return nil, fmt.Errorf("bola-diff requires authenticated owner and attacker identities: role %q or %q carries no credential-like headers (Authorization, Cookie, API-key, session, ...); register real credential headers with upsert_identity", in.Roles.Owner, in.Roles.Attacker)
		}
		if ownerFP == attackerFP {
			return nil, fmt.Errorf("bola-diff rejected: roles.owner (%q) and roles.attacker (%q) resolve to the same credential/session headers; two role names sharing one token are the same principal, not a BOLA diff", in.Roles.Owner, in.Roles.Attacker)
		}
	}
	if in.Oracle == verify.OracleBflaWrite {
		adminFP := credentialFingerprint(headersByRole[in.Roles.Admin])
		attackerFP := credentialFingerprint(headersByRole[in.Roles.Attacker])
		if adminFP == "" || attackerFP == "" {
			return nil, fmt.Errorf("bfla-write requires authenticated admin and attacker identities: role %q or %q carries no credential-like headers", in.Roles.Admin, in.Roles.Attacker)
		}
		if adminFP == attackerFP {
			return nil, fmt.Errorf("bfla-write rejected: roles.admin (%q) and roles.attacker (%q) resolve to identical credential headers", in.Roles.Admin, in.Roles.Attacker)
		}
	}
	if strings.TrimSpace(in.MutatorID) != "" {
		if _, merr := store.GetRequestMutator(ctx, task.ID, in.MutatorID); merr != nil {
			return nil, fmt.Errorf("request_mutator %q not found for task %s: %w", in.MutatorID, task.ID, merr)
		}
	}

	var receipt verify.Receipt
	if in.Oracle == verify.OracleOASTCallback {
		cbEv := loadOASTCallbackEvidence(ctx, store, task.ID, in.InteractionID)
		receipt, err = verify.Run(ctx, in, nil, verify.WithOASTEvidence(cbEv), verify.WithURLValidator(func(rawURL string) error {
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
				return fmt.Errorf("%w: target %q is outside the authorized scope (%s)", errOracleScopeBlocked, platform.RedactURL(rawURL), reason)
			}
			return nil
		}))
		if err != nil {
			return nil, err
		}
	} else {
		// Optional named proxy route: honor the task-default / run-inherited profile
		// resolved by the host. run_oracle does not accept an explicit proxy_profile
		// argument (it is not in the schema); the default egress gateway route always
		// applies otherwise.
		proxyRoute, haveProxyRoute, proxyErr := resolveProxyRouteForTool(ctx, toolRunOracle, "", task.ID, false)
		if proxyErr != nil {
			return nil, proxyErr
		}
		useProxyRoute := haveProxyRoute && !proxyRoute.IsDefault()
		if !useProxyRoute && !hasScopedEgressHook() {
			return nil, fmt.Errorf("%w: refusing to send live oracle probes without the scope/RoE egress gateway", errOracleGatewayUnavailable)
		}

		timeout := time.Duration(in.TimeoutSeconds) * time.Second
		if timeout <= 0 || timeout > 60*time.Second {
			timeout = 20 * time.Second
		}
		prober := &oracleHTTPProber{
			task:          &task,
			store:         store,
			oracleID:      in.Oracle,
			mutatorID:     strings.TrimSpace(in.MutatorID),
			timeout:       timeout,
			headersByRole: headersByRole,
			proxyRoute:    proxyRoute,
			useProxyRoute: useProxyRoute,
		}
		receipt, err = verify.Run(ctx, in, prober, verify.WithURLValidator(func(rawURL string) error {
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, rawURL); !ok {
				return fmt.Errorf("%w: target %q is outside the authorized scope (%s)", errOracleScopeBlocked, platform.RedactURL(rawURL), reason)
			}
			return nil
		}))
		if err != nil {
			return nil, err
		}
	}
	receiptJSON, err := json.Marshal(receipt)
	if err != nil {
		return nil, fmt.Errorf("marshal oracle receipt: %w", err)
	}

	positive := verify.IsPositiveVerdict(in.Oracle, receipt.Verdict)
	verificationResult := verify.VerificationResult(in.Oracle, receipt.Verdict)
	// The deterministic evidence id is always keyed by the finding for the two
	// vulnerability oracles (so reruns reuse one evidence row). The evidence is
	// only *attached* (finding_id) and supports-linked when the verdict is
	// positive: a failed first run writes standalone surface_proof evidence with
	// no supports link, and a failed rerun clears finding_id while the previous
	// supports link stays in place so the latest trusted row can demote the
	// finding. Auth-boundary control evidence is never attached or linked.
	evidenceKeyFindingID := ""
	if in.Oracle != verify.OracleAuthBoundary {
		evidenceKeyFindingID = in.FindingID
	}
	evidenceFindingID := ""
	if in.Oracle != verify.OracleAuthBoundary && positive {
		evidenceFindingID = in.FindingID
	}

	methodDiscriminator := in.Method
	if in.Oracle == verify.OracleOASTCallback && in.InteractionID != "" {
		methodDiscriminator = in.Method + ":" + in.InteractionID
	}
	evidenceID := platform.OracleEvidenceID(task.ID, evidenceKeyFindingID, in.Oracle, methodDiscriminator, in.URL)
	rows := make([]platform.EvidenceMatrixRow, 0, len(receipt.Requests))
	trafficIDs := make([]string, 0, len(receipt.Requests))
	for _, r := range receipt.Requests {
		rows = append(rows, platform.EvidenceMatrixRow{
			Role: r.Role, StatusCode: r.StatusCode, BodyBytes: r.BodyBytes,
			JSONKeys: r.JSONKeys, TrafficID: r.TrafficID, Error: r.Error,
		})
		if r.TrafficID != "" {
			trafficIDs = append(trafficIDs, r.TrafficID)
		}
	}
	category := platform.EvidenceCategorySurfaceProof
	if in.Oracle == verify.OracleAuthBoundary {
		if positive {
			category = platform.EvidenceCategoryControlVerified
		}
	} else if positive {
		category = platform.EvidenceCategoryFindingProof
	}
	evidenceTitle := fmt.Sprintf("Oracle %s receipt: %s %s (%s)", in.Oracle, in.Method, receipt.URL, receipt.Verdict)
	evidenceClaim := fmt.Sprintf("Built-in deterministic oracle %s v1 verdict=%s (%d/%d assertions passed).",
		in.Oracle, receipt.Verdict, countPassing(receipt.Assertions), len(receipt.Assertions))
	parsedCore, _ := url.Parse(in.URL)
	host := ""
	if parsedCore != nil {
		host = parsedCore.Host
	}
	ev := platform.Evidence{
		ID:         evidenceID,
		TaskID:     task.ID,
		FindingID:  evidenceFindingID,
		Kind:       platform.EvidenceAuthMatrix,
		Category:   category,
		Title:      evidenceTitle,
		Claim:      evidenceClaim,
		Content:    string(receiptJSON),
		SourceTool: platform.OracleEvidenceSourcePrefix + in.Oracle,
		Host:       host,
		Trust:      platform.TrustTarget,
		Meta: &platform.EvidenceMeta{
			Matrix: &platform.EvidenceMatrixMeta{
				Method:     receipt.Method,
				URL:        receipt.URL,
				TrafficIDs: trafficIDs,
				Rows:       rows,
				Summary:    receipt.Verdict + ": " + evidenceClaim,
			},
			Oracle: json.RawMessage(receiptJSON),
		},
	}
	savedEv, err := store.UpsertOracleEvidence(ctx, ev)
	if err != nil {
		return nil, fmt.Errorf("persist oracle evidence: %w", err)
	}

	// Link supports only for vulnerability oracles with a positive verdict. A
	// failed first run writes no supports link; a failed rerun relies on the
	// stale supports link from the earlier pass and the new insufficient
	// verification row (latest trusted wins) to demote the finding.
	if in.Oracle != verify.OracleAuthBoundary && positive {
		if lerr := store.LinkEvidence(ctx, platform.EvidenceLink{
			EvidenceID: savedEv.ID,
			TargetKind: "finding",
			TargetID:   evidenceFindingID,
			Relation:   "supports",
			CreatedBy:  platform.OracleEvidenceSourcePrefix + in.Oracle,
		}); lerr != nil {
			return nil, fmt.Errorf("link oracle evidence to finding: %w", lerr)
		}
	}

	outcome, err := t.set.service.RecordTrustedEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: savedEv.ID,
		VerifiedBy: platform.VerifierDeterministicRule,
		Method:     platform.OracleMethod(in.Oracle),
		Result:     verificationResult,
		Details:    string(receiptJSON),
	})
	if err != nil {
		return nil, fmt.Errorf("record trusted oracle verification: %w", err)
	}

	out := runOracleOutput{
		Receipt:            receipt,
		EvidenceID:         savedEv.ID,
		VerificationID:     outcome.Verification.ID,
		VerificationResult: verificationResult,
	}
	var freshFinding *platform.Finding
	if finding != nil {
		fresh, ferr := store.GetFinding(ctx, finding.ID)
		if ferr == nil {
			freshFinding = &fresh
			truth, terr := store.EvaluateFindingVerification(ctx, fresh)
			if terr == nil {
				out.Finding = &runOracleFinding{
					FindingID:             fresh.ID,
					Status:                fresh.Status,
					Title:                 fresh.Title,
					Verified:              truth.Verified,
					Level:                 truth.Level,
					Reason:                truth.Reason,
					VerifiedEvidenceIDs:   truth.VerifiedEvidenceIDs,
					SupportingEvidenceIDs: truth.SupportingEvidenceIDs,
				}
			}
		}
	}
	// A positive vulnerability oracle links its new evidence to the finding and
	// records a trusted verification. Criteria that were attached to the
	// finding's earlier supporting evidence must follow that verification, or
	// GoalGate stays blocked even though the finding is now verified. Only
	// criteria already tied to the finding's supporting evidence are promoted;
	// unrelated criteria and falsified criteria are never touched.
	var criterionWarnings []string
	if in.Oracle != verify.OracleAuthBoundary && out.Finding != nil && out.Finding.Verified {
		supportingIDs := append([]string(nil), out.Finding.SupportingEvidenceIDs...)
		if freshFinding != nil {
			supportingIDs = append(supportingIDs, freshFinding.EvidenceIDs...)
		}
		updates, warnings := syncOracleCriteriaForFinding(ctx, store, task.ID, supportingIDs, savedEv.ID)
		out.Criteria = updates
		criterionWarnings = warnings
	}
	out.NextSteps = oracleNextSteps(in, receipt, savedEv.ID, outcome.Verification.ID, out.Finding, out.Criteria, criterionWarnings)

	_, _ = t.set.service.RecordActivity(ctx, platform.Activity{
		TaskID: task.ID,
		Kind:   platform.ActivityTool,
		Title:  fmt.Sprintf("RunOracle %s → %s", in.Oracle, receipt.Verdict),
		Detail: fmt.Sprintf("%s %s · evidence=%s · result=%s", in.Method, receipt.URL, savedEv.ID, verificationResult),
		Payload: map[string]any{
			"oracleId": in.Oracle, "verdict": receipt.Verdict, "evidenceId": savedEv.ID,
			"verificationId": outcome.Verification.ID, "verificationResult": verificationResult,
			"findingId": in.FindingID, "trafficIds": trafficIDs,
		},
	})

	pretty, merr := json.MarshalIndent(out, "", "  ")
	if merr != nil {
		return nil, fmt.Errorf("marshal run_oracle output: %w", merr)
	}
	return &types.ToolResult{Output: string(pretty), ToolUseID: toolUseIDFromContext(toolCtx)}, nil
}

func oracleRolesNeeded(in verify.Input) []string {
	var roles []string
	seen := map[string]bool{}
	add := func(role string) {
		role = strings.TrimSpace(role)
		if role == "" || isUnauthRoleLabel(role) {
			return
		}
		if !seen[role] {
			seen[role] = true
			roles = append(roles, role)
		}
	}
	switch in.Oracle {
	case verify.OracleBolaDiff:
		add(in.Roles.Owner)
		add(in.Roles.Attacker)
	case verify.OracleBflaWrite:
		add(in.Roles.Admin)
		add(in.Roles.Attacker)
	case verify.OracleUnauthExposure:
		add(in.BaselineRole)
	case verify.OracleBooleanDiff, verify.OracleTimingDiff:
		add(in.BaselineRole)
		add(in.Roles.Attacker)
	case verify.OracleOpenRedirect:
		add(verify.OpenRedirectProbeRole(in))
	case verify.OracleAuthBoundary:
		add(in.Roles.Admin)
		for _, role := range in.Roles.Restricted {
			add(role)
		}
	}
	return roles
}

func countPassing(as []verify.Assertion) int {
	n := 0
	for _, a := range as {
		if a.Pass {
			n++
		}
	}
	return n
}

// syncOracleCriteriaForFinding promotes non-terminal criteria that are already
// bound to evidence supporting the verified finding. The new oracle evidence is
// added to each matching criterion and saved through UpsertCriterion so the
// evidence_link is created and the trusted-evidence invariant is enforced by
// the store. It returns the promoted criteria plus per-criterion warnings; a
// warning never discards the already-recorded oracle verification.
func syncOracleCriteriaForFinding(ctx context.Context, store *platform.Store, taskID string, supportingIDs []string, oracleEvidenceID string) ([]oracleCriterionUpdate, []string) {
	support := make(map[string]struct{}, len(supportingIDs))
	for _, id := range supportingIDs {
		if id = strings.TrimSpace(id); id != "" {
			support[id] = struct{}{}
		}
	}
	if len(support) == 0 {
		return nil, nil
	}
	criteria, err := store.ListCriteria(ctx, taskID)
	if err != nil {
		return nil, []string{fmt.Sprintf("Warning: oracle evidence %s was recorded, but criteria for task %s could not be loaded for auto-promotion: %v", oracleEvidenceID, taskID, err)}
	}
	updates := make([]oracleCriterionUpdate, 0)
	warnings := make([]string, 0)
	for _, c := range criteria {
		status := strings.ToLower(strings.TrimSpace(c.Status))
		if status == platform.CriterionVerified || status == platform.CriterionFalsified {
			continue
		}
		linked := false
		for _, evID := range c.EvidenceIDs {
			if _, ok := support[strings.TrimSpace(evID)]; ok {
				linked = true
				break
			}
		}
		if !linked {
			continue
		}
		updated := c
		updated.Status = platform.CriterionVerified
		updated.Blocker = ""
		updated.EvidenceIDs = uniqueStrings(c.EvidenceIDs, oracleEvidenceID)
		saved, uerr := store.UpsertCriterion(ctx, updated, "oracle_auto_criteria")
		if uerr != nil {
			warnings = append(warnings, fmt.Sprintf("Warning: oracle evidence %s was recorded, but criterion %s could not be promoted to verified: %v", oracleEvidenceID, c.ID, uerr))
			continue
		}
		updates = append(updates, oracleCriterionUpdate{
			CriterionID:    saved.ID,
			Statement:      saved.Statement,
			PreviousStatus: c.Status,
			Status:         saved.Status,
			Reason:         "oracle evidence verified the finding supported by this criterion's evidence",
			EvidenceID:     oracleEvidenceID,
		})
	}
	return updates, warnings
}

func oracleNextSteps(in verify.Input, receipt verify.Receipt, evidenceID, verificationID string, finding *runOracleFinding, criteria []oracleCriterionUpdate, criterionWarnings []string) []string {
	steps := make([]string, 0, 3)
	switch receipt.Verdict {
	case verify.VerdictVulnerable:
		steps = append(steps,
			fmt.Sprintf("Verdict vulnerable: trusted deterministic_rule verification %s (%s) recorded on evidence %s.", verificationID, verify.TrustedMethod(in.Oracle), evidenceID),
			"Finding is verified from the read-time evidence ledger; it belongs in the formal verified section of the report (export proof capsule/replay is a later slice).")
	case verify.VerdictBoundaryEnforced:
		steps = append(steps,
			fmt.Sprintf("Verdict boundary_enforced: control evidence %s recorded (%s) with no supports link.", evidenceID, verificationID),
			"auth-boundary is control-only: no finding was verified or modified. Use bola-diff or unauth-exposure against a candidate finding to verify a vulnerability.")
	case verify.VerdictBypassObserved:
		steps = append(steps,
			fmt.Sprintf("Verdict bypass_observed: a restricted role received 2xx on the admin URL; evidence %s recorded as insufficient (no verification, no supports link).", evidenceID),
			"auth-boundary never verifies a finding: report a candidate for the bypass and verify it with a vulnerability oracle (bola-diff/unauth-exposure) where the semantics apply.")
	default:
		steps = append(steps,
			fmt.Sprintf("Verdict insufficient: deterministic_rule verification %s recorded with result=insufficient on evidence %s; no supports link and no finding verified (the ledger is never written as contradicted by an oracle).", verificationID, evidenceID),
			"Inspect the failing assertions (negative control, markers, owner field, restricted control_url) and the role identities; adjust the probe parameters and rerun. Do not report the finding as verified until a positive oracle verdict is recorded.")
	}
	if finding != nil && in.Oracle != verify.OracleAuthBoundary {
		steps = append(steps, fmt.Sprintf("Finding %s status=%s verification=%s verified=%t.", finding.FindingID, finding.Status, finding.Level, finding.Verified))
	}
	if len(criteria) > 0 {
		parts := make([]string, 0, len(criteria))
		for _, c := range criteria {
			parts = append(parts, fmt.Sprintf("%s (%s -> %s)", c.CriterionID, c.PreviousStatus, c.Status))
		}
		steps = append(steps,
			fmt.Sprintf("Promoted %d criteria to verified from the new oracle evidence %s: %s.", len(criteria), evidenceID, strings.Join(parts, ", ")),
			"Once all required criteria are verified, call goal_met; otherwise continue processing the remaining criteria.")
	}
	steps = append(steps, criterionWarnings...)
	return steps
}

// credentialFingerprint returns a stable hash of the credential/session-shaped
// headers that will actually be attached for a role (Authorization, Cookie,
// API-key/token/session/auth/secret/CSRF family; lowercased names, trimmed
// values, sorted). It returns "" when the identity carries no credential-like
// header at all. Only the hash is compared/logged, never header values.
func credentialFingerprint(headers map[string]string) string {
	pairs := make([]string, 0, len(headers))
	for name, value := range headers {
		// Use authentication/session material only: CSRF tokens are
		// per-request anti-forgery values, not principal identity, so a
		// differing CSRF header must not make the same token look like two
		// different principals.
		if !isUnauthCredentialHeader(name) || strings.Contains(strings.ToLower(name), "csrf") {
			continue
		}
		v := strings.TrimSpace(value)
		if v == "" {
			continue
		}
		pairs = append(pairs, strings.ToLower(strings.TrimSpace(name))+"\x00"+v)
	}
	if len(pairs) == 0 {
		return ""
	}
	sort.Strings(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, "\n")))
	return hex.EncodeToString(sum[:])
}

// hasScopedEgressHook reports whether a scope-aware egress dialer is installed.
// run_oracle refuses to send probes when neither the scoped gateway hook nor a
// pinned egress transport is active (fail closed; it never silently falls back
// to a raw net.Dialer).
func hasScopedEgressHook() bool {
	hookMu.RLock()
	defer hookMu.RUnlock()
	if scopedDialHook != nil {
		return true
	}
	return egressPinnedHook != nil && egressDialHook != nil && egressPinnedHook()
}

func oracleFatalEgressError(err error) bool {
	for _, sentinel := range []error{
		egress.ErrScopeDenied,
		egress.ErrOutsideTimeWindow,
		egress.ErrWAFCircuitOpen,
		egress.ErrProxyKillSwitch,
		egress.ErrProfileOverrideDenied,
		errOracleScopeBlocked,
		errOracleGatewayUnavailable,
		errSecOpsPolicyBlocked,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// oracleHTTPProber performs one live, scope-gated HTTP probe per Oracle probe
// spec. Every request dials through the active egress gateway (or the resolved
// named profile route); there is no direct-dial fallback.
type oracleHTTPProber struct {
	task          *platform.Task
	store         *platform.Store
	oracleID      string
	mutatorID     string
	timeout       time.Duration
	headersByRole map[string]map[string]string
	proxyRoute    ProxyRoute
	useProxyRoute bool
}

func (p *oracleHTTPProber) Probe(ctx context.Context, spec verify.ProbeSpec) (verify.ProbeResult, error) {
	hdrs := map[string]string{}
	if !isUnauthRoleLabel(spec.Role) {
		for k, v := range p.headersByRole[spec.Role] {
			hdrs[k] = v
		}
	}
	if spec.ContentType != "" && hdrs["Content-Type"] == "" {
		hdrs["Content-Type"] = spec.ContentType
	}
	probeURL := spec.URL
	probeBody := spec.Body
	parsed, perr := url.Parse(probeURL)
	if perr != nil || parsed.Host == "" {
		return verify.ProbeResult{}, fmt.Errorf("invalid oracle probe url")
	}
	if p.mutatorID != "" {
		reqPath := parsed.RequestURI()
		if reqPath == "" {
			reqPath = "/"
		}
		mutOut, merr := applyTaskRequestMutator(ctx, p.store, p.task.ID, p.mutatorID, mutatorRequestInput{
			Method:  spec.Method,
			URL:     probeURL,
			Path:    reqPath,
			Headers: hdrs,
			Body:    probeBody,
		})
		if merr != nil {
			return verify.ProbeResult{}, fmt.Errorf("apply request_mutator %q: %w", p.mutatorID, merr)
		}
		hdrs = mutOut.Headers
		probeBody = mutOut.Body
		outPath := mutOut.Path
		if outPath == "" {
			outPath = reqPath
		}
		validatedURL, rp, _, verr := validateMutatedTargetURL(ctx, p.store, *p.task, parsed, reqPath, outPath, true)
		if verr != nil {
			return verify.ProbeResult{}, fmt.Errorf("request_mutator %q target validation failed: %w", p.mutatorID, verr)
		}
		probeURL = validatedURL
		parsed = rp
	}
	var bodyReader io.Reader
	if probeBody != "" {
		bodyReader = strings.NewReader(probeBody)
	}
	req, err := http.NewRequestWithContext(ctx, spec.Method, probeURL, bodyReader)
	if err != nil {
		return verify.ProbeResult{}, fmt.Errorf("build oracle request: %w", err)
	}
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "PwnTerm-Oracle/1")
	}
	task := p.task
	transport := &http.Transport{
		Proxy:             nil,
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // lab targets are commonly self-signed; scope still enforced at dial
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			if p.useProxyRoute {
				return currentProxyRouteResolver().DialProxyRoute(dialCtx, p.proxyRoute, probeURL, addr)
			}
			if conn, used, derr := dialScopedIfActive(dialCtx, probeURL, addr); used {
				return conn, derr
			}
			if conn, used, derr := dialPinnedEgressIfActive(dialCtx, probeURL, addr); used {
				return conn, derr
			}
			return nil, fmt.Errorf("%w: refusing direct oracle probe to %s", errOracleGatewayUnavailable, platform.RedactURL(probeURL))
		},
	}
	client := &http.Client{
		Timeout:   p.timeout,
		Transport: transport,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			// open-redirect is an observation oracle: an out-of-scope Location
			// carrying the attacker marker is the evidence, so never follow it
			// or reject the hop as a scope violation. Returning
			// http.ErrUseLastResponse stops the client at the 3xx response; the
			// marker host is never dialed.
			if p.oracleID == verify.OracleOpenRedirect {
				return http.ErrUseLastResponse
			}
			// Redirects are never followed by the oracle: validate the hop's scope
			// so an out-of-scope Location can never be dialed, then return the 3xx
			// response itself as the probe result.
			if ok, reason := platform.EvaluateScope(task.ScopePolicy, next.URL.String()); !ok {
				return fmt.Errorf("%w: redirect target %q is outside the authorized scope (%s)", errOracleScopeBlocked, next.URL.Host, reason)
			}
			return http.ErrUseLastResponse
		},
	}

	start := time.Now()
	resp, derr := client.Do(req)
	if derr != nil {
		if oracleFatalEgressError(derr) {
			return verify.ProbeResult{}, fmt.Errorf("egress enforcement blocked oracle probe %s %s: %w", spec.Method, platform.RedactURL(probeURL), derr)
		}
		return verify.ProbeResult{Error: derr.Error()}, nil
	}
	defer resp.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPResponseBytes+1))
	elapsed := time.Since(start).Milliseconds()
	oversize := false
	if rerr != nil {
		return verify.ProbeResult{StatusCode: resp.StatusCode, Error: "read response body: " + rerr.Error()}, nil
	}
	if len(raw) > maxHTTPResponseBytes {
		raw = raw[:maxHTTPResponseBytes]
		oversize = true
	}

	trf, terr := p.store.AddTraffic(ctx, platform.Traffic{
		TaskID:          task.ID,
		Method:          spec.Method,
		URL:             probeURL,
		Host:            parsed.Host,
		Path:            parsed.Path,
		StatusCode:      resp.StatusCode,
		RequestHeaders:  wireRequestHeaders(parsed.Host, req.Header, nil),
		RequestBody:     probeBody,
		ResponseHeaders: headerToText(resp.Header),
		ResponseBody:    string(raw),
		DurationMS:      elapsed,
		Source:          platform.OracleTrafficSourcePrefix + p.oracleID,
		ProxyProfile:    p.proxyRoute.ProfileID,
		IdentityRole:    spec.Role,
	})
	if terr != nil {
		return verify.ProbeResult{}, fmt.Errorf("record oracle traffic: %w", terr)
	}
	res := verify.ProbeResult{
		StatusCode: resp.StatusCode,
		Body:       raw,
		DurationMS: elapsed,
		TrafficID:  trf.ID,
		Location:   resp.Header.Get("Location"),
		Refresh:    resp.Header.Get("Refresh"),
	}
	if oversize {
		res.Error = "response body exceeded the 512KiB oracle probe limit and was truncated; rerun on a narrower endpoint"
	}
	return res, nil
}

func loadOASTCallbackEvidence(ctx context.Context, store *platform.Store, taskID, interactionID string) verify.OASTCallbackEvidence {
	interaction, err := store.GetOASTInteraction(ctx, interactionID)
	if err != nil {
		return verify.OASTCallbackEvidence{InteractionID: interactionID}
	}
	ev := verify.OASTCallbackEvidence{
		InteractionExists: true,
		InteractionID:     interaction.ID,
		InteractionTaskID: interaction.TaskID,
		BoundFindingID:    interaction.FindingID,
		CallbackURL:       interaction.CallbackURL,
	}
	if strings.TrimSpace(interaction.TaskID) != strings.TrimSpace(taskID) {
		return ev
	}
	hmacOK, herr := store.VerifyOASTInteractionHMAC(ctx, interaction)
	ev.InteractionHMACOK = herr == nil && hmacOK

	events, lerr := store.ListOASTEvents(ctx, taskID, interaction.ID)
	if lerr != nil || len(events) == 0 {
		return ev
	}
	ev.EventCount = len(events)
	// Prefer a non-late HMAC-valid event; fall back to the first HMAC-valid event, else first event.
	chosen := events[0]
	for _, item := range events {
		if item.HMACValid && !item.Late {
			chosen = item
			break
		}
	}
	if !chosen.HMACValid {
		for _, item := range events {
			if item.HMACValid {
				chosen = item
				break
			}
		}
	}
	ev.EventID = chosen.ID
	ev.EventMethod = chosen.Method
	ev.EventPath = chosen.Path
	ev.HMACValid = chosen.HMACValid
	ev.Late = chosen.Late
	ev.RawWireBlobRef = chosen.RawWireBlobRef
	ev.RawSHA256 = chosen.RawSHA256
	ev.RawByteSize = int(chosen.ByteSize)
	if chosen.RawWireBlobRef != "" && chosen.RawSHA256 != "" {
		if raw, berr := store.GetBlob(ctx, chosen.RawWireBlobRef); berr == nil && len(raw) > 0 {
			sum := sha256.Sum256(raw)
			actualHex := hex.EncodeToString(sum[:])
			if strings.EqualFold(actualHex, strings.TrimSpace(chosen.RawSHA256)) {
				ev.BlobVerified = true
				ev.RawByteSize = len(raw)
			}
		}
	}
	return ev
}
