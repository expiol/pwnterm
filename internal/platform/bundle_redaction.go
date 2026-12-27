package platform

import (
	"regexp"
	"strings"
)

// Evidence-bundle export redaction.
//
// The live workspace intentionally keeps authentication identities (headers and
// cookies) so tools can replay requests. Evidence bundles leave the workspace
// and may be shared with clients/auditors, so exported identities must never
// carry those raw credentials. Redaction works on copies only; the database and
// the in-memory arguments handed in by the store are never mutated.
//
// What is redacted for export:
//   - identities.json: every non-empty header value and cookiesRaw become
//     "<redacted>"; header names, roleName, kind, id, valid, source and
//     timestamps are preserved. Secret-like fragments in note/source are passed
//     through RedactText.
//   - activity.json: title/detail and string payload values go through
//     best-effort free-text redaction (bearer tokens, password/token
//     assignments, credential-bearing URL queries).
//   - task.json / hypotheses.json / attempts.json / cleanup_manifest.json /
//     detections.json / sessions.json: best-effort free-text redaction of the
//     descriptive fields (scope entries, URLs, commands, notes).
//
// What is intentionally NOT redacted (and is documented in the bundle README):
// finding request/response/reproduction text, evidence content, finding/
// evidence/report JSON, traffic bodies and raw artifact blobs are preserved
// because they are the captured proof. They may still contain target secrets;
// operators should review a bundle before external sharing.
const bundleRedactedMarker = "<redacted>"

// bundleRedactionNote is copied into manifest.json and README.txt so consumers
// can tell what was changed before running their own checks.
const bundleRedactionNote = "identities.json is redacted for export: every non-empty header value and cookiesRaw is replaced with <redacted>; header names, roleName, kind, id, source, valid and timestamps are preserved. Secret-like fragments in note/source plus free text in activity/task/session/hypothesis/attempt/cleanup/detection fields are best-effort redacted. Finding request/response text, evidence content/blobs, traffic bodies and artifact blobs are preserved as captured evidence and may still contain target secrets. Exported identities are NOT replayable; the live workspace database is unchanged."

var bundleTextURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

// redactBundleText applies free-text credential redaction and additionally
// scrubs sensitive query parameters / URL userinfo embedded in the text.
func redactBundleText(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	out := RedactText(value)
	return bundleTextURLRe.ReplaceAllStringFunc(out, func(raw string) string {
		return RedactURL(raw)
	})
}

// redactBundleValue recursively copies and redacts generic JSON payload
// values. Only strings are changed; maps/slices are copied so callers never
// mutate the store-owned activity payload.
func redactBundleValue(value any) any {
	switch v := value.(type) {
	case string:
		return redactBundleText(v)
	case map[string]any:
		if v == nil {
			return v
		}
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = redactBundleValue(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactBundleValue(item)
		}
		return out
	case []string:
		out := make([]string, len(v))
		for i, item := range v {
			out[i] = redactBundleText(item)
		}
		return out
	default:
		return value
	}
}

// RedactIdentityForExport returns a copy of ident safe for an exported evidence
// bundle: header values and cookies are replaced with the safe <redacted>
// marker while roleName, kind, header names, id, valid, source and timestamps
// stay intact. Secret-like note/source text is best-effort redacted.
func RedactIdentityForExport(ident Identity) Identity {
	out := ident
	if len(ident.Headers) > 0 {
		headers := make(map[string]string, len(ident.Headers))
		for name, value := range ident.Headers {
			if strings.TrimSpace(value) == "" {
				headers[name] = value
				continue
			}
			headers[name] = bundleRedactedMarker
		}
		out.Headers = headers
	}
	if strings.TrimSpace(ident.CookiesRaw) != "" {
		out.CookiesRaw = bundleRedactedMarker
	}
	if trimmedRecipe := strings.TrimSpace(ident.RenewalRecipeJSON); trimmedRecipe != "" && trimmedRecipe != "{}" {
		out.RenewalRecipeJSON = bundleRedactedMarker
	}
	out.CanaryURL = redactBundleText(ident.CanaryURL)
	out.Note = redactBundleText(ident.Note)
	out.Source = redactBundleText(ident.Source)
	return out
}

// RedactIdentitiesForExport redacts ident in place on a copied slice and
// returns the copied slice. The input backing array is not modified.
func RedactIdentitiesForExport(identities []Identity) []Identity {
	out := make([]Identity, 0, len(identities))
	for _, ident := range identities {
		out = append(out, RedactIdentityForExport(ident))
	}
	return out
}

func redactActivityForExport(activity Activity) Activity {
	out := activity
	out.Title = redactBundleText(out.Title)
	out.Detail = redactBundleText(out.Detail)
	if activity.Payload != nil {
		redacted, _ := redactBundleValue(activity.Payload).(map[string]any)
		out.Payload = redacted
	}
	return out
}

func redactActivitiesForExport(activities []Activity) []Activity {
	out := make([]Activity, 0, len(activities))
	for _, activity := range activities {
		out = append(out, redactActivityForExport(activity))
	}
	return out
}

func redactTaskForExport(task Task) Task {
	out := task
	out.Name = redactBundleText(out.Name)
	out.Goal = redactBundleText(out.Goal)
	out.Description = redactBundleText(out.Description)
	if len(task.Scope) > 0 {
		scope := make([]string, len(task.Scope))
		for i, entry := range task.Scope {
			scope[i] = redactBundleText(entry)
		}
		out.Scope = scope
	}
	out.ScopePolicy.Include = redactBundleList(task.ScopePolicy.Include)
	out.ScopePolicy.Exclude = redactBundleList(task.ScopePolicy.Exclude)
	return out
}

func redactSessionsForExport(sessions []StoredSession) []StoredSession {
	out := make([]StoredSession, 0, len(sessions))
	for _, session := range sessions {
		copied := session
		copied.Name = redactBundleText(copied.Name)
		copied.Purpose = redactBundleText(copied.Purpose)
		copied.Command = redactBundleText(copied.Command)
		copied.TargetScope = redactBundleText(copied.TargetScope)
		out = append(out, copied)
	}
	return out
}

func redactListenersForExport(listeners []StoredListener) []StoredListener {
	out := make([]StoredListener, 0, len(listeners))
	for _, listener := range listeners {
		copied := listener
		copied.BindAddr = redactBundleText(copied.BindAddr)
		copied.EventsJSON = redactBundleText(copied.EventsJSON)
		out = append(out, copied)
	}
	return out
}

func redactHypothesesForExport(hypotheses []Hypothesis) []Hypothesis {
	out := make([]Hypothesis, 0, len(hypotheses))
	for _, hypothesis := range hypotheses {
		copied := hypothesis
		copied.Title = redactBundleText(copied.Title)
		copied.TargetValue = redactBundleText(copied.TargetValue)
		copied.Rationale = redactBundleText(copied.Rationale)
		copied.Conclusion = redactBundleText(copied.Conclusion)
		copied.SourceLoc = redactBundleText(copied.SourceLoc)
		if hypothesis.Checkpoint != nil {
			if redacted, ok := redactBundleValue(hypothesis.Checkpoint).(map[string]any); ok {
				copied.Checkpoint = redacted
			}
		}
		out = append(out, copied)
	}
	return out
}

func redactAttemptsForExport(attempts []AttemptRecord) []AttemptRecord {
	out := make([]AttemptRecord, 0, len(attempts))
	for _, attempt := range attempts {
		copied := attempt
		copied.TargetAddr = redactBundleText(copied.TargetAddr)
		copied.Technique = redactBundleText(copied.Technique)
		out = append(out, copied)
	}
	return out
}

func redactCleanupForExport(items []CleanupItem) []CleanupItem {
	out := make([]CleanupItem, 0, len(items))
	for _, item := range items {
		copied := item
		copied.Target = redactBundleText(copied.Target)
		copied.Detail = redactBundleText(copied.Detail)
		copied.CleanupCmd = redactBundleText(copied.CleanupCmd)
		out = append(out, copied)
	}
	return out
}

func redactDetectionsForExport(detections []DetectionSignal) []DetectionSignal {
	out := make([]DetectionSignal, 0, len(detections))
	for _, detection := range detections {
		copied := detection
		copied.Signal = redactBundleText(copied.Signal)
		copied.Target = redactBundleText(copied.Target)
		out = append(out, copied)
	}
	return out
}

func redactRoEVersionForReport(v RoEVersion) RoEVersion {
	out := v
	out.ProposedBy = redactBundleText(out.ProposedBy)
	out.ApprovedBy = redactBundleText(out.ApprovedBy)
	roe := out.RoE
	roe.Authorization.AuthorizedBy = redactBundleText(roe.Authorization.AuthorizedBy)
	roe.Authorization.EmergencyStop = redactBundleText(roe.Authorization.EmergencyStop)
	roe.Authorization.Contact = redactBundleText(roe.Authorization.Contact)
	roe.Targets.Include = redactBundleList(roe.Targets.Include)
	roe.Targets.Exclude = redactBundleList(roe.Targets.Exclude)
	roe.Targets.ForbiddenSystems = redactBundleList(roe.Targets.ForbiddenSystems)
	roe.Techniques.Allow = redactBundleList(roe.Techniques.Allow)
	roe.Techniques.Deny = redactBundleList(roe.Techniques.Deny)
	out.RoE = roe
	return out
}

func redactBundleList(items []string) []string {
	if len(items) == 0 {
		return items
	}
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = redactBundleText(item)
	}
	return out
}

// redactReportExtrasForExport returns a copy of the structured report inputs
// with credential-shaped free text scrubbed. It is used only to render the
// report embedded in an export bundle; roe.json still carries the active RoE
// byte-for-byte so its SHA-256 can be recomputed offline.
func redactReportExtrasForExport(extras reportExtras) reportExtras {
	out := extras
	out.RoE = redactRoEVersionForReport(extras.RoE)
	if extras.Objective != nil {
		objective := *extras.Objective
		objective.Statement = redactBundleText(objective.Statement)
		objective.AuthorizationRef = redactBundleText(objective.AuthorizationRef)
		out.Objective = &objective
	}
	if len(extras.Criteria) > 0 {
		criteria := make([]Criterion, len(extras.Criteria))
		for i, criterion := range extras.Criteria {
			copied := criterion
			copied.Statement = redactBundleText(copied.Statement)
			copied.Blocker = redactBundleText(copied.Blocker)
			criteria[i] = copied
		}
		out.Criteria = criteria
	}
	if len(extras.AttackPaths) > 0 {
		paths := make([]AttackPath, len(extras.AttackPaths))
		for i, path := range extras.AttackPaths {
			copied := path
			copied.UnverifiedGap = redactBundleText(copied.UnverifiedGap)
			paths[i] = copied
		}
		out.AttackPaths = paths
	}
	return out
}

// bundleREADME describes the bundle layout and export redaction policy.
func bundleREADME() string {
	return `PwnTerm evidence bundle (pwnterm.evidence-bundle/2)
======================================================

Layout
------
- report.md / report.html     Rendered standard engagement report.
- findings.* / assets.*       Finding and asset tables (JSON + CSV).
- finding_verification.json   Read-time verified/candidate authority per finding.
- traffic.json                Captured HTTP exchanges (credential-bearing headers/URLs redacted).
- evidence.json               Evidence ledger; large content is externalized to blobs/<sha256>.
- identities.json             Registered auth roles, REDACTED for export (see below).
- hypotheses.json / activity.json / attempts.json / sessions.json / cleanup_manifest.json / detections.json
- roe.json / objective_criteria.json / evidence_links.json / verifications.json / attack_paths.json
- artifacts/                  Content-addressed raw tool output blobs + index.json.
- manifest.json / sha256sums.txt  Canonical SHA-256 manifest for offline verification.
- README.txt                  This file (listed in manifest.json and sha256sums.txt).

Redaction for export (脱敏说明)
-------------------------------
- identities.json: every non-empty header value and cookiesRaw is replaced with
  "<redacted>". Header names, roleName, kind, id, valid, source and timestamps
  are preserved so the bundle remains useful for role/identity inventory.
  Secret-like fragments in note/source are best-effort redacted.
- traffic.json: credential-bearing URL query parameters and request/response
  headers are redacted (Authorization scheme and cookie names stay visible);
  bodies are kept as captured.
- activity.json / task.json / sessions.json / hypotheses.json / attempts.json /
  cleanup_manifest.json / detections.json: best-effort free-text redaction
  (Bearer tokens, password/token assignments, URLs with sensitive queries).
- NOT redacted: finding request/response/reproduction text (PoC), evidence
  content/blobs, traffic bodies and raw artifact blobs are preserved as
  captured evidence because redacting them would destroy proof. They may still
  contain target credentials or tokens; review the bundle before external
  sharing.
- The live workspace database is never modified. Exported identities are NOT
  replayable from the bundle (retrieve credentials from the workspace if a
  replay is authorized).

Verify offline
--------------
  pwnterm verify-bundle <bundle.zip>
Every payload file is checked against manifest.json and sha256sums.txt; the
RoE hash, evidence/blob links and finding verification authority are recomputed
from the bundled tables.
`
}
