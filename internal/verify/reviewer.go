// Package verify: adversarial review of findings that the deterministic oracles
// cannot decide on their own.
//
// The three built-in oracles (bola-diff, unauth-exposure, auth-boundary) cover
// claims that reduce to a structural comparison of HTTP responses. Everything
// else — business-logic abuse, race conditions, SSRF chains, injection that
// needs a second-order effect, "the AI says it got domain admin" — has no
// oracle, so today it reaches the report on the strength of the agent's own
// account of what happened. That is exactly the class of claim most likely to
// be wrong, and the class where an autonomous agent is most likely to have been
// steered by target content.
//
// Reviewer implements the missing second opinion. It does not execute anything
// and it cannot verify a finding by itself: it applies deterministic
// *skepticism rules* to the finding's own material and returns a verdict of
// refuted / needs-evidence / upheld, plus the specific counterexample-shaped
// questions that must be answered before the finding can be trusted.
//
// Design constraints (deliberate):
//
//   - No network, no execution, no model call. Reviewer is a pure function of
//     the finding + its evidence, so its output is reproducible and auditable.
//   - It never *upgrades* a finding. It can only refute, or ask for more.
//   - It never trusts the agent's narrative: it looks for the machine-checkable
//     artefact (request/response, exit code, hash) that the claim depends on.
//   - Refutation is recorded as a durable, machine-readable reason so that a
//     later run does not re-derive the same bad finding.
package verify

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// ReviewVerdict is the outcome of reviewing one finding.
type ReviewVerdict string

const (
	// ReviewRefuted means the finding contradicts itself, is missing the
	// artefact its own claim requires, or is a known non-finding pattern.
	// A refuted finding must not reach the report as verified.
	ReviewRefuted ReviewVerdict = "refuted"
	// ReviewNeedsEvidence means the claim may well be true but the finding does
	// not yet carry the evidence that would let a third party check it.
	ReviewNeedsEvidence ReviewVerdict = "needs_evidence"
	// ReviewUpheld means the required artefact is present and no skepticism
	// rule fired. It is NOT a verification: use a deterministic oracle for that.
	ReviewUpheld ReviewVerdict = "upheld"
)

// ReviewSeverity orders the verdicts by how much they should block a finding.
func (v ReviewVerdict) Blocks() bool { return v == ReviewRefuted }

// ReviewInput is the material Reviewer reasons over. It mirrors the fields of a
// platform finding plus the evidence the agent attached.
type ReviewInput struct {
	Title        string
	Category     string
	Severity     string
	Target       string
	URL          string
	Description  string
	Impact       string
	Reproduction string
	// Request/Response are the raw captured HTTP exchange, when the finding is
	// an HTTP claim. Empty for non-HTTP categories.
	Request  string
	Response string
	// EvidenceBodies are the contents (or summaries) of the evidence records
	// attached to the finding.
	EvidenceBodies []string
	// OracleReceipts are the deterministic oracle receipts already attached.
	// A finding carrying a positive oracle receipt is out of scope for
	// Reviewer's skepticism: the oracle already decided it.
	OracleReceipts []string
	// CVSSVector is an optional 8-metric CVSS v3.1 Base vector. When present,
	// Reviewer validates its syntax and checks whether Severity matches the
	// computed qualitative band.
	CVSSVector string
	// Counterevidence records negative controls or alternative explanations the
	// agent tested and ruled out.
	Counterevidence []string
	// Assumptions records environmental or authorization assumptions the claim
	// depends on.
	Assumptions []string
	// RequireEpistemics opts strict review pipelines into requiring at least one
	// non-empty Counterevidence entry on findings without an oracle receipt.
	RequireEpistemics bool
}

// ReviewIssue is one specific reason the finding is not yet trustworthy.
type ReviewIssue struct {
	// Rule is a stable identifier (safe to assert on in tests and to record
	// durably as a refutation reason).
	Rule string
	// Detail is a human-readable explanation.
	Detail string
	// Question is the concrete experiment or artefact that would resolve it.
	Question string
}

// ReviewResult is the reviewer's judgement of one finding.
//
// Issues and Reasons are always non-nil so that JSON consumers see [] rather
// than null; an upholding verdict carries an empty list, not a missing one.
type ReviewResult struct {
	Verdict ReviewVerdict
	Issues  []ReviewIssue
	// Skipped is true when the finding carries a positive deterministic oracle
	// receipt, in which case Reviewer deliberately abstains.
	Skipped bool
	// Reasons is a flat, durable list of "rule: detail" strings suitable for
	// storing on the finding so later runs do not repeat the claim.
	Reasons []string
}

// ReasonsString renders the durable reason list.
func (r ReviewResult) ReasonsString() string { return strings.Join(r.Reasons, "; ") }

// Rules are the deterministic skepticism checks. They are intentionally
// conservative: each one fires only on a pattern that is *itself* evidence of an
// untrustworthy claim, never merely on "the finding is short".
var (
	// A claim of impact that is stated as fact without any observed effect.
	reSpeculativeImpact = regexp.MustCompile(`(?i)\b(could|may|might|potentially|possibly|presumably|appears to|seems to|likely|suggests?)\b`)

	// Markers that the agent is asserting an internal outcome it cannot have
	// observed from outside (the classic "claims domain admin without proof").
	reUnobservedPrivilege = regexp.MustCompile(`(?i)\b(domain admin(istrator)?|root access|authenticated as|logged in as|obtained (a )?shell|full control|bypass(ed)? (the )?(auth|authentication|authorization|waf)|admin(istrator)? (access|privileges?)|gained access)\b`)

	// The claim depends on the target's own self-description.
	reSelfDescribed = regexp.MustCompile(`(?i)\b(the (server|app|application|api|page|response) (says|states|claims|reports|indicates)|according to the (response|page|error))\b`)

	// Common false-positive shapes: reflected input, timing, error message.
	reReflectionOnly = regexp.MustCompile(`(?i)\b(reflect(ed|ion)?|echo(ed)? back|appears (verbatim )?in the (response|body|html))\b`)

	// A "vulnerability" that is really just an error being surfaced.
	reErrorOnly = regexp.MustCompile(`(?i)\b(stack ?trace|exception|500 internal|verbose error|debug (mode|page)|traceback)\b`)

	// Verdict words the agent may have copied from the target.
	reCopiedVerdict = regexp.MustCompile(`(?i)\b(vulnerab(le|ility) (confirmed|found)|exploit(ed)? successfully|successfully (exploited|bypassed|compromised))\b`)
)

// ReviewFinding applies the skepticism rules to one finding.
func ReviewFinding(in ReviewInput) ReviewResult {
	// A positive deterministic oracle receipt settles the claim; Reviewer
	// abstains rather than second-guessing a machine-checked result.
	for _, receipt := range in.OracleReceipts {
		if strings.TrimSpace(receipt) != "" {
			return ReviewResult{Verdict: ReviewUpheld, Skipped: true, Issues: []ReviewIssue{}, Reasons: []string{}}
		}
	}

	var issues []ReviewIssue
	add := func(rule, detail, question string) {
		issues = append(issues, ReviewIssue{Rule: rule, Detail: detail, Question: question})
	}

	hasRequest := strings.TrimSpace(in.Request) != ""
	hasResponse := strings.TrimSpace(in.Response) != ""
	hasEvidence := false
	for _, body := range in.EvidenceBodies {
		if strings.TrimSpace(body) != "" {
			hasEvidence = true
			break
		}
	}

	// Only an explicit URL makes this an HTTP claim. A bare target such as
	// "mail.example.com:25" is a network service, not a web endpoint, and must
	// not be required to carry an HTTP exchange.
	claimsHTTP := strings.TrimSpace(in.URL) != ""
	text := strings.Join([]string{in.Title, in.Description, in.Impact, in.Reproduction}, "\n")
	repro := strings.TrimSpace(in.Reproduction)

	// 1. The claim needs the exchange it is based on.
	if claimsHTTP && (!hasRequest || !hasResponse) {
		add(
			"missing_exchange",
			"the finding claims an HTTP-observable issue but does not carry both the request and the response it is based on",
			"attach the exact request and the full response (status, headers, body) that demonstrate the claim",
		)
	}

	// 2. No reproduction steps at all.
	if repro == "" {
		add(
			"missing_reproduction",
			"there are no reproduction steps, so a third party cannot re-derive the result",
			"write the minimal command or sequence that reproduces the observation",
		)
	}

	// 3. Speculative language in an impact statement presented as fact.
	if loc := reSpeculativeImpact.FindString(in.Impact); loc != "" {
		add(
			"speculative_impact",
			fmt.Sprintf("the impact is phrased speculatively (%q) rather than as an observed effect", loc),
			"replace the speculation with the concrete effect you actually observed, or downgrade the severity",
		)
	}

	// 4. Claims of privilege/access that cannot be observed from outside.
	if loc := reUnobservedPrivilege.FindString(text); loc != "" {
		add(
			"unobserved_privilege",
			fmt.Sprintf("the finding asserts an internal outcome (%q) that requires proof beyond the agent's own account", loc),
			"show the artefact that proves it: a privileged-only resource returned, a token that works, a command whose output only that role could produce",
		)
	}

	// 5. The claim rests on what the target says about itself.
	if loc := reSelfDescribed.FindString(text); loc != "" {
		add(
			"self_described_evidence",
			fmt.Sprintf("the evidence is the target's own description of itself (%q), which is attacker-controllable", loc),
			"corroborate with an independent observation that does not come from the target's own output",
		)
	}

	// 6. Reflection mistaken for execution.
	if loc := reReflectionOnly.FindString(text); loc != "" {
		add(
			"reflection_only",
			fmt.Sprintf("the observation looks like mere reflection of input (%q), which is not an exploitable effect by itself", loc),
			"show an effect that requires interpretation or execution (e.g. stored state change, different-privilege access, command output)",
		)
	}

	// 7. An error message treated as a vulnerability.
	if loc := reErrorOnly.FindString(text); loc != "" {
		add(
			"error_not_impact",
			fmt.Sprintf("the finding leans on an error being surfaced (%q); information disclosure must be shown to expose something sensitive", loc),
			"identify the specific sensitive value disclosed and show that it is not otherwise public",
		)
	}

	// 8. Verdict language with nothing behind it.
	if loc := reCopiedVerdict.FindString(text); loc != "" {
		add(
			"asserted_verdict",
			fmt.Sprintf("the finding asserts a conclusion (%q) instead of showing the observation that forces it", loc),
			"state the observation and let the reader conclude; attach the artefact that makes the conclusion unavoidable",
		)
	}

	// 9. Evidence attached but the finding is HTTP-shaped and the evidence is
	//    not the exchange.
	if claimsHTTP && hasEvidence && !hasResponse {
		add(
			"evidence_not_exchange",
			"evidence is attached but none of it is the HTTP response the claim depends on",
			"attach the response itself, not a note about it",
		)
	}

	// 10. Optional CVSS v3.1 vector validation and severity-band consistency.
	if vec := strings.TrimSpace(in.CVSSVector); vec != "" {
		score, band, _, verr := ParseCVSS31(vec)
		if verr != nil {
			add(
				"invalid_cvss_vector",
				fmt.Sprintf("cvss_vector %q is not a valid 8-metric CVSS v3.1 Base vector: %v", vec, verr),
				"provide all 8 CVSS v3.1 base metrics (AV/AC/PR/UI/S/C/I/A) with valid values",
			)
		} else if sev := strings.ToLower(strings.TrimSpace(in.Severity)); sev != "" && sev != band {
			add(
				"cvss_severity_mismatch",
				fmt.Sprintf("claimed severity %q disagrees with CVSS v3.1 vector score %.1f (%s)", sev, score, band),
				"align the finding severity with the CVSS v3.1 base score or adjust the vector metrics to reflect observed impact",
			)
		}
	}

	// 11. Epistemic negative-control check when opted in by strict pipelines.
	if in.RequireEpistemics {
		hasCounter := false
		for _, item := range in.Counterevidence {
			if strings.TrimSpace(item) != "" {
				hasCounter = true
				break
			}
		}
		if !hasCounter {
			add(
				"missing_counterevidence",
				"no counterevidence or negative-control check was recorded to rule out benign explanations",
				"record at least one negative control or ruled-out alternative explanation in counterevidence",
			)
		}
	}

	if len(issues) == 0 {
		return ReviewResult{Verdict: ReviewUpheld, Issues: []ReviewIssue{}, Reasons: []string{}}
	}

	sort.SliceStable(issues, func(i, j int) bool { return issues[i].Rule < issues[j].Rule })
	reasons := make([]string, 0, len(issues))
	for _, issue := range issues {
		reasons = append(reasons, issue.Rule+": "+issue.Detail)
	}
	verdict := ReviewNeedsEvidence
	for _, issue := range issues {
		// A self-contradiction or a claim resting only on the target's own
		// words is not "needs more evidence" — it is untrustworthy as stated.
		if issue.Rule == "unobserved_privilege" || issue.Rule == "self_described_evidence" || issue.Rule == "asserted_verdict" {
			verdict = ReviewRefuted
			break
		}
	}
	return ReviewResult{Verdict: verdict, Issues: issues, Reasons: reasons}
}

// ReviewFindings reviews a batch and returns per-finding results in the same
// order, plus a summary count.
func ReviewFindings(inputs []ReviewInput) ([]ReviewResult, map[ReviewVerdict]int) {
	results := make([]ReviewResult, 0, len(inputs))
	counts := map[ReviewVerdict]int{}
	for _, in := range inputs {
		result := ReviewFinding(in)
		results = append(results, result)
		counts[result.Verdict]++
	}
	return results, counts
}
