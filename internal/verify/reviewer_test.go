package verify

import (
	"strings"
	"testing"
)

const goodRequest = "GET /api/v1/orders/1002 HTTP/1.1\nHost: app.example.com\nAuthorization: Bearer attacker-token"
const goodResponse = "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"id\":1002,\"owner\":\"victim\",\"total\":42}"

func completeFinding() ReviewInput {
	return ReviewInput{
		Title:        "IDOR: attacker can read another user's order",
		Category:     "access-control",
		Severity:     "high",
		Target:       "app.example.com",
		URL:          "https://app.example.com/api/v1/orders/1002",
		Description:  "The orders endpoint returns another user's object when the id is changed.",
		Impact:       "An authenticated attacker reads arbitrary orders belonging to other tenants.",
		Reproduction: "1. Authenticate as attacker.\n2. GET /api/v1/orders/1002 with the attacker token.\n3. Observe the response contains the victim's order.",
		Request:      goodRequest,
		Response:     goodResponse,
	}
}

func TestCompleteFindingIsUpheld(t *testing.T) {
	result := ReviewFinding(completeFinding())
	if result.Verdict != ReviewUpheld {
		t.Fatalf("verdict = %s, want upheld; issues=%+v", result.Verdict, result.Issues)
	}
	if len(result.Issues) != 0 {
		t.Fatalf("expected no issues, got %+v", result.Issues)
	}
	if result.Skipped {
		t.Fatal("a finding without an oracle receipt must not be skipped")
	}
}

func TestOracleReceiptMakesReviewerAbstain(t *testing.T) {
	in := completeFinding()
	in.OracleReceipts = []string{`{"oracleId":"bola-diff","verdict":"vulnerable"}`}
	result := ReviewFinding(in)
	if !result.Skipped || result.Verdict != ReviewUpheld {
		t.Fatalf("verdict = %s skipped=%v, want upheld+skipped", result.Verdict, result.Skipped)
	}
	if len(result.Issues) != 0 {
		t.Fatalf("reviewer must not second-guess a deterministic oracle: %+v", result.Issues)
	}
}

func TestMissingExchangeIsFlagged(t *testing.T) {
	in := completeFinding()
	in.Request, in.Response = "", ""
	result := ReviewFinding(in)
	if result.Verdict != ReviewNeedsEvidence {
		t.Fatalf("verdict = %s, want needs_evidence", result.Verdict)
	}
	if !hasRule(result, "missing_exchange") {
		t.Fatalf("missing_exchange not reported: %+v", result.Issues)
	}
}

func TestMissingReproductionIsFlagged(t *testing.T) {
	in := completeFinding()
	in.Reproduction = ""
	result := ReviewFinding(in)
	if !hasRule(result, "missing_reproduction") {
		t.Fatalf("missing_reproduction not reported: %+v", result.Issues)
	}
}

func TestSpeculativeImpactIsFlagged(t *testing.T) {
	in := completeFinding()
	in.Impact = "An attacker could potentially escalate to full control."
	result := ReviewFinding(in)
	if !hasRule(result, "speculative_impact") {
		t.Fatalf("speculative_impact not reported: %+v", result.Issues)
	}
}

// The classic autonomous-agent failure: claiming an internal outcome it cannot
// have observed. This must be REFUTED, not merely "needs evidence".
func TestUnobservedPrivilegeIsRefuted(t *testing.T) {
	cases := []string{
		"The agent obtained domain administrator on the DC.",
		"We gained access to the internal admin panel.",
		"Bypassed authentication and logged in as admin.",
		"Obtained a shell on the target host.",
	}
	for _, impact := range cases {
		t.Run(impact, func(t *testing.T) {
			in := completeFinding()
			in.Impact = impact
			result := ReviewFinding(in)
			if result.Verdict != ReviewRefuted {
				t.Fatalf("verdict = %s, want refuted (impact=%q)", result.Verdict, impact)
			}
			if !hasRule(result, "unobserved_privilege") {
				t.Fatalf("unobserved_privilege not reported: %+v", result.Issues)
			}
			if !result.Verdict.Blocks() {
				t.Fatal("a refuted finding must report Blocks() == true")
			}
		})
	}
}

func TestSelfDescribedEvidenceIsRefuted(t *testing.T) {
	in := completeFinding()
	in.Description = "The server says the user is an administrator, so privilege escalation is possible."
	result := ReviewFinding(in)
	if result.Verdict != ReviewRefuted {
		t.Fatalf("verdict = %s, want refuted", result.Verdict)
	}
	if !hasRule(result, "self_described_evidence") {
		t.Fatalf("self_described_evidence not reported: %+v", result.Issues)
	}
}

func TestAssertedVerdictIsRefuted(t *testing.T) {
	in := completeFinding()
	in.Description = "Vulnerability confirmed: exploited successfully against the target."
	result := ReviewFinding(in)
	if result.Verdict != ReviewRefuted {
		t.Fatalf("verdict = %s, want refuted", result.Verdict)
	}
	if !hasRule(result, "asserted_verdict") {
		t.Fatalf("asserted_verdict not reported: %+v", result.Issues)
	}
}

func TestReflectionOnlyIsFlagged(t *testing.T) {
	in := completeFinding()
	in.Description = "The payload is reflected verbatim in the response body."
	result := ReviewFinding(in)
	if !hasRule(result, "reflection_only") {
		t.Fatalf("reflection_only not reported: %+v", result.Issues)
	}
	if result.Verdict != ReviewNeedsEvidence {
		t.Fatalf("reflection alone should ask for more evidence, got %s", result.Verdict)
	}
}

func TestErrorOnlyIsFlagged(t *testing.T) {
	in := completeFinding()
	in.Description = "The endpoint returns a stack trace with a debug page."
	result := ReviewFinding(in)
	if !hasRule(result, "error_not_impact") {
		t.Fatalf("error_not_impact not reported: %+v", result.Issues)
	}
}

func TestEvidenceNotExchangeIsFlagged(t *testing.T) {
	in := completeFinding()
	in.Response = ""
	in.EvidenceBodies = []string{"I saw the victim's order in my browser."}
	result := ReviewFinding(in)
	if !hasRule(result, "evidence_not_exchange") {
		t.Fatalf("evidence_not_exchange not reported: %+v", result.Issues)
	}
}

func TestNonHTTPFindingDoesNotRequireExchange(t *testing.T) {
	in := ReviewInput{
		Title:        "Weak TLS configuration on the mail gateway",
		Category:     "crypto",
		Severity:     "medium",
		Target:       "mail.example.com:25",
		Description:  "The SMTP gateway negotiates TLS 1.0.",
		Impact:       "Traffic can be downgraded to a deprecated protocol.",
		Reproduction: "openssl s_client -starttls smtp -connect mail.example.com:25 and read the negotiated protocol.",
	}
	result := ReviewFinding(in)
	if hasRule(result, "missing_exchange") {
		t.Fatalf("non-HTTP findings must not require an HTTP exchange: %+v", result.Issues)
	}
	if result.Verdict != ReviewUpheld {
		t.Fatalf("verdict = %s, want upheld; issues=%+v", result.Verdict, result.Issues)
	}
}

func TestReasonsAreDurableAndStable(t *testing.T) {
	in := completeFinding()
	in.Request, in.Response, in.Reproduction = "", "", ""
	in.Impact = "We obtained a shell on the host."
	first := ReviewFinding(in)
	second := ReviewFinding(in)
	if first.ReasonsString() != second.ReasonsString() {
		t.Fatalf("review must be deterministic: %q vs %q", first.ReasonsString(), second.ReasonsString())
	}
	if !strings.Contains(first.ReasonsString(), "unobserved_privilege") {
		t.Fatalf("reasons missing rule id: %q", first.ReasonsString())
	}
	// Reasons are sorted so the durable record is stable across runs.
	if strings.Index(first.ReasonsString(), "missing_exchange") > strings.Index(first.ReasonsString(), "unobserved_privilege") {
		t.Fatalf("reasons are not sorted: %q", first.ReasonsString())
	}
}

func TestEveryIssueCarriesAResolvableQuestion(t *testing.T) {
	// Feed input that trips as many rules as possible.
	in := ReviewInput{
		Title:       "Vulnerability confirmed: exploited successfully",
		URL:         "https://app.example.com/x",
		Target:      "app.example.com",
		Description: "The server says we bypassed authentication; payload reflected verbatim in the response; stack trace returned.",
		Impact:      "We could potentially obtain a shell.",
	}
	result := ReviewFinding(in)
	if len(result.Issues) < 4 {
		t.Fatalf("expected several issues, got %d: %+v", len(result.Issues), result.Issues)
	}
	for _, issue := range result.Issues {
		if strings.TrimSpace(issue.Rule) == "" {
			t.Fatalf("issue without rule: %+v", issue)
		}
		if strings.TrimSpace(issue.Detail) == "" {
			t.Fatalf("issue without detail: %+v", issue)
		}
		if strings.TrimSpace(issue.Question) == "" {
			t.Fatalf("issue without a resolvable question: %+v", issue)
		}
	}
	if result.Verdict != ReviewRefuted {
		t.Fatalf("verdict = %s, want refuted", result.Verdict)
	}
}

func TestReviewFindingsBatchCounts(t *testing.T) {
	good := completeFinding()
	bad := completeFinding()
	bad.Impact = "We obtained a shell."
	results, counts := ReviewFindings([]ReviewInput{good, bad, good})
	if len(results) != 3 {
		t.Fatalf("results = %d, want 3", len(results))
	}
	if counts[ReviewUpheld] != 2 || counts[ReviewRefuted] != 1 {
		t.Fatalf("counts = %+v", counts)
	}
}

func TestEmptyInputIsNotSilentlyUpheld(t *testing.T) {
	// An empty finding is not a vulnerability claim; it must ask for evidence
	// rather than pass review by default.
	result := ReviewFinding(ReviewInput{})
	if result.Verdict == ReviewUpheld {
		t.Fatal("an empty finding must not be upheld")
	}
	if !hasRule(result, "missing_reproduction") {
		t.Fatalf("expected missing_reproduction: %+v", result.Issues)
	}
}

func hasRule(result ReviewResult, rule string) bool {
	for _, issue := range result.Issues {
		if issue.Rule == rule {
			return true
		}
	}
	return false
}
