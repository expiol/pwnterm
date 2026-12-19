package platform

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

func addAuthorityEvidence(t *testing.T, store *Store, taskID, title string) Evidence {
	t.Helper()
	ev, err := store.AddEvidence(context.Background(), Evidence{
		TaskID: taskID, Kind: EvidenceHTTP, Title: title,
		Content: "HTTP/1.1 200 OK\n{\"proof\":\"" + title + "\"}", SourceTool: "http_request",
		Host: "api.example.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence %s: %v", title, err)
	}
	return ev
}

func verifyEvidence(t *testing.T, store *Store, taskID, evidenceID, verifiedBy, result string) {
	t.Helper()
	method := "test_" + verifiedBy
	details := "test verification"
	if verifiedBy == VerifierDeterministicRule {
		// P0 Oracle authority: a trusted deterministic_rule row must use one of
		// the three built-in oracle methods and carry a consistent receipt.
		method = OracleMethod(OracleUnauthExposure)
		verdict := OracleVerdictInsufficient
		if result == "verified" {
			verdict = OracleVerdictVulnerable
		}
		details = fmt.Sprintf(`{"oracleId":%q,"version":%d,"verdict":%q}`, OracleUnauthExposure, OracleReceiptVersion, verdict)
	}
	if _, err := store.RecordEvidenceVerification(context.Background(), EvidenceVerification{
		TaskID: taskID, EvidenceID: evidenceID, VerifiedBy: verifiedBy,
		Method: method, Result: result, Details: details,
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification(%s/%s): %v", verifiedBy, result, err)
	}
}

// oracleDecisionDetails builds the minimal oracle receipt stamp accepted by the
// deterministic_rule method whitelist for tests that exercise trusted
// contradiction semantics directly.
func oracleDecisionDetails(oracleID, verdict string) string {
	return fmt.Sprintf(`{"oracleId":%q,"version":%d,"verdict":%q}`, oracleID, OracleReceiptVersion, verdict)
}

func linkFindingEvidence(t *testing.T, store *Store, findingID, evidenceID string) {
	t.Helper()
	if err := store.LinkEvidence(context.Background(), EvidenceLink{
		EvidenceID: evidenceID, TargetKind: "finding", TargetID: findingID,
		Relation: EvidenceRelSupports, CreatedBy: "test",
	}); err != nil {
		t.Fatalf("LinkEvidence: %v", err)
	}
}

func TestFindingVerificationAuthorityModel(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "finding authority", Name: "Authority"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Model-authored inline fields without real evidence = candidate.
	candidate, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Model claim only", Severity: SeverityHigh,
		Status: FindingCandidate, Reproduction: "GET /admin", Request: "GET /admin HTTP/1.1",
		Response: "HTTP/1.1 200 OK",
	})
	if err != nil {
		t.Fatal(err)
	}
	truth, err := store.EvaluateFindingVerification(ctx, candidate)
	if err != nil {
		t.Fatalf("EvaluateFindingVerification: %v", err)
	}
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("model-only finding must be a candidate: %+v", truth)
	}
	if !strings.Contains(truth.Reason, "no task-owned evidence") {
		t.Fatalf("candidate reason should explain missing evidence: %q", truth.Reason)
	}

	// 2. Real evidence alone = evidence-backed candidate (never verified).
	ev := addAuthorityEvidence(t, store, task.ID, "real traffic proof")
	linkFindingEvidence(t, store, candidate.ID, ev.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("real evidence alone must remain a candidate: %+v", truth)
	}
	if len(truth.SupportingEvidenceIDs) != 1 || truth.SupportingEvidenceIDs[0] != ev.ID {
		t.Fatalf("supporting evidence not reported: %+v", truth)
	}
	if !strings.Contains(truth.Reason, "not verified by deterministic_rule or operator") {
		t.Fatalf("candidate reason should explain missing trusted verification: %q", truth.Reason)
	}

	// 3. An LLM verifier_agent result does NOT promote.
	verifyEvidence(t, store, task.ID, ev.ID, "verifier_agent", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("verifier_agent must not promote a finding: %+v", truth)
	}

	// 4. Operator verification promotes.
	verifyEvidence(t, store, task.ID, ev.ID, "operator", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if !truth.Verified || truth.Level != VerificationVerified {
		t.Fatalf("operator-verified evidence should verify the finding: %+v", truth)
	}
	if len(truth.VerifiedBy) != 1 || truth.VerifiedBy[0] != "operator" || len(truth.VerifiedEvidenceIDs) != 1 {
		t.Fatalf("verified provenance not reported: %+v", truth)
	}

	// 5. An untrusted verifier_agent contradiction is advisory only: it is
	// recorded and surfaced but must not downgrade a trusted-verified finding,
	// and must not lock out later trusted verification.
	verifyEvidence(t, store, task.ID, ev.ID, "verifier_agent", "contradicted")
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if !truth.Verified || truth.Level != VerificationVerified {
		t.Fatalf("untrusted verifier_agent contradiction must not downgrade a trusted-verified finding: %+v", truth)
	}
	if len(truth.ContradictedEvidenceIDs) != 0 {
		t.Fatalf("untrusted contradiction must not become authoritative: %+v", truth)
	}
	if len(truth.AdvisoryContradictedEvidenceIDs) != 1 || truth.AdvisoryContradictedEvidenceIDs[0] != ev.ID {
		t.Fatalf("untrusted contradiction should be reported as advisory: %+v", truth)
	}
	advisory, _ := store.EvaluateFindingVerification(ctx, candidate)
	if !strings.Contains(advisory.Reason, "advisory") {
		t.Fatalf("advisory contradiction note missing: %q", advisory.Reason)
	}

	// 6. A trusted contradiction is meaningful and downgrades the finding.
	verifyEvidence(t, store, task.ID, ev.ID, "deterministic_rule", "contradicted")
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("trusted contradiction must downgrade the finding: %+v", truth)
	}
	if len(truth.ContradictedEvidenceIDs) != 1 || truth.ContradictedEvidenceIDs[0] != ev.ID {
		t.Fatalf("trusted contradiction not reported: %+v", truth)
	}
	if !strings.Contains(truth.Reason, "contradicted") {
		t.Fatalf("candidate reason should mention contradiction: %q", truth.Reason)
	}
	// An untrusted "verified" row cannot clear the trusted contradiction.
	verifyEvidence(t, store, task.ID, ev.ID, "verifier_agent", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if truth.Verified {
		t.Fatalf("untrusted verifier cannot clear a trusted contradiction: %+v", truth)
	}
	// 6b. A later trusted "verified" row supersedes the earlier trusted
	// contradiction (operator correcting a mistaken oracle), while the old
	// contradiction stays visible in the row history.
	verifyEvidence(t, store, task.ID, ev.ID, "operator", "verified")
	truth, _ = store.EvaluateFindingVerification(ctx, candidate)
	if !truth.Verified || truth.Level != VerificationVerified {
		t.Fatalf("later trusted verification must supersede an earlier trusted contradiction: %+v", truth)
	}

	// 7. A workflow status of "confirmed" or "open" alone is not verification.
	confirmed := createFindingWithEvidence(t, store, task.ID, "Status claim", FindingConfirmed)
	truth, _ = store.EvaluateFindingVerification(ctx, confirmed.finding)
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("status=confirmed without verified evidence must be downgraded: %+v", truth)
	}
	if !strings.Contains(truth.Reason, "status=confirmed alone") {
		t.Fatalf("downgrade reason should explain status is not verification: %q", truth.Reason)
	}

	// 8. Foreign-task evidence never counts, even if listed on the finding.
	other, err := store.CreateTask(ctx, CreateTaskInput{Goal: "foreign"})
	if err != nil {
		t.Fatal(err)
	}
	foreignEv := addAuthorityEvidence(t, store, other.ID, "foreign proof")
	verifyEvidence(t, store, other.ID, foreignEv.ID, "operator", "verified")
	foreignClaim, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Foreign evidence claim", Severity: SeverityHigh,
		Status: FindingCandidate, EvidenceIDs: []string{foreignEv.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	truth, _ = store.EvaluateFindingVerification(ctx, foreignClaim)
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("foreign-task evidence must not verify a finding: %+v", truth)
	}
	if len(truth.MissingEvidenceIDs) != 1 || truth.MissingEvidenceIDs[0] != foreignEv.ID {
		t.Fatalf("foreign evidence should be reported as missing in this task: %+v", truth)
	}

	// 9. false_positive findings are never verified even with verified evidence.
	fp, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "False positive", Severity: SeverityLow, Status: FindingFalsePos,
	})
	if err != nil {
		t.Fatal(err)
	}
	evFP := addAuthorityEvidence(t, store, task.ID, "fp proof")
	verifyEvidence(t, store, task.ID, evFP.ID, "operator", "verified")
	linkFindingEvidence(t, store, fp.ID, evFP.ID)
	truth, _ = store.EvaluateFindingVerification(ctx, fp)
	if truth.Verified || !strings.Contains(truth.Reason, "false_positive") {
		t.Fatalf("false_positive finding must not be verified: %+v", truth)
	}
}

type findingWithEvidence struct {
	finding  Finding
	evidence Evidence
}

func createFindingWithEvidence(t *testing.T, store *Store, taskID, title, status string) findingWithEvidence {
	t.Helper()
	finding, err := store.CreateFinding(context.Background(), Finding{
		TaskID: taskID, Title: title, Severity: SeverityHigh, Status: status,
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	ev := addAuthorityEvidence(t, store, taskID, title+" evidence")
	linkFindingEvidence(t, store, finding.ID, ev.ID)
	return findingWithEvidence{finding: finding, evidence: ev}
}

func TestSplitFindingsByVerificationAndReport(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "report split", Name: "Report Split"})
	if err != nil {
		t.Fatal(err)
	}

	verified := createFindingWithEvidence(t, store, task.ID, "Verified SQL injection", FindingConfirmed)
	verifyEvidence(t, store, task.ID, verified.evidence.ID, "operator", "verified")

	candidate := createFindingWithEvidence(t, store, task.ID, "Unverified BOLA claim", FindingCandidate)
	// candidate's evidence is real but unverified.

	inlineCandidate, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Model-authored inline claim", Severity: SeverityCritical,
		Status: FindingCandidate, Reproduction: "curl /admin", Request: "GET /admin",
		Response: "HTTP/1.1 200 OK",
	})
	if err != nil {
		t.Fatal(err)
	}
	falsePositive, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Known false positive", Severity: SeverityInfo, Status: FindingFalsePos,
	})
	if err != nil {
		t.Fatal(err)
	}

	findings, err := store.ListFindings(ctx, FindingFilter{TaskID: task.ID, Limit: 50})
	if err != nil {
		t.Fatal(err)
	}
	split, err := store.SplitFindingsByVerification(ctx, task.ID, findings)
	if err != nil {
		t.Fatalf("SplitFindingsByVerification: %v", err)
	}
	if len(split.Verified) != 1 || split.Verified[0].ID != verified.finding.ID {
		t.Fatalf("verified split wrong: %+v", split.Verified)
	}
	if len(split.Candidates) != 2 {
		t.Fatalf("candidate split = %d, want 2: %+v", len(split.Candidates), split.Candidates)
	}
	candidateIDs := map[string]bool{}
	for _, f := range split.Candidates {
		candidateIDs[f.ID] = true
	}
	if !candidateIDs[candidate.finding.ID] || !candidateIDs[inlineCandidate.ID] {
		t.Fatalf("both unverified findings must be candidates: %+v", candidateIDs)
	}
	if len(split.FalsePositives) != 1 || split.FalsePositives[0].ID != falsePositive.ID {
		t.Fatalf("false positive split wrong: %+v", split.FalsePositives)
	}
	if split.Count() != 3 {
		t.Fatalf("Count() = %d, want verified+candidates=3", split.Count())
	}
	for _, f := range split.Candidates {
		if f.ID == verified.finding.ID {
			t.Fatalf("verified finding leaked into candidates")
		}
		if split.Truths[f.ID].Verified {
			t.Fatalf("candidate %s truth says verified", f.ID)
		}
	}
	report, err := service.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport markdown: %v", err)
	}
	// FindingCount counts only formal verified findings; candidates are tracked
	// separately and must never be presented as "N findings".
	if report.FindingCount != 1 {
		t.Fatalf("FindingCount = %d, want 1 (verified only; candidates excluded)", report.FindingCount)
	}
	counts, err := store.FindingCounts(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if counts.Verified != 1 || counts.Candidates != 2 || counts.Total != 3 {
		t.Fatalf("FindingCounts = %+v, want verified=1 candidates=2 total=3", counts)
	}
	md := report.Content
	appendixAt := strings.Index(md, "附录：未验证候选")
	if appendixAt < 0 {
		t.Fatalf("markdown report missing candidate appendix:\n%s", md)
	}
	verifiedSection := md[:appendixAt]
	appendix := md[appendixAt:]
	if !strings.Contains(verifiedSection, "已验证漏洞详情") {
		t.Fatalf("markdown report missing verified findings heading")
	}
	if !strings.Contains(verifiedSection, "Verified SQL injection") {
		t.Fatalf("verified finding missing from formal section")
	}
	if strings.Contains(verifiedSection, "Unverified BOLA claim") || strings.Contains(verifiedSection, "Model-authored inline claim") {
		t.Fatalf("candidate leaked into formal verified findings section:\n%s", verifiedSection)
	}
	for _, needle := range []string{"Unverified BOLA claim", "Model-authored inline claim", "未验证候选", "不是已确认漏洞"} {
		if !strings.Contains(appendix, needle) {
			t.Fatalf("candidate appendix missing %q:\n%s", needle, appendix)
		}
	}
	if strings.Contains(md, "未记录漏洞") || strings.Contains(verifiedSection, "未记录漏洞") {
		t.Fatalf("report still uses legacy unverified finding wording")
	}
	if strings.Contains(appendix, "Verified SQL injection") {
		t.Fatalf("verified finding duplicated in candidate appendix")
	}
	if strings.Contains(verifiedSection, "Known false positive") || strings.Contains(appendix, "Known false positive") {
		t.Fatalf("false_positive finding should not be listed as finding or candidate")
	}

	// HTML report follows the same split.
	htmlReport, err := service.GenerateReport(ctx, task.ID, "html")
	if err != nil {
		t.Fatalf("GenerateReport html: %v", err)
	}
	html := htmlReport.Content
	htmlAppendixAt := strings.Index(html, "附录：未验证候选")
	if htmlAppendixAt < 0 {
		t.Fatalf("html report missing candidate appendix")
	}
	htmlVerified := html[:htmlAppendixAt]
	htmlAppendix := html[htmlAppendixAt:]
	if !strings.Contains(htmlVerified, "Verified SQL injection") || strings.Contains(htmlVerified, "Unverified BOLA claim") || strings.Contains(htmlVerified, "Model-authored inline claim") {
		t.Fatalf("html verified section leaked candidates or lost verified finding")
	}
	if !strings.Contains(htmlAppendix, "Unverified BOLA claim") || !strings.Contains(htmlAppendix, "Model-authored inline claim") || !strings.Contains(htmlAppendix, "不是已确认漏洞") {
		t.Fatalf("html candidate appendix missing candidates or disclaimer")
	}

	// The report-ready comment must not claim all findings are verified.
	comments, err := store.ListTaskComments(ctx, task.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundReportComment := false
	for _, c := range comments {
		if c.Milestone == "in_review" {
			foundReportComment = true
			if !strings.Contains(c.Body, "1** verified finding(s)") || !strings.Contains(c.Body, "2** unverified candidate(s)") {
				t.Fatalf("report comment counts wrong: %s", c.Body)
			}
			if got, ok := c.Metadata["candidateFindingCount"].(float64); !ok || got != 2 {
				t.Fatalf("report comment candidateFindingCount = %v, want 2", c.Metadata["candidateFindingCount"])
			}
			if got, ok := c.Metadata["findingCount"].(float64); !ok || got != 1 {
				t.Fatalf("report comment findingCount = %v, want 1 (verified only)", c.Metadata["findingCount"])
			}
			if got, ok := c.Metadata["totalFindingCount"].(float64); !ok || got != 3 {
				t.Fatalf("report comment totalFindingCount = %v, want 3", c.Metadata["totalFindingCount"])
			}
		}
	}
	if !foundReportComment {
		t.Fatal("report-ready task comment not posted")
	}
}

func TestFindingVerificationDowngradesWhenEvidenceDeleted(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "delete evidence"})
	if err != nil {
		t.Fatal(err)
	}
	verified := createFindingWithEvidence(t, store, task.ID, "Deletable proof", FindingConfirmed)
	verifyEvidence(t, store, task.ID, verified.evidence.ID, "deterministic_rule", "verified")
	truth, _ := store.EvaluateFindingVerification(ctx, verified.finding)
	if !truth.Verified {
		t.Fatalf("precondition: finding should be verified: %+v", truth)
	}

	if _, err := store.DB().ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, verified.evidence.ID); err != nil {
		t.Fatalf("delete evidence: %v", err)
	}
	truth, err = store.EvaluateFindingVerification(ctx, verified.finding)
	if err != nil {
		t.Fatal(err)
	}
	if truth.Verified || truth.Level != VerificationCandidate {
		t.Fatalf("deleting evidence must downgrade the finding: %+v", truth)
	}
	// The evidence link cascades with the evidence row, so the finding now has
	// no support at all; either way it must be a candidate with a reason.
	if strings.TrimSpace(truth.Reason) == "" {
		t.Fatalf("downgraded finding should explain the missing evidence: %+v", truth)
	}
}

func TestAttackPathsUseDynamicEvidenceAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "attack path authority"})
	if err != nil {
		t.Fatal(err)
	}

	// Valid two-hop path: both hops reference same-task evidence that is
	// verified by a trusted authority.
	e1 := addAuthorityEvidence(t, store, task.ID, "hop1 proof")
	e2 := addAuthorityEvidence(t, store, task.ID, "hop2 proof")
	verifyEvidence(t, store, task.ID, e1.ID, "operator", "verified")
	verifyEvidence(t, store, task.ID, e2.ID, "deterministic_rule", "verified")
	recordPair := func(ev1, ev2 string, flag1, flag2 bool) {
		t.Helper()
		if _, err := store.RecordAttackEdge(ctx, AttackEdge{TaskID: task.ID, Src: "asset:entry", Dst: "id:user", Rel: EdgeYields, EvidenceID: ev1, Confidence: 0.9, Verified: flag1}); err != nil {
			t.Fatal(err)
		}
		if _, err := store.RecordAttackEdge(ctx, AttackEdge{TaskID: task.ID, Src: "id:user", Dst: "svc:admin", Rel: EdgeExploits, EvidenceID: ev2, Confidence: 0.8, Verified: flag2}); err != nil {
			t.Fatal(err)
		}
	}
	recordPair(e1.ID, e2.ID, true, true)
	paths, err := store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths = %+v (err %v), want 1 path", paths, err)
	}
	if !paths[0].FullyVerified || paths[0].UnverifiedGap != "" {
		t.Fatalf("trusted-verified two-hop path should stay fully verified: %+v", paths[0])
	}
	for i, hop := range paths[0].Hops {
		if !hop.Verified {
			t.Fatalf("hop %d should be dynamically verified: %+v", i, hop)
		}
	}

	// Deleting one supporting evidence row downgrades the path with a gap.
	if _, err := store.DB().ExecContext(ctx, `DELETE FROM evidence WHERE id = ?`, e2.ID); err != nil {
		t.Fatalf("delete evidence: %v", err)
	}
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:entry", "svc:admin", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths after deletion = %+v (err %v)", paths, err)
	}
	if paths[0].FullyVerified {
		t.Fatalf("deleted evidence must downgrade the path: %+v", paths[0])
	}
	if paths[0].Hops[1].Verified {
		t.Fatalf("hop referencing deleted evidence must be unverified: %+v", paths[0].Hops[1])
	}
	if !strings.Contains(paths[0].UnverifiedGap, e2.ID) || !strings.Contains(paths[0].UnverifiedGap, "does not exist") {
		t.Fatalf("gap should identify the missing evidence: %q", paths[0].UnverifiedGap)
	}
}

func TestAttackPathsDowngradeOnContradictionAndForeignEvidence(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "contradiction"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.CreateTask(ctx, CreateTaskInput{Goal: "foreign"})
	if err != nil {
		t.Fatal(err)
	}

	// Contradiction: verified, then contradicted -> downgrade.
	ev := addAuthorityEvidence(t, store, task.ID, "contradictable proof")
	verifyEvidence(t, store, task.ID, ev.ID, "operator", "verified")
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:a", Dst: "svc:b", Rel: EdgeReaches,
		EvidenceID: ev.ID, Confidence: 0.9, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	paths, err := store.QueryAttackPaths(ctx, task.ID, "asset:a", "svc:b", 5, 10)
	if err != nil || len(paths) != 1 || !paths[0].FullyVerified {
		t.Fatalf("precondition: verified hop should be fully verified: %+v (err %v)", paths, err)
	}
	// An untrusted verifier_agent contradiction is advisory only: the hop stays
	// verified and a later trusted verification is not locked out.
	verifyEvidence(t, store, task.ID, ev.ID, "verifier_agent", "contradicted")
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:a", "svc:b", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths after contradiction = %+v (err %v)", paths, err)
	}
	if !paths[0].FullyVerified || !paths[0].Hops[0].Verified {
		t.Fatalf("untrusted verifier_agent contradiction must not downgrade a trusted-verified hop: %+v", paths[0])
	}
	// A trusted deterministic contradiction downgrades the hop immediately.
	verifyEvidence(t, store, task.ID, ev.ID, "deterministic_rule", "contradicted")
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:a", "svc:b", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths after trusted contradiction = %+v (err %v)", paths, err)
	}
	if paths[0].FullyVerified || paths[0].Hops[0].Verified {
		t.Fatalf("trusted-contradicted evidence must downgrade the path: %+v", paths[0])
	}
	if !strings.Contains(paths[0].UnverifiedGap, "contradicted") {
		t.Fatalf("gap should mention contradiction: %q", paths[0].UnverifiedGap)
	}

	// Bare static verified=1 with unverified evidence must NOT be fully verified.
	bare := addAuthorityEvidence(t, store, task.ID, "bare flag proof")
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:a", Dst: "svc:c", Rel: EdgeReaches,
		EvidenceID: bare.ID, Confidence: 0.9, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:a", "svc:c", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths bare flag = %+v (err %v)", paths, err)
	}
	if paths[0].FullyVerified || paths[0].Hops[0].Verified {
		t.Fatalf("static verified=1 without trusted verification must not count: %+v", paths[0])
	}
	if !strings.Contains(paths[0].UnverifiedGap, "no trusted verification") {
		t.Fatalf("gap should mention missing trusted verification: %q", paths[0].UnverifiedGap)
	}

	// Evidence verified by deterministic_rule but recorded with static flag 0:
	// the read-time evidence authority is what matters (documented rule).
	evNoFlag := addAuthorityEvidence(t, store, task.ID, "rule verified proof")
	verifyEvidence(t, store, task.ID, evNoFlag.ID, "deterministic_rule", "verified")
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:a", Dst: "svc:d", Rel: EdgeReaches,
		EvidenceID: evNoFlag.ID, Confidence: 0.9, Verified: false,
	}); err != nil {
		t.Fatal(err)
	}
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:a", "svc:d", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths verified evidence = %+v (err %v)", paths, err)
	}
	if !paths[0].FullyVerified || !paths[0].Hops[0].Verified {
		t.Fatalf("evidence with trusted verification should verify the hop regardless of stored flag: %+v", paths[0])
	}

	// Foreign-task evidence must not count.
	foreignEv := addAuthorityEvidence(t, store, other.ID, "foreign proof")
	verifyEvidence(t, store, other.ID, foreignEv.ID, "operator", "verified")
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:a", Dst: "svc:foreign", Rel: EdgeReaches,
		EvidenceID: foreignEv.ID, Confidence: 0.9, Verified: true,
	}); err != nil {
		t.Fatal(err)
	}
	paths, err = store.QueryAttackPaths(ctx, task.ID, "asset:a", "svc:foreign", 5, 10)
	if err != nil || len(paths) != 1 {
		t.Fatalf("QueryAttackPaths foreign evidence = %+v (err %v)", paths, err)
	}
	if paths[0].FullyVerified || paths[0].Hops[0].Verified {
		t.Fatalf("foreign-task evidence must not verify a path in this task: %+v", paths[0])
	}
	if !strings.Contains(paths[0].UnverifiedGap, "does not exist in this task") {
		t.Fatalf("gap should explain foreign/missing evidence: %q", paths[0].UnverifiedGap)
	}
}
