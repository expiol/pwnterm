package tools

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/verify"
)

func kestrelBolaArgs(lab *kestrelLab, findingID string) map[string]any {
	return map[string]any{
		"finding_id":  findingID,
		"oracle":      verify.OracleBolaDiff,
		"url":         lab.baseURL + "/api/v1/invoices/1001",
		"roles":       map[string]any{"owner": "admin", "attacker": "analyst"},
		"owner_field": "owner",
	}
}

func oracleEvidenceByID(t *testing.T, evs []platform.Evidence, id string) platform.Evidence {
	t.Helper()
	for _, ev := range evs {
		if ev.ID == id {
			return ev
		}
	}
	t.Fatalf("evidence %s not found in %d rows", id, len(evs))
	return platform.Evidence{}
}

func verificationsForEvidence(vers []platform.EvidenceVerification, evidenceID string) []platform.EvidenceVerification {
	var out []platform.EvidenceVerification
	for _, v := range vers {
		if v.EvidenceID == evidenceID {
			out = append(out, v)
		}
	}
	return out
}

func evidenceWithSource(evs []platform.Evidence, source string) []platform.Evidence {
	var out []platform.Evidence
	for _, ev := range evs {
		if ev.SourceTool == source {
			out = append(out, ev)
		}
	}
	return out
}

func countContradicted(vers []platform.EvidenceVerification) int {
	n := 0
	for _, v := range vers {
		if strings.EqualFold(v.Result, "contradicted") {
			n++
		}
	}
	return n
}

// TestRunOracleKestrelBolaExposureAuthorityAndReport is the main live Kestrel
// E2E: BOLA and backup exposure auto-verify candidate findings through real HTTP
// probes, auth-boundary produces control evidence only, the report puts
// verified findings in the formal section and candidates in the appendix, and
// deleting the verifying evidence downgrades the finding at read time.
func TestRunOracleKestrelBolaExposureAuthorityAndReport(t *testing.T) {
	lab := startKestrelLab(t)
	h := newOracleHarness(t, "Kestrel oracle core E2E: BOLA + backup exposure + auth boundary", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)

	base := lab.baseURL
	bola := h.reportCandidate("BOLA: analyst reads admin invoice 1001", "127.0.0.1", base+"/api/v1/invoices/1001", "broken access control")
	backup := h.reportCandidate("Legacy backup leaks password hashes", "127.0.0.1", base+"/api/v1/backup/users.json", "sensitive data exposure")
	if bola.Status != platform.FindingCandidate || backup.Status != platform.FindingCandidate {
		t.Fatalf("report_finding without evidence must create candidates: %q %q", bola.Status, backup.Status)
	}

	// --- BOLA: owner + attacker read the same object, unauth denied, NC 404 ---
	dialsBefore := h.dials.Load()
	out := h.mustOracle(kestrelBolaArgs(lab, bola.ID))
	if oracleOutString(out, "oracleId") != verify.OracleBolaDiff || oracleOutInt(out, "version") != 1 {
		t.Fatalf("receipt header wrong: oracleId=%v version=%v", out["oracleId"], out["version"])
	}
	if oracleOutString(out, "verdict") != verify.VerdictVulnerable || oracleOutString(out, "verificationResult") != "verified" {
		t.Fatalf("BOLA should verify: verdict=%v result=%v assertions=%v", out["verdict"], out["verificationResult"], out["assertions"])
	}
	if got := h.dials.Load() - dialsBefore; got != 4 {
		t.Fatalf("BOLA probes dial count = %d, want 4 (proves requests went through the egress gateway)", got)
	}
	reqs, _ := out["requests"].([]any)
	if len(reqs) != 4 {
		t.Fatalf("BOLA receipt requests = %d, want 4", len(reqs))
	}
	nc, _ := out["negativeControl"].(map[string]any)
	if nc == nil || oracleOutString(nc, "requestId") != "attacker_nc" || oracleOutString(nc, "role") != "analyst" {
		t.Fatalf("negative control missing/malformed: %v", out["negativeControl"])
	}
	nonce := oracleOutString(nc, "nonce")
	if len(nonce) != 16 || !strings.Contains(oracleOutString(nc, "url"), "/api/v1/invoices/nc-"+nonce) {
		t.Fatalf("negative control nonce/url = %q / %q", nonce, oracleOutString(nc, "url"))
	}
	for _, id := range []string{
		"owner_field_matches", "attacker_canonical_body_matches_owner", "attacker_owner_field_not_subject",
		"attacker_object_id_in_body", "unauth_denied", "negative_control",
	} {
		if !assertionPass(t, out, id) {
			t.Fatalf("BOLA assertion %s should pass: %s", id, assertionDetail(t, out, id))
		}
	}
	evID := oracleOutString(out, "evidenceId")
	verID := oracleOutString(out, "verificationId")
	if !strings.HasPrefix(evID, "evd_or_") || !strings.HasPrefix(verID, "ver_") {
		t.Fatalf("evidence/verification ids = %q / %q", evID, verID)
	}

	// Traffic rows: one real row per probe, identity_role + source oracle:<id>.
	traffic := h.trafficForTask()
	if len(traffic) != 4 {
		t.Fatalf("traffic rows after BOLA = %d, want 4: %+v", len(traffic), traffic)
	}
	roleStatuses := map[string][]int{}
	for _, tr := range traffic {
		if tr.Source != "oracle:bola-diff" {
			t.Fatalf("traffic source = %q, want oracle:bola-diff: %+v", tr.Source, tr)
		}
		if tr.IdentityRole == "" {
			t.Fatalf("traffic row missing identity_role: %+v", tr)
		}
		roleStatuses[tr.IdentityRole] = append(roleStatuses[tr.IdentityRole], tr.StatusCode)
	}
	if len(roleStatuses["admin"]) != 1 || roleStatuses["admin"][0] != 200 {
		t.Fatalf("owner traffic = %v, want admin:[200]", roleStatuses["admin"])
	}
	if len(roleStatuses["analyst"]) != 2 || roleStatuses["analyst"][0] != 200 || roleStatuses["analyst"][1] != 404 {
		t.Fatalf("attacker/NC traffic = %v, want analyst:[200 404]", roleStatuses["analyst"])
	}
	if len(roleStatuses["unauth"]) != 1 || roleStatuses["unauth"][0] != 401 {
		t.Fatalf("unauth traffic = %v, want unauth:[401]", roleStatuses["unauth"])
	}
	// The lab saw the same four real requests with the right role mapping.
	labReqs := lab.targetRequests()
	if len(labReqs) != 4 {
		t.Fatalf("Kestrel lab recorded %d requests after BOLA, want 4: %+v", len(labReqs), labReqs)
	}
	sawNC := false
	for _, r := range labReqs {
		if strings.Contains(r.Path, "/api/v1/invoices/nc-"+nonce) {
			sawNC = true
			if r.Role != "analyst" || r.Status != 404 {
				t.Fatalf("lab NC request = %+v, want analyst 404", r)
			}
		}
	}
	if !sawNC {
		t.Fatalf("lab metrics missing the random NC request: %+v", labReqs)
	}

	// Evidence: finding_proof auth_matrix with matrix + oracle receipt meta.
	ev := oracleEvidenceByID(t, h.evidenceForTask(), evID)
	if ev.Kind != platform.EvidenceAuthMatrix || ev.Category != platform.EvidenceCategoryFindingProof {
		t.Fatalf("BOLA evidence kind/category = %q/%q", ev.Kind, ev.Category)
	}
	if ev.SourceTool != "run_oracle:bola-diff" || ev.Trust != platform.TrustTarget || ev.FindingID != bola.ID {
		t.Fatalf("BOLA evidence attribution wrong: source=%q trust=%q finding=%q", ev.SourceTool, ev.Trust, ev.FindingID)
	}
	if ev.Meta == nil || ev.Meta.Matrix == nil || len(ev.Meta.Matrix.Rows) != 4 || len(ev.Meta.Matrix.TrafficIDs) != 4 {
		t.Fatalf("BOLA evidence meta matrix missing/incorrect: %+v", ev.Meta)
	}
	if len(ev.Meta.Oracle) == 0 || !strings.Contains(string(ev.Meta.Oracle), `"oracleId":"bola-diff"`) || !strings.Contains(string(ev.Meta.Oracle), `"verdict":"vulnerable"`) {
		t.Fatalf("BOLA evidence meta oracle receipt missing/wrong: %s", ev.Meta.Oracle)
	}
	if ev.Content != string(ev.Meta.Oracle) {
		t.Fatalf("evidence content must be the verbatim oracle receipt")
	}
	if ev.VerificationStatus != "verified" {
		t.Fatalf("BOLA evidence verification_status = %q, want verified", ev.VerificationStatus)
	}

	// Trusted deterministic_rule verification row with method oracle:bola-diff:v1.
	vers := h.verifications()
	evVers := verificationsForEvidence(vers, evID)
	if len(evVers) != 1 {
		t.Fatalf("BOLA evidence verifications = %d, want 1", len(evVers))
	}
	v := evVers[0]
	if v.ID != verID || v.VerifiedBy != platform.VerifierDeterministicRule || v.Method != "oracle:bola-diff:v1" || v.Result != "verified" {
		t.Fatalf("BOLA verification row = %+v", v)
	}
	if v.Details != string(ev.Meta.Oracle) {
		t.Fatalf("verification details must carry the receipt")
	}

	// Read-time truth + workflow promotion + supports link.
	truth := h.truthFinding(bola.ID)
	if !truth.Verified || truth.Level != platform.VerificationVerified || len(truth.VerifiedEvidenceIDs) != 1 || truth.VerifiedEvidenceIDs[0] != evID {
		t.Fatalf("BOLA finding truth = %+v", truth)
	}
	if got := h.finding(bola.ID).Status; got != platform.FindingConfirmed {
		t.Fatalf("BOLA finding status = %q, want confirmed", got)
	}
	links := h.linksToFinding(bola.ID)
	if len(links) != 1 || links[0].EvidenceID != evID || links[0].Relation != "supports" {
		t.Fatalf("BOLA supports link = %+v", links)
	}
	fout := h.findingOutput(out)
	if verified, _ := fout["verified"].(bool); !verified || oracleOutString(fout, "level") != "verified" || oracleOutString(fout, "status") != "confirmed" {
		t.Fatalf("run_oracle output finding summary = %+v", fout)
	}
	if steps, _ := out["nextSteps"].([]any); len(steps) == 0 {
		t.Fatalf("run_oracle output missing nextSteps")
	}

	// Rerun on the same state: same evidence row, no duplicates, still verified.
	out2 := h.mustOracle(kestrelBolaArgs(lab, bola.ID))
	if oracleOutString(out2, "verdict") != verify.VerdictVulnerable || oracleOutString(out2, "evidenceId") != evID {
		t.Fatalf("BOLA rerun verdict/evidence = %v/%v, want vulnerable/%s", out2["verdict"], out2["evidenceId"], evID)
	}
	if rows := evidenceWithSource(h.evidenceForTask(), "run_oracle:bola-diff"); len(rows) != 1 {
		t.Fatalf("BOLA rerun duplicated evidence rows: %d", len(rows))
	}
	if rows := verificationsForEvidence(h.verifications(), evID); len(rows) != 2 {
		t.Fatalf("BOLA rerun verifications = %d, want 2 (append-only, latest wins)", len(rows))
	}
	if !h.truthFinding(bola.ID).Verified {
		t.Fatalf("BOLA finding should stay verified after an identical rerun")
	}
	if countContradicted(h.verifications()) != 0 {
		t.Fatalf("oracle reruns must never write contradicted rows")
	}

	// --- unauth-exposure: backup leak + baseline admin + random NC ---
	dialsBefore = h.dials.Load()
	expOut := h.mustOracle(map[string]any{
		"finding_id":        backup.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               base + "/api/v1/backup/users.json",
		"sensitive_markers": []string{"passwordHash", "email"},
		"baseline_role":     "admin",
	})
	if oracleOutString(expOut, "verdict") != verify.VerdictVulnerable || oracleOutString(expOut, "verificationResult") != "verified" {
		t.Fatalf("backup exposure should verify: verdict=%v result=%v assertions=%v", expOut["verdict"], expOut["verificationResult"], expOut["assertions"])
	}
	if got := h.dials.Load() - dialsBefore; got != 3 {
		t.Fatalf("exposure dial count = %d, want 3", got)
	}
	expEvID := oracleOutString(expOut, "evidenceId")
	for _, id := range []string{"unauth_2xx", "unauth_nonempty", "marker_present:passwordHash", "marker_present:email", "baseline_body_hash_matches", "negative_control"} {
		if !assertionPass(t, expOut, id) {
			t.Fatalf("exposure assertion %s should pass: %s", id, assertionDetail(t, expOut, id))
		}
	}
	traffic = h.trafficForTask()
	expTraffic := 0
	for _, tr := range traffic {
		if tr.Source == "oracle:unauth-exposure" {
			expTraffic++
		}
	}
	if expTraffic != 3 {
		t.Fatalf("exposure traffic rows = %d, want 3 (unauth, baseline admin, unauth NC)", expTraffic)
	}
	expEv := oracleEvidenceByID(t, h.evidenceForTask(), expEvID)
	if expEv.Category != platform.EvidenceCategoryFindingProof || expEv.SourceTool != "run_oracle:unauth-exposure" || expEv.FindingID != backup.ID {
		t.Fatalf("exposure evidence attribution = %+v", expEv)
	}
	if !h.truthFinding(backup.ID).Verified {
		t.Fatalf("backup finding should be verified after unauth-exposure")
	}
	if got := h.finding(backup.ID).Status; got != platform.FindingConfirmed {
		t.Fatalf("backup finding status = %q, want confirmed", got)
	}

	// --- auth-boundary: boundary_enforced is control evidence only ---
	adminFinding := h.reportCandidate("Admin users listing claim", "127.0.0.1", base+"/api/v1/admin/users", "access control")
	dialsBefore = h.dials.Load()
	boundaryOut := h.mustOracle(map[string]any{
		"finding_id":  adminFinding.ID,
		"oracle":      verify.OracleAuthBoundary,
		"url":         base + "/api/v1/admin/users",
		"control_url": base + "/api/v1/me",
		"roles":       map[string]any{"admin": "admin", "restricted": []string{"analyst", "unauth"}},
	})
	if oracleOutString(boundaryOut, "verdict") != verify.VerdictBoundaryEnforced {
		t.Fatalf("admin boundary should be enforced: verdict=%v assertions=%v", boundaryOut["verdict"], boundaryOut["assertions"])
	}
	if got := h.dials.Load() - dialsBefore; got != 5 {
		t.Fatalf("auth-boundary dial count = %d, want 5", got)
	}
	boundaryEvID := oracleOutString(boundaryOut, "evidenceId")
	boundaryEv := oracleEvidenceByID(t, h.evidenceForTask(), boundaryEvID)
	if boundaryEv.Category != platform.EvidenceCategoryControlVerified {
		t.Fatalf("boundary evidence category = %q, want control_verified", boundaryEv.Category)
	}
	if boundaryEv.FindingID != "" {
		t.Fatalf("auth-boundary control evidence must not attach to a finding (finding=%q)", boundaryEv.FindingID)
	}
	if links := h.linksToFinding(adminFinding.ID); len(links) != 0 {
		t.Fatalf("auth-boundary must not write supports links: %+v", links)
	}
	if h.truthFinding(adminFinding.ID).Verified {
		t.Fatalf("auth-boundary boundary_enforced must not verify a finding")
	}
	if got := h.finding(adminFinding.ID).Status; got != platform.FindingCandidate {
		t.Fatalf("auth-boundary finding status = %q, want candidate", got)
	}
	boundaryVers := verificationsForEvidence(h.verifications(), boundaryEvID)
	if len(boundaryVers) != 1 || boundaryVers[0].Result != "verified" || boundaryVers[0].Method != "oracle:auth-boundary:v1" {
		t.Fatalf("auth-boundary control verification = %+v", boundaryVers)
	}
	if f := h.findingOutput(boundaryOut); f["verified"] == true {
		t.Fatalf("output finding summary must show the finding still unverified: %+v", f)
	}

	// --- auth-boundary: analyst 200 on the admin URL is bypass_observed only ---
	authFinding := h.reportCandidate("Analyst reaches admin-owned invoice (auth-boundary bypass)", "127.0.0.1", base+"/api/v1/invoices/1001", "access control")
	bypassOut := h.mustOracle(map[string]any{
		"finding_id":  authFinding.ID,
		"oracle":      verify.OracleAuthBoundary,
		"url":         base + "/api/v1/invoices/1001",
		"control_url": base + "/api/v1/me",
		"roles":       map[string]any{"admin": "admin", "restricted": []string{"analyst"}},
	})
	if oracleOutString(bypassOut, "verdict") != verify.VerdictBypassObserved || oracleOutString(bypassOut, "verificationResult") != "insufficient" {
		t.Fatalf("analyst 200 must be bypass_observed/insufficient: verdict=%v result=%v", bypassOut["verdict"], bypassOut["verificationResult"])
	}
	if assertionPass(t, bypassOut, "restricted_1_denied") {
		t.Fatalf("restricted_1_denied should fail when analyst gets 200")
	}
	bypassEvID := oracleOutString(bypassOut, "evidenceId")
	bypassEv := oracleEvidenceByID(t, h.evidenceForTask(), bypassEvID)
	if bypassEv.FindingID != "" || bypassEv.Category == platform.EvidenceCategoryControlVerified {
		t.Fatalf("bypass_observed evidence must not be control_verified or attached: %+v", bypassEv)
	}
	if h.truthFinding(authFinding.ID).Verified || h.finding(authFinding.ID).Status != platform.FindingCandidate {
		t.Fatalf("bypass_observed must not verify the finding")
	}
	if links := h.linksToFinding(authFinding.ID); len(links) != 0 {
		t.Fatalf("bypass_observed must not link evidence to the finding: %+v", links)
	}
	if countContradicted(h.verifications()) != 0 {
		t.Fatalf("auth-boundary must never write contradicted verification rows")
	}

	// --- report: verified findings in the formal section, candidates in appendix ---
	report, err := h.service.GenerateReport(h.ctx, h.task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport: %v", err)
	}
	if report.FindingCount != 2 {
		t.Fatalf("report FindingCount = %d, want 2 (BOLA + backup exposure)", report.FindingCount)
	}
	content := report.Content
	appendixIdx := strings.Index(content, "## 11. 附录")
	if appendixIdx < 0 {
		t.Fatalf("report missing candidate appendix section")
	}
	formal, appendix := content[:appendixIdx], content[appendixIdx:]
	for _, title := range []string{bola.Title, backup.Title} {
		if !strings.Contains(formal, title) {
			t.Fatalf("verified finding %q missing from formal report section", title)
		}
		if strings.Contains(appendix, title) {
			t.Fatalf("verified finding %q must not be in the candidate appendix", title)
		}
	}
	for _, title := range []string{adminFinding.Title, authFinding.Title} {
		if strings.Contains(formal, title) {
			t.Fatalf("candidate finding %q must not appear in the formal report section", title)
		}
		if !strings.Contains(appendix, title) {
			t.Fatalf("candidate finding %q missing from the report appendix", title)
		}
	}

	// --- deleting the verifying evidence downgrades the finding at read time ---
	if _, err := h.store.DB().ExecContext(h.ctx, `DELETE FROM evidence WHERE id = ?`, evID); err != nil {
		t.Fatalf("delete BOLA evidence: %v", err)
	}
	truth = h.truthFinding(bola.ID)
	if truth.Verified || truth.Level != platform.VerificationCandidate {
		t.Fatalf("deleting the oracle evidence must downgrade the BOLA finding: %+v", truth)
	}
	report2, err := h.service.GenerateReport(h.ctx, h.task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport after deletion: %v", err)
	}
	if report2.FindingCount != 1 {
		t.Fatalf("report FindingCount after deletion = %d, want 1 (backup exposure only)", report2.FindingCount)
	}
	content = report2.Content
	appendixIdx = strings.Index(content, "## 11. 附录")
	if appendixIdx < 0 {
		t.Fatalf("report after deletion missing appendix")
	}
	if strings.Contains(content[:appendixIdx], bola.Title) {
		t.Fatalf("downgraded BOLA finding must leave the formal report section")
	}
	if !strings.Contains(content[appendixIdx:], bola.Title) {
		t.Fatalf("downgraded BOLA finding must appear in the appendix")
	}
	if !strings.Contains(content[:appendixIdx], backup.Title) {
		t.Fatalf("still-verified backup finding should remain in the formal section")
	}
}
