package tools

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/types"
	"github.com/expiol/pwnterm/internal/verify"
)

func backupExposureArgs(lab *kestrelLab, findingID string, markers ...string) map[string]any {
	if len(markers) == 0 {
		markers = []string{"passwordHash", "email"}
	}
	return map[string]any{
		"finding_id":        findingID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               lab.baseURL + "/api/v1/backup/users.json",
		"sensitive_markers": markers,
		"baseline_role":     "admin",
	}
}

// TestRunOracleKestrelSoft200DecoyAndMissingSignals covers the false-positive
// traps: a soft-200 SPA decoy must stay candidate (verified=0), missing owner
// field / missing marker / wrong role mapping must be insufficient, and BOLA
// still verifies when the random negative control returns the decoy page.
func TestRunOracleKestrelSoft200DecoyAndMissingSignals(t *testing.T) {
	lab := startKestrelLab(t)
	h := newOracleHarness(t, "Kestrel soft-200 decoy and missing signals", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)
	// A third, non-privileged identity for the swapped-role test (the lab does
	// not know its token, so it answers 403; that is exactly the "wrong role"
	// case: attacker is not allowed and the canonical bodies differ).
	h.registerBearer("viewer", "kt_viewer_0d7e5a81c2")
	lab.patch(false, true)
	t.Cleanup(func() { lab.patch(false, false) })

	// --- soft-200 decoy: 200 + email marker, but the NC returns the same page ---
	decoyURL := lab.baseURL + "/api/v1/decoy/users.json"
	decoyFinding := h.reportCandidate("Decoy SPA exposure claim", "127.0.0.1", decoyURL, "sensitive data exposure")
	decoyOut := h.mustOracle(map[string]any{
		"finding_id":        decoyFinding.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               decoyURL,
		"sensitive_markers": []string{"email"},
	})
	if oracleOutString(decoyOut, "verdict") != verify.VerdictInsufficient || oracleOutString(decoyOut, "verificationResult") != "insufficient" {
		t.Fatalf("soft-200 decoy must be insufficient: verdict=%v result=%v", decoyOut["verdict"], decoyOut["verificationResult"])
	}
	if !assertionPass(t, decoyOut, "marker_present:email") {
		t.Fatalf("decoy body really does carry the email key; marker assertion should pass: %s", assertionDetail(t, decoyOut, "marker_present:email"))
	}
	if assertionPass(t, decoyOut, "negative_control") {
		t.Fatalf("soft-200 negative control must fail (same decoy body + marker): %s", assertionDetail(t, decoyOut, "negative_control"))
	}
	ncDetail := assertionDetail(t, decoyOut, "negative_control")
	if !strings.Contains(ncDetail, "markerKeysInControl=1") || !strings.Contains(ncDetail, "bodyDiffers=false") {
		t.Fatalf("unexpected soft-200 NC detail: %s", ncDetail)
	}
	decoyEvID := oracleOutString(decoyOut, "evidenceId")
	decoyEv := oracleEvidenceByID(t, h.evidenceForTask(), decoyEvID)
	if decoyEv.Category != platform.EvidenceCategorySurfaceProof {
		t.Fatalf("insufficient decoy evidence category = %q, want surface_proof", decoyEv.Category)
	}
	if decoyEv.FindingID != "" || decoyEv.SourceTool != "run_oracle:unauth-exposure" {
		t.Fatalf("insufficient decoy evidence must be standalone surface_proof (no finding_id): %+v", decoyEv)
	}
	if links := h.linksToFinding(decoyFinding.ID); len(links) != 0 {
		t.Fatalf("insufficient oracle run must not write a supports link: %+v", links)
	}
	decoyVers := verificationsForEvidence(h.verifications(), decoyEvID)
	if len(decoyVers) != 1 || decoyVers[0].Result != "insufficient" || decoyVers[0].Method != "oracle:unauth-exposure:v1" {
		t.Fatalf("decoy verification row = %+v", decoyVers)
	}
	if h.truthFinding(decoyFinding.ID).Verified || h.finding(decoyFinding.ID).Status != platform.FindingCandidate {
		t.Fatalf("soft-200 decoy finding must stay candidate (verified=0)")
	}
	if countContradicted(h.verifications()) != 0 {
		t.Fatalf("insufficient oracle runs must never write contradicted")
	}

	// --- BOLA on a soft-200 target: NC is 200 decoy, but differs -> still verifies ---
	bolaSoftFinding := h.reportCandidate("BOLA on soft-200 target", "127.0.0.1", lab.baseURL+"/api/v1/invoices/1001", "broken access control")
	bolaSoftOut := h.mustOracle(kestrelBolaArgs(lab, bolaSoftFinding.ID))
	if oracleOutString(bolaSoftOut, "verdict") != verify.VerdictVulnerable {
		t.Fatalf("BOLA on soft-200 target should verify when NC decoy body differs: verdict=%v assertions=%v", bolaSoftOut["verdict"], bolaSoftOut["assertions"])
	}
	if !assertionPass(t, bolaSoftOut, "negative_control") {
		t.Fatalf("BOLA NC should pass on a distinct soft-200 decoy: %s", assertionDetail(t, bolaSoftOut, "negative_control"))
	}
	if d := assertionDetail(t, bolaSoftOut, "negative_control"); !strings.Contains(d, "2xx") || !strings.Contains(d, "bodyDiffers=true") {
		t.Fatalf("BOLA soft-200 NC detail = %s, want 2xx with a different body", d)
	}
	if !h.truthFinding(bolaSoftFinding.ID).Verified {
		t.Fatalf("BOLA finding should be verified despite soft-200 target")
	}
	if got := h.finding(bolaSoftFinding.ID).Status; got != platform.FindingConfirmed {
		t.Fatalf("BOLA soft-200 finding status = %q, want confirmed", got)
	}

	// --- missing owner field on the owner response -> insufficient ---
	missingOwnerFinding := h.reportCandidate("BOLA claim with missing owner field", "127.0.0.1", lab.baseURL+"/api/v1/invoices/1001", "broken access control")
	missingOwnerOut, err := h.callOracle(map[string]any{
		"finding_id":  missingOwnerFinding.ID,
		"oracle":      verify.OracleBolaDiff,
		"url":         lab.baseURL + "/api/v1/invoices/1001",
		"roles":       map[string]any{"owner": "admin", "attacker": "analyst"},
		"owner_field": "ownerEmail", // not present in the invoice JSON
	})
	if err != nil {
		t.Fatalf("missing owner field should yield an insufficient receipt, not an error: %v", err)
	}
	if oracleOutString(missingOwnerOut, "verdict") != verify.VerdictInsufficient {
		t.Fatalf("missing owner field verdict = %v, want insufficient", missingOwnerOut["verdict"])
	}
	if assertionPass(t, missingOwnerOut, "owner_field_present") || assertionPass(t, missingOwnerOut, "owner_field_matches") {
		t.Fatalf("owner field assertions should fail when the field is absent")
	}
	if h.truthFinding(missingOwnerFinding.ID).Verified {
		t.Fatalf("missing owner field must not verify the finding")
	}
	if links := h.linksToFinding(missingOwnerFinding.ID); len(links) != 0 {
		t.Fatalf("missing owner field must not write supports links: %+v", links)
	}

	// --- swapped/wrong role mapping -> insufficient (viewer is not the owner
	// and cannot read the invoice: attacker_2xx fails) ---
	wrongRoleFinding := h.reportCandidate("BOLA claim with swapped owner/attacker roles", "127.0.0.1", lab.baseURL+"/api/v1/invoices/1001", "broken access control")
	wrongRoleOut, err := h.callOracle(map[string]any{
		"finding_id":  wrongRoleFinding.ID,
		"oracle":      verify.OracleBolaDiff,
		"url":         lab.baseURL + "/api/v1/invoices/1001",
		"roles":       map[string]any{"owner": "analyst", "attacker": "viewer"},
		"owner_field": "owner",
	})
	if err != nil {
		t.Fatalf("wrong role mapping should yield insufficient, not error: %v", err)
	}
	if oracleOutString(wrongRoleOut, "verdict") != verify.VerdictInsufficient {
		t.Fatalf("wrong owner role verdict = %v, want insufficient", wrongRoleOut["verdict"])
	}
	if assertionPass(t, wrongRoleOut, "owner_field_matches") {
		t.Fatalf("owner_field_matches should fail when owner value is admin but owner role is analyst")
	}
	if h.truthFinding(wrongRoleFinding.ID).Verified {
		t.Fatalf("wrong role mapping must not verify the finding")
	}

	lab.patch(false, false)

	// --- missing marker -> insufficient (marker must be a literal JSON key present) ---
	missingMarkerFinding := h.reportCandidate("Backup claim missing one marker", "127.0.0.1", lab.baseURL+"/api/v1/backup/users.json", "sensitive data exposure")
	missingMarkerOut := h.mustOracle(backupExposureArgs(lab, missingMarkerFinding.ID, "email", "passwordHash", "bankAccount"))
	if oracleOutString(missingMarkerOut, "verdict") != verify.VerdictInsufficient {
		t.Fatalf("missing marker verdict = %v, want insufficient", missingMarkerOut["verdict"])
	}
	if assertionPass(t, missingMarkerOut, "marker_present:bankAccount") {
		t.Fatalf("absent marker bankAccount must fail")
	}
	if !assertionPass(t, missingMarkerOut, "marker_present:email") || !assertionPass(t, missingMarkerOut, "marker_present:passwordHash") {
		t.Fatalf("present markers should pass even when another marker is missing")
	}
	if !assertionPass(t, missingMarkerOut, "negative_control") {
		t.Fatalf("404 negative control should pass in normal (non-soft200) mode: %s", assertionDetail(t, missingMarkerOut, "negative_control"))
	}
	if h.truthFinding(missingMarkerFinding.ID).Verified || h.finding(missingMarkerFinding.ID).Status != platform.FindingCandidate {
		t.Fatalf("missing marker finding must stay candidate")
	}

	// --- unauth 401/403 cannot verify an exposure ---
	adminURLFinding := h.reportCandidate("Unauth admin listing exposure claim", "127.0.0.1", lab.baseURL+"/api/v1/admin/users", "sensitive data exposure")
	unauthDeniedOut := h.mustOracle(map[string]any{
		"finding_id":        adminURLFinding.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               lab.baseURL + "/api/v1/admin/users",
		"sensitive_markers": []string{"email"},
	})
	if oracleOutString(unauthDeniedOut, "verdict") != verify.VerdictInsufficient {
		t.Fatalf("unauth 401 must be insufficient, got %v", unauthDeniedOut["verdict"])
	}
	if assertionPass(t, unauthDeniedOut, "unauth_2xx") {
		t.Fatalf("unauth_2xx must fail on 401")
	}
	if h.truthFinding(adminURLFinding.ID).Verified {
		t.Fatalf("unauth 401 must not verify a finding")
	}

	// Exactly one finding verified (the soft-200 BOLA run); no contradicted rows.
	verifiedFindings := 0
	for _, f := range h.mustFindings() {
		if h.truthFinding(f.ID).Verified {
			verifiedFindings++
		}
	}
	if verifiedFindings != 1 {
		t.Fatalf("verified findings = %d, want 1 (only the BOLA on soft-200); soft-200/decoy/missing signals must remain candidate", verifiedFindings)
	}
	if countContradicted(h.verifications()) != 0 {
		t.Fatalf("no contradicted rows may be written by oracle failures")
	}
	links := h.linksToFinding(bolaSoftFinding.ID)
	if len(links) != 1 || links[0].EvidenceID != oracleOutString(bolaSoftOut, "evidenceId") {
		t.Fatalf("BOLA supports link = %+v", links)
	}
}

func (h *oracleHarness) mustFindings() []platform.Finding {
	h.t.Helper()
	findings, err := h.store.ListFindings(h.ctx, platform.FindingFilter{TaskID: h.task.ID, Limit: 200})
	if err != nil {
		h.t.Fatalf("list findings: %v", err)
	}
	return findings
}

// TestRunOracleKestrelPatchFixedSupersedesVerified covers the fixed-state rerun:
// after the target is patched, the same oracle+URL reuses the same evidence row
// and writes a newer insufficient deterministic_rule row. Per-evidence latest
// trusted wins, so the finding is demoted to candidate without any contradicted
// row; reverting the patch re-verifies it.
func TestRunOracleKestrelPatchFixedSupersedesVerified(t *testing.T) {
	lab := startKestrelLab(t)
	h := newOracleHarness(t, "Kestrel patch fixed rerun supersedes verified", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)

	bolaFinding := h.reportCandidate("BOLA to be fixed", "127.0.0.1", lab.baseURL+"/api/v1/invoices/1001", "broken access control")
	backupFinding := h.reportCandidate("Backup leak to be fixed", "127.0.0.1", lab.baseURL+"/api/v1/backup/users.json", "sensitive data exposure")

	bolaOut := h.mustOracle(kestrelBolaArgs(lab, bolaFinding.ID))
	expOut := h.mustOracle(backupExposureArgs(lab, backupFinding.ID))
	if oracleOutString(bolaOut, "verdict") != verify.VerdictVulnerable || oracleOutString(expOut, "verdict") != verify.VerdictVulnerable {
		t.Fatalf("precondition: both oracles should verify before the patch: %v / %v", bolaOut["verdict"], expOut["verdict"])
	}
	bolaEvID := oracleOutString(bolaOut, "evidenceId")
	expEvID := oracleOutString(expOut, "evidenceId")
	if !h.truthFinding(bolaFinding.ID).Verified || !h.truthFinding(backupFinding.ID).Verified {
		t.Fatalf("precondition: findings should be verified before the patch")
	}

	// Fix the target (BOLA + legacy backup leak).
	lab.patch(true, false)
	t.Cleanup(func() { lab.patch(false, false) })

	// Same finding + oracle + URL -> same evidence id, new insufficient row.
	bolaFixedOut := h.mustOracle(kestrelBolaArgs(lab, bolaFinding.ID))
	if oracleOutString(bolaFixedOut, "verdict") != verify.VerdictInsufficient || oracleOutString(bolaFixedOut, "verificationResult") != "insufficient" {
		t.Fatalf("patched target must yield insufficient: verdict=%v result=%v", bolaFixedOut["verdict"], bolaFixedOut["verificationResult"])
	}
	if got := oracleOutString(bolaFixedOut, "evidenceId"); got != bolaEvID {
		t.Fatalf("rerun after patch should reuse evidence %s, got %s", bolaEvID, got)
	}
	if got := oracleOutString(bolaFixedOut, "verificationId"); got == oracleOutString(bolaOut, "verificationId") {
		t.Fatalf("rerun should record a new verification row")
	}
	if assertionPass(t, bolaFixedOut, "attacker_2xx") {
		t.Fatalf("patched BOLA attacker should no longer be 2xx: %s", assertionDetail(t, bolaFixedOut, "attacker_2xx"))
	}
	truth := h.truthFinding(bolaFinding.ID)
	if truth.Verified || truth.Level != platform.VerificationCandidate {
		t.Fatalf("patched BOLA finding must be downgraded to candidate: %+v", truth)
	}
	if got := h.finding(bolaFinding.ID).Status; got != platform.FindingCandidate {
		t.Fatalf("patched BOLA finding workflow status = %q, want candidate", got)
	}
	if rows := evidenceWithSource(h.evidenceForTask(), "run_oracle:bola-diff"); len(rows) != 1 {
		t.Fatalf("patched rerun must reuse one BOLA evidence row, got %d", len(rows))
	}
	bolaVers := verificationsForEvidence(h.verifications(), bolaEvID)
	if len(bolaVers) != 2 {
		t.Fatalf("BOLA evidence verifications = %d, want 2 (verified then insufficient)", len(bolaVers))
	}
	if bolaVers[0].Result != "verified" || bolaVers[1].Result != "insufficient" {
		t.Fatalf("BOLA verification history = %q then %q, want verified then insufficient", bolaVers[0].Result, bolaVers[1].Result)
	}
	if countContradicted(h.verifications()) != 0 {
		t.Fatalf("patched rerun must not write contradicted rows")
	}
	if got := oracleEvidenceByID(t, h.evidenceForTask(), bolaEvID).VerificationStatus; got != "unverified" {
		t.Fatalf("reused BOLA evidence verification_status = %q, want unverified after insufficient rerun", got)
	}
	if links := h.linksToFinding(bolaFinding.ID); len(links) != 1 || links[0].EvidenceID != bolaEvID {
		t.Fatalf("the existing supports link must remain for the read-time ledger to demote via latest trusted: %+v", links)
	}

	// Patched backup leak -> insufficient, same evidence, demoted.
	expFixedOut := h.mustOracle(backupExposureArgs(lab, backupFinding.ID))
	if oracleOutString(expFixedOut, "verdict") != verify.VerdictInsufficient || oracleOutString(expFixedOut, "evidenceId") != expEvID {
		t.Fatalf("patched backup leak must be insufficient on the same evidence: verdict=%v evidence=%v", expFixedOut["verdict"], expFixedOut["evidenceId"])
	}
	if h.truthFinding(backupFinding.ID).Verified || h.finding(backupFinding.ID).Status != platform.FindingCandidate {
		t.Fatalf("patched backup finding must be downgraded to candidate")
	}
	if rows := verificationsForEvidence(h.verifications(), expEvID); len(rows) != 2 || rows[1].Result != "insufficient" {
		t.Fatalf("backup verification history = %+v, want verified then insufficient", rows)
	}

	// Both findings now candidates: report has 0 formal findings and both in appendix.
	report, err := h.service.GenerateReport(h.ctx, h.task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport after patch: %v", err)
	}
	if report.FindingCount != 0 {
		t.Fatalf("report FindingCount after patch = %d, want 0", report.FindingCount)
	}
	idx := strings.Index(report.Content, "## 11. 附录")
	if idx < 0 {
		t.Fatalf("report missing appendix after patch")
	}
	if strings.Contains(report.Content[:idx], bolaFinding.Title) || strings.Contains(report.Content[:idx], backupFinding.Title) {
		t.Fatalf("fixed findings must not remain in the formal section")
	}
	if !strings.Contains(report.Content[idx:], bolaFinding.Title) || !strings.Contains(report.Content[idx:], backupFinding.Title) {
		t.Fatalf("fixed findings must appear in the appendix as candidates")
	}

	// Revert the patch: the same evidence id is re-verified (latest trusted wins).
	lab.patch(false, false)
	bolaAgainOut := h.mustOracle(kestrelBolaArgs(lab, bolaFinding.ID))
	if oracleOutString(bolaAgainOut, "verdict") != verify.VerdictVulnerable || oracleOutString(bolaAgainOut, "evidenceId") != bolaEvID {
		t.Fatalf("unpatched rerun should verify again on the same evidence: verdict=%v evidence=%v", bolaAgainOut["verdict"], bolaAgainOut["evidenceId"])
	}
	if !h.truthFinding(bolaFinding.ID).Verified || h.finding(bolaFinding.ID).Status != platform.FindingConfirmed {
		t.Fatalf("unpatched BOLA finding should be verified/confirmed again")
	}
	if rows := evidenceWithSource(h.evidenceForTask(), "run_oracle:bola-diff"); len(rows) != 1 {
		t.Fatalf("unpatched rerun duplicated BOLA evidence rows: %d", len(rows))
	}
	if rows := verificationsForEvidence(h.verifications(), bolaEvID); len(rows) != 3 || rows[2].Result != "verified" {
		t.Fatalf("BOLA verification history after unpatched rerun = %+v, want verified/insufficient/verified", rows)
	}
	if countContradicted(h.verifications()) != 0 {
		t.Fatalf("no contradicted rows after the whole patch cycle")
	}
}

func saveTaskRoE(t *testing.T, h *oracleHarness, roe platform.RoE) {
	t.Helper()
	if _, err := h.store.SaveActiveRoE(h.ctx, h.task.ID, roe, "operator_cli", "operator_cli"); err != nil {
		t.Fatalf("SaveActiveRoE: %v", err)
	}
}

// TestRunOracleKestrelScopeRoEWAFDeniedBeforeSend proves enforcement happens
// before any packet reaches the lab: out-of-scope target / control_url, RoE kill
// switch, RoE time window and an open WAF circuit all abort run_oracle with an
// error, record no evidence/verification, and leave the lab request count
// unchanged. A permissive RoE + expired cooldown then succeeds.
func TestRunOracleKestrelScopeRoEWAFDeniedBeforeSend(t *testing.T) {
	lab := startKestrelLab(t)
	h := newOracleHarness(t, "Kestrel scope/RoE/WAF denial before send", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)

	backupURL := lab.baseURL + "/api/v1/backup/users.json"
	finding := h.reportCandidate("Backup claim for enforcement tests", "127.0.0.1", backupURL, "sensitive data exposure")
	baseArgs := backupExposureArgs(lab, finding.ID)
	// A separate finding whose recorded URL is itself out-of-scope (localhost is
	// not the authorized 127.0.0.1 include host): the finding/target binding
	// passes, then the scope gate must refuse before any packet is sent.
	outOfScopeURL := fmt.Sprintf("http://localhost:%d/api/v1/backup/users.json", lab.port)
	outOfScopeFinding := h.reportCandidate("Out-of-scope backup claim", "localhost", outOfScopeURL, "sensitive data exposure")
	const wantLabRequestsBefore = 0
	if got := lab.targetRequestCount(); got != wantLabRequestsBefore {
		t.Fatalf("lab target requests before enforcement tests = %d, want %d", got, wantLabRequestsBefore)
	}

	checkDenied := func(name string, err error, wantSubstr string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected an enforcement error, got nil", name)
		}
		if !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(wantSubstr)) {
			t.Fatalf("%s: error = %v, want substring %q", name, err, wantSubstr)
		}
		if got := lab.targetRequestCount(); got != wantLabRequestsBefore {
			t.Fatalf("%s: lab recorded %d requests, want %d (no packet may reach the target)", name, got, wantLabRequestsBefore)
		}
		if evs := h.evidenceForTask(); len(evs) != 0 {
			t.Fatalf("%s: enforcement denial must not write evidence: %+v", name, evs)
		}
		if vers := h.verifications(); len(vers) != 0 {
			t.Fatalf("%s: enforcement denial must not write verification rows: %+v", name, vers)
		}
		if h.truthFinding(finding.ID).Verified {
			t.Fatalf("%s: enforcement denial verified a finding", name)
		}
	}

	// 1) Out-of-scope target host (localhost resolves to loopback but is not the
	// authorized include host 127.0.0.1) is refused before any dial. The finding
	// URL matches the oracle URL, so this exercises the scope gate itself.
	outOfScopeArgs := backupExposureArgs(lab, outOfScopeFinding.ID)
	outOfScopeArgs["url"] = outOfScopeURL
	_, err := h.callOracle(outOfScopeArgs)
	checkDenied("out-of-scope target", err, "outside the authorized scope")
	if got := h.dials.Load(); got != 0 {
		t.Fatalf("out-of-scope target dialed %d times, want 0 (refused before send)", got)
	}

	// 2) Out-of-scope auth-boundary control_url is refused before any dial.
	_, err = h.callOracle(map[string]any{
		"oracle":      verify.OracleAuthBoundary,
		"url":         lab.baseURL + "/api/v1/admin/users",
		"control_url": fmt.Sprintf("http://localhost:%d/api/v1/me", lab.port),
		"roles":       map[string]any{"admin": "admin", "restricted": []string{"analyst"}},
	})
	checkDenied("out-of-scope control_url", err, "outside the authorized scope")
	if got := h.dials.Load(); got != 0 {
		t.Fatalf("out-of-scope control_url dialed %d times, want 0", got)
	}

	// 3) Active RoE kill-switch: gateway DialScoped denies before any packet is
	// sent; the oracle aborts without evidence/verification.
	saveTaskRoE(t, h, platform.RoE{
		Version:       1,
		Authorization: platform.RoEAuthorization{KillSwitch: true},
		Targets:       platform.RoETargets{Include: []string{"127.0.0.1"}},
	})
	_, err = h.callOracle(baseArgs)
	checkDenied("RoE kill switch", err, "kill switch")
	if got := h.dials.Load(); got != 1 {
		t.Fatalf("RoE kill-switch dial attempts = %d, want 1 (gateway denied at DialScoped)", got)
	}

	// 4) Active RoE time window: a window that only allows another UTC weekday
	// denies now (before send) via the gateway.
	otherDay := time.Now().UTC().AddDate(0, 0, 2).Weekday().String()[:3]
	saveTaskRoE(t, h, platform.RoE{
		Version:     1,
		Targets:     platform.RoETargets{Include: []string{"127.0.0.1"}},
		TimeWindows: []platform.RoETimeWindow{{Days: []string{otherDay}, Start: "00:00", End: "23:59", TZ: "UTC"}},
	})
	_, err = h.callOracle(baseArgs)
	checkDenied("RoE time window", err, "time")
	if got := h.dials.Load(); got != 2 {
		t.Fatalf("RoE time-window dial attempts = %d, want 2 (previous + one gateway denial)", got)
	}

	// 5) WAF circuit breaker: a permissive RoE with WAFErrorRatio set, then feed
	// 403s into the gateway's host guard. The oracle must be refused before send.
	saveTaskRoE(t, h, platform.RoE{
		Version: 1,
		Targets: platform.RoETargets{Include: []string{"127.0.0.1"}, WAFErrorRatio: 0.5},
	})
	fresh, ferr := h.store.GetTask(h.ctx, h.task.ID)
	if ferr != nil {
		t.Fatalf("load task for WAF policy: %v", ferr)
	}
	if fresh.ScopePolicy.WAFErrorRatio <= 0 {
		t.Fatalf("WAFErrorRatio not synced into task scope policy: %+v", fresh.ScopePolicy)
	}
	for i := 0; i < 10; i++ {
		h.gw.ObserveStatus(h.task.ID, "127.0.0.1", http.StatusForbidden, fresh.ScopePolicy)
	}
	_, err = h.callOracle(baseArgs)
	checkDenied("WAF circuit", err, "waf")
	if got := h.dials.Load(); got != 3 {
		t.Fatalf("WAF-blocked dial attempts = %d, want 3", got)
	}

	// After the (short test) cooldown expires the same oracle succeeds; this
	// proves the WAF block was a temporary circuit, not a poisoned finding.
	time.Sleep(350 * time.Millisecond)
	okOut := h.mustOracle(baseArgs)
	if oracleOutString(okOut, "verdict") != verify.VerdictVulnerable {
		t.Fatalf("after WAF cooldown the oracle should succeed: verdict=%v", okOut["verdict"])
	}
	if !h.truthFinding(finding.ID).Verified {
		t.Fatalf("finding should be verified once the oracle actually ran")
	}
	if got := lab.targetRequestCount(); got != 3 {
		t.Fatalf("lab target requests after successful run = %d, want 3 (unauth, baseline, NC)", got)
	}
	if got := countContradicted(h.verifications()); got != 0 {
		t.Fatalf("enforcement blocks must never write contradicted rows: %d", got)
	}
}

// TestRunOracleRegistrationSchemaDiscoveryAndNoSelfVerify verifies the tool is
// registered/discoverable, its schema only exposes built-in oracle enum values
// and GET/HEAD/OPTIONS, and no agent tool lets the model record an arbitrary
// evidence_verifications row.
func TestRunOracleRegistrationSchemaDiscoveryAndNoSelfVerify(t *testing.T) {
	h := newOracleHarness(t, "run_oracle registration and schema", "127.0.0.1")

	tool := h.wb[toolRunOracle]
	if tool == nil {
		t.Fatalf("run_oracle not registered")
	}
	schema := tool.InputSchema()
	oracleProp := schema.Properties["oracle"]
	rawEnum, _ := json.Marshal(oracleProp["enum"])
	for _, want := range []string{`"bola-diff"`, `"unauth-exposure"`, `"auth-boundary"`, `"oast-callback"`, `"bfla-write"`, `"boolean-diff"`, `"timing-diff"`} {
		if !strings.Contains(string(rawEnum), want) {
			t.Fatalf("oracle enum %s missing %s", rawEnum, want)
		}
	}
	if strings.Contains(string(rawEnum), "custom") {
		t.Fatalf("oracle enum must not offer custom-http: %s", rawEnum)
	}
	methodEnum, _ := json.Marshal(schema.Properties["method"]["enum"])
	if string(methodEnum) != `["GET","HEAD","OPTIONS","POST","PUT","PATCH","DELETE"]` {
		t.Fatalf("method enum = %s, want [GET HEAD OPTIONS POST PUT PATCH DELETE]", methodEnum)
	}
	for _, forbidden := range []string{"assertions", "custom", "custom_http", "verdict"} {
		if _, ok := schema.Properties[forbidden]; ok {
			t.Fatalf("run_oracle schema must not expose %q (the model cannot supply assertions/verdicts)", forbidden)
		}
	}
	if len(schema.Required) != 2 || schema.Required[0] != "oracle" || schema.Required[1] != "url" {
		t.Fatalf("run_oracle required = %v, want [oracle url]", schema.Required)
	}

	// Discoverable through the progressive ToolSearch loader by name/capability.
	all := make([]types.Tool, 0, len(h.wb))
	for _, t2 := range h.wb {
		all = append(all, t2)
	}
	loader := NewToolLoader(ResidentToolNames(), func() []types.Tool { return all })
	found := false
	for _, query := range []string{"run_oracle", "oracle", "bola", "unauth-exposure"} {
		results, _ := loader.SearchAndLoad(query, 8)
		for _, r := range results {
			if r.Name == toolRunOracle {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("run_oracle not discovered by ToolSearch for oracle/bola queries")
	}

	// No agent-facing tool records arbitrary verification rows or exposes a
	// generic "verify evidence" escape hatch.
	names := map[string]bool{}
	for _, tool := range NewPlatformTools(h.service, h.session) {
		names[tool.Name()] = true
	}
	for name := range h.wb {
		names[name] = true
	}
	for name := range names {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "verif") || strings.Contains(lower, "oracle") && name != toolRunOracle {
			t.Fatalf("unexpected verification-capable agent tool %q (run_oracle must be the only trusted oracle surface)", name)
		}
	}
	for _, forbidden := range []string{"record_evidence_verification", "verify_evidence", "record_verification", "verify_finding"} {
		if names[forbidden] {
			t.Fatalf("agent tool %q must not exist", forbidden)
		}
	}
}

// TestRunOracleRefusesWithoutEgressGatewayHook proves run_oracle fails closed
// (no raw direct dial fallback) when no scope-aware egress hook is installed.
func TestRunOracleRefusesWithoutEgressGatewayHook(t *testing.T) {
	h := newOracleHarness(t, "run_oracle without egress hook", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)
	finding := h.reportCandidate("BOLA claim without gateway", "127.0.0.1", "http://127.0.0.1:1/api/v1/invoices/1001", "broken access control")
	// Simulate a host that has no egress gateway installed.
	SetScopedDialHook(nil)
	SetEgressTransportHook(nil, nil)
	_, err := h.callOracle(map[string]any{
		"finding_id": finding.ID, "oracle": verify.OracleBolaDiff,
		"url":   "http://127.0.0.1:1/api/v1/invoices/1001",
		"roles": map[string]any{"owner": "admin", "attacker": "analyst"}, "owner_field": "owner",
	})
	if err == nil || !strings.Contains(err.Error(), "egress gateway") {
		t.Fatalf("run_oracle must fail closed without egress gateway, got err=%v", err)
	}
	if got := h.dials.Load(); got != 0 {
		t.Fatalf("dials = %d without gateway, want 0", got)
	}
	if evs := h.evidenceForTask(); len(evs) != 0 {
		t.Fatalf("no evidence may be written without gateway: %+v", evs)
	}
	if vers := h.verifications(); len(vers) != 0 {
		t.Fatalf("no verification may be written without gateway: %+v", vers)
	}
}

// TestRunOracleToolValidationRejectsBadInput covers strict params, same-task
// finding scope, role registration and out-of-scope targets without any dial.
func TestRunOracleToolValidationRejectsBadInput(t *testing.T) {
	h := newOracleHarness(t, "run_oracle validation", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)

	validURL := "http://127.0.0.1:1/api/v1/invoices/1001"
	finding := h.reportCandidate("BOLA validation finding", "127.0.0.1", validURL, "broken access control")
	valid := func() map[string]any {
		return map[string]any{
			"finding_id": finding.ID, "oracle": verify.OracleBolaDiff, "url": validURL,
			"roles": map[string]any{"owner": "admin", "attacker": "analyst"}, "owner_field": "owner",
		}
	}

	otherTask, err := h.store.CreateTask(h.ctx, platform.CreateTaskInput{Goal: "other task", ScopePolicy: &platform.ScopePolicy{Include: []string{"127.0.0.1"}}})
	if err != nil {
		t.Fatal(err)
	}
	foreignFinding, err := h.store.CreateFinding(h.ctx, platform.Finding{TaskID: otherTask.ID, Title: "foreign", Severity: platform.SeverityHigh, Status: platform.FindingCandidate})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		mutate func(map[string]any)
		substr string
	}{
		{"custom-http oracle", func(a map[string]any) { a["oracle"] = "custom-http" }, "unsupported oracle"},
		{"unknown oracle", func(a map[string]any) { a["oracle"] = "oob" }, "unsupported oracle"},
		{"custom assertions field", func(a map[string]any) { a["assertions"] = []any{map[string]any{"id": "x", "pass": true}} }, "unknown field"},
		{"custom rule field", func(a map[string]any) { a["custom_rule"] = "return 200" }, "unknown field"},
		{"POST method", func(a map[string]any) { a["method"] = "POST" }, "only GET, HEAD, OPTIONS"},
		{"timeout too large", func(a map[string]any) { a["timeout_seconds"] = 61 }, "timeout_seconds"},
		{"missing finding", func(a map[string]any) { delete(a, "finding_id") }, "finding_id is required"},
		{"missing finding row", func(a map[string]any) { a["finding_id"] = "fnd_does_not_exist" }, "load finding"},
		{"foreign finding", func(a map[string]any) { a["finding_id"] = foreignFinding.ID }, "does not belong to task"},
		{"owner unauth", func(a map[string]any) {
			a["roles"] = map[string]any{"owner": "unauth", "attacker": "analyst"}
		}, "non-unauth"},
		{"same owner/attacker", func(a map[string]any) {
			a["roles"] = map[string]any{"owner": "admin", "attacker": "admin"}
		}, "distinct"},
		{"unknown role identity", func(a map[string]any) {
			a["roles"] = map[string]any{"owner": "ghost", "attacker": "analyst"}
		}, "not a registered identity"},
		{"missing owner_field", func(a map[string]any) { delete(a, "owner_field") }, "owner_field is required"},
		{"oracle url differs from finding url", func(a map[string]any) { a["url"] = "http://localhost:1/api/v1/invoices/1001" }, "does not match the finding URL"},
		{"oracle path differs from finding url", func(a map[string]any) { a["url"] = "http://127.0.0.1:1/api/v1/invoices/1002" }, "does not match the finding URL"},
		{"ftp url", func(a map[string]any) { a["url"] = "ftp://127.0.0.1/x" }, "http or https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := valid()
			tc.mutate(args)
			_, callErr := h.callOracle(args)
			if callErr == nil || !strings.Contains(callErr.Error(), tc.substr) {
				t.Fatalf("error = %v, want substring %q", callErr, tc.substr)
			}
		})
	}
	for _, tc := range []struct {
		name   string
		args   map[string]any
		substr string
	}{
		{"unauth markers only generic labels", map[string]any{
			"finding_id": finding.ID, "oracle": verify.OracleUnauthExposure, "url": validURL,
			"sensitive_markers": []string{"service", "status"},
		}, "sensitive"},
		{"auth-boundary missing control_url", map[string]any{
			"oracle": verify.OracleAuthBoundary, "url": validURL,
			"roles": map[string]any{"admin": "admin", "restricted": []string{"analyst"}},
		}, "control_url is required"},
		{"auth-boundary owner role", map[string]any{
			"oracle": verify.OracleAuthBoundary, "url": validURL,
			"roles": map[string]any{"admin": "admin", "restricted": []string{"analyst"}, "owner": "analyst"},
		}, "only valid for bola-diff"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, callErr := h.callOracle(tc.args); callErr == nil || !strings.Contains(callErr.Error(), tc.substr) {
				t.Fatalf("error = %v, want substring %q", callErr, tc.substr)
			}
		})
	}
	// A finding may legitimately be recorded for an out-of-scope URL (e.g. from
	// imported recon): the finding binding passes, then the scope gate must
	// refuse before any dial.
	outFinding := h.reportCandidate("Out-of-scope URL finding", "localhost", "http://localhost:1/api/v1/invoices/1001", "broken access control")
	if _, callErr := h.callOracle(map[string]any{
		"finding_id": outFinding.ID, "oracle": verify.OracleBolaDiff,
		"url":   "http://localhost:1/api/v1/invoices/1001",
		"roles": map[string]any{"owner": "admin", "attacker": "analyst"}, "owner_field": "owner",
	}); callErr == nil || !strings.Contains(callErr.Error(), "outside the authorized scope") {
		t.Fatalf("out-of-scope finding URL error = %v, want scope refusal", callErr)
	}
	if got := h.dials.Load(); got != 0 {
		t.Fatalf("validation failures dialed %d times, want 0", got)
	}
	if evs := h.evidenceForTask(); len(evs) != 0 {
		t.Fatalf("validation failures wrote evidence: %+v", evs)
	}
	if vers := h.verifications(); len(vers) != 0 {
		t.Fatalf("validation failures wrote verification rows: %+v", vers)
	}
}

// TestRunOracleRedirectScopeIsChecked ensures an out-of-scope redirect Location
// is rejected and never followed; only the first in-scope request reaches the
// target.
func TestRunOracleRedirectScopeIsChecked(t *testing.T) {
	h := newOracleHarness(t, "run_oracle redirect scope", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.HasSuffix(r.URL.Path, "/users.json") {
			// localhost is reachable but is NOT the authorized include host (127.0.0.1).
			http.Redirect(w, r, "http://localhost/out-of-scope", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"email":"redirected@example.test"}`)
	}))
	defer srv.Close()

	finding := h.reportCandidate("Redirect claim", "127.0.0.1", srv.URL+"/api/v1/backup/users.json", "sensitive data exposure")
	dialsBefore := h.dials.Load()
	_, err := h.callOracle(map[string]any{
		"finding_id": finding.ID, "oracle": verify.OracleUnauthExposure,
		"url": srv.URL + "/api/v1/backup/users.json", "sensitive_markers": []string{"email"},
	})
	if err == nil || !strings.Contains(err.Error(), "outside the authorized scope") {
		t.Fatalf("out-of-scope redirect must be rejected, got err=%v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("redirect handler hits = %d, want 1 (out-of-scope Location must not be followed)", got)
	}
	if got := h.dials.Load() - dialsBefore; got != 1 {
		t.Fatalf("dials for out-of-scope redirect = %d, want 1 (only the initial in-scope request)", got)
	}
	if evs := h.evidenceForTask(); len(evs) != 0 {
		t.Fatalf("out-of-scope redirect must not write evidence: %+v", evs)
	}
	if vers := h.verifications(); len(vers) != 0 {
		t.Fatalf("out-of-scope redirect must not write verification rows: %+v", vers)
	}
}

// TestRunOracleBolaCredentialAndPrivilegedRoleGuards covers the BOLA
// false-positive guards: two role names that resolve to the same credential
// headers are one principal (rejected before any probe), admin/superadmin/root
// attackers are rejected (a privileged superset role reading another user's
// object is expected authorization, not BOLA), and identities without any
// credential headers cannot be used for BOLA. Normal owner/analyst credentials
// pass the guards (the E2E tests against Kestrel then verify the finding).
func TestRunOracleBolaCredentialAndPrivilegedRoleGuards(t *testing.T) {
	h := newOracleHarness(t, "bola credential and privileged attacker guards", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)
	// Same token under two different role names.
	h.registerBearer("dup_owner", "shared-token-123")
	h.registerBearer("dup_attacker", "shared-token-123")
	// Identity with only a non-credential header (no Authorization/Cookie/API-key).
	if _, err := h.store.UpsertIdentity(h.ctx, platform.Identity{
		TaskID: h.task.ID, RoleName: "naked", Kind: "header_set",
		Headers: map[string]string{"X-Client": "naked"},
	}); err != nil {
		t.Fatalf("upsert naked identity: %v", err)
	}

	url := "http://127.0.0.1:1/api/v1/invoices/1001"
	finding := h.reportCandidate("BOLA guard finding", "127.0.0.1", url, "broken access control")
	args := func(owner, attacker string) map[string]any {
		return map[string]any{
			"finding_id": finding.ID, "oracle": verify.OracleBolaDiff, "url": url,
			"roles": map[string]any{"owner": owner, "attacker": attacker}, "owner_field": "owner",
		}
	}

	// Same credential material under two role names -> rejected before send.
	if _, err := h.callOracle(args("dup_owner", "dup_attacker")); err == nil || !strings.Contains(err.Error(), "same credential") {
		t.Fatalf("duplicate-credential role names error = %v, want same-credential rejection", err)
	}
	// admin/superadmin/root-named attackers -> rejected before send.
	for _, attacker := range []string{"admin", "superadmin", "super_admin", "root", "sysadmin", "administrator"} {
		if _, err := h.callOracle(args("analyst", attacker)); err == nil || !strings.Contains(err.Error(), "privileged") {
			t.Fatalf("attacker %q error = %v, want privileged-role rejection", attacker, err)
		}
	}
	// Identity with no credential-shaped headers cannot establish a second principal.
	if _, err := h.callOracle(args("admin", "naked")); err == nil || !strings.Contains(err.Error(), "credential-like headers") {
		t.Fatalf("credential-less attacker error = %v, want credential-header rejection", err)
	}

	for _, rejected := range []map[string]any{
		args("dup_owner", "dup_attacker"), args("analyst", "admin"), args("analyst", "root"), args("admin", "naked"),
	} {
		if _, err := h.callOracle(rejected); err == nil {
			t.Fatalf("guard case should be rejected: %v", rejected)
		}
	}
	if got := h.dials.Load(); got != 0 {
		t.Fatalf("BOLA guard rejections dialed %d times, want 0 (refused before any network request)", got)
	}
	if evs := h.evidenceForTask(); len(evs) != 0 {
		t.Fatalf("BOLA guard rejections wrote evidence: %+v", evs)
	}
	if vers := h.verifications(); len(vers) != 0 {
		t.Fatalf("BOLA guard rejections wrote verification rows: %+v", vers)
	}
	if h.truthFinding(finding.ID).Verified || h.finding(finding.ID).Status != platform.FindingCandidate {
		t.Fatalf("BOLA guard rejections must not verify the finding")
	}

	// Distinct admin/analyst credentials pass the guards: probes reach the
	// gateway (which dials the closed port) and the transport failure becomes an
	// insufficient receipt, never a verified finding.
	out, err := h.callOracle(args("admin", "analyst"))
	if err != nil {
		t.Fatalf("distinct owner/analyst credentials should pass the guards: %v", err)
	}
	if oracleOutString(out, "verdict") != verify.VerdictInsufficient {
		t.Fatalf("closed-port probe verdict = %v, want insufficient", out["verdict"])
	}
	if got := h.dials.Load(); got != 4 {
		t.Fatalf("distinct-credential BOLA probes dialed %d times, want 4 (guards passed, probes ran)", got)
	}
	if h.truthFinding(finding.ID).Verified {
		t.Fatalf("transport-failure receipt must not verify the finding")
	}
}

// TestRunOracleKestrelFindingURLBinding covers the finding-to-target binding
// end to end: a finding can only be verified at its own recorded endpoint (query
// variations / trailing slash allowed), a cross-URL graft is rejected before any
// probe, and a finding without a URL can never be verified.
func TestRunOracleKestrelFindingURLBinding(t *testing.T) {
	lab := startKestrelLab(t)
	h := newOracleHarness(t, "Kestrel finding URL binding", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)
	base := lab.baseURL

	bola := h.reportCandidate("BOLA bound to invoice URL", "127.0.0.1", base+"/api/v1/invoices/1001", "broken access control")
	backup := h.reportCandidate("Backup bound to backup URL", "127.0.0.1", base+"/api/v1/backup/users.json", "sensitive data exposure")
	noURL := h.reportCandidate("Finding without a recorded URL", "127.0.0.1", "", "broken access control")
	if noURL.URL != "" {
		t.Fatalf("precondition: finding URL should be empty, got %q", noURL.URL)
	}

	// 1) Legit same URL with a query variation (and a trailing slash) verifies:
	//    query params and trailing slash are normalized/ignored by the binding.
	queryOut := h.mustOracle(map[string]any{
		"finding_id":  bola.ID,
		"oracle":      verify.OracleBolaDiff,
		"url":         base + "/api/v1/invoices/1001/?view=full",
		"roles":       map[string]any{"owner": "admin", "attacker": "analyst"},
		"owner_field": "owner",
	})
	if oracleOutString(queryOut, "verdict") != verify.VerdictVulnerable {
		t.Fatalf("same path with query/trailing slash should verify: verdict=%v assertions=%v", queryOut["verdict"], queryOut["assertions"])
	}
	if !h.truthFinding(bola.ID).Verified {
		t.Fatalf("BOLA finding should be verified via the query-variation URL")
	}

	// 2) Cross-URL graft: same task, same host, different path -> rejected before
	//    any network request and no evidence/verification is written.
	beforeDials := h.dials.Load()
	beforeLab := lab.targetRequestCount()
	beforeEvidence := len(h.evidenceForTask())
	beforeVerifications := len(h.verifications())
	graftOut, err := h.callOracle(map[string]any{
		"finding_id":        backup.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               base + "/api/v1/admin/users",
		"sensitive_markers": []string{"email"},
	})
	_ = graftOut
	if err == nil || !strings.Contains(err.Error(), "does not match the finding URL") {
		t.Fatalf("cross-URL graft error = %v, want finding/target binding rejection", err)
	}
	graftOut, err = h.callOracle(map[string]any{
		"finding_id":  bola.ID,
		"oracle":      verify.OracleBolaDiff,
		"url":         base + "/api/v1/invoices/1002",
		"roles":       map[string]any{"owner": "admin", "attacker": "analyst"},
		"owner_field": "owner",
	})
	_ = graftOut
	if err == nil || !strings.Contains(err.Error(), "does not match the finding URL") {
		t.Fatalf("path-graft error = %v, want finding/target binding rejection", err)
	}
	if got := h.dials.Load(); got != beforeDials {
		t.Fatalf("rejected grafts dialed %d times, want 0", got-beforeDials)
	}
	if got := lab.targetRequestCount(); got != beforeLab {
		t.Fatalf("rejected grafts reached the lab: %d -> %d", beforeLab, got)
	}
	if len(h.evidenceForTask()) != beforeEvidence || len(h.verifications()) != beforeVerifications {
		t.Fatalf("rejected grafts wrote evidence/verification rows")
	}

	// 3) A finding without a URL cannot be verified by any oracle.
	_, err = h.callOracle(map[string]any{
		"finding_id":  noURL.ID,
		"oracle":      verify.OracleBolaDiff,
		"url":         base + "/api/v1/invoices/1001",
		"roles":       map[string]any{"owner": "admin", "attacker": "analyst"},
		"owner_field": "owner",
	})
	if err == nil || !strings.Contains(err.Error(), "finding has no URL") {
		t.Fatalf("empty finding URL error = %v, want no-URL binding rejection", err)
	}
	if got := h.dials.Load(); got != beforeDials {
		t.Fatalf("no-URL finding attempt dialed %d times, want 0", got-beforeDials)
	}
	if h.truthFinding(noURL.ID).Verified {
		t.Fatalf("finding without URL must not be verified")
	}

	// 4) `/openapi.json` (an OpenAPI schema document) must not verify an
	//    unauth-exposure claim even when it contains schema keys like email.
	openapi := h.reportCandidate("Kestrel OpenAPI schema email claim", "127.0.0.1", base+"/openapi.json", "sensitive data exposure")
	schemaOut := h.mustOracle(map[string]any{
		"finding_id":        openapi.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               base + "/openapi.json",
		"sensitive_markers": []string{"email"},
	})
	if oracleOutString(schemaOut, "verdict") != verify.VerdictInsufficient {
		t.Fatalf("OpenAPI schema document must be insufficient, got %v", schemaOut["verdict"])
	}
	if assertionPass(t, schemaOut, "not_schema_document") {
		t.Fatalf("Kestrel /openapi.json should be detected as a schema document: %s", assertionDetail(t, schemaOut, "not_schema_document"))
	}
	if h.truthFinding(openapi.ID).Verified || h.finding(openapi.ID).Status != platform.FindingCandidate {
		t.Fatalf("OpenAPI schema claim must stay candidate")
	}
}

// TestRunOracleRejectsPinnedNodeViaRuns proves run_oracle refuses to run when
// the host/toolset is pinned to a Fleet node/relay (it must not silently probe
// locally from a remote-pinned run).
func TestRunOracleRejectsPinnedNodeViaRuns(t *testing.T) {
	h := newOracleHarness(t, "pinned node rejection", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)
	url := "http://127.0.0.1:1/api/v1/invoices/1001"
	finding := h.reportCandidate("Pinned-run BOLA finding", "127.0.0.1", url, "broken access control")
	args := map[string]any{
		"finding_id": finding.ID, "oracle": verify.OracleBolaDiff, "url": url,
		"roles": map[string]any{"owner": "admin", "attacker": "analyst"}, "owner_field": "owner",
	}

	for _, tc := range []struct {
		name  string
		set   func()
		reset func()
	}{
		{"pinned node", func() { h.set.pinnedNode = "node-a" }, func() { h.set.pinnedNode = "" }},
		{"pinned via relay", func() { h.set.pinnedVia = "relay-b" }, func() { h.set.pinnedVia = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.set()
			defer tc.reset()
			_, err := h.callOracle(args)
			if err == nil || !strings.Contains(err.Error(), "local-only") {
				t.Fatalf("pinned run error = %v, want local-only rejection", err)
			}
		})
	}

	// ProxyRunScope.RemotePinned (Agent run pinned to node/via) is rejected too.
	raw, _ := json.Marshal(args)
	remoteCtx := WithProxyRunScope(h.ctx, ProxyRunScope{TaskID: h.task.ID, RemotePinned: true})
	if _, err := h.wb[toolRunOracle].Call(remoteCtx, raw, &types.ToolContext{ToolUseId: "tu_remote"}, nil, nil, nil); err == nil || !strings.Contains(err.Error(), "local-only") {
		t.Fatalf("remote-pinned context error = %v, want local-only rejection", err)
	}

	if got := h.dials.Load(); got != 0 {
		t.Fatalf("pinned runs dialed %d times, want 0", got)
	}
	if evs := h.evidenceForTask(); len(evs) != 0 {
		t.Fatalf("pinned runs wrote evidence: %+v", evs)
	}
	if vers := h.verifications(); len(vers) != 0 {
		t.Fatalf("pinned runs wrote verification rows: %+v", vers)
	}
	if h.truthFinding(finding.ID).Verified {
		t.Fatalf("pinned run must not verify the finding")
	}
}
