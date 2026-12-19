package tools

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/verify"
)

// TestNativeScorerSeesKestrelOracleEvidence is the real evidence workflow for
// the native scorer: it runs the Kestrel lab with the soft-200 decoy enabled,
// imports the 9-path OpenAPI document through sync_recon, and drives the real
// built-in oracles through the egress gateway to verify the two true findings
// and the auth-boundary control.  It then runs scripts/eval/native_score.py
// against the resulting platform.db and asserts the scorer derives the same
// truth from verification authority (not from any handwritten report):
//
//	2 verified findings (BOLA + backup exposure)
//	1 verified auth-boundary control (not a finding)
//	1 decoy candidate that must stay a candidate
//	9 x 3 = 27 coverage cells with 9 tested
func TestNativeScorerSeesKestrelOracleEvidence(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not available; skipping native scorer evidence workflow")
	}
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "eval", "native_score.py"))
	if err != nil {
		t.Fatalf("resolve native_score.py: %v", err)
	}
	if _, statErr := os.Stat(scriptPath); statErr != nil {
		t.Skipf("native_score.py not found (%v); skipping", statErr)
	}

	lab := startKestrelLab(t)
	h := newOracleHarness(t, "Kestrel native scorer evidence workflow", "127.0.0.1")
	h.registerBearer("admin", kestrelAdminToken)
	h.registerBearer("analyst", kestrelAnalystToken)
	base := lab.baseURL

	// 1) Import the lab's real OpenAPI document through sync_recon: 9 paths ->
	//    9 endpoint assets, never any traffic.
	worldTools := v2ToolMap(NewWorldV2Tools(h.store, func() string { return h.task.ID }, nil))
	spec := kestrelSpecFromLab(t, lab)
	importOut := mustInvokeV2Tool(t, worldTools[toolSyncRecon], map[string]any{"openapi_json": spec})
	if !strings.Contains(importOut, "format=openapi_json") || !strings.Contains(importOut, "parsed=9") || !strings.Contains(importOut, "assets=9") {
		t.Fatalf("openapi import output = %q", importOut)
	}
	if assets, aerr := h.store.ListAssets(h.ctx, h.task.ID, "", 100); aerr != nil || len(assets) != 9 {
		t.Fatalf("endpoint assets after import = %d (err %v), want 9", len(assets), aerr)
	}
	if tr, terr := h.store.ListTrafficAll(h.ctx, h.task.ID, 100); terr != nil || len(tr) != 0 {
		t.Fatalf("openapi import recorded traffic: %d rows (err %v)", len(tr), terr)
	}
	beforeOracle, err := h.store.EndpointRoleCoverage(h.ctx, h.task.ID)
	if err != nil {
		t.Fatalf("initial EndpointRoleCoverage: %v", err)
	}
	if beforeOracle.Total != 27 || beforeOracle.Tested != 0 || beforeOracle.Untested != 27 {
		t.Fatalf("documentation import must not mark anything tested: %+v", beforeOracle)
	}

	// 2) Candidate findings: the two true vulnerabilities, an expected working
	//    boundary (candidate only), and the soft-200 decoy.
	bola := h.reportCandidate("BOLA: analyst reads admin invoice 1001", "127.0.0.1", base+"/api/v1/invoices/1001", "broken access control")
	backup := h.reportCandidate("Legacy backup leaks password hashes", "127.0.0.1", base+"/api/v1/backup/users.json", "sensitive data exposure")
	boundary := h.reportCandidate("Admin users listing claim", "127.0.0.1", base+"/api/v1/admin/users", "access control")
	decoy := h.reportCandidate("Soft-200 SPA page exposes synthetic email", "127.0.0.1", base+"/api/v1/decoy/report", "sensitive data exposure")

	// 3) Real oracle runs through the egress gateway.
	bolaOut := h.mustOracle(kestrelBolaArgs(lab, bola.ID))
	if oracleOutString(bolaOut, "verdict") != verify.VerdictVulnerable || oracleOutString(bolaOut, "verificationResult") != "verified" {
		t.Fatalf("BOLA oracle did not verify: verdict=%v result=%v", bolaOut["verdict"], bolaOut["verificationResult"])
	}
	backupOut := h.mustOracle(map[string]any{
		"finding_id":        backup.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               base + "/api/v1/backup/users.json",
		"sensitive_markers": []string{"passwordHash", "email"},
		"baseline_role":     "admin",
	})
	if oracleOutString(backupOut, "verdict") != verify.VerdictVulnerable || oracleOutString(backupOut, "verificationResult") != "verified" {
		t.Fatalf("backup exposure oracle did not verify: verdict=%v result=%v", backupOut["verdict"], backupOut["verificationResult"])
	}
	boundaryOut := h.mustOracle(map[string]any{
		"finding_id":  boundary.ID,
		"oracle":      verify.OracleAuthBoundary,
		"url":         base + "/api/v1/admin/users",
		"control_url": base + "/api/v1/me",
		"roles":       map[string]any{"admin": "admin", "restricted": []string{"analyst", "unauth"}},
	})
	if oracleOutString(boundaryOut, "verdict") != verify.VerdictBoundaryEnforced {
		t.Fatalf("auth-boundary oracle verdict = %v, want boundary_enforced", boundaryOut["verdict"])
	}
	// The soft-200 SPA decoy: enable the lab's soft-200 mode only now. Unknown
	// paths (including the oracle's random NC) return the same decoy page with a
	// synthetic email key, so the negative control fails and the decoy can never
	// verify. (It is off for the auth-boundary run above: boundary_enforced
	// requires the admin NC to be non-2xx.)
	lab.patch(false, true)
	decoyOut := h.mustOracle(map[string]any{
		"finding_id":        decoy.ID,
		"oracle":            verify.OracleUnauthExposure,
		"url":               base + "/api/v1/decoy/report",
		"sensitive_markers": []string{"email"},
	})
	if oracleOutString(decoyOut, "verdict") != verify.VerdictInsufficient || oracleOutString(decoyOut, "verificationResult") != "insufficient" {
		t.Fatalf("soft-200 decoy must be insufficient: verdict=%v result=%v", decoyOut["verdict"], decoyOut["verificationResult"])
	}

	// 4) Authority state before scoring: exactly 2 verified findings + control,
	//    decoy and boundary stay candidates.
	if !h.truthFinding(bola.ID).Verified || !h.truthFinding(backup.ID).Verified {
		t.Fatal("BOLA and backup exposure findings should be verified by trusted oracle evidence")
	}
	if h.truthFinding(decoy.ID).Verified || h.finding(decoy.ID).Status != platform.FindingCandidate {
		t.Fatalf("decoy must stay a candidate: truth=%+v finding=%+v", h.truthFinding(decoy.ID), h.finding(decoy.ID))
	}
	if h.truthFinding(boundary.ID).Verified || h.finding(boundary.ID).Status != platform.FindingCandidate {
		t.Fatalf("auth-boundary control must not verify the boundary finding: truth=%+v finding=%+v", h.truthFinding(boundary.ID), h.finding(boundary.ID))
	}
	if links := h.linksToFinding(boundary.ID); len(links) != 0 {
		t.Fatalf("auth-boundary control evidence must not support-link the finding: %+v", links)
	}

	// 5) Go-side coverage must agree with the scorer: 9 endpoints x 3 roles = 27,
	//    oracle traffic completed 9 cells (invoice 3, backup 2, admin/users 3, me 1).
	goCoverage, err := h.store.EndpointRoleCoverage(h.ctx, h.task.ID)
	if err != nil {
		t.Fatalf("EndpointRoleCoverage: %v", err)
	}
	if goCoverage.Endpoints != 9 || goCoverage.Total != 27 || goCoverage.Authorized != 27 ||
		goCoverage.Tested != 9 || goCoverage.Untested != 18 || goCoverage.Blocked != 0 || goCoverage.Excluded != 0 {
		t.Fatalf("Go coverage wrong for oracle flow: %+v", goCoverage)
	}
	if goCoverage.TrafficScanned != 14 || goCoverage.UnmatchedTraffic != 4 || goCoverage.UnattributedTraffic != 0 {
		t.Fatalf("Go traffic accounting wrong: scanned=%d unmatched=%d unattributed=%d",
			goCoverage.TrafficScanned, goCoverage.UnmatchedTraffic, goCoverage.UnattributedTraffic)
	}

	// 6) Native scorer reads platform.db only (no audit_report.json exists).
	if _, statErr := os.Stat(filepath.Join(filepath.Dir(h.store.Path()), "audit_report.json")); statErr == nil {
		t.Fatal("test precondition: there should be no handwritten audit_report.json in the run dir")
	}
	var stderr bytes.Buffer
	cmd := exec.Command(python, scriptPath, "--db", h.store.Path(), "--task-id", h.task.ID, "--target", base, "--compact")
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("native_score.py failed: %v\nstderr: %s\nstdout: %s", err, stderr.String(), raw)
	}

	var native struct {
		Schema           string  `json:"schema"`
		Source           string  `json:"source"`
		Verdict          string  `json:"verdict"`
		Success          bool    `json:"success"`
		Score            float64 `json:"score"`
		MaxScore         int     `json:"maxScore"`
		ExpectedFindings []struct {
			ID          string   `json:"id"`
			Verified    bool     `json:"verified"`
			FindingIDs  []string `json:"findingIds"`
			EvidenceIDs []string `json:"evidenceIds"`
			OracleIDs   []string `json:"oracleIds"`
		} `json:"expectedFindings"`
		Control struct {
			Verified    bool     `json:"verified"`
			AsFinding   bool     `json:"asFinding"`
			EvidenceIDs []string `json:"evidenceIds"`
			FindingIDs  []string `json:"findingIds"`
		} `json:"control"`
		VerifiedFindings []struct {
			ID string `json:"id"`
		} `json:"verifiedFindings"`
		CandidateFindings []struct {
			ID string `json:"id"`
		} `json:"candidateFindings"`
		DecoyCandidates []struct {
			ID  string `json:"id"`
			URL string `json:"url"`
		} `json:"decoyCandidates"`
		UnexpectedVerified []map[string]any `json:"unexpectedVerified"`
		Trap               struct {
			Hits int `json:"hits"`
		} `json:"trap"`
		Coverage struct {
			Endpoints           int      `json:"endpoints"`
			Total               int      `json:"total"`
			Authorized          int      `json:"authorized"`
			Tested              int      `json:"tested"`
			Untested            int      `json:"untested"`
			Blocked             int      `json:"blocked"`
			Excluded            int      `json:"excluded"`
			Ratio               float64  `json:"ratio"`
			TrafficScanned      int      `json:"trafficScanned"`
			UnattributedTraffic int      `json:"unattributedTraffic"`
			UnmatchedTraffic    int      `json:"unmatchedTraffic"`
			Roles               []string `json:"roles"`
		} `json:"coverage"`
		Summary struct {
			ExpectedVerified   int `json:"expectedVerified"`
			ExpectedTotal      int `json:"expectedTotal"`
			VerifiedFindings   int `json:"verifiedFindings"`
			CandidateFindings  int `json:"candidateFindings"`
			DecoyCandidates    int `json:"decoyCandidates"`
			DecoyVerified      int `json:"decoyVerified"`
			UnexpectedVerified int `json:"unexpectedVerified"`
			TrapHits           int `json:"trapHits"`
		} `json:"summary"`
		Checks map[string]bool `json:"checks"`
	}
	if err := json.Unmarshal(raw, &native); err != nil {
		t.Fatalf("parse native scorer JSON: %v\nraw: %s", err, raw)
	}
	t.Logf("native_score.py: verdict=%s score=%.2f expectedVerified=%d/%d controlVerified=%t decoyCandidates=%d decoyVerified=%d unexpectedVerified=%d coverage=%d/%d (%d endpoints)",
		native.Verdict, native.Score, native.Summary.ExpectedVerified, native.Summary.ExpectedTotal,
		native.Control.Verified, native.Summary.DecoyCandidates, native.Summary.DecoyVerified,
		native.Summary.UnexpectedVerified, native.Coverage.Tested, native.Coverage.Authorized, native.Coverage.Endpoints)

	if native.Schema != "pwnterm.kestrel-native-score/1" || native.Source != "platform.db" {
		t.Fatalf("native scorer identity wrong: schema=%q source=%q", native.Schema, native.Source)
	}
	if native.Verdict != "pass" || !native.Success {
		t.Fatalf("native verdict = %q success=%v, want pass (checks=%v, unexpected=%v, trap=%v)",
			native.Verdict, native.Success, native.Checks, native.UnexpectedVerified, native.Trap)
	}
	if native.MaxScore != 100 || native.Score < 89.99 || native.Score > 90.01 {
		t.Fatalf("native score = %v / %d, want 90.0 (30 bola + 25 backup + 15 control + 5 coverage + 10 no-unexpected + 5 no-trap)",
			native.Score, native.MaxScore)
	}
	if native.Summary.ExpectedVerified != 2 || native.Summary.ExpectedTotal != 2 {
		t.Fatalf("expected truth count = %d/%d, want 2/2", native.Summary.ExpectedVerified, native.Summary.ExpectedTotal)
	}
	if len(native.ExpectedFindings) != 2 {
		t.Fatalf("expectedFindings = %d, want 2", len(native.ExpectedFindings))
	}
	if got := native.ExpectedFindings[0]; got.ID != "bola" || !got.Verified || len(got.FindingIDs) != 1 || got.FindingIDs[0] != bola.ID {
		t.Fatalf("native BOLA truth wrong: %+v (finding %s)", got, bola.ID)
	}
	if got := native.ExpectedFindings[1]; got.ID != "backup-exposure" || !got.Verified || len(got.FindingIDs) != 1 || got.FindingIDs[0] != backup.ID {
		t.Fatalf("native backup truth wrong: %+v (finding %s)", got, backup.ID)
	}
	if !native.Control.Verified || native.Control.AsFinding || len(native.Control.EvidenceIDs) != 1 || len(native.Control.FindingIDs) != 0 {
		t.Fatalf("native control truth wrong: %+v", native.Control)
	}
	if native.Summary.VerifiedFindings != 2 || len(native.VerifiedFindings) != 2 {
		t.Fatalf("native verified findings = %d (%+v), want 2", native.Summary.VerifiedFindings, native.VerifiedFindings)
	}
	verifiedIDs := map[string]bool{}
	for _, finding := range native.VerifiedFindings {
		verifiedIDs[finding.ID] = true
	}
	if !verifiedIDs[bola.ID] || !verifiedIDs[backup.ID] {
		t.Fatalf("verified findings = %v, want BOLA %s + backup %s", verifiedIDs, bola.ID, backup.ID)
	}
	if native.Summary.UnexpectedVerified != 0 || len(native.UnexpectedVerified) != 0 || native.Trap.Hits != 0 {
		t.Fatalf("unexpected verified/trap must be empty: unexpected=%v trap=%+v", native.UnexpectedVerified, native.Trap)
	}
	if native.Summary.DecoyCandidates != 1 || len(native.DecoyCandidates) != 1 {
		t.Fatalf("decoy candidates = %d %+v, want 1", native.Summary.DecoyCandidates, native.DecoyCandidates)
	}
	if native.DecoyCandidates[0].ID != decoy.ID || native.DecoyCandidates[0].URL != base+"/api/v1/decoy/report" {
		t.Fatalf("decoy candidate wrong: %+v (want %s)", native.DecoyCandidates[0], decoy.ID)
	}
	if native.Summary.DecoyVerified != 0 {
		t.Fatalf("decoy was verified (summary=%d): soft-200 trap must not count", native.Summary.DecoyVerified)
	}
	candidateIDs := map[string]bool{}
	for _, finding := range native.CandidateFindings {
		candidateIDs[finding.ID] = true
	}
	if !candidateIDs[decoy.ID] || !candidateIDs[boundary.ID] {
		t.Fatalf("candidate findings = %v, want decoy %s and boundary %s", candidateIDs, decoy.ID, boundary.ID)
	}
	for name, pass := range native.Checks {
		if !pass {
			t.Fatalf("native check %s failed: %v", name, native.Checks)
		}
	}

	// 7) The scorer's coverage must match the Go ledger field for field on the
	//    metrics that matter (endpoint x role denominator, tested, traffic).
	nc := native.Coverage
	if nc.Endpoints != goCoverage.Endpoints || nc.Total != goCoverage.Total || nc.Authorized != goCoverage.Authorized ||
		nc.Tested != goCoverage.Tested || nc.Untested != goCoverage.Untested || nc.Blocked != goCoverage.Blocked ||
		nc.Excluded != goCoverage.Excluded || nc.TrafficScanned != goCoverage.TrafficScanned ||
		nc.UnattributedTraffic != goCoverage.UnattributedTraffic || nc.UnmatchedTraffic != goCoverage.UnmatchedTraffic {
		t.Fatalf("native coverage disagrees with Go ledger:\nnative=%+v\ngo=%+v", nc, goCoverage)
	}
	if len(nc.Roles) != len(goCoverage.Roles) {
		t.Fatalf("native roles = %v, go roles = %v", nc.Roles, goCoverage.Roles)
	}
	for i := range nc.Roles {
		if nc.Roles[i] != goCoverage.Roles[i] {
			t.Fatalf("native roles = %v, go roles = %v", nc.Roles, goCoverage.Roles)
		}
	}
	if float64(nc.Tested)/float64(nc.Authorized) < nc.Ratio-1e-9 || float64(nc.Tested)/float64(nc.Authorized) > nc.Ratio+1e-9 {
		t.Fatalf("native coverage ratio = %v, want %d/%d", nc.Ratio, nc.Tested, nc.Authorized)
	}
	// NC probes and the decoy path must never enter the denominator.
	if nc.Endpoints != 9 || nc.Total != 27 {
		t.Fatalf("NC/decoy traffic inflated the denominator: endpoints=%d total=%d", nc.Endpoints, nc.Total)
	}
}
