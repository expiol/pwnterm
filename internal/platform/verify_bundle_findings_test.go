package platform

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestVerifyBundleFindingVerificationAuthority covers requirement E: a bundle
// tampered to claim a finding verified without a trusted verification record
// (or a trusted record downgraded to an untrusted verifier) must fail offline
// verification even after manifest/sha256 resealing.
func TestVerifyBundleFindingVerificationAuthority(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "bundle finding authority", Name: "Bundle Finding Authority"})
	if err != nil {
		t.Fatal(err)
	}

	// 1. A genuinely verified finding.
	verifiedFinding, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Verified BOLA", Severity: SeverityHigh, Status: FindingConfirmed,
	})
	if err != nil {
		t.Fatal(err)
	}
	verifiedEv := addAuthorityEvidence(t, store, task.ID, "verified bundle proof")
	linkFindingEvidence(t, store, verifiedFinding.ID, verifiedEv.ID)
	verifyEvidence(t, store, task.ID, verifiedEv.ID, "operator", "verified")

	// 2. A candidate backed only by evidence that an LLM verifier_agent claimed
	// verified (advisory, non-authoritative).
	candidateFinding, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Candidate BOLA", Severity: SeverityHigh, Status: FindingCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	candidateEv := addAuthorityEvidence(t, store, task.ID, "candidate bundle proof")
	linkFindingEvidence(t, store, candidateFinding.ID, candidateEv.ID)
	verifyEvidence(t, store, task.ID, candidateEv.ID, "verifier_agent", "verified")

	_, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	files := readBundleZip(t, bundle)
	if _, ok := files["finding_verification.json"]; !ok {
		t.Fatal("bundle missing finding_verification.json")
	}
	// Sanity: the untampered bundle verifies and reports 1 verified / 1 candidate.
	validPath := filepath.Join(t.TempDir(), "valid.zip")
	if err := os.WriteFile(validPath, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyBundle(validPath)
	if err != nil || !report.Valid {
		t.Fatalf("valid bundle failed verification: %+v (err %v)", report, err)
	}
	if report.VerifiedFindings != 1 || report.CandidateFindings != 1 {
		t.Fatalf("verify counts = verified %d candidate %d, want 1/1", report.VerifiedFindings, report.CandidateFindings)
	}

	// Negative A: tamper finding_verification.json to claim the candidate is
	// verified (with an evidence id that only has a verifier_agent row), reseal.
	tamperedTruth := cloneBundleFiles(files)
	var truths []FindingVerification
	if err := json.Unmarshal(tamperedTruth["finding_verification.json"], &truths); err != nil {
		t.Fatal(err)
	}
	for i := range truths {
		if truths[i].FindingID == candidateFinding.ID {
			truths[i].Verified = true
			truths[i].Level = VerificationVerified
			truths[i].VerifiedEvidenceIDs = []string{candidateEv.ID}
			truths[i].VerifiedBy = []string{"verifier_agent"}
			truths[i].Reason = "tampered"
		}
	}
	tamperedTruth["finding_verification.json"] = mustIndentForTest(t, truths)
	resealBundleForTest(t, tamperedTruth)
	writeZipFileAndVerifyInvalid(t, tamperedTruth, "finding_verification.json claims finding")

	// Negative B: downgrade the trusted operator row in verifications.json to an
	// untrusted verifier_agent while leaving finding_verification.json claiming
	// verified. The recomputed ledger is candidate -> mismatch.
	downgraded := cloneBundleFiles(files)
	var verifications []EvidenceVerification
	if err := json.Unmarshal(downgraded["verifications.json"], &verifications); err != nil {
		t.Fatal(err)
	}
	for i := range verifications {
		if verifications[i].EvidenceID == verifiedEv.ID && TrustedVerificationAuthority(verifications[i].VerifiedBy) {
			verifications[i].VerifiedBy = "verifier_agent"
		}
	}
	downgraded["verifications.json"] = mustIndentForTest(t, verifications)
	resealBundleForTest(t, downgraded)
	writeZipFileAndVerifyInvalid(t, downgraded, "do not support it")

	// Negative C: forge the denormalized evidence.verification_status column and
	// the truth entry together without a trusted verification row. The ledger
	// ignores the column, so the claim still fails.
	columnForged := cloneBundleFiles(files)
	var evList []Evidence
	if err := json.Unmarshal(columnForged["evidence.json"], &evList); err != nil {
		t.Fatal(err)
	}
	for i := range evList {
		if evList[i].ID == candidateEv.ID {
			evList[i].VerificationStatus = "verified"
			evList[i].Trust = TrustTarget
		}
	}
	columnForged["evidence.json"] = mustIndentForTest(t, evList)
	var forgedTruths []FindingVerification
	if err := json.Unmarshal(columnForged["finding_verification.json"], &forgedTruths); err != nil {
		t.Fatal(err)
	}
	for i := range forgedTruths {
		if forgedTruths[i].FindingID == candidateFinding.ID {
			forgedTruths[i].Verified = true
			forgedTruths[i].Level = VerificationVerified
			forgedTruths[i].VerifiedEvidenceIDs = []string{candidateEv.ID}
		}
	}
	columnForged["finding_verification.json"] = mustIndentForTest(t, forgedTruths)
	resealBundleForTest(t, columnForged)
	writeZipFileAndVerifyInvalid(t, columnForged, "finding_verification.json claims finding")

	// Negative D: remove finding_verification.json entirely, reseal.
	missingTruth := cloneBundleFiles(files)
	delete(missingTruth, "finding_verification.json")
	resealBundleForTest(t, missingTruth)
	writeZipFileAndVerifyInvalid(t, missingTruth, "finding_verification.json")

	// Negative E: manifest finding counters inflated after resealing.
	inflated := cloneBundleFiles(files)
	var manifest evidenceBundleManifest
	if err := json.Unmarshal(inflated["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	manifest.FindingCount = 2
	manifest.TotalFindingCount = 2
	manifest.CandidateFindingCount = 0
	inflated["manifest.json"] = mustIndentForTest(t, manifest)
	resealBundleForTest(t, inflated)
	writeZipFileAndVerifyInvalid(t, inflated, "manifest finding counts")

	// Ensure the original candidate truth still says candidate and verified is
	// not confused with the untrusted verifier_agent claim.
	var originalTruths []FindingVerification
	if err := json.Unmarshal(files["finding_verification.json"], &originalTruths); err != nil {
		t.Fatal(err)
	}
	for _, truth := range originalTruths {
		if truth.FindingID == candidateFinding.ID && truth.Verified {
			t.Fatalf("candidate truth must not be verified: %+v", truth)
		}
		if truth.FindingID == verifiedFinding.ID && !truth.Verified {
			t.Fatalf("verified truth lost: %+v", truth)
		}
	}
	if !strings.Contains(string(files["report.md"]), "附录：未验证候选") {
		t.Fatalf("report.md missing candidate appendix:\n%s", files["report.md"])
	}
	csvText := string(files["findings.csv"])
	if !strings.Contains(csvText, "Verified BOLA") || !strings.Contains(csvText, "Candidate BOLA") ||
		!strings.Contains(csvText, ",candidate,") || !strings.Contains(csvText, ",verified,") {
		t.Fatalf("findings.csv must label verification per row (candidate/verified):\n%s", csvText)
	}
}
