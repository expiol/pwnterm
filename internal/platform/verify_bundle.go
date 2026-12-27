package platform

import (
	"archive/zip"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// BundleVerifyReport summarizes the outcome of a purely offline evidence
// bundle verification. No database, network or workspace state is consulted.
type BundleVerifyReport struct {
	Valid             bool     `json:"valid"`
	SchemaVersion     string   `json:"schemaVersion"`
	TaskID            string   `json:"taskId"`
	RoEHash           string   `json:"roeHash"`
	CheckedFiles      int      `json:"checkedFiles"`
	VerifiedCriteria  int      `json:"verifiedCriteria"`
	VerifiedFindings  int      `json:"verifiedFindings"`
	CandidateFindings int      `json:"candidateFindings"`
	ChainVerified     bool     `json:"chainVerified"`
	HMACVerified      bool     `json:"hmacVerified"`
	Errors            []string `json:"errors,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
}

type verifyRoEDocument struct {
	SchemaVersion string       `json:"schemaVersion"`
	RoEVersion    int          `json:"roeVersion"`
	RoEHash       string       `json:"roeHash"`
	Active        *RoEVersion  `json:"active"`
	Effective     *RoEVersion  `json:"effective"`
	RoE           *RoEVersion  `json:"roe"`
	Versions      []RoEVersion `json:"versions"`
}

// VerifyBundle performs a strict offline verification of a
// pwnterm.evidence-bundle/2 ZIP archive:
//  1. manifest.json exists and declares schemaVersion pwnterm.evidence-bundle/2;
//  2. manifest.json, sha256sums.txt and the ZIP payload files match 1:1 with
//     exact byte lengths and SHA-256 digests (no extra, missing or altered files);
//  3. the active RoE in roe.json re-canonicalizes to manifest.roeHash;
//  4. every verified Criterion has at least one supports/reproduces link to a
//     real evidence record, has no contradicted verification, and every evidence
//     blobRef resolves to a bundled blobs/<sha256> whose digest matches.
//  5. finding_verification.json is recomputed offline from the bundled
//     findings/evidence/evidence_links/verifications and must match exactly:
//     a finding claimed verified must have at least one supporting evidence
//     item verified by a trusted deterministic_rule/operator row, and a
//     candidate claim must not hide trusted verification. Untrusted
//     verifier_agent rows, the denormalized verification_status column and
//     static verified flags never promote a finding.
//  6. evidence/verification rows must belong to the bundle's task and
//     verifications may only reference bundled evidence.
//
// Any violation sets Valid=false, records specific Errors and returns a
// non-nil error.
func VerifyBundle(zipPath string) (BundleVerifyReport, error) {
	report := BundleVerifyReport{Errors: []string{}, Warnings: []string{}}
	if strings.TrimSpace(zipPath) == "" {
		report.Errors = append(report.Errors, "bundle path is empty")
		return report, fmt.Errorf("evidence bundle verification failed: bundle path is empty")
	}
	archive, err := zip.OpenReader(zipPath)
	if err != nil {
		// os.ErrNotExist and other open failures are reported directly.
		report.Errors = append(report.Errors, fmt.Sprintf("open bundle: %v", err))
		if os.IsNotExist(err) {
			return report, err
		}
		return report, fmt.Errorf("open bundle: %w", err)
	}
	defer archive.Close()

	files := make(map[string][]byte)
	for _, entry := range archive.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		if _, exists := files[entry.Name]; exists {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("duplicate archive entry %q", entry.Name))
			continue
		}
		rc, openErr := entry.Open()
		if openErr != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("open archive entry %s: %v", entry.Name, openErr))
			continue
		}
		data, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("read archive entry %s: %v", entry.Name, readErr))
			continue
		}
		files[entry.Name] = data
	}

	manifestData, ok := files["manifest.json"]
	if !ok {
		report.Errors = appendUnique(report.Errors, "missing manifest.json")
		return failBundleVerify(report)
	}
	var manifest evidenceBundleManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode manifest.json: %v", err))
		return failBundleVerify(report)
	}
	report.SchemaVersion = manifest.SchemaVersion
	report.TaskID = manifest.TaskID
	report.RoEHash = manifest.RoEHash
	if manifest.SchemaVersion != EvidenceBundleSchemaVersion {
		report.Errors = appendUnique(report.Errors,
			fmt.Sprintf("unsupported schemaVersion %q (want %q)", manifest.SchemaVersion, EvidenceBundleSchemaVersion))
	}

	// --- File hash and set correspondence checks -------------------------
	payloadFiles := make(map[string][]byte)
	for name, data := range files {
		if name == "manifest.json" || name == "sha256sums.txt" {
			continue
		}
		payloadFiles[name] = data
	}

	manifestEntries := make(map[string]evidenceBundleManifestFile, len(manifest.Files))
	for _, entry := range manifest.Files {
		if _, dup := manifestEntries[entry.Path]; dup {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("duplicate manifest entry %q", entry.Path))
			continue
		}
		manifestEntries[entry.Path] = entry
	}

	sumsData, hasSums := files["sha256sums.txt"]
	sums := map[string]string{}
	if !hasSums {
		report.Errors = appendUnique(report.Errors, "missing sha256sums.txt")
	} else {
		for lineNo, rawLine := range strings.Split(strings.TrimSpace(string(sumsData)), "\n") {
			line := strings.TrimSpace(rawLine)
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, "  ", 2)
			if len(parts) != 2 || len(parts[0]) != 64 || strings.TrimSpace(parts[1]) == "" {
				report.Errors = appendUnique(report.Errors, fmt.Sprintf("malformed sha256sums line %d", lineNo+1))
				continue
			}
			path := strings.TrimSpace(parts[1])
			if _, dup := sums[path]; dup {
				report.Errors = appendUnique(report.Errors, fmt.Sprintf("duplicate sha256sums entry %q", path))
				continue
			}
			sums[path] = strings.ToLower(strings.TrimSpace(parts[0]))
		}
	}

	// Actual payload files must be registered in both manifest and sums and
	// their size/hash must match exactly.
	for path, data := range payloadFiles {
		actualSHA := sha256Hex(data)
		entry, inManifest := manifestEntries[path]
		if !inManifest {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("file %s is not listed in manifest.json", path))
		} else {
			if entry.SizeBytes != len(data) {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("size mismatch for %s: manifest=%d actual=%d", path, entry.SizeBytes, len(data)))
			}
			if !strings.EqualFold(entry.SHA256, actualSHA) {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("sha256 mismatch for %s: manifest=%s actual=%s", path, entry.SHA256, actualSHA))
			}
		}
		sumHash, inSums := sums[path]
		if !inSums {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("file %s is not listed in sha256sums.txt", path))
		} else if !strings.EqualFold(sumHash, actualSHA) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("sha256 mismatch for %s: sha256sums=%s actual=%s", path, sumHash, actualSHA))
		}
		if inManifest && inSums && !strings.EqualFold(entry.SHA256, sumHash) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("manifest and sha256sums disagree for %s: %s vs %s", path, entry.SHA256, sumHash))
		}
		report.CheckedFiles++
	}

	// Manifest entries must exist and be covered by sha256sums.txt.
	for path, entry := range manifestEntries {
		if path == "manifest.json" || path == "sha256sums.txt" {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("manifest.json must not list itself or sha256sums.txt (%s)", path))
			continue
		}
		data, exists := payloadFiles[path]
		if !exists {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("manifest references missing file %s", path))
			continue
		}
		if entry.SizeBytes != len(data) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("size mismatch for %s: manifest=%d actual=%d", path, entry.SizeBytes, len(data)))
		}
		actualSHA := sha256Hex(data)
		if !strings.EqualFold(entry.SHA256, actualSHA) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("sha256 mismatch for %s: manifest=%s actual=%s", path, entry.SHA256, actualSHA))
		}
		sumHash, inSums := sums[path]
		if !inSums {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("manifest file %s missing from sha256sums.txt", path))
		} else if !strings.EqualFold(sumHash, entry.SHA256) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("manifest and sha256sums disagree for %s: %s vs %s", path, entry.SHA256, sumHash))
		}
	}

	// sha256sums entries must point at real files and be registered in manifest.
	for path, sumHash := range sums {
		if path == "manifest.json" || path == "sha256sums.txt" {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("sha256sums.txt must not list %s", path))
			continue
		}
		data, exists := payloadFiles[path]
		if !exists {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("sha256sums.txt references missing file %s", path))
			continue
		}
		actualSHA := sha256Hex(data)
		if !strings.EqualFold(sumHash, actualSHA) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("sha256 mismatch for %s: sha256sums=%s actual=%s", path, sumHash, actualSHA))
		}
		if _, inManifest := manifestEntries[path]; !inManifest {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("sha256sums file %s missing from manifest.json", path))
		}
	}

	// --- Hash-chained chain-of-custody (+ optional HMAC-SHA256) check -----
	verifyBundleChainOfCustody(&report, manifest, payloadFiles)

	// --- RoE snapshot hash check ------------------------------------------
	if roeData, ok := files["roe.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing roe.json")
	} else {
		var doc verifyRoEDocument
		if err := json.Unmarshal(roeData, &doc); err != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode roe.json: %v", err))
		} else {
			active := doc.Active
			if active == nil {
				active = doc.Effective
			}
			if active == nil {
				active = doc.RoE
			}
			if active == nil {
				report.Errors = appendUnique(report.Errors, "roe.json does not contain an active RoE snapshot")
			} else {
				canonical, err := active.RoE.CanonicalJSON()
				if err != nil {
					report.Errors = appendUnique(report.Errors, fmt.Sprintf("canonicalize roe.json active RoE: %v", err))
				} else {
					computed := sha256Hex(canonical)
					if !strings.EqualFold(computed, strings.TrimSpace(manifest.RoEHash)) {
						report.Errors = appendUnique(report.Errors,
							fmt.Sprintf("roe hash mismatch: manifest.roeHash=%s computed=%s", manifest.RoEHash, computed))
					}
					if strings.TrimSpace(active.Hash) != "" && !strings.EqualFold(active.Hash, computed) {
						report.Errors = appendUnique(report.Errors,
							fmt.Sprintf("roe.json active.hash=%s does not match recomputed RoE hash %s", active.Hash, computed))
					}
				}
				if manifest.RoEVersion != 0 && active.Version != 0 && manifest.RoEVersion != active.Version {
					report.Warnings = appendUnique(report.Warnings,
						fmt.Sprintf("manifest.roeVersion=%d differs from roe.json active.version=%d", manifest.RoEVersion, active.Version))
				}
			}
		}
	}

	// --- Evidence chain reference integrity -------------------------------
	evidenceList := []Evidence{}
	if evData, ok := files["evidence.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing evidence.json")
	} else if err := json.Unmarshal(evData, &evidenceList); err != nil {
		report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode evidence.json: %v", err))
	}
	evidenceByID := make(map[string]Evidence, len(evidenceList))
	for _, ev := range evidenceList {
		if _, dup := evidenceByID[ev.ID]; dup {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("duplicate evidence id %q", ev.ID))
		}
		evidenceByID[ev.ID] = ev
	}

	links := []EvidenceLink{}
	if linksData, ok := files["evidence_links.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing evidence_links.json")
	} else if err := json.Unmarshal(linksData, &links); err != nil {
		report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode evidence_links.json: %v", err))
	}
	for _, link := range links {
		if _, ok := evidenceByID[link.EvidenceID]; !ok {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("evidence_links.json references missing evidence %q (target %s:%s)", link.EvidenceID, link.TargetKind, link.TargetID))
		}
	}

	verifications := []EvidenceVerification{}
	if verData, ok := files["verifications.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing verifications.json")
	} else if err := json.Unmarshal(verData, &verifications); err != nil {
		report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode verifications.json: %v", err))
	}
	for _, ev := range evidenceList {
		if tid := strings.TrimSpace(ev.TaskID); manifest.TaskID != "" && tid != "" && tid != manifest.TaskID {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("evidence %s belongs to task %s, not bundle task %s", ev.ID, tid, manifest.TaskID))
		}
	}
	for _, v := range verifications {
		if tid := strings.TrimSpace(v.TaskID); manifest.TaskID != "" && tid != "" && tid != manifest.TaskID {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("verification %s belongs to task %s, not bundle task %s", v.ID, tid, manifest.TaskID))
		}
		if v.EvidenceID != "" {
			if _, ok := evidenceByID[v.EvidenceID]; !ok {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("verifications.json references missing evidence %q", v.EvidenceID))
			}
		}
	}
	contradictedCriteria := map[string]bool{}
	for _, v := range verifications {
		if strings.EqualFold(strings.TrimSpace(v.Result), "contradicted") && strings.TrimSpace(v.CriterionID) != "" {
			contradictedCriteria[strings.TrimSpace(v.CriterionID)] = true
		}
	}

	// --- Finding verification authority consistency -----------------------
	report.VerifiedFindings, report.CandidateFindings = validateBundleFindingVerification(
		&report, manifest, files, evidenceList, links, verifications)

	criteria := []Criterion{}
	if ocData, ok := files["objective_criteria.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing objective_criteria.json")
	} else {
		var doc bundleObjectiveCriteria
		if err := json.Unmarshal(ocData, &doc); err != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode objective_criteria.json: %v", err))
		} else if doc.Criteria != nil {
			criteria = doc.Criteria
		}
	}

	supportLinksByCriterion := map[string][]EvidenceLink{}
	for _, link := range links {
		if link.TargetKind != "criterion" {
			continue
		}
		if link.Relation == EvidenceRelSupports || link.Relation == EvidenceRelReproduces {
			supportLinksByCriterion[link.TargetID] = append(supportLinksByCriterion[link.TargetID], link)
		}
	}
	for _, c := range criteria {
		if strings.EqualFold(strings.TrimSpace(c.Status), CriterionVerified) {
			report.VerifiedCriteria++
			validLink := false
			for _, link := range supportLinksByCriterion[c.ID] {
				if ev, ok := evidenceByID[link.EvidenceID]; ok && ev.ID != "" {
					validLink = true
					break
				}
			}
			if !validLink {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("criterion %s is marked verified without a supports/reproduces evidence link to a real evidence record", c.ID))
			}
			if contradictedCriteria[c.ID] {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("criterion %s is marked verified but has a contradicted verification record", c.ID))
			}
		}
	}

	// Evidence with externalized CAS blob references must include a matching
	// blobs/<sha256> entry whose bytes hash back to the reference.
	for _, ev := range evidenceList {
		ref := strings.ToLower(strings.TrimSpace(ev.BlobRef))
		if ref == "" {
			continue
		}
		blobPath := "blobs/" + ref
		blobData, ok := files[blobPath]
		if !ok {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("evidence %s references blob %s but %s is missing from the bundle", ev.ID, ref, blobPath))
			continue
		}
		actual := sha256Hex(blobData)
		if !strings.EqualFold(actual, ref) {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("blob %s sha256 mismatch: actual=%s", blobPath, actual))
		}
	}

	if len(report.Errors) > 0 {
		return failBundleVerify(report)
	}
	report.Valid = true
	return report, nil
}

// validateBundleFindingVerification recomputes each finding's read-time
// authority state from the bundled tables (never from the persisted status or
// the denormalized verification_status column) and compares it against the
// exported finding_verification.json. It returns the recomputed verified and
// candidate counts. Any mismatch is appended to report.Errors.
func validateBundleFindingVerification(
	report *BundleVerifyReport,
	manifest evidenceBundleManifest,
	files map[string][]byte,
	evidenceList []Evidence,
	links []EvidenceLink,
	verifications []EvidenceVerification,
) (int, int) {
	findings := []Finding{}
	if data, ok := files["findings.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing findings.json")
	} else if err := json.Unmarshal(data, &findings); err != nil {
		report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode findings.json: %v", err))
	}
	truths := []FindingVerification{}
	if data, ok := files["finding_verification.json"]; !ok {
		report.Errors = appendUnique(report.Errors, "missing finding_verification.json")
	} else if err := json.Unmarshal(data, &truths); err != nil {
		report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode finding_verification.json: %v", err))
	}

	// Rebuild the same task-owned authority ledger the online evaluator uses.
	ledger := &verificationLedger{
		taskID:                  strings.TrimSpace(manifest.TaskID),
		evidence:                map[string]evidenceRecord{},
		linksByFinding:          map[string]map[string]bool{},
		edgeContradictions:      map[string][]string{},
		verificationsByEvidence: map[string][]EvidenceVerification{},
		states:                  map[string]EvidenceTruth{},
	}
	for _, ev := range evidenceList {
		if manifest.TaskID != "" && strings.TrimSpace(ev.TaskID) != "" && strings.TrimSpace(ev.TaskID) != strings.TrimSpace(manifest.TaskID) {
			continue
		}
		ledger.evidence[strings.TrimSpace(ev.ID)] = evidenceRecord{
			findingID: strings.TrimSpace(ev.FindingID), verificationStatus: strings.TrimSpace(ev.VerificationStatus),
		}
	}
	for _, link := range links {
		if link.TargetKind != "finding" || (link.Relation != EvidenceRelSupports && link.Relation != EvidenceRelReproduces) {
			continue
		}
		evidenceID, findingID := strings.TrimSpace(link.EvidenceID), strings.TrimSpace(link.TargetID)
		if findingID == "" || evidenceID == "" {
			continue
		}
		if _, ok := ledger.evidence[evidenceID]; !ok {
			continue
		}
		if ledger.linksByFinding[findingID] == nil {
			ledger.linksByFinding[findingID] = map[string]bool{}
		}
		ledger.linksByFinding[findingID][evidenceID] = true
	}
	for _, v := range verifications {
		if manifest.TaskID != "" && strings.TrimSpace(v.TaskID) != "" && strings.TrimSpace(v.TaskID) != strings.TrimSpace(manifest.TaskID) {
			continue
		}
		if evID := strings.TrimSpace(v.EvidenceID); evID != "" {
			ledger.verificationsByEvidence[evID] = append(ledger.verificationsByEvidence[evID], v)
		}
	}

	truthByID := map[string]FindingVerification{}
	for _, t := range truths {
		id := strings.TrimSpace(t.FindingID)
		if id == "" {
			report.Errors = appendUnique(report.Errors, "finding_verification.json contains an entry without findingId")
			continue
		}
		if _, dup := truthByID[id]; dup {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("finding_verification.json contains duplicate entry for %s", id))
			continue
		}
		truthByID[id] = t
		level := strings.ToLower(strings.TrimSpace(t.Level))
		switch level {
		case VerificationVerified:
			if !t.Verified {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json entry %s has level=verified but verified=false", id))
			}
			if len(t.VerifiedEvidenceIDs) == 0 {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json claims finding %s verified without any verified evidence id", id))
			}
		case VerificationCandidate:
			if t.Verified {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json entry %s has level=candidate but verified=true", id))
			}
			if len(t.VerifiedEvidenceIDs) > 0 {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json marks finding %s candidate but lists verified evidence ids", id))
			}
		default:
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("finding_verification.json entry %s has invalid level %q", id, t.Level))
		}
	}

	verifiedCount, candidateCount := 0, 0
	findingByID := map[string]Finding{}
	for _, f := range findings {
		if _, dup := findingByID[f.ID]; dup {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("findings.json contains duplicate finding %s", f.ID))
			continue
		}
		findingByID[f.ID] = f
		computed := ledger.findingTruth(f)
		if computed.Verified {
			verifiedCount++
		} else {
			candidateCount++
		}
		claimed, ok := truthByID[f.ID]
		if !ok {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("finding_verification.json is missing finding %s", f.ID))
			continue
		}
		claimedLevel := strings.ToLower(strings.TrimSpace(claimed.Level))
		computedLevel := strings.ToLower(strings.TrimSpace(computed.Level))
		if claimed.Verified != computed.Verified || claimedLevel != computedLevel {
			if claimed.Verified && !computed.Verified {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json claims finding %s verified, but bundled evidence/verifications do not support it: %s", f.ID, computed.Reason))
			} else if !claimed.Verified && computed.Verified {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json marks finding %s as candidate, but bundled trusted verification makes it verified", f.ID))
			} else {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("finding_verification.json level for finding %s (%s) disagrees with recomputed authority (%s)", f.ID, claimed.Level, computed.Level))
			}
			continue
		}
		if claimed.Verified {
			computedVerified := map[string]bool{}
			for _, id := range computed.VerifiedEvidenceIDs {
				computedVerified[id] = true
			}
			claimedVerified := map[string]bool{}
			for _, id := range claimed.VerifiedEvidenceIDs {
				claimedVerified[id] = true
				if !computedVerified[id] {
					report.Errors = appendUnique(report.Errors,
						fmt.Sprintf("finding_verification.json claims verified evidence %s for finding %s, but the bundled ledger does not verify it", id, f.ID))
				}
			}
			for id := range computedVerified {
				if !claimedVerified[id] {
					report.Errors = appendUnique(report.Errors,
						fmt.Sprintf("finding_verification.json omits verified evidence %s for finding %s", id, f.ID))
				}
			}
		}
	}
	for id := range truthByID {
		if _, ok := findingByID[id]; !ok {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("finding_verification.json references unknown finding %s", id))
		}
	}
	// If manifest carries finding counters, they must agree with the recomputed
	// authority state (older bundles without these additive fields are tolerated).
	if manifest.FindingCount != 0 || manifest.CandidateFindingCount != 0 || manifest.TotalFindingCount != 0 {
		if manifest.FindingCount != verifiedCount || manifest.CandidateFindingCount != candidateCount || manifest.TotalFindingCount != verifiedCount+candidateCount {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("manifest finding counts (verified=%d candidates=%d total=%d) disagree with recomputed authority (verified=%d candidates=%d total=%d)",
					manifest.FindingCount, manifest.CandidateFindingCount, manifest.TotalFindingCount,
					verifiedCount, candidateCount, verifiedCount+candidateCount))
		}
	}

	validateBundleHybridGraphAndEvidence(report, manifest, files, evidenceList, findingByID, ledger, verifiedCount, candidateCount)
	return verifiedCount, candidateCount
}

// validateBundleHybridGraphAndEvidence verifies v22+ Graph-Native Evidence
// packets (evidence/<id>.json) and the 4-zone TopologySnapshot (topology.json)
// against the recomputed authority ledger so forged verified claims in either
// document fail offline bundle verification.
func validateBundleHybridGraphAndEvidence(
	report *BundleVerifyReport,
	manifest evidenceBundleManifest,
	files map[string][]byte,
	evidenceList []Evidence,
	findingByID map[string]Finding,
	ledger *verificationLedger,
	verifiedCount, candidateCount int,
) {
	hasHybridDocs := false
	bundledEvDocs := map[string][]byte{}
	for name, raw := range files {
		if name == "topology.json" {
			hasHybridDocs = true
			continue
		}
		if strings.HasPrefix(name, "evidence/") && strings.HasSuffix(name, ".json") {
			hasHybridDocs = true
			bundledEvDocs[name] = raw
		}
	}
	if !hasHybridDocs {
		return
	}

	expectedEvPaths := map[string]bool{}
	for _, ev := range evidenceList {
		evID := strings.TrimSpace(ev.ID)
		if evID == "" {
			continue
		}
		if err := ValidateEvidenceID(evID); err != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("evidence.json contains unsafe evidence id %q: %v", evID, err))
			continue
		}
		entryPath := "evidence/" + evID + ".json"
		expectedEvPaths[entryPath] = true
		rawDoc, ok := bundledEvDocs[entryPath]
		if !ok {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("hybrid bundle is missing %s for evidence %s", entryPath, evID))
			continue
		}
		var doc GraphEvidenceDocument
		if err := json.Unmarshal(rawDoc, &doc); err != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode %s: %v", entryPath, err))
			continue
		}
		if doc.SchemaVersion != GraphEvidenceSchemaVersion {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s has unexpected schemaVersion %q", entryPath, doc.SchemaVersion))
		}
		if strings.TrimSpace(doc.ID) != evID {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s id=%q mismatches evidence %s", entryPath, doc.ID, evID))
		}
		if manifest.TaskID != "" && strings.TrimSpace(doc.TaskID) != strings.TrimSpace(manifest.TaskID) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s taskId=%q mismatches manifest taskId %q", entryPath, doc.TaskID, manifest.TaskID))
		}
		if strings.TrimSpace(doc.Payload.SHA256) != strings.TrimSpace(ev.SHA256) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s payload.sha256=%q mismatches evidence.json sha256=%q", entryPath, doc.Payload.SHA256, ev.SHA256))
		}
		if !strings.EqualFold(strings.TrimSpace(doc.Payload.BlobRef), strings.TrimSpace(ev.BlobRef)) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s payload.blobRef=%q mismatches evidence.json blobRef=%q", entryPath, doc.Payload.BlobRef, ev.BlobRef))
		}
		truth := ledger.evidenceTruth(evID)
		if doc.Verification.Truth.Verified != truth.Verified || doc.Verification.Truth.Contradicted != truth.Contradicted {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("%s verification.truth (verified=%v contradicted=%v) disagrees with recomputed authority (verified=%v contradicted=%v)",
					entryPath, doc.Verification.Truth.Verified, doc.Verification.Truth.Contradicted, truth.Verified, truth.Contradicted))
		}
	}
	for entryPath := range bundledEvDocs {
		if !expectedEvPaths[entryPath] {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("bundle contains unreferenced evidence packet %s not present in evidence.json", entryPath))
		}
	}

	if rawTopo, ok := files["topology.json"]; ok {
		var snap TopologySnapshot
		if err := json.Unmarshal(rawTopo, &snap); err != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode topology.json: %v", err))
			return
		}
		if snap.SchemaVersion != TopologySchemaVersion {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("topology.json has unexpected schemaVersion %q", snap.SchemaVersion))
		}
		if manifest.TaskID != "" && strings.TrimSpace(snap.TaskID) != strings.TrimSpace(manifest.TaskID) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("topology.json taskId=%q mismatches manifest taskId %q", snap.TaskID, manifest.TaskID))
		}
		if snap.Summary.VerifiedFindings != verifiedCount || snap.Summary.CandidateFindings != candidateCount {
			report.Errors = appendUnique(report.Errors,
				fmt.Sprintf("topology.json summary finding counts (verified=%d candidates=%d) disagree with recomputed authority (verified=%d candidates=%d)",
					snap.Summary.VerifiedFindings, snap.Summary.CandidateFindings, verifiedCount, candidateCount))
		}
		for _, n := range snap.Nodes {
			if n.Kind != "finding" {
				continue
			}
			fID := strings.TrimPrefix(strings.TrimSpace(n.ID), "fnd:")
			if len(n.FindingIDs) > 0 && strings.TrimSpace(n.FindingIDs[0]) != "" {
				fID = strings.TrimSpace(n.FindingIDs[0])
			}
			f, exists := findingByID[fID]
			if !exists {
				report.Errors = appendUnique(report.Errors, fmt.Sprintf("topology.json finding node %s references unknown finding %q", n.ID, fID))
				continue
			}
			computed := ledger.findingTruth(f)
			if n.Verified != computed.Verified || !strings.EqualFold(strings.TrimSpace(n.VerificationLevel), strings.TrimSpace(computed.Level)) {
				report.Errors = appendUnique(report.Errors,
					fmt.Sprintf("topology.json finding node %s (verified=%v level=%q) disagrees with recomputed authority (verified=%v level=%q)",
						n.ID, n.Verified, n.VerificationLevel, computed.Verified, computed.Level))
			}
		}
	}
}

func failBundleVerify(report BundleVerifyReport) (BundleVerifyReport, error) {
	report.Valid = false
	if len(report.Errors) == 0 {
		report.Errors = append(report.Errors, "bundle verification failed")
	}
	return report, fmt.Errorf("evidence bundle verification failed (%d error(s)): %s",
		len(report.Errors), strings.Join(report.Errors, "; "))
}

func verifyBundleChainOfCustody(report *BundleVerifyReport, manifest evidenceBundleManifest, payloadFiles map[string][]byte) {
	rawChain, ok := payloadFiles[ChainOfCustodyFileName]
	if !ok {
		report.Errors = appendUnique(report.Errors, "missing "+ChainOfCustodyFileName)
		return
	}
	hmacKey := os.Getenv(AuditHMACKeyEnv)
	lines := strings.Split(strings.TrimSpace(string(rawChain)), "\n")
	if len(lines) == 1 && strings.TrimSpace(lines[0]) == "" {
		lines = nil
	}

	expectedPrev := ChainOfCustodyGenesisHash
	seenPaths := map[string]bool{}
	chainOK := true
	hmacOK := hmacKey != ""
	entryIdx := 0

	for lineNo, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		entryIdx++
		var entry ChainOfCustodyEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("decode %s line %d: %v", ChainOfCustodyFileName, lineNo+1, err))
			chainOK = false
			hmacOK = false
			continue
		}
		if entry.Seq != entryIdx {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s line %d seq=%d (want %d)", ChainOfCustodyFileName, lineNo+1, entry.Seq, entryIdx))
			chainOK = false
		}
		if manifest.TaskID != "" && strings.TrimSpace(entry.TaskID) != strings.TrimSpace(manifest.TaskID) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s line %d taskId=%q mismatches manifest taskId %q", ChainOfCustodyFileName, lineNo+1, entry.TaskID, manifest.TaskID))
			chainOK = false
		}
		if !strings.EqualFold(strings.TrimSpace(entry.PrevHash), expectedPrev) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s broken prevHash link at seq %d (%s): got %s want %s", ChainOfCustodyFileName, entry.Seq, entry.Path, entry.PrevHash, expectedPrev))
			chainOK = false
		}
		if entry.Path == ChainOfCustodyFileName || entry.Path == "manifest.json" || entry.Path == "sha256sums.txt" {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s must not reference control file %q", ChainOfCustodyFileName, entry.Path))
			chainOK = false
		}
		if seenPaths[entry.Path] {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s contains duplicate path %q", ChainOfCustodyFileName, entry.Path))
			chainOK = false
		}
		seenPaths[entry.Path] = true

		fileBytes, exists := payloadFiles[entry.Path]
		if !exists {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s references missing file %s", ChainOfCustodyFileName, entry.Path))
			chainOK = false
		} else {
			if entry.SizeBytes != len(fileBytes) {
				report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s size mismatch for %s: chain=%d actual=%d", ChainOfCustodyFileName, entry.Path, entry.SizeBytes, len(fileBytes)))
				chainOK = false
			}
			actualSHA := sha256Hex(fileBytes)
			if !strings.EqualFold(strings.TrimSpace(entry.SHA256), actualSHA) {
				report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s sha256 mismatch for %s: chain=%s actual=%s", ChainOfCustodyFileName, entry.Path, entry.SHA256, actualSHA))
				chainOK = false
			}
		}

		canonical := chainOfCustodyCanonical(entry.Seq, entry.TaskID, entry.Path, entry.SizeBytes, entry.SHA256, entry.PrevHash)
		expectedChainHash := sha256Hex([]byte(canonical))
		if !strings.EqualFold(strings.TrimSpace(entry.ChainHash), expectedChainHash) {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s chainHash mismatch at seq %d (%s): got %s want %s", ChainOfCustodyFileName, entry.Seq, entry.Path, entry.ChainHash, expectedChainHash))
			chainOK = false
		}

		if hmacKey != "" {
			if strings.TrimSpace(entry.HMACSHA256) == "" {
				report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s entry %d (%s) missing hmacSha256 while %s is configured", ChainOfCustodyFileName, entry.Seq, entry.Path, AuditHMACKeyEnv))
				chainOK = false
				hmacOK = false
			} else {
				gotMAC, decErr := hex.DecodeString(strings.TrimSpace(entry.HMACSHA256))
				wantMACHex := hmacSHA256Hex([]byte(hmacKey), []byte(canonical+"|"+expectedChainHash))
				wantMAC, _ := hex.DecodeString(wantMACHex)
				if decErr != nil || !hmac.Equal(gotMAC, wantMAC) {
					report.Errors = appendUnique(report.Errors, fmt.Sprintf("%s hmacSha256 mismatch at seq %d (%s)", ChainOfCustodyFileName, entry.Seq, entry.Path))
					chainOK = false
					hmacOK = false
				}
			}
		}

		if strings.TrimSpace(entry.ChainHash) != "" {
			expectedPrev = strings.ToLower(strings.TrimSpace(entry.ChainHash))
		} else {
			expectedPrev = expectedChainHash
		}
	}

	for path := range payloadFiles {
		if path == ChainOfCustodyFileName {
			continue
		}
		if !seenPaths[path] {
			report.Errors = appendUnique(report.Errors, fmt.Sprintf("file %s is missing from %s", path, ChainOfCustodyFileName))
			chainOK = false
		}
	}

	report.ChainVerified = chainOK
	report.HMACVerified = hmacOK && chainOK
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}
