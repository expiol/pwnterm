package platform

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// BundleVerifyReport summarizes the outcome of a purely offline evidence
// bundle verification. No database, network or workspace state is consulted.
type BundleVerifyReport struct {
	Valid            bool     `json:"valid"`
	SchemaVersion    string   `json:"schemaVersion"`
	TaskID           string   `json:"taskId"`
	RoEHash          string   `json:"roeHash"`
	CheckedFiles     int      `json:"checkedFiles"`
	VerifiedCriteria int      `json:"verifiedCriteria"`
	Errors           []string `json:"errors,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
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
	contradictedCriteria := map[string]bool{}
	for _, v := range verifications {
		if strings.EqualFold(strings.TrimSpace(v.Result), "contradicted") && strings.TrimSpace(v.CriterionID) != "" {
			contradictedCriteria[strings.TrimSpace(v.CriterionID)] = true
		}
	}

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

func failBundleVerify(report BundleVerifyReport) (BundleVerifyReport, error) {
	report.Valid = false
	if len(report.Errors) == 0 {
		report.Errors = append(report.Errors, "bundle verification failed")
	}
	return report, fmt.Errorf("evidence bundle verification failed (%d error(s)): %s",
		len(report.Errors), strings.Join(report.Errors, "; "))
}

func appendUnique(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}
