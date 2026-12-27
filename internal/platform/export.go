package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Engagement export: CSV tables and a ZIP evidence bundle (report + tables +
// task/evidence JSON + captured HTTP traffic + artifact blobs + SHA-256 manifest).

// EvidenceBundleSchemaVersion identifies the bundle layout for consumers.
const (
	EvidenceBundleSchemaVersion = "pwnterm.evidence-bundle/2"
	ChainOfCustodyFileName      = "chain-of-custody.jsonl"
	ChainOfCustodyGenesisHash   = "0000000000000000000000000000000000000000000000000000000000000000"
	AuditHMACKeyEnv             = "PWNTERM_AUDIT_HMAC_KEY"
)

// ChainOfCustodyEntry is one hash-chained audit record inside
// chain-of-custody.jsonl covering a bundled payload file.
type ChainOfCustodyEntry struct {
	Seq        int    `json:"seq"`
	TaskID     string `json:"taskId"`
	Path       string `json:"path"`
	SizeBytes  int    `json:"sizeBytes"`
	SHA256     string `json:"sha256"`
	PrevHash   string `json:"prevHash"`
	ChainHash  string `json:"chainHash"`
	HMACSHA256 string `json:"hmacSha256,omitempty"`
}

func chainOfCustodyCanonical(seq int, taskID, path string, sizeBytes int, fileSHA, prevHash string) string {
	return fmt.Sprintf("%d|%s|%s|%d|%s|%s", seq, taskID, path, sizeBytes, strings.ToLower(strings.TrimSpace(fileSHA)), strings.ToLower(strings.TrimSpace(prevHash)))
}

func hmacSHA256Hex(key, payload []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func buildChainOfCustodyJSONL(taskID string, payloadFiles []evidenceBundleFile, hmacKey string) []byte {
	var buf bytes.Buffer
	prevHash := ChainOfCustodyGenesisHash
	for idx, f := range payloadFiles {
		seq := idx + 1
		fileSHA := sha256Hex(f.data)
		canonical := chainOfCustodyCanonical(seq, taskID, f.name, len(f.data), fileSHA, prevHash)
		chainHash := sha256Hex([]byte(canonical))
		entry := ChainOfCustodyEntry{
			Seq:       seq,
			TaskID:    taskID,
			Path:      f.name,
			SizeBytes: len(f.data),
			SHA256:    fileSHA,
			PrevHash:  prevHash,
			ChainHash: chainHash,
		}
		if hmacKey != "" {
			entry.HMACSHA256 = hmacSHA256Hex([]byte(hmacKey), []byte(canonical+"|"+chainHash))
		}
		raw, err := json.Marshal(entry)
		if err == nil {
			buf.Write(raw)
			buf.WriteByte('\n')
		}
		prevHash = chainHash
	}
	return buf.Bytes()
}

type evidenceBundleFile struct {
	name string
	data []byte
}

type evidenceBundleManifestFile struct {
	Path      string `json:"path"`
	SizeBytes int    `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
}

type bundleCriteriaSummary struct {
	TotalRequired     int    `json:"totalRequired"`
	VerifiedRequired  int    `json:"verifiedRequired"`
	RecommendedStatus string `json:"recommendedStatus"`
}

type evidenceBundleManifest struct {
	SchemaVersion   string                       `json:"schemaVersion"`
	GeneratedAt     string                       `json:"generatedAt"`
	TaskID          string                       `json:"taskId"`
	TaskName        string                       `json:"taskName"`
	RoEVersion      int                          `json:"roeVersion"`
	RoEHash         string                       `json:"roeHash"`
	CriteriaSummary bundleCriteriaSummary        `json:"criteriaSummary"`
	Files           []evidenceBundleManifestFile `json:"files"`
	TrafficCount    int                          `json:"trafficCount"`
	EvidenceCount   int                          `json:"evidenceCount"`
	ArtifactCount   int                          `json:"artifactCount"`
	// Finding counts follow the same evidence-derived semantics as
	// Report.FindingCount: findingCount counts formal verified findings only,
	// candidateFindingCount counts appendix-only unverified candidates and
	// totalFindingCount = findingCount + candidateFindingCount.
	FindingCount          int      `json:"findingCount"`
	CandidateFindingCount int      `json:"candidateFindingCount"`
	TotalFindingCount     int      `json:"totalFindingCount"`
	Warnings              []string `json:"warnings,omitempty"`
	CaptureNote           string   `json:"captureNote,omitempty"`
	// IdentitiesRedacted is always true for bundles produced by this version:
	// identities.json carries header/cookie placeholders instead of live
	// credentials. RedactionNote documents the export redaction policy.
	IdentitiesRedacted bool   `json:"identitiesRedacted"`
	RedactionNote      string `json:"redactionNote,omitempty"`
}

// bundleRoEDocument is the roe.json snapshot: the active RoE version plus the
// immutable version history. The active RoE itself is preserved byte-for-byte
// (canonical JSON) so offline verification can recompute manifest.roeHash;
// free-text audit metadata is redacted with RedactText.
type bundleRoEDocument struct {
	SchemaVersion string       `json:"schemaVersion"`
	RoEVersion    int          `json:"roeVersion"`
	RoEHash       string       `json:"roeHash"`
	Active        RoEVersion   `json:"active"`
	Versions      []RoEVersion `json:"versions"`
}

type bundleObjectiveCriteria struct {
	Objective       *Objective      `json:"objective"`
	Criteria        []Criterion     `json:"criteria"`
	GoalGateVerdict GoalGateVerdict `json:"goalGateVerdict"`
}

type bundleSessionsDocument struct {
	Sessions  []StoredSession  `json:"sessions"`
	Listeners []StoredListener `json:"listeners"`
}

var (
	redactBearerRe = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{6,}`)
	redactSecretRe = regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|session[_-]?id|cookie)\s*[:=]\s*["']?)([^"'\s,;&]+)`)
)

// RedactText removes common credential shapes from free-form audit text while
// keeping the surrounding structure readable.
func RedactText(text string) string {
	if strings.TrimSpace(text) == "" {
		return text
	}
	out := RedactHeaderText(text)
	out = redactBearerRe.ReplaceAllString(out, "${1}<redacted>")
	out = redactSecretRe.ReplaceAllString(out, "${1}<redacted>")
	return out
}

// FindingsCSV renders the task's findings as RFC 4180 CSV with a UTF-8 BOM so
// spreadsheet apps open Chinese text correctly. The verification column is the
// evidence-derived level ("verified" or "candidate"); candidates are never
// marked verified here.
func (s *Service) FindingsCSV(ctx context.Context, taskID string) ([]byte, error) {
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 1000})
	if err != nil {
		return nil, err
	}
	split, err := s.store.SplitFindingsByVerification(ctx, taskID, findings)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("\uFEFF")
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{
		"id", "title", "severity", "status", "verification", "confidence", "category", "target", "url",
		"cve", "cvss", "description", "impact", "reproduction", "remediation", "created_at",
	})
	for _, finding := range findings {
		verification := split.Truths[finding.ID].Level
		if verification == "" {
			if truth, terr := s.store.EvaluateFindingVerification(ctx, finding); terr == nil {
				verification = truth.Level
			}
		}
		if verification == "" {
			verification = VerificationCandidate
		}
		_ = writer.Write([]string{
			safeCSVCell(finding.ID), safeCSVCell(finding.Title), finding.Severity, finding.Status, verification,
			fmt.Sprintf("%.2f", finding.Confidence), safeCSVCell(finding.Category),
			safeCSVCell(finding.Target), safeCSVCell(finding.URL), safeCSVCell(finding.CVE),
			fmt.Sprintf("%.1f", finding.CVSS), safeCSVCell(finding.Description),
			safeCSVCell(finding.Impact), safeCSVCell(finding.Reproduction),
			safeCSVCell(finding.Remediation), finding.CreatedAt.Format(time.RFC3339),
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// AssetsCSV renders the task's asset inventory as CSV.
func (s *Service) AssetsCSV(ctx context.Context, taskID string) ([]byte, error) {
	assets, err := s.store.ListAssets(ctx, taskID, "", 2000)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("\uFEFF")
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"id", "type", "value", "url", "ip", "port", "title", "status_code", "tech", "source", "first_seen", "last_seen"})
	for _, asset := range assets {
		_ = writer.Write([]string{
			asset.ID, asset.Type, safeCSVCell(asset.Value), safeCSVCell(asset.URL), asset.IP,
			fmt.Sprintf("%d", asset.Port), safeCSVCell(asset.Title), fmt.Sprintf("%d", asset.StatusCode),
			strings.Join(asset.Tech, "; "), asset.Source,
			asset.FirstSeenAt.Format(time.RFC3339), asset.LastSeenAt.Format(time.RFC3339),
		})
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (s *Service) listTaskEvidenceLinks(ctx context.Context, taskID string) ([]EvidenceLink, error) {
	rows, err := s.store.ReadDB().QueryContext(ctx, `SELECT l.evidence_id, l.target_kind, l.target_id, l.relation,
		l.confidence, l.created_by, l.created_at
		FROM evidence_links l
		JOIN evidence e ON e.id = l.evidence_id
		WHERE e.task_id = ?
		ORDER BY l.created_at ASC, l.evidence_id ASC, l.target_kind ASC, l.target_id ASC, l.relation ASC`,
		strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceLink
	for rows.Next() {
		var l EvidenceLink
		var created int64
		if err := rows.Scan(&l.EvidenceID, &l.TargetKind, &l.TargetID, &l.Relation, &l.Confidence, &l.CreatedBy, &created); err != nil {
			return nil, err
		}
		l.CreatedAt = fromMS(created)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Service) listTaskVerifications(ctx context.Context, taskID string) ([]EvidenceVerification, error) {
	rows, err := s.store.ReadDB().QueryContext(ctx, `SELECT id, task_id, evidence_id, criterion_id, verifier_run_id,
		verified_by, method, result, details, created_at
		FROM evidence_verifications WHERE task_id = ?
		ORDER BY created_at ASC, id ASC`, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EvidenceVerification
	for rows.Next() {
		var v EvidenceVerification
		var created int64
		if err := rows.Scan(&v.ID, &v.TaskID, &v.EvidenceID, &v.CriterionID, &v.VerifierRunID,
			&v.VerifiedBy, &v.Method, &v.Result, &v.Details, &created); err != nil {
			return nil, err
		}
		v.CreatedAt = fromMS(created)
		out = append(out, v)
	}
	return out, rows.Err()
}

func redactRoEVersion(v RoEVersion) RoEVersion {
	out := v
	out.ProposedBy = RedactText(out.ProposedBy)
	out.ApprovedBy = RedactText(out.ApprovedBy)
	return out
}

// ExportBundle builds a self-verifying ZIP evidence bundle (v2) containing the
// rendered report, findings/assets CSV + JSON, redacted captured HTTP traffic,
// evidence & provenance tables, RoE snapshot/history, objectives/criteria,
// evidence links/verifications, attack paths, attempts, sessions/listeners,
// cleanup manifest, detection signals, cold-stored artifact blobs, a canonical
// SHA-256 manifest and sha256sums.txt. Capture-truncated traffic bodies carry
// explicit X-Pwnterm-Capture-Truncated headers from the egress proxy; the
// manifest notes that evidence capture is bounded while forwarding is not.
func (s *Service) ExportBundle(ctx context.Context, taskID string) (string, []byte, error) {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return "", nil, err
	}
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: task.ID, Limit: 1000})
	if err != nil {
		return "", nil, err
	}
	findings = FilterDuplicates(findings)
	if findings == nil {
		findings = []Finding{}
	}
	sections, serr := s.store.SplitFindingsByVerification(ctx, task.ID, findings)
	if serr != nil {
		return "", nil, serr
	}
	assets, err := s.store.ListAssets(ctx, task.ID, "", 2000)
	if err != nil {
		return "", nil, err
	}
	if assets == nil {
		assets = []Asset{}
	}
	activity, err := s.store.ListActivity(ctx, task.ID, 0, 2000)
	if err != nil {
		return "", nil, err
	}
	if activity == nil {
		activity = []Activity{}
	}
	activity = redactActivitiesForExport(activity)
	trafficRaw, err := s.store.ListTrafficAll(ctx, task.ID, 100000)
	if err != nil {
		return "", nil, err
	}
	traffic := make([]Traffic, 0, len(trafficRaw))
	for _, item := range trafficRaw {
		traffic = append(traffic, RedactTraffic(item))
	}
	evidence, err := s.store.ListEvidence(ctx, task.ID, "", 1000)
	if err != nil {
		return "", nil, err
	}
	if evidence == nil {
		evidence = []Evidence{}
	}
	identities, _ := s.store.ListIdentities(ctx, task.ID)
	if identities == nil {
		identities = []Identity{}
	}
	// Export copies only: raw header values / cookies must never leave the
	// workspace in a shareable bundle. The store rows stay untouched.
	identities = RedactIdentitiesForExport(identities)
	hypotheses, _ := s.store.ListHypotheses(ctx, task.ID, "all", 500)
	if hypotheses == nil {
		hypotheses = []Hypothesis{}
	}
	hypotheses = redactHypothesesForExport(hypotheses)
	findingsCSV, err := s.FindingsCSV(ctx, task.ID)
	if err != nil {
		return "", nil, err
	}
	assetsCSV, err := s.AssetsCSV(ctx, task.ID)
	if err != nil {
		return "", nil, err
	}

	warnings := make([]string, 0)

	// Active RoE + immutable version history.
	activeRoE, roeErr := s.store.GetActiveRoE(ctx, task.ID)
	if roeErr != nil {
		warnings = append(warnings, fmt.Sprintf("load active RoE: %v", roeErr))
	}
	roeHash := activeRoE.RoE.Hash()
	if roeHash == "" {
		roeHash = activeRoE.Hash
	}
	activeRoE.Hash = roeHash
	roeVersions, _ := s.store.ListRoEVersions(ctx, task.ID)
	if roeVersions == nil {
		roeVersions = []RoEVersion{}
	}
	redactedActiveRoE := redactRoEVersion(activeRoE)
	redactedVersions := make([]RoEVersion, 0, len(roeVersions))
	for _, version := range roeVersions {
		redactedVersions = append(redactedVersions, redactRoEVersion(version))
	}
	roeDoc := bundleRoEDocument{
		SchemaVersion: EvidenceBundleSchemaVersion,
		RoEVersion:    activeRoE.Version,
		RoEHash:       roeHash,
		Active:        redactedActiveRoE,
		Versions:      redactedVersions,
	}

	// Objectives, criteria and goal gate.
	var objectivePtr *Objective
	if obj, oerr := s.store.GetObjective(ctx, task.ID); oerr == nil && obj.ID != "" {
		copyObj := obj
		objectivePtr = &copyObj
	}
	criteria, _ := s.store.ListCriteria(ctx, task.ID)
	if criteria == nil {
		criteria = []Criterion{}
	}
	goalGate, _ := s.store.EvaluateGoalGate(ctx, task.ID)
	objectiveCriteriaDoc := bundleObjectiveCriteria{
		Objective:       objectivePtr,
		Criteria:        criteria,
		GoalGateVerdict: goalGate,
	}

	// Evidence chain tables.
	links, lerr := s.listTaskEvidenceLinks(ctx, task.ID)
	if lerr != nil {
		warnings = append(warnings, fmt.Sprintf("list evidence links: %v", lerr))
	}
	if links == nil {
		links = []EvidenceLink{}
	}
	verifications, verr := s.listTaskVerifications(ctx, task.ID)
	if verr != nil {
		warnings = append(warnings, fmt.Sprintf("list evidence verifications: %v", verr))
	}
	if verifications == nil {
		verifications = []EvidenceVerification{}
	}
	paths, _ := s.store.QueryAttackPaths(ctx, task.ID, "", "", 6, 15)
	if paths == nil {
		paths = []AttackPath{}
	}
	attempts, _ := s.store.ListAttempts(ctx, task.ID, 1000)
	if attempts == nil {
		attempts = []AttemptRecord{}
	}
	attempts = redactAttemptsForExport(attempts)
	sessions, _ := s.store.ListStoredSessions(ctx, task.ID)
	if sessions == nil {
		sessions = []StoredSession{}
	}
	sessions = redactSessionsForExport(sessions)
	listeners, _ := s.store.ListStoredListeners(ctx, task.ID)
	if listeners == nil {
		listeners = []StoredListener{}
	}
	listeners = redactListenersForExport(listeners)
	cleanup, _ := s.store.ListCleanupItems(ctx, task.ID, "all")
	if cleanup == nil {
		cleanup = []CleanupItem{}
	}
	cleanup = redactCleanupForExport(cleanup)
	detections, _ := s.store.ListDetectionSignals(ctx, task.ID, 1000)
	if detections == nil {
		detections = []DetectionSignal{}
	}
	detections = redactDetectionsForExport(detections)

	// Best-effort free-text redaction for the task snapshot. The report is
	// rendered from the redacted copy too so goal/description/scope text cannot
	// bypass export redaction.
	exportTask := redactTaskForExport(task)

	extras := reportExtras{
		RoE:         activeRoE,
		Objective:   objectivePtr,
		Criteria:    criteria,
		GoalGate:    goalGate,
		AttackPaths: paths,
		Attempts:    attempts,
		Cleanup:     cleanup,
		Detections:  detections,
	}
	reportExtrasForExport := redactReportExtrasForExport(extras)
	report := renderMarkdownV2(exportTask, sections, assets, reportExtrasForExport)

	// Evidence-derived verification state per finding, exported as its own
	// report JSON so downstream consumers never have to infer verified vs
	// candidate from the workflow status column alone.
	truthIDs := make([]string, 0, len(sections.Truths))
	for id := range sections.Truths {
		truthIDs = append(truthIDs, id)
	}
	sort.Strings(truthIDs)
	truths := make([]FindingVerification, 0, len(truthIDs))
	for _, id := range truthIDs {
		truths = append(truths, sections.Truths[id])
	}

	files := []evidenceBundleFile{
		{"report.md", []byte(report)},
		{"report.html", []byte(renderReportHTMLV2(exportTask, sections, assets, reportExtrasForExport))},
		{"findings.csv", findingsCSV},
		{"assets.csv", assetsCSV},
		{"findings.json", mustJSONIndent(findings)},
		{"finding_verification.json", mustJSONIndent(truths)},
		{"assets.json", mustJSONIndent(assets)},
		{"traffic.json", mustJSONIndent(traffic)},
		{"evidence.json", mustJSONIndent(evidence)},
		{"identities.json", mustJSONIndent(identities)},
		{"hypotheses.json", mustJSONIndent(hypotheses)},
		{"activity.json", mustJSONIndent(activity)},
		{"task.json", mustJSONIndent(exportTask)},
		{"roe.json", mustJSONIndent(roeDoc)},
		{"objective_criteria.json", mustJSONIndent(objectiveCriteriaDoc)},
		{"evidence_links.json", mustJSONIndent(links)},
		{"verifications.json", mustJSONIndent(verifications)},
		{"attack_paths.json", mustJSONIndent(paths)},
		{"attempts.json", mustJSONIndent(attempts)},
		{"sessions.json", mustJSONIndent(bundleSessionsDocument{Sessions: sessions, Listeners: listeners})},
		{"cleanup_manifest.json", mustJSONIndent(cleanup)},
		{"detections.json", mustJSONIndent(detections)},
		{"README.txt", []byte(bundleREADME())},
	}

	seenFile := map[string]bool{}
	for _, file := range files {
		seenFile[file.name] = true
	}
	addFile := func(name string, data []byte) {
		if seenFile[name] {
			return
		}
		seenFile[name] = true
		files = append(files, evidenceBundleFile{name, data})
	}
	addJSON := func(name string, value any) {
		addFile(name, mustJSONIndent(value))
	}

	// Include materialized 4-zone Attack & Network Topology Snapshot.
	if topoSnap, terr := s.store.BuildTopologySnapshot(ctx, task.ID); terr != nil {
		warnings = append(warnings, fmt.Sprintf("build topology snapshot: %v", terr))
	} else {
		topoSnap.TaskName = exportTask.Name
		addJSON("topology.json", topoSnap)
	}

	// Include per-evidence Graph-Native Evidence packets (pwnterm.evidence/1).
	for _, ev := range evidence {
		evID := strings.TrimSpace(ev.ID)
		if evID == "" {
			continue
		}
		if verr := ValidateEvidenceID(evID); verr != nil {
			warnings = append(warnings, fmt.Sprintf("skip unsafe evidence id %q: %v", evID, verr))
			continue
		}
		evDoc, derr := s.store.BuildEvidenceDocument(ctx, task.ID, evID)
		if derr != nil {
			warnings = append(warnings, fmt.Sprintf("build evidence document %s: %v", evID, derr))
			continue
		}
		if ref := strings.ToLower(strings.TrimSpace(ev.BlobRef)); ref != "" {
			evDoc.Payload.BlobRelPath = "blobs/" + ref
		}
		addJSON("evidence/"+evID+".json", evDoc)
	}

	// Include cold-stored raw tool output artifacts (content-addressed blobs).
	artifacts, aerr := s.store.ListArtifacts(ctx, task.ID, 500)
	if aerr != nil {
		warnings = append(warnings, fmt.Sprintf("list artifacts: %v", aerr))
	}
	if artifacts == nil {
		artifacts = []Artifact{}
	}
	artifactNames := make(map[string]string, len(artifacts))
	seenBlob := map[string]bool{}
	for _, artifact := range artifacts {
		if artifact.SHA256 == "" {
			continue
		}
		name := "artifacts/" + sanitizeArtifactName(artifact.SHA256) + ".blob"
		artifactNames[artifact.SHA256] = name
		if seenBlob[artifact.SHA256] {
			continue
		}
		seenBlob[artifact.SHA256] = true
		var blob []byte
		var rerr error
		if artifact.BlobPath != "" {
			blob, rerr = os.ReadFile(artifact.BlobPath)
		}
		if len(blob) == 0 && artifact.SHA256 != "" {
			if data, gerr := s.store.GetBlob(ctx, artifact.SHA256); gerr == nil {
				blob, rerr = data, nil
			} else if rerr == nil {
				rerr = gerr
			}
		}
		if rerr != nil {
			warnings = append(warnings, fmt.Sprintf("artifact %s blob unreadable: %v", artifact.ID, rerr))
			continue
		}
		addFile(name, blob)
	}
	addFile("artifacts/index.json", mustJSONIndent(map[string]any{
		"artifacts": artifacts,
		"blobs":     artifactNames,
	}))

	// Include CAS blobs referenced by externalized evidence records.
	seenEvidenceBlob := map[string]bool{}
	for _, ev := range evidence {
		ref := strings.ToLower(strings.TrimSpace(ev.BlobRef))
		if ref == "" || seenEvidenceBlob[ref] {
			continue
		}
		seenEvidenceBlob[ref] = true
		blob, gerr := s.store.GetBlob(ctx, ref)
		if gerr != nil {
			warnings = append(warnings, fmt.Sprintf("evidence %s blob %s unreadable: %v", ev.ID, ref, gerr))
			continue
		}
		addFile("blobs/"+ref, blob)
	}

	// Deterministic ordering of payload files in the archive.
	sort.SliceStable(files, func(i, j int) bool { return files[i].name < files[j].name })

	// Append hash-chained audit ledger (plus HMAC-SHA256 when PWNTERM_AUDIT_HMAC_KEY is set).
	chainData := buildChainOfCustodyJSONL(task.ID, files, os.Getenv(AuditHMACKeyEnv))
	files = append(files, evidenceBundleFile{ChainOfCustodyFileName, chainData})
	sort.SliceStable(files, func(i, j int) bool { return files[i].name < files[j].name })

	criteriaSummary := bundleCriteriaSummary{
		TotalRequired:     goalGate.TotalRequired,
		VerifiedRequired:  goalGate.VerifiedRequired,
		RecommendedStatus: goalGate.RecommendedStatus,
	}
	manifest := evidenceBundleManifest{
		SchemaVersion:         EvidenceBundleSchemaVersion,
		GeneratedAt:           time.Now().UTC().Format(time.RFC3339),
		TaskID:                task.ID,
		TaskName:              exportTask.Name,
		RoEVersion:            activeRoE.Version,
		RoEHash:               roeHash,
		CriteriaSummary:       criteriaSummary,
		TrafficCount:          len(traffic),
		EvidenceCount:         len(evidence),
		ArtifactCount:         len(artifacts),
		FindingCount:          sections.VerifiedCount(),
		CandidateFindingCount: sections.CandidateCount(),
		TotalFindingCount:     sections.Total(),
		Warnings:              warnings,
		CaptureNote:           "HTTP traffic bodies are stored as captured and credential-bearing headers/query parameters are redacted (egress proxy capture is bounded; X-Pwnterm-Capture-Truncated marks truncated bodies). Forwarded traffic is streamed in full. Artifact and evidence blobs are content-addressed by SHA-256.",
		IdentitiesRedacted:    true,
		RedactionNote:         bundleRedactionNote,
	}
	for _, file := range files {
		manifest.Files = append(manifest.Files, evidenceBundleManifestFile{
			Path:      file.name,
			SizeBytes: len(file.data),
			SHA256:    sha256Hex(file.data),
		})
	}
	manifestJSON := mustJSONIndent(manifest)
	files = append(files, evidenceBundleFile{"manifest.json", manifestJSON})

	var sums bytes.Buffer
	for _, file := range files {
		if file.name == "manifest.json" || file.name == "sha256sums.txt" {
			continue
		}
		fmt.Fprintf(&sums, "%s  %s\n", sha256Hex(file.data), file.name)
	}
	files = append(files, evidenceBundleFile{"sha256sums.txt", sums.Bytes()})

	// Sort the complete archive entry list lexicographically for canonical output.
	sort.SliceStable(files, func(i, j int) bool { return files[i].name < files[j].name })

	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	for _, file := range files {
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		header.SetMode(0o600)
		entry, err := archive.CreateHeader(header)
		if err != nil {
			_ = archive.Close()
			return "", nil, err
		}
		if _, err := entry.Write(file.data); err != nil {
			_ = archive.Close()
			return "", nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return "", nil, err
	}
	name := fmt.Sprintf("%s-%s.zip", sanitizeFileName(exportTask.Name, task.ID), time.Now().Format("20060102-1504"))
	return name, buf.Bytes(), nil
}

func sanitizeArtifactName(sha string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(sha)) {
		if (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func safeCSVCell(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

func mustJSONIndent(value any) []byte {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return []byte("null")
	}
	return encoded
}

func sanitizeFileName(name, fallback string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = fallback
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r == '/' || r == '\\' || r == ':' || r == '*' || r == '?' || r == '"' || r == '<' || r == '>' || r == '|':
			b.WriteRune('-')
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		out = fallback
	}
	runes := []rune(out)
	if len(runes) > 60 {
		out = string(runes[:60])
	}
	return out
}
