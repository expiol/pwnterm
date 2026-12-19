package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestFindingsCSVAndBundle(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "export", Name: "报告/导出:测试"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "=HYPERLINK(\"http://evil\")", Severity: "high",
		Target: "example.com", Description: "包含,逗号与\"引号\"", Remediation: "修复",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "SQL 注入", Severity: "critical", Description: "line1\nline2",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "<img src=x onerror=alert(1)>", Severity: "low",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "example.com", Tech: []string{"nginx", "php"}}); err != nil {
		t.Fatal(err)
	}

	data, err := service.FindingsCSV(ctx, task.ID)
	if err != nil {
		t.Fatalf("findings csv: %v", err)
	}
	if !bytes.HasPrefix(data, []byte("\uFEFF")) {
		t.Fatal("CSV should start with a UTF-8 BOM")
	}
	records, err := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\uFEFF")))).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 4 {
		t.Fatalf("records = %d, want 4", len(records))
	}
	if len(records[0]) != 16 {
		t.Fatalf("header columns = %d, want 16", len(records[0]))
	}
	// The verification column is evidence-derived: findings without trusted
	// supporting evidence must be reported as candidates, never as verified.
	for _, record := range records[1:] {
		if record[4] != VerificationCandidate {
			t.Fatalf("finding without verified evidence must be a candidate, got %q (%v)", record[4], record)
		}
	}
	injected := false
	for _, record := range records[1:] {
		if strings.HasPrefix(record[1], "'=") {
			injected = true
		}
	}
	if !injected {
		t.Fatal("spreadsheet formula should be neutralised with a leading quote")
	}

	name, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("bundle: %v", err)
	}
	if !strings.HasSuffix(name, ".zip") || strings.ContainsAny(name, "/\\:*?\"<>|") {
		t.Fatalf("bundle filename not sanitized: %q", name)
	}
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		files[file.Name] = buf.Bytes()
	}
	for _, want := range []string{"report.md", "report.html", "findings.csv", "assets.csv", "activity.json", "task.json"} {
		if _, ok := files[want]; !ok {
			t.Fatalf("bundle missing %s (have %v)", want, keysOf(files))
		}
	}
	if !strings.Contains(string(files["report.md"]), "SQL 注入") {
		t.Fatal("report should include findings")
	}
	if !strings.Contains(string(files["task.json"]), task.ID) {
		t.Fatal("task.json should include the task")
	}
	if !strings.Contains(string(files["report.html"]), "SQL 注入") {
		t.Fatal("html report should include findings")
	}
	if !strings.Contains(string(files["report.html"]), "&lt;img src=x") {
		t.Fatal("html report should escape markup in finding titles")
	}
	if strings.Contains(string(files["report.html"]), "<img src=x onerror") {
		t.Fatal("raw markup leaked into the html report")
	}
}

func keysOf(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for key := range m {
		out = append(out, key)
	}
	return out
}

func TestEvidenceBundleIncludesTrafficArtifactsAndManifest(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "evidence bundle", Name: "Evidence Task"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "evidence.example.test"}); err != nil {
		t.Fatal(err)
	}
	tr, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "POST",
		URL:             "http://evidence.example.test/api/upload?token=secret",
		Path:            "/api/upload",
		StatusCode:      201,
		RequestHeaders:  "Content-Type: application/json\nAuthorization: Bearer super-secret\nX-Pwnterm-Capture-Truncated: true\nX-Pwnterm-Original-Bytes: 409600",
		RequestBody:     `{"captured":"prefix"}`,
		ResponseHeaders: "Content-Type: application/json\nX-Pwnterm-Capture-Truncated: true",
		ResponseBody:    `{"ok":true,"id":42}`,
		Source:          "egress_proxy",
	})
	if err != nil {
		t.Fatalf("AddTraffic: %v", err)
	}
	artifact, err := store.SaveArtifact(ctx, Artifact{TaskID: task.ID, ToolName: "Bash", Kind: "raw_output"}, []byte("raw artifact bytes for evidence"))
	if err != nil {
		t.Fatalf("SaveArtifact: %v", err)
	}

	name, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	if !strings.HasSuffix(name, ".zip") {
		t.Fatalf("name = %q, want .zip", name)
	}
	reader, err := zip.NewReader(bytes.NewReader(bundle), int64(len(bundle)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		files[file.Name] = buf.Bytes()
	}
	for _, want := range []string{
		"report.md", "report.html", "findings.csv", "findings.json", "assets.csv", "assets.json",
		"traffic.json", "evidence.json", "activity.json", "task.json", "artifacts/index.json",
		"manifest.json", "sha256sums.txt", "artifacts/" + artifact.SHA256 + ".blob",
	} {
		if _, ok := files[want]; !ok {
			t.Fatalf("evidence bundle missing %s (have %v)", want, keysOf(files))
		}
	}
	var trafficList []Traffic
	if err := json.Unmarshal(files["traffic.json"], &trafficList); err != nil {
		t.Fatalf("traffic.json decode: %v", err)
	}
	if len(trafficList) != 1 || trafficList[0].ID != tr.ID || trafficList[0].Path != "/api/upload" {
		t.Fatalf("traffic.json = %+v, want recorded exchange", trafficList)
	}
	if !strings.Contains(trafficList[0].ResponseHeaders, "X-Pwnterm-Capture-Truncated: true") {
		t.Fatalf("truncation marker lost in traffic.json: %q", trafficList[0].ResponseHeaders)
	}
	if string(files["artifacts/"+artifact.SHA256+".blob"]) != "raw artifact bytes for evidence" {
		t.Fatalf("artifact blob content mismatch: %q", files["artifacts/"+artifact.SHA256+".blob"])
	}

	var manifest evidenceBundleManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatalf("manifest.json decode: %v", err)
	}
	if manifest.SchemaVersion != EvidenceBundleSchemaVersion || manifest.TaskID != task.ID {
		t.Fatalf("manifest header = %+v", manifest)
	}
	if manifest.TrafficCount != 1 || manifest.ArtifactCount != 1 {
		t.Fatalf("manifest counts traffic=%d artifacts=%d, want 1/1", manifest.TrafficCount, manifest.ArtifactCount)
	}
	if len(manifest.Files) == 0 {
		t.Fatal("manifest has no files")
	}
	manifestPaths := map[string]bool{}
	for _, entry := range manifest.Files {
		manifestPaths[entry.Path] = true
		data, ok := files[entry.Path]
		if !ok {
			t.Fatalf("manifest references missing file %q", entry.Path)
		}
		if entry.SizeBytes != len(data) {
			t.Fatalf("manifest size for %s = %d, actual %d", entry.Path, entry.SizeBytes, len(data))
		}
		if entry.SHA256 != sha256Hex(data) {
			t.Fatalf("manifest SHA-256 for %s = %s, actual %s", entry.Path, entry.SHA256, sha256Hex(data))
		}
	}
	// Every payload file must be covered by both manifest and sha256sums.txt.
	sums := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(files["sha256sums.txt"])), "\n") {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed sha256sums line %q", line)
		}
		sums[parts[1]] = parts[0]
	}
	for path, data := range files {
		if path == "manifest.json" || path == "sha256sums.txt" {
			continue
		}
		if !manifestPaths[path] {
			t.Fatalf("file %s missing from manifest", path)
		}
		if sums[path] != sha256Hex(data) {
			t.Fatalf("sha256sums hash for %s = %q, actual %s", path, sums[path], sha256Hex(data))
		}
	}
}

func TestEvidenceBundleV2ExportAndOfflineVerify(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "bundle v2", Name: "Bundle V2 Task", Scope: []string{"*.acme.test"}})
	if err != nil {
		t.Fatal(err)
	}
	roe := DefaultConservativeRoE(task.IssueKey, []string{"*.acme.test"}, []string{"pay.acme.test"})
	roe.Targets.Ports = []int{80, 443}
	activeRoE, err := store.SaveActiveRoE(ctx, task.ID, roe, "operator", "operator@acme.test")
	if err != nil {
		t.Fatalf("SaveActiveRoE: %v", err)
	}

	largePayload := strings.Repeat("PWNTERM-EVIDENCE-2.0-", 1200)
	ev, err := store.AddEvidence(ctx, Evidence{
		TaskID:     task.ID,
		Kind:       EvidenceHTTP,
		Title:      "BOLA proof response",
		Content:    largePayload,
		SourceTool: "http_request",
		Host:       "api.acme.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if ev.BlobRef == "" {
		t.Fatal("large evidence should be externalized to a CAS blob")
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, VerifiedBy: "operator", Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification operator: %v", err)
	}
	if _, err := store.UpsertObjective(ctx, Objective{TaskID: task.ID, Statement: "Demonstrate cross-tenant read"}); err != nil {
		t.Fatalf("UpsertObjective: %v", err)
	}
	verifiedCrit, err := store.UpsertCriterion(ctx, Criterion{
		ID: "crt_verified", TaskID: task.ID, Statement: "Verified BOLA read", Required: true,
		Status: CriterionVerified, Confidence: 0.95, EvidenceIDs: []string{ev.ID},
	}, "operator")
	if err != nil {
		t.Fatalf("UpsertCriterion verified: %v", err)
	}
	if _, err := store.UpsertCriterion(ctx, Criterion{
		ID: "crt_pending", TaskID: task.ID, Statement: "Privilege escalation", Required: true,
		Status: CriterionPartial, Blocker: "needs admin token",
	}, "operator"); err != nil {
		t.Fatalf("UpsertCriterion pending: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, EvidenceVerification{
		TaskID: task.ID, EvidenceID: ev.ID, CriterionID: verifiedCrit.ID,
		VerifiedBy: "operator", Method: "manual", Result: "verified", Details: "confirmed",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}
	if _, err := store.RecordAttempt(ctx, AttemptRecord{
		TaskID: task.ID, TargetAddr: "api.acme.test", Technique: "controlled_poc", Tool: "http_request",
		Result: "success", NoiseLevel: "low",
	}); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:entry", Dst: "svc:admin", Rel: EdgeReaches,
		EvidenceID: ev.ID, Confidence: 0.9, Verified: true,
	}); err != nil {
		t.Fatalf("RecordAttackEdge: %v", err)
	}
	cleanupTarget := `<script>alert("cleanup")</script>`
	if _, err := store.AddCleanupItem(ctx, CleanupItem{
		TaskID: task.ID, Kind: "file", Target: cleanupTarget, Detail: "remove uploaded web shell",
		CleanupCmd: "rm /tmp/poc.txt", Status: "open",
	}); err != nil {
		t.Fatalf("AddCleanupItem: %v", err)
	}
	if _, err := store.RecordDetectionSignal(ctx, DetectionSignal{
		TaskID: task.ID, Source: "waf", Signal: `<img src=x onerror=alert(1)>`, Target: "api.acme.test",
		Confidence: 0.8, NoiseLevel: "medium",
	}); err != nil {
		t.Fatalf("RecordDetectionSignal: %v", err)
	}

	name, bundle, err := service.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	if !strings.HasSuffix(name, ".zip") {
		t.Fatalf("name = %q", name)
	}
	files := readBundleZip(t, bundle)
	for _, want := range []string{
		"report.md", "report.html", "findings.csv", "findings.json", "assets.csv", "assets.json",
		"traffic.json", "evidence.json", "activity.json", "task.json", "artifacts/index.json",
		"manifest.json", "sha256sums.txt", "roe.json", "objective_criteria.json",
		"evidence_links.json", "verifications.json", "finding_verification.json", "attack_paths.json", "attempts.json",
		"sessions.json", "cleanup_manifest.json", "detections.json", "blobs/" + ev.BlobRef,
	} {
		if _, ok := files[want]; !ok {
			t.Fatalf("bundle missing %s (have %v)", want, keysOf(files))
		}
	}
	var manifest evidenceBundleManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatalf("manifest decode: %v", err)
	}
	if manifest.SchemaVersion != "pwnterm.evidence-bundle/2" || EvidenceBundleSchemaVersion != "pwnterm.evidence-bundle/2" {
		t.Fatalf("schemaVersion = %q (const=%q)", manifest.SchemaVersion, EvidenceBundleSchemaVersion)
	}
	if manifest.RoEVersion != activeRoE.Version || manifest.RoEHash != activeRoE.Hash {
		t.Fatalf("manifest RoE metadata = v%d/%s, want v%d/%s", manifest.RoEVersion, manifest.RoEHash, activeRoE.Version, activeRoE.Hash)
	}
	if manifest.CriteriaSummary.TotalRequired != 2 || manifest.CriteriaSummary.VerifiedRequired != 1 || manifest.CriteriaSummary.RecommendedStatus != ResultSubtypePartial {
		t.Fatalf("criteriaSummary = %+v", manifest.CriteriaSummary)
	}
	for i := 1; i < len(manifest.Files); i++ {
		if manifest.Files[i-1].Path >= manifest.Files[i].Path {
			t.Fatalf("manifest files not sorted: %q >= %q", manifest.Files[i-1].Path, manifest.Files[i].Path)
		}
	}

	reportMD := string(files["report.md"])
	reportHTML := string(files["report.html"])
	for _, needle := range []string{"RoE", activeRoE.Hash, "Verified BOLA read", "Privilege escalation", "partial", "gap", "cleanup", "未观测到告警不代表未被蓝队检测"} {
		if !strings.Contains(strings.ToLower(reportMD), strings.ToLower(needle)) && !strings.Contains(reportMD, needle) {
			t.Fatalf("markdown report missing %q", needle)
		}
	}
	if !strings.Contains(reportHTML, activeRoE.Hash) || !strings.Contains(reportHTML, "未观测到告警不代表未被蓝队检测") {
		t.Fatal("html report missing RoE hash or detection disclaimer")
	}
	if strings.Contains(reportHTML, `<script>alert("cleanup")</script>`) || strings.Contains(reportHTML, "<img src=x onerror=alert(1)>") {
		t.Fatal("raw markup leaked into html report v2")
	}
	if !strings.Contains(reportHTML, "&lt;script&gt;") || !strings.Contains(reportHTML, "&lt;img src=x") {
		t.Fatal("dynamic cleanup/detection values not HTML-escaped")
	}
	// A partial criterion must never be rendered as verified.
	if strings.Contains(reportMD, "Privilege escalation | 否") || strings.Contains(reportHTML, "Privilege escalation</td><td>是</td><td>已验证") {
		t.Fatal("partial criterion rendered as verified")
	}

	zipPath := filepath.Join(t.TempDir(), "bundle.zip")
	if err := os.WriteFile(zipPath, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyBundle(zipPath)
	if err != nil {
		t.Fatalf("VerifyBundle valid bundle: %v (report=%+v)", err, report)
	}
	if !report.Valid || report.SchemaVersion != "pwnterm.evidence-bundle/2" || report.TaskID != task.ID {
		t.Fatalf("unexpected verify report: %+v", report)
	}
	if report.RoEHash != activeRoE.Hash || report.CheckedFiles == 0 || report.VerifiedCriteria != 1 {
		t.Fatalf("verify report counts/hash wrong: %+v", report)
	}
	if len(report.Errors) != 0 {
		t.Fatalf("valid bundle reported errors: %v", report.Errors)
	}

	// Negative 1: single-byte tamper without resealing.
	tampered := cloneBundleFiles(files)
	tampered["report.md"] = append([]byte(nil), tampered["report.md"]...)
	tampered["report.md"][0] ^= 0x01
	writeZipFileAndVerifyInvalid(t, tampered, "sha256 mismatch")

	// Negative 2: delete a payload file.
	deleted := cloneBundleFiles(files)
	delete(deleted, "evidence.json")
	writeZipFileAndVerifyInvalid(t, deleted, "missing")

	// Negative 3: forge verified status on a criterion with no evidence link, resealing checksums.
	forged := cloneBundleFiles(files)
	var oc bundleObjectiveCriteria
	if err := json.Unmarshal(forged["objective_criteria.json"], &oc); err != nil {
		t.Fatal(err)
	}
	for i := range oc.Criteria {
		if oc.Criteria[i].ID == "crt_pending" {
			oc.Criteria[i].Status = CriterionVerified
			oc.Criteria[i].EvidenceIDs = nil
		}
	}
	forged["objective_criteria.json"] = mustIndentForTest(t, oc)
	resealBundleForTest(t, forged)
	writeZipFileAndVerifyInvalid(t, forged, "verified")

	// Negative 4: tamper roe.json scope, resealing checksums but leaving manifest.roeHash stale.
	roeTampered := cloneBundleFiles(files)
	var roeDoc bundleRoEDocument
	if err := json.Unmarshal(roeTampered["roe.json"], &roeDoc); err != nil {
		t.Fatal(err)
	}
	roeDoc.Active.RoE.Targets.Include = append(roeDoc.Active.RoE.Targets.Include, "evil.example")
	roeTampered["roe.json"] = mustIndentForTest(t, roeDoc)
	resealBundleForTest(t, roeTampered)
	writeZipFileAndVerifyInvalid(t, roeTampered, "roe hash mismatch")
}

func readBundleZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(rc)
		_ = rc.Close()
		files[file.Name] = buf.Bytes()
	}
	return files
}

func cloneBundleFiles(files map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(files))
	for name, data := range files {
		out[name] = append([]byte(nil), data...)
	}
	return out
}

func mustIndentForTest(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func resealBundleForTest(t *testing.T, files map[string][]byte) {
	t.Helper()
	var manifest evidenceBundleManifest
	if err := json.Unmarshal(files["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	var payloadNames []string
	for name := range files {
		if name == "manifest.json" || name == "sha256sums.txt" {
			continue
		}
		payloadNames = append(payloadNames, name)
	}
	sort.Strings(payloadNames)
	manifest.Files = nil
	for _, name := range payloadNames {
		manifest.Files = append(manifest.Files, evidenceBundleManifestFile{
			Path: name, SizeBytes: len(files[name]), SHA256: sha256Hex(files[name]),
		})
	}
	files["manifest.json"] = mustIndentForTest(t, manifest)
	var sums bytes.Buffer
	for _, name := range payloadNames {
		fmt.Fprintf(&sums, "%s  %s\n", sha256Hex(files[name]), name)
	}
	files["sha256sums.txt"] = sums.Bytes()
}

func writeZipFileAndVerifyInvalid(t *testing.T, files map[string][]byte, wantSubstr string) {
	t.Helper()
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	writer := zip.NewWriter(&buf)
	for _, name := range names {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.SetMode(0o600)
		entry, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(t.TempDir(), "tampered.zip")
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	report, err := VerifyBundle(zipPath)
	if err == nil {
		t.Fatalf("VerifyBundle unexpectedly succeeded for tampered bundle (report=%+v)", report)
	}
	if report.Valid {
		t.Fatalf("tampered bundle reported Valid=true: %+v", report)
	}
	joined := strings.ToLower(strings.Join(report.Errors, " | "))
	if wantSubstr != "" && !strings.Contains(joined, strings.ToLower(wantSubstr)) {
		t.Fatalf("verification errors = %v, want substring %q", report.Errors, wantSubstr)
	}
}
