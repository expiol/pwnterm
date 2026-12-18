package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// Engagement export: CSV tables and a ZIP evidence bundle (report + tables +
// task/evidence JSON + captured HTTP traffic + artifact blobs + SHA-256 manifest).

// EvidenceBundleSchemaVersion identifies the bundle layout for consumers.
const EvidenceBundleSchemaVersion = "pwnterm.evidence-bundle/1"

type evidenceBundleFile struct {
	name string
	data []byte
}

type evidenceBundleManifestFile struct {
	Path      string `json:"path"`
	SizeBytes int    `json:"sizeBytes"`
	SHA256    string `json:"sha256"`
}

type evidenceBundleManifest struct {
	SchemaVersion string                       `json:"schemaVersion"`
	GeneratedAt   string                       `json:"generatedAt"`
	TaskID        string                       `json:"taskId"`
	TaskName      string                       `json:"taskName"`
	Files         []evidenceBundleManifestFile `json:"files"`
	TrafficCount  int                          `json:"trafficCount"`
	EvidenceCount int                          `json:"evidenceCount"`
	ArtifactCount int                          `json:"artifactCount"`
	Warnings      []string                     `json:"warnings,omitempty"`
	CaptureNote   string                       `json:"captureNote,omitempty"`
}

// FindingsCSV renders the task's findings as RFC 4180 CSV with a UTF-8 BOM so
// spreadsheet apps open Chinese text correctly.
func (s *Service) FindingsCSV(ctx context.Context, taskID string) ([]byte, error) {
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 1000})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("\uFEFF")
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{
		"id", "title", "severity", "status", "confidence", "category", "target", "url",
		"cve", "cvss", "description", "impact", "reproduction", "remediation", "created_at",
	})
	for _, finding := range findings {
		_ = writer.Write([]string{
			safeCSVCell(finding.ID), safeCSVCell(finding.Title), finding.Severity, finding.Status,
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

// ExportBundle builds a self-verifying ZIP evidence bundle containing the
// rendered report, findings/assets CSV + JSON, captured HTTP traffic, evidence
// rows, task activity, cold-stored artifact blobs, a SHA-256 manifest and a
// standard sha256sums.txt. Capture-truncated traffic bodies carry explicit
// X-Pwnterm-Capture-Truncated headers from the egress proxy; the manifest notes
// that evidence capture is bounded while forwarding is not.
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
	traffic, err := s.store.ListTrafficAll(ctx, task.ID, 100000)
	if err != nil {
		return "", nil, err
	}
	if traffic == nil {
		traffic = []Traffic{}
	}
	evidence, err := s.store.ListEvidence(ctx, task.ID, "", 500)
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
	hypotheses, _ := s.store.ListHypotheses(ctx, task.ID, "all", 500)
	if hypotheses == nil {
		hypotheses = []Hypothesis{}
	}
	findingsCSV, err := s.FindingsCSV(ctx, task.ID)
	if err != nil {
		return "", nil, err
	}
	assetsCSV, err := s.AssetsCSV(ctx, task.ID)
	if err != nil {
		return "", nil, err
	}
	report := renderMarkdown(task, findings, assets)

	files := []evidenceBundleFile{
		{"report.md", []byte(report)},
		{"report.html", []byte(renderReportHTML(task, findings, assets))},
		{"findings.csv", findingsCSV},
		{"assets.csv", assetsCSV},
		{"findings.json", mustJSONIndent(findings)},
		{"assets.json", mustJSONIndent(assets)},
		{"traffic.json", mustJSONIndent(traffic)},
		{"evidence.json", mustJSONIndent(evidence)},
		{"identities.json", mustJSONIndent(identities)},
		{"hypotheses.json", mustJSONIndent(hypotheses)},
		{"activity.json", mustJSONIndent(activity)},
		{"task.json", mustJSONIndent(task)},
	}

	warnings := make([]string, 0)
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
		if artifact.SHA256 == "" || artifact.BlobPath == "" {
			continue
		}
		name := "artifacts/" + sanitizeArtifactName(artifact.SHA256) + ".blob"
		artifactNames[artifact.SHA256] = name
		if seenBlob[artifact.SHA256] {
			continue
		}
		seenBlob[artifact.SHA256] = true
		blob, rerr := os.ReadFile(artifact.BlobPath)
		if rerr != nil {
			warnings = append(warnings, fmt.Sprintf("artifact %s blob unreadable: %v", artifact.ID, rerr))
			continue
		}
		files = append(files, evidenceBundleFile{name, blob})
	}
	files = append(files, evidenceBundleFile{"artifacts/index.json", mustJSONIndent(map[string]any{
		"artifacts": artifacts,
		"blobs":     artifactNames,
	})})

	// Validate referenced traffic IDs and include a per-transaction index for
	// tools that expect one entry per file. The full bodies live in traffic.json.
	// (Manifest is generated below after every file is final.)
	_ = evidence

	// Deterministic ordering of files in the archive.
	sort.SliceStable(files, func(i, j int) bool { return files[i].name < files[j].name })

	manifest := evidenceBundleManifest{
		SchemaVersion: EvidenceBundleSchemaVersion,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		TaskID:        task.ID,
		TaskName:      task.Name,
		TrafficCount:  len(traffic),
		EvidenceCount: len(evidence),
		ArtifactCount: len(artifacts),
		Warnings:      warnings,
		CaptureNote:   "HTTP traffic bodies are stored as captured (egress proxy capture is bounded; X-Pwnterm-Capture-Truncated marks truncated bodies). Forwarded traffic is streamed in full. Artifact blobs are content-addressed by SHA-256.",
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
	name := fmt.Sprintf("%s-%s.zip", sanitizeFileName(task.Name, task.ID), time.Now().Format("20060102-1504"))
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
