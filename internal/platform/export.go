package platform

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Engagement export: CSV tables and a ZIP bundle (report + tables + task JSON).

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

// ExportBundle builds a ZIP containing the rendered report, findings/assets CSV,
// the task record and the activity timeline.
func (s *Service) ExportBundle(ctx context.Context, taskID string) (string, []byte, error) {
	task, err := s.store.GetTask(ctx, taskID)
	if err != nil {
		return "", nil, err
	}
	findings, err := s.store.ListFindings(ctx, FindingFilter{TaskID: taskID, Limit: 1000})
	if err != nil {
		return "", nil, err
	}
	findings = FilterDuplicates(findings)
	assets, err := s.store.ListAssets(ctx, taskID, "", 2000)
	if err != nil {
		return "", nil, err
	}
	activity, err := s.store.ListActivity(ctx, taskID, 0, 1000)
	if err != nil {
		return "", nil, err
	}
	if activity == nil {
		activity = []Activity{}
	}
	findingsCSV, err := s.FindingsCSV(ctx, taskID)
	if err != nil {
		return "", nil, err
	}
	assetsCSV, err := s.AssetsCSV(ctx, taskID)
	if err != nil {
		return "", nil, err
	}
	report := renderMarkdown(task, findings, assets)

	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	files := []struct {
		name string
		data []byte
	}{
		{"report.md", []byte(report)},
		{"report.html", []byte(renderReportHTML(task, findings, assets))},
		{"findings.csv", findingsCSV},
		{"assets.csv", assetsCSV},
		{"activity.json", mustJSONIndent(activity)},
		{"task.json", mustJSONIndent(task)},
	}
	for _, file := range files {
		entry, err := archive.Create(file.name)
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
