package plugin

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/expiol/pwnterm/internal/platform"
)

// ReportDataFromTask builds the read-only report template data model from
// platform rows. Free text is conservatively redacted and trimmed; raw
// request/response and evidence bodies are never exposed to templates.
func ReportDataFromTask(task platform.Task, findings []platform.Finding, assets []platform.Asset, evidence []platform.Evidence) ReportData {
	redact := func(s string) string {
		return platform.RedactText(platform.RedactURL(strings.TrimSpace(s)))
	}
	data := ReportData{
		TaskID:          task.ID,
		TaskIssueKey:    task.IssueKey,
		TaskName:        redact(task.Name),
		TaskGoal:        redact(task.Goal),
		TaskStatus:      task.Status,
		TaskDescription: redact(task.Description),
		GeneratedAt:     time.Now().UTC(),
	}
	for _, f := range findings {
		cvss := ""
		if f.CVSS > 0 {
			cvss = strconv.FormatFloat(f.CVSS, 'f', 1, 64)
		}
		description := redact(f.Description)
		if len(description) > 2000 {
			description = description[:2000] + "…"
		}
		data.Findings = append(data.Findings, ReportFinding{
			Title:       redact(f.Title),
			Severity:    strings.ToUpper(strings.TrimSpace(f.Severity)),
			Status:      strings.TrimSpace(f.Status),
			Target:      redact(f.Target),
			Description: description,
			CVSS:        cvss,
			CVE:         strings.TrimSpace(f.CVE),
		})
	}
	for _, a := range assets {
		data.Assets = append(data.Assets, ReportAsset{
			Type:  strings.TrimSpace(a.Type),
			Value: redact(a.Value),
			Title: redact(a.Title),
			URL:   redact(a.URL),
		})
	}
	for _, e := range evidence {
		data.Evidence = append(data.Evidence, ReportEvidence{
			Title:      redact(e.Title),
			Kind:       strings.TrimSpace(e.Kind),
			SourceTool: redact(e.SourceTool),
			Host:       redact(e.Host),
		})
	}
	return data
}

// RenderInstalledReport is the read-only report content-pack load API: it
// enforces task authorization (enabled + allowedPlugins + plugin allowedTasks),
// re-verifies the package hashes, then renders the declared template from
// platform rows with safe placeholder substitution. It never persists a
// platform Report and never changes the built-in report templates.
func RenderInstalledReport(ctx context.Context, s *Store, ps *platform.Store, id, taskRef string) (string, error) {
	if s == nil || ps == nil {
		return "", fmt.Errorf("plugin store and platform store are required")
	}
	taskRef = strings.TrimSpace(taskRef)
	if taskRef == "" {
		return "", fmt.Errorf("task is required (--task PWN-N): report packs are authorized per task")
	}
	task, err := ps.GetTask(ctx, taskRef)
	if err != nil {
		return "", fmt.Errorf("load task %s: %w", taskRef, err)
	}
	key := NormalizePluginID(id)
	entry, err := s.Get(key)
	if err != nil {
		return "", err
	}
	if err := s.PluginAuthorizedForTask(key, task); err != nil {
		return "", err
	}
	if entry.Kind != KindReport {
		return "", fmt.Errorf("plugin %s is kind %s, not a report content pack", key, entry.Kind)
	}
	if _, err := s.Verify(key); err != nil {
		return "", err
	}
	pkgDir, err := s.PackageDir(entry.ID, entry.Version)
	if err != nil {
		return "", err
	}
	manifestBytes, err := os.ReadFile(filepath.Join(pkgDir, ManifestFileName))
	if err != nil {
		return "", fmt.Errorf("read plugin manifest: %w", err)
	}
	manifest, err := ParseManifest(manifestBytes)
	if err != nil {
		return "", fmt.Errorf("parse plugin manifest: %w", err)
	}
	template, err := ReportTemplateForPath(pkgDir, &manifest)
	if err != nil {
		return "", err
	}
	findings, ferr := ps.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 500})
	if ferr != nil {
		return "", ferr
	}
	assets, aerr := ps.ListAssets(ctx, task.ID, "", 1000)
	if aerr != nil {
		return "", aerr
	}
	evidence, eerr := ps.ListEvidence(ctx, task.ID, "", 500)
	if eerr != nil {
		return "", eerr
	}
	data := ReportDataFromTask(task, findings, assets, evidence)
	return RenderReport(template, &manifest, data)
}
