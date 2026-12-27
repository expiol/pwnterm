package platform

import (
	"context"
	"strings"
	"testing"
)

// TestReportTemplatePresets covers standard/executive/technical report preset
// selection, their content differences and the executive no-leak guarantees.
func TestReportTemplatePresets(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name: "Template Task",
		Goal: "Assess api.example.test with password=GOAL_SECRET_123",
		Scope: []string{
			"api.example.test",
			"https://api.example.test/admin?token=SCOPE_SECRET_123",
		},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// A verified finding whose self-authored fields carry raw request/response
	// and secret-looking text. Standard/technical keep them as PoC evidence;
	// executive must never echo them.
	verified, err := store.CreateFinding(ctx, Finding{
		TaskID:       task.ID,
		Title:        "Verified auth bypass <script>alert(1)</script>",
		Severity:     SeverityCritical,
		Status:       FindingConfirmed,
		Target:       "api.example.test",
		URL:          "https://api.example.test/admin?token=URL_SECRET_123",
		Description:  "DESCRIPTION_SECRET_123 internal reasoning",
		Impact:       "Complete admin takeover. Authorization: Bearer IMPACT_SECRET_123",
		Reproduction: "curl -H 'Authorization: Bearer REPRO_SECRET_123' https://api.example.test/admin",
		Remediation:  "Rotate credentials; Cookie: sid=REMEDIATION_SECRET_123",
		Request:      "GET /admin HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer REQUEST_SECRET_123\r\nCookie: sid=REQUEST_COOKIE_SECRET_123",
		Response:     "HTTP/1.1 200 OK\r\nSet-Cookie: sid=RESPONSE_SECRET_123\r\n\r\nRESPONSE_BODY_SECRET_123",
		CVSS:         9.8,
		CVE:          "CVE-2026-4242",
	})
	if err != nil {
		t.Fatalf("CreateFinding verified: %v", err)
	}
	evidence := addAuthorityEvidence(t, store, task.ID, "Verified auth bypass evidence")
	linkFindingEvidence(t, store, verified.ID, evidence.ID)
	verifyEvidence(t, store, task.ID, evidence.ID, "operator", "verified")

	// An unverified candidate that must stay out of the executive findings
	// summary (count only) and out of the formal verified section.
	candidate, err := store.CreateFinding(ctx, Finding{
		TaskID:       task.ID,
		Title:        "Candidate exposed admin panel",
		Severity:     SeverityHigh,
		Status:       FindingCandidate,
		Target:       "api.example.test",
		Description:  "CANDIDATE_DESCRIPTION_SECRET_123",
		Impact:       "CANDIDATE_IMPACT_SECRET_123",
		Reproduction: "CANDIDATE_REPRO_SECRET_123",
		Request:      "GET /candidate HTTP/1.1\r\nAuthorization: Bearer CANDIDATE_REQUEST_SECRET_123",
		Response:     "HTTP/1.1 200 OK\r\nCANDIDATE_RESPONSE_SECRET_123",
		CVSS:         7.5,
	})
	if err != nil {
		t.Fatalf("CreateFinding candidate: %v", err)
	}

	// Additional evidence body with a secret-like payload; executive must not
	// dump evidence content (the technical inventory lists metadata only).
	if _, err := store.AddEvidence(ctx, Evidence{
		TaskID: task.ID, Kind: EvidenceHTTP, Title: "Evidence body with secret",
		Content: "EVIDENCE_BODY_SECRET_123 response body", SourceTool: "http_request", Host: "api.example.test",
	}); err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := store.UpsertAsset(ctx, Asset{TaskID: task.ID, Type: AssetDomain, Value: "api.example.test"}); err != nil {
		t.Fatalf("UpsertAsset: %v", err)
	}
	if _, err := store.RecordAttackEdge(ctx, AttackEdge{
		TaskID: task.ID, Src: "asset:api", Dst: "svc:admin", Rel: EdgeReaches,
		EvidenceID: evidence.ID, Confidence: 0.9, Verified: true,
	}); err != nil {
		t.Fatalf("RecordAttackEdge: %v", err)
	}

	// Template helper validation.
	if got := AllowedReportTemplates(); strings.Join(got, ",") != "standard,executive,technical,hackerone,bugcrowd" {
		t.Fatalf("AllowedReportTemplates() = %v", got)
	}
	for input, want := range map[string]string{"": ReportTemplateStandard, " STANDARD ": ReportTemplateStandard, "Executive": ReportTemplateExecutive, "technical": ReportTemplateTechnical} {
		got, nerr := NormalizeReportTemplate(input)
		if nerr != nil || got != want {
			t.Fatalf("NormalizeReportTemplate(%q) = %q, %v; want %q", input, got, nerr, want)
		}
	}

	// GenerateReport keeps its historical standard behavior.
	defaultReport, err := service.GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport: %v", err)
	}
	if defaultReport.Format != "markdown" || defaultReport.FindingCount != 1 {
		t.Fatalf("default report format/count = %q/%d", defaultReport.Format, defaultReport.FindingCount)
	}
	if defaultReport.Title != task.Name+" — 渗透测试报告" {
		t.Fatalf("default report title = %q", defaultReport.Title)
	}
	for _, want := range []string{"已验证漏洞详情", "附录：未验证候选", "CVE-2026-4242", "REQUEST_SECRET_123", "RESPONSE_BODY_SECRET_123", "Verified auth bypass"} {
		if !strings.Contains(defaultReport.Content, want) {
			t.Fatalf("standard report missing %q", want)
		}
	}

	explicitStandard, err := service.GenerateReportWithOptions(ctx, task.ID, "markdown", ReportOptions{Template: " STANDARD "})
	if err != nil {
		t.Fatalf("GenerateReportWithOptions standard: %v", err)
	}
	if explicitStandard.Title != defaultReport.Title || explicitStandard.FindingCount != defaultReport.FindingCount {
		t.Fatalf("explicit standard differs from default: %+v vs %+v", explicitStandard, defaultReport)
	}

	// Unknown template fails clearly and does not persist a report.
	before, err := store.ListReports(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("ListReports: %v", err)
	}
	if _, err := service.GenerateReportWithOptions(ctx, task.ID, "markdown", ReportOptions{Template: "fancy"}); err == nil ||
		!strings.Contains(err.Error(), "unknown report template") || !strings.Contains(err.Error(), "standard, executive, technical") {
		t.Fatalf("unknown template error = %v", err)
	}
	after, err := store.ListReports(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("ListReports after unknown template: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("unknown template persisted a report: %d -> %d", len(before), len(after))
	}

	execSecrets := []string{
		"GOAL_SECRET_123", "SCOPE_SECRET_123", "URL_SECRET_123",
		"DESCRIPTION_SECRET_123", "IMPACT_SECRET_123", "REPRO_SECRET_123", "REMEDIATION_SECRET_123",
		"REQUEST_SECRET_123", "REQUEST_COOKIE_SECRET_123", "RESPONSE_SECRET_123", "RESPONSE_BODY_SECRET_123",
		"CANDIDATE_DESCRIPTION_SECRET_123", "CANDIDATE_IMPACT_SECRET_123", "CANDIDATE_REPRO_SECRET_123",
		"CANDIDATE_REQUEST_SECRET_123", "CANDIDATE_RESPONSE_SECRET_123",
		"EVIDENCE_BODY_SECRET_123",
	}
	execBanned := append([]string{
		"<pre",
		"复现步骤", // only appears in the limitations disclaimer, not as a field
	}, execSecrets...)

	// Executive Markdown.
	execMD, err := service.GenerateReportWithOptions(ctx, task.ID, "markdown", ReportOptions{Template: ReportTemplateExecutive})
	if err != nil {
		t.Fatalf("executive markdown: %v", err)
	}
	if execMD.Format != "markdown" || execMD.FindingCount != 1 {
		t.Fatalf("executive markdown format/count = %q/%d", execMD.Format, execMD.FindingCount)
	}
	if !strings.Contains(execMD.Title, "Executive Summary") {
		t.Fatalf("executive title = %q", execMD.Title)
	}
	for _, want := range []string{
		"Executive Summary", "模板：executive", "1. 评估范围", "api.example.test",
		"Verified auth bypass", "严重", "9.8", "CVE-2026-4242",
		"关键影响", "修复建议", "Complete admin takeover.", "Rotate credentials",
		"未验证候选 **1** 条", "不是已确认漏洞", "Limitations", "<redacted>",
	} {
		if !strings.Contains(execMD.Content, want) {
			t.Fatalf("executive markdown missing %q:\n%s", want, execMD.Content)
		}
	}
	for _, banned := range execBanned {
		if strings.Contains(execMD.Content, banned) {
			t.Fatalf("executive markdown leaked forbidden text %q:\n%s", banned, execMD.Content)
		}
	}
	// Executive HTML.
	execHTML, err := service.GenerateReportWithOptions(ctx, task.ID, "html", ReportOptions{Template: ReportTemplateExecutive})
	if err != nil {
		t.Fatalf("executive html: %v", err)
	}
	if execHTML.Format != "html" || execHTML.FindingCount != 1 {
		t.Fatalf("executive html format/count = %q/%d", execHTML.Format, execHTML.FindingCount)
	}
	for _, want := range []string{
		"<html", "Executive Summary", "模板 executive", "Verified auth bypass",
		"CVE-2026-4242", "9.8", "未验证候选", "不是已确认漏洞", "Limitations", "&lt;script&gt;",
	} {
		if !strings.Contains(execHTML.Content, want) {
			t.Fatalf("executive html missing %q", want)
		}
	}
	for _, banned := range execBanned {
		if strings.Contains(execHTML.Content, banned) {
			t.Fatalf("executive html leaked forbidden text %q", banned)
		}
	}
	if strings.Contains(execHTML.Content, "<script>alert(1)</script>") {
		t.Fatal("executive html did not escape the verified finding title")
	}

	// Technical Markdown: the standard report plus technical appendices.
	techMD, err := service.GenerateReportWithOptions(ctx, task.ID, "markdown", ReportOptions{Template: ReportTemplateTechnical})
	if err != nil {
		t.Fatalf("technical markdown: %v", err)
	}
	if techMD.Format != "markdown" || techMD.FindingCount != 1 {
		t.Fatalf("technical markdown format/count = %q/%d", techMD.Format, techMD.FindingCount)
	}
	for _, want := range []string{
		"模板：technical", "已验证漏洞详情", "未验证候选",
		"证据清单 (Evidence Inventory)", "证据验证记录 (Evidence Verifications)",
		"覆盖度摘要 (Coverage)", "攻击路径证据索引 (Attack Path Evidence Index)",
		evidence.ID, evidence.Title, "Verified auth bypass", "Candidate exposed admin panel",
		"CVE-2026-4242", "REQUEST_SECRET_123", // standard detailed report remains in technical
	} {
		if !strings.Contains(techMD.Content, want) {
			t.Fatalf("technical markdown missing %q:\n%s", want, techMD.Content)
		}
	}

	// Technical HTML.
	techHTML, err := service.GenerateReportWithOptions(ctx, task.ID, "html", ReportOptions{Template: ReportTemplateTechnical})
	if err != nil {
		t.Fatalf("technical html: %v", err)
	}
	if techHTML.Format != "html" || techHTML.FindingCount != 1 {
		t.Fatalf("technical html format/count = %q/%d", techHTML.Format, techHTML.FindingCount)
	}
	for _, want := range []string{
		"Evidence Inventory", "Evidence Verifications", "Coverage", "Attack Path Evidence Index",
		evidence.ID, "Verified auth bypass", "Candidate exposed admin panel", "&lt;script&gt;",
	} {
		if !strings.Contains(techHTML.Content, want) {
			t.Fatalf("technical html missing %q", want)
		}
	}

	// Candidate titles must never appear in the management view.
	if strings.Contains(execMD.Content, candidate.Title) || strings.Contains(execHTML.Content, candidate.Title) {
		t.Fatal("executive report included a candidate title")
	}
}

// TestReportTemplateExecutiveDoesNotLeakIdentitySecrets registers an identity
// with raw headers/cookies and ensures the executive report never renders it.
// Identities are not report input today, so this is a regression guard against
// future template additions.
func TestReportTemplateExecutiveDoesNotLeakIdentitySecrets(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	service := NewService(store)
	task, err := store.CreateTask(ctx, CreateTaskInput{Goal: "exec identity leak guard", Name: "Exec Identity Guard"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertIdentity(ctx, Identity{
		TaskID: task.ID, RoleName: "admin", Kind: "header_set",
		Headers:    map[string]string{"Authorization": "Bearer EXEC_IDENTITY_HEADER_SECRET_123"},
		CookiesRaw: "sid=EXEC_IDENTITY_COOKIE_SECRET_123",
		Note:       "password=EXEC_IDENTITY_NOTE_SECRET_123",
		Source:     "token=EXEC_IDENTITY_SOURCE_SECRET_123",
		Valid:      true,
	}); err != nil {
		t.Fatal(err)
	}
	finding, err := store.CreateFinding(ctx, Finding{
		TaskID: task.ID, Title: "Verified identity-adjacent finding", Severity: SeverityHigh,
		Status: FindingConfirmed, Impact: "impact", Remediation: "fix",
		Request:  "GET / HTTP/1.1\r\nAuthorization: Bearer EXEC_FINDING_REQUEST_SECRET_123",
		Response: "HTTP/1.1 200 OK\r\nEXEC_FINDING_RESPONSE_SECRET_123",
	})
	if err != nil {
		t.Fatal(err)
	}
	ev := addAuthorityEvidence(t, store, task.ID, "identity leak guard evidence")
	linkFindingEvidence(t, store, finding.ID, ev.ID)
	verifyEvidence(t, store, task.ID, ev.ID, "operator", "verified")

	for _, format := range []string{"markdown", "html"} {
		report, err := service.GenerateReportWithOptions(ctx, task.ID, format, ReportOptions{Template: ReportTemplateExecutive})
		if err != nil {
			t.Fatalf("executive %s: %v", format, err)
		}
		for _, secret := range []string{
			"EXEC_IDENTITY_HEADER_SECRET_123", "EXEC_IDENTITY_COOKIE_SECRET_123",
			"EXEC_IDENTITY_NOTE_SECRET_123", "EXEC_IDENTITY_SOURCE_SECRET_123",
			"EXEC_FINDING_REQUEST_SECRET_123", "EXEC_FINDING_RESPONSE_SECRET_123",
		} {
			if strings.Contains(report.Content, secret) {
				t.Fatalf("executive %s leaked %q", format, secret)
			}
		}
	}
}
