package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/tools"
)

// TestSlashReportTemplates covers the additive `/report [format] [template]`
// and `--template` syntax without breaking the historical `/report markdown`.
func TestSlashReportTemplates(t *testing.T) {
	app := newSlashTestApp(t)
	out, _, _ := app.handleSlash(`/task create "assess example.com" scope=example.com`)
	if !strings.Contains(out, "created and bound task") || app.Task() == nil {
		t.Fatalf("task create = %q", out)
	}
	taskID := app.Task().ID

	// Existing syntax still works and uses the standard template.
	out, _, _ = app.handleSlash("/report markdown")
	if !strings.Contains(out, "report written") || !strings.Contains(out, "template=standard") {
		t.Fatalf("/report markdown = %q", out)
	}
	standardPath := filepath.Join(app.config.Cwd, taskID+"-report.md")
	if data, err := os.ReadFile(standardPath); err != nil || !strings.Contains(string(data), "已验证漏洞详情") {
		t.Fatalf("standard report file missing/invalid: err=%v", err)
	}

	// Positional template.
	out, _, _ = app.handleSlash("/report markdown executive")
	if !strings.Contains(out, "report written") || !strings.Contains(out, "template=executive") {
		t.Fatalf("/report markdown executive = %q", out)
	}
	execPath := filepath.Join(app.config.Cwd, taskID+"-report-executive.md")
	if data, err := os.ReadFile(execPath); err != nil || !strings.Contains(string(data), "Executive Summary") {
		t.Fatalf("executive report file missing/invalid: err=%v", err)
	}

	// Flag form + html.
	out, _, _ = app.handleSlash("/report html --template technical")
	if !strings.Contains(out, "report written") || !strings.Contains(out, "template=technical") {
		t.Fatalf("/report html --template technical = %q", out)
	}
	techPath := filepath.Join(app.config.Cwd, taskID+"-report-technical.html")
	if data, err := os.ReadFile(techPath); err != nil || !strings.Contains(string(data), "Evidence Inventory") {
		t.Fatalf("technical html report file missing/invalid: err=%v", err)
	}

	// Unknown template fails clearly and writes nothing.
	out, _, _ = app.handleSlash("/report markdown fancy")
	if !strings.Contains(out, "unknown report template") || !strings.Contains(out, "standard, executive, technical") {
		t.Fatalf("/report markdown fancy = %q", out)
	}
	if _, err := os.Stat(filepath.Join(app.config.Cwd, taskID+"-report-fancy.md")); err == nil {
		t.Fatal("unknown template should not write a report file")
	}

	// The same parsing is reachable through the engagement tool contract used
	// by configure_engagement(action="report", report_template=...).
	msg, err := app.ConfigureEngagement(context.Background(), tools.EngagementConfigRequest{
		Action: "report", ReportFormat: "markdown", ReportTemplate: "executive",
	}, app.canUseTool)
	if err != nil || !strings.Contains(msg, "report written") || !strings.Contains(msg, "template=executive") {
		t.Fatalf("ConfigureEngagement report_template = %q, %v", msg, err)
	}
	if _, err := app.ConfigureEngagement(context.Background(), tools.EngagementConfigRequest{
		Action: "report", ReportFormat: "markdown", ReportTemplate: "bogus",
	}, app.canUseTool); err == nil || !strings.Contains(err.Error(), "unknown report template") {
		t.Fatalf("ConfigureEngagement unknown report_template error = %v", err)
	}
}
