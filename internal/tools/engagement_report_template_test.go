package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// TestConfigureEngagementReportTemplate exercises report_template parsing
// through the real configure_engagement tool (headless fallback path):
// schema exposure, executive/technical selection, default standard, and a
// clear unknown-template error.
func TestConfigureEngagementReportTemplate(t *testing.T) {
	ctx := context.Background()
	service := newPlatformTestStore(t)
	task, err := service.Store().CreateTask(ctx, platform.CreateTaskInput{
		Goal: "report template tool parsing", Name: "Tool Template", Scope: []string{"api.example.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}
	set := &platformToolset{service: service, sessionID: "sess_report_template", boundTaskID: task.ID}
	tool := NewConfigureEngagementTool(nil, set)
	if tool == nil {
		t.Fatal("NewConfigureEngagementTool fallback returned nil")
	}

	schema, err := json.Marshal(tool.InputSchema())
	if err != nil {
		t.Fatalf("marshal schema: %v", err)
	}
	for _, want := range []string{`"report_template"`, `"standard"`, `"executive"`, `"technical"`} {
		if !strings.Contains(string(schema), want) {
			t.Fatalf("engagement tool schema missing %s: %s", want, schema)
		}
	}

	// Default (no report_template) keeps the standard detailed report.
	standard := mustInvokeV2Tool(t, tool, map[string]any{
		"action": "report", "report_format": "markdown",
	})
	if !strings.Contains(standard, "已验证漏洞详情") || !strings.Contains(standard, "附录：未验证候选") {
		t.Fatalf("default report is not the standard template:\n%s", standard)
	}

	executive := mustInvokeV2Tool(t, tool, map[string]any{
		"action": "report", "report_format": "markdown", "report_template": "executive",
	})
	if !strings.Contains(executive, "Executive Summary") || !strings.Contains(executive, "模板：executive") {
		t.Fatalf("executive template not selected through tool:\n%s", executive)
	}
	if strings.Contains(executive, "已验证漏洞详情") || strings.Contains(executive, "附录：未验证候选") {
		t.Fatalf("executive report unexpectedly rendered standard detail sections:\n%s", executive)
	}

	technical := mustInvokeV2Tool(t, tool, map[string]any{
		"action": "report", "report_format": "html", "report_template": "technical",
	})
	if !strings.Contains(technical, "Evidence Inventory") || !strings.Contains(technical, "模板 technical") {
		t.Fatalf("technical template not selected through tool:\n%s", technical)
	}

	// Unknown template is rejected with the allowed names, and no report is saved.
	before, err := service.Store().ListReports(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("ListReports: %v", err)
	}
	if _, err := invokeV2Tool(t, tool, map[string]any{
		"action": "report", "report_format": "markdown", "report_template": "fancy",
	}); err == nil || !strings.Contains(err.Error(), "unknown report template") ||
		!strings.Contains(err.Error(), "standard, executive, technical") {
		t.Fatalf("unknown report_template error = %v", err)
	}
	after, err := service.Store().ListReports(ctx, task.ID, 100)
	if err != nil {
		t.Fatalf("ListReports after error: %v", err)
	}
	if len(after) != len(before) {
		t.Fatalf("unknown report_template persisted a report: %d -> %d", len(before), len(after))
	}
}
