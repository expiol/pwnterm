package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/cli"
	"github.com/expiol/pwnterm/internal/platform"
)

func setupGateTestWorkspace(t *testing.T) (*platform.Store, func()) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("PWNTERM_HOME", home)
	svc, closeFn, err := openWorkspace()
	if err != nil {
		t.Fatalf("openWorkspace: %v", err)
	}
	return svc.Store(), closeFn
}

func runGateForTest(t *testing.T, args ...string) (string, int, error) {
	t.Helper()
	taskFlag = ""
	jsonFlag = false
	cmd := newGateCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), cli.ExitCode(err), err
}

func TestGateFailClosedOnMissingOrUnknownTask(t *testing.T) {
	_, closeFn := setupGateTestWorkspace(t)
	defer closeFn()

	// Missing --task -> fail-closed exit 1.
	_, code, err := runGateForTest(t)
	if err == nil || code != 1 {
		t.Fatalf("missing --task: code=%d err=%v, want exit 1", code, err)
	}

	// Non-existent task -> fail-closed exit 1 (including --json).
	out, code, err := runGateForTest(t, "--task", "PWN-999", "--json")
	if err == nil || code != 1 {
		t.Fatalf("unknown task: code=%d err=%v, want exit 1", code, err)
	}
	var rep gateEvaluationReport
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
		t.Fatalf("decode fail-closed JSON: %v\n%s", jerr, out)
	}
	if rep.Passed || rep.ExitCode != 1 || rep.Status != "error" {
		t.Fatalf("unexpected fail-closed JSON report: %+v", rep)
	}

	// Invalid --fail-on -> fail-closed exit 1.
	_, code, err = runGateForTest(t, "--task", "PWN-1", "--fail-on", "bogus")
	if err == nil || code != 1 {
		t.Fatalf("invalid --fail-on: code=%d err=%v, want exit 1", code, err)
	}
}

func TestGateThresholdsAndVerifiedOnlyBoundary(t *testing.T) {
	ctx := context.Background()
	store, closeFn := setupGateTestWorkspace(t)
	defer closeFn()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "CI Gate Engagement",
		Goal:  "Gate release pipeline on verified findings",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// 1. Unverified CRITICAL candidate: must NOT trip default --verified-only=true gate.
	if _, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:   task.ID,
		Title:    "Unverified Critical RCE Claim",
		Severity: platform.SeverityCritical,
		Status:   platform.FindingCandidate,
		Target:   "api.acme.test",
	}); err != nil {
		t.Fatalf("CreateFinding candidate: %v", err)
	}

	out, code, err := runGateForTest(t, "--task", task.IssueKey, "--json")
	if err != nil || code != 0 {
		t.Fatalf("candidate-only default gate: code=%d err=%v\n%s", code, err, out)
	}
	var rep gateEvaluationReport
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
		t.Fatalf("decode pass JSON: %v\n%s", jerr, out)
	}
	if !rep.Passed || rep.ExitCode != 0 || rep.CandidateFindingCount != 1 || rep.VerifiedFindingCount != 0 {
		t.Fatalf("unexpected candidate-only report: %+v", rep)
	}

	// With --verified-only=false, the critical candidate DOES trip the gate (exit 10).
	_, code, err = runGateForTest(t, "--task", task.IssueKey, "--verified-only=false")
	if err == nil || code != 10 {
		t.Fatalf("--verified-only=false on critical candidate: code=%d err=%v, want exit 10", code, err)
	}

	// 2. Add a VERIFIED medium finding.
	medFinding, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:   task.ID,
		Title:    "Verified Reflected XSS",
		Severity: platform.SeverityMedium,
		Status:   platform.FindingConfirmed,
		Target:   "api.acme.test",
	})
	if err != nil {
		t.Fatalf("CreateFinding medium: %v", err)
	}
	medEv, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:     task.ID,
		FindingID:  medFinding.ID,
		Kind:       platform.EvidenceHTTP,
		Title:      "XSS reflection proof",
		Content:    "HTTP/1.1 200 OK",
		SourceTool: "http_request",
		Trust:      platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("AddEvidence medium: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: medEv.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "manual_review",
		Result:     "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification medium: %v", err)
	}

	// Default --fail-on=high passes when highest verified is medium.
	_, code, err = runGateForTest(t, "--task", task.ID)
	if err != nil || code != 0 {
		t.Fatalf("verified medium vs default high gate: code=%d err=%v, want 0", code, err)
	}

	// --fail-on=medium exits 10.
	out, code, err = runGateForTest(t, "--task", task.IssueKey, "--fail-on", "medium", "--json")
	if err == nil || code != 10 {
		t.Fatalf("verified medium vs medium gate: code=%d err=%v, want 10", code, err)
	}
	if jerr := json.Unmarshal([]byte(out), &rep); jerr != nil {
		t.Fatalf("decode fail JSON: %v\n%s", jerr, out)
	}
	if rep.Passed || rep.ExitCode != 10 || rep.BlockingCount != 1 || rep.BlockingFindings[0].ID != medFinding.ID {
		t.Fatalf("unexpected failed gate report: %+v", rep)
	}

	// 3. Add a VERIFIED high finding -> trips default --fail-on=high (exit 10), passes --fail-on=critical (exit 0).
	highFinding, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:   task.ID,
		Title:    "Verified BOLA Order Read",
		Severity: platform.SeverityHigh,
		Status:   platform.FindingConfirmed,
		Target:   "api.acme.test",
	})
	if err != nil {
		t.Fatalf("CreateFinding high: %v", err)
	}
	highEv, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:     task.ID,
		FindingID:  highFinding.ID,
		Kind:       platform.EvidenceHTTP,
		Title:      "BOLA HTTP proof",
		Content:    "HTTP/1.1 200 OK",
		SourceTool: "http_request",
		Trust:      platform.TrustTarget,
	})
	if err != nil {
		t.Fatalf("AddEvidence high: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: highEv.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "manual_review",
		Result:     "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification high: %v", err)
	}

	_, code, err = runGateForTest(t, "--task", task.IssueKey)
	if err == nil || code != 10 {
		t.Fatalf("verified high vs default high gate: code=%d err=%v, want 10", code, err)
	}

	_, code, err = runGateForTest(t, "--task", task.IssueKey, "--fail-on", "critical")
	if err != nil || code != 0 {
		t.Fatalf("verified high vs critical gate: code=%d err=%v, want 0", code, err)
	}
}

func TestReportGenerateSARIFAndBountyCLI(t *testing.T) {
	ctx := context.Background()
	store, closeFn := setupGateTestWorkspace(t)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Name:  "CLI Report Export Task",
		Goal:  "Verify --format sarif and --template hackerone/bugcrowd",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		closeFn()
		t.Fatalf("CreateTask: %v", err)
	}
	fnd, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:      task.ID,
		Title:       "Verified SSRF",
		Severity:    platform.SeverityHigh,
		Category:    "CWE-918",
		Target:      "api.acme.test",
		Description: "Internal fetch via webhook preview.",
		Remediation: "Block RFC1918 and link-local destinations.",
	})
	if err != nil {
		closeFn()
		t.Fatalf("CreateFinding: %v", err)
	}
	ev, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID:    task.ID,
		FindingID: fnd.ID,
		Kind:      platform.EvidenceHTTP,
		Title:     "SSRF proof",
		Content:   "HTTP/1.1 200 OK",
		Trust:     platform.TrustTarget,
	})
	if err != nil {
		closeFn()
		t.Fatalf("AddEvidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID:     task.ID,
		EvidenceID: ev.ID,
		VerifiedBy: platform.VerifierOperator,
		Method:     "manual",
		Result:     "verified",
	}); err != nil {
		closeFn()
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}
	closeFn()

	outDir := t.TempDir()
	sarifOut := filepath.Join(outDir, "out.sarif.json")
	wsFormat = "sarif"
	wsTemplate = platform.ReportTemplateStandard
	wsOut = sarifOut
	defer func() {
		wsFormat = "markdown"
		wsTemplate = platform.ReportTemplateStandard
		wsOut = ""
	}()

	var cmdBuf bytes.Buffer
	reportGenerateCmd.SetOut(&cmdBuf)
	if err := reportGenerateCmd.RunE(reportGenerateCmd, []string{task.IssueKey}); err != nil {
		t.Fatalf("report generate --format sarif: %v", err)
	}
	sarifBytes, err := os.ReadFile(sarifOut)
	if err != nil {
		t.Fatalf("read sarif output: %v", err)
	}
	if !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) || !strings.Contains(string(sarifBytes), "PWNTERM-CWE-918") {
		t.Fatalf("unexpected SARIF file contents:\n%s", string(sarifBytes))
	}

	h1Out := filepath.Join(outDir, "h1.md")
	wsFormat = "markdown"
	wsTemplate = "hackerone"
	wsOut = h1Out
	if err := reportGenerateCmd.RunE(reportGenerateCmd, []string{task.IssueKey}); err != nil {
		t.Fatalf("report generate --template hackerone: %v", err)
	}
	h1Bytes, err := os.ReadFile(h1Out)
	if err != nil {
		t.Fatalf("read hackerone output: %v", err)
	}
	if !strings.Contains(string(h1Bytes), "HackerOne Vulnerability Disclosure") || !strings.Contains(string(h1Bytes), "CVSS:3.1/") {
		t.Fatalf("unexpected HackerOne markdown:\n%s", string(h1Bytes))
	}
}
