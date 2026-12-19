package main_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func readE2EBundleZip(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open bundle zip: %v", err)
	}
	files := map[string][]byte{}
	for _, file := range reader.File {
		rc, err := file.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", file.Name, err)
		}
		body, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", file.Name, err)
		}
		files[file.Name] = body
	}
	return files
}

// TestReportTemplateCLIEndToEnd drives the real CLI binary: report template
// selection/validation, executive no-leak guarantees, technical appendices,
// and a bundle export whose zip contains no raw identity secrets and still
// passes `pwnterm verify-bundle`.
func TestReportTemplateCLIEndToEnd(t *testing.T) {
	home := t.TempDir()
	taskID := newTask(t, home, "CLI report templates", "api.example.test")

	ctx := context.Background()
	store := openStore(t, home)
	verified, err := store.CreateFinding(ctx, platform.Finding{
		TaskID:       taskID,
		Title:        "Verified CLI template finding",
		Severity:     platform.SeverityCritical,
		Status:       platform.FindingConfirmed,
		Target:       "api.example.test",
		CVSS:         9.8,
		CVE:          "CVE-2026-7777",
		Description:  "description text",
		Impact:       "complete admin takeover",
		Remediation:  "rotate credentials",
		Reproduction: "curl https://api.example.test/admin",
		Request:      "GET /admin HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer CLI_REQUEST_SECRET_123\r\nCookie: sid=CLI_REQUEST_COOKIE_123",
		Response:     "HTTP/1.1 200 OK\r\nSet-Cookie: sid=CLI_RESPONSE_SECRET_123\r\n\r\nCLI_RESPONSE_BODY_SECRET_123",
	})
	if err != nil {
		t.Fatalf("CreateFinding verified: %v", err)
	}
	evidence, err := store.AddEvidence(ctx, platform.Evidence{
		TaskID: taskID, FindingID: verified.ID, Kind: platform.EvidenceHTTP,
		Title: "CLI proof evidence", Content: "HTTP/1.1 200 OK\n{\"proof\":true}",
		SourceTool: "http_request", Host: "api.example.test",
	})
	if err != nil {
		t.Fatalf("AddEvidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, platform.EvidenceLink{
		EvidenceID: evidence.ID, TargetKind: "finding", TargetID: verified.ID,
		Relation: platform.EvidenceRelSupports, CreatedBy: "e2e",
	}); err != nil {
		t.Fatalf("LinkEvidence: %v", err)
	}
	if _, err := store.RecordEvidenceVerification(ctx, platform.EvidenceVerification{
		TaskID: taskID, EvidenceID: evidence.ID, VerifiedBy: platform.VerifierOperator,
		Method: "manual", Result: "verified",
	}); err != nil {
		t.Fatalf("RecordEvidenceVerification: %v", err)
	}
	if _, err := store.CreateFinding(ctx, platform.Finding{
		TaskID: taskID, Title: "Candidate CLI template finding", Severity: platform.SeverityHigh,
		Status: platform.FindingCandidate, Target: "api.example.test",
		Request:  "GET /candidate HTTP/1.1\r\nAuthorization: Bearer CLI_CANDIDATE_REQUEST_SECRET_123",
		Response: "HTTP/1.1 200 OK\r\nCLI_CANDIDATE_RESPONSE_SECRET_123",
	}); err != nil {
		t.Fatalf("CreateFinding candidate: %v", err)
	}
	if _, err := store.UpsertIdentity(ctx, platform.Identity{
		TaskID: taskID, RoleName: "admin", Kind: "header_set",
		Headers: map[string]string{
			"Authorization": "Bearer CLI_IDENTITY_HEADER_SECRET_123",
			"X-Api-Key":     "CLI_IDENTITY_APIKEY_SECRET_123",
		},
		CookiesRaw: "sid=CLI_IDENTITY_COOKIE_SECRET_123",
		Note:       "password=CLI_IDENTITY_NOTE_SECRET_123",
		Valid:      true,
	}); err != nil {
		t.Fatalf("UpsertIdentity: %v", err)
	}
	_ = store.Close()

	// Help lists the allowed templates.
	res := runCLI(t, home, nil, "report", "generate", "--help")
	if res.exitCode != 0 || !strings.Contains(res.stdout, "--template") || !strings.Contains(res.stdout, "standard, executive, technical") {
		t.Fatalf("report generate --help = %+v", res)
	}

	// Executive Markdown: management view only, no raw request/response or
	// candidate title, yet verified title/severity/CVSS/CVE/impact remain.
	execPath := filepath.Join(home, "reports", "exec.md")
	res = runCLI(t, home, nil, "report", "generate", taskID, "--template", "executive", "--out", execPath)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "template=executive") {
		t.Fatalf("executive report generate = %+v", res)
	}
	execData, err := os.ReadFile(execPath)
	if err != nil {
		t.Fatalf("read executive report: %v", err)
	}
	execContent := string(execData)
	for _, want := range []string{
		"Executive Summary", "Verified CLI template finding", "CVE-2026-7777", "9.8",
		"complete admin takeover", "rotate credentials", "未验证候选 **1** 条", "不是已确认漏洞",
	} {
		if !strings.Contains(execContent, want) {
			t.Fatalf("executive CLI report missing %q", want)
		}
	}
	for _, banned := range []string{
		"CLI_REQUEST_SECRET_123", "CLI_REQUEST_COOKIE_123", "CLI_RESPONSE_SECRET_123",
		"CLI_RESPONSE_BODY_SECRET_123", "CLI_CANDIDATE_REQUEST_SECRET_123",
		"CLI_CANDIDATE_RESPONSE_SECRET_123", "Candidate CLI template finding",
		"Authorization: Bearer CLI", "Set-Cookie",
	} {
		if strings.Contains(execContent, banned) {
			t.Fatalf("executive CLI report leaked %q", banned)
		}
	}

	// Technical HTML: detailed standard sections plus all technical appendices.
	techPath := filepath.Join(home, "reports", "tech.html")
	res = runCLI(t, home, nil, "report", "generate", taskID, "--format", "html", "--template", "technical", "--out", techPath)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "template=technical") {
		t.Fatalf("technical report generate = %+v", res)
	}
	techData, err := os.ReadFile(techPath)
	if err != nil {
		t.Fatalf("read technical report: %v", err)
	}
	techContent := string(techData)
	for _, want := range []string{
		"<html", "Evidence Inventory", "Evidence Verifications", "Coverage", "Attack Path Evidence Index",
		"Verified CLI template finding", "Candidate CLI template finding", evidence.ID,
		"CLI_REQUEST_SECRET_123", // technical keeps the detailed PoC request
	} {
		if !strings.Contains(techContent, want) {
			t.Fatalf("technical CLI report missing %q", want)
		}
	}

	// Unknown template: non-zero exit, clear allowed-list error, no file.
	badPath := filepath.Join(home, "reports", "bad.md")
	res = runCLI(t, home, nil, "report", "generate", taskID, "--template", "fancy", "--out", badPath)
	combined := res.stdout + res.stderr
	if res.exitCode == 0 || !strings.Contains(combined, "unknown report template") || !strings.Contains(combined, "standard, executive, technical") {
		t.Fatalf("unknown template CLI result = %+v", res)
	}
	if _, err := os.Stat(badPath); err == nil {
		t.Fatal("unknown template wrote a report file")
	}

	// Evidence bundle: redacted identities everywhere + verify-bundle passes.
	bundlePath := filepath.Join(home, "reports", "bundle.zip")
	res = runCLI(t, home, nil, "report", "bundle", taskID, "--out", bundlePath)
	if res.exitCode != 0 {
		t.Fatalf("report bundle = %+v", res)
	}
	zipData, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatalf("read bundle: %v", err)
	}
	files := readE2EBundleZip(t, zipData)
	identitySecrets := []string{
		"CLI_IDENTITY_HEADER_SECRET_123", "CLI_IDENTITY_APIKEY_SECRET_123",
		"CLI_IDENTITY_COOKIE_SECRET_123", "CLI_IDENTITY_NOTE_SECRET_123",
	}
	for name, data := range files {
		for _, secret := range identitySecrets {
			if bytes.Contains(data, []byte(secret)) {
				t.Fatalf("bundle entry %q leaked identity secret %q", name, secret)
			}
		}
	}
	var exported []platform.Identity
	if err := json.Unmarshal(files["identities.json"], &exported); err != nil {
		t.Fatalf("decode identities.json: %v", err)
	}
	if len(exported) != 1 {
		t.Fatalf("identities.json entries = %d, want 1", len(exported))
	}
	admin := exported[0]
	if admin.RoleName != "admin" || admin.Kind != "header_set" || !admin.Valid {
		t.Fatalf("identity structure lost: %+v", admin)
	}
	if admin.Headers["Authorization"] != "<redacted>" || admin.Headers["X-Api-Key"] != "<redacted>" {
		t.Fatalf("identity headers not redacted: %+v", admin.Headers)
	}
	if _, ok := admin.Headers["Authorization"]; !ok {
		t.Fatal("identity header names were dropped instead of preserved")
	}
	if admin.CookiesRaw != "<redacted>" {
		t.Fatalf("identity cookies not redacted: %q", admin.CookiesRaw)
	}
	readme, ok := files["README.txt"]
	if !ok || !bytes.Contains(readme, []byte("identities.json")) || !bytes.Contains(readme, []byte("<redacted>")) {
		t.Fatalf("bundle README.txt missing redaction note (present=%v)", ok)
	}
	if !bytes.Contains(files["manifest.json"], []byte(`"identitiesRedacted": true`)) {
		t.Fatal("manifest.json missing identitiesRedacted=true")
	}

	res = runCLI(t, home, nil, "verify-bundle", bundlePath)
	if res.exitCode != 0 || !strings.Contains(res.stdout, "Bundle verification: VALID") {
		t.Fatalf("verify-bundle on redacted bundle = %+v", res)
	}
}
