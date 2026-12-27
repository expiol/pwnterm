package platform

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportSARIFStrictTruthBoundaryAndCoveragePass(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	svc := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:  "SARIF DevSecOps Task",
		Goal:  "Verify SARIF 2.1.0 export truth boundary",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	// Document two OpenAPI endpoints for EndpointRoleCoverage:
	// 1. GET /api/v1/orders/{id} -> has a verified BOLA/SQLi finding (dirty)
	// 2. GET /api/v1/profile     -> tested with real traffic and clean (should emit kind:"pass")
	for _, ep := range []string{"GET /api/v1/orders/{id}", "GET /api/v1/profile"} {
		if _, err := store.UpsertAsset(ctx, Asset{
			TaskID: task.ID,
			Type:   AssetEndpoint,
			Value:  ep,
		}); err != nil {
			t.Fatalf("UpsertAsset(%s): %v", ep, err)
		}
	}
	for _, p := range []string{"/api/v1/orders/42", "/api/v1/profile"} {
		if _, err := store.AddTraffic(ctx, Traffic{
			TaskID:       task.ID,
			Method:       "GET",
			URL:          "https://api.acme.test" + p,
			Host:         "api.acme.test",
			Path:         p,
			StatusCode:   200,
			IdentityRole: "unauth",
		}); err != nil {
			t.Fatalf("AddTraffic(%s): %v", p, err)
		}
	}

	// 1. Verified SQL injection finding with Counterevidence + Assumptions.
	verified, err := store.CreateFinding(ctx, Finding{
		TaskID:          task.ID,
		Title:           "Verified SQL Injection in Orders Endpoint",
		Severity:        SeverityCritical,
		Status:          FindingConfirmed,
		Category:        "CWE-89 SQL Injection",
		Target:          "api.acme.test",
		URL:             "https://api.acme.test/api/v1/orders/42",
		Description:     "Order lookup concatenates id into SQL query.",
		Impact:          "Full cross-tenant order table disclosure.",
		Remediation:     "Use parameterized SQL statements.",
		Assumptions:     "Attacker can reach /api/v1/orders/{id}.",
		Counterevidence: "WAF blocks UNION SELECT keywords but allows boolean blind payloads.",
		CVSS:            9.8,
	})
	if err != nil {
		t.Fatalf("CreateFinding verified: %v", err)
	}
	gotVerified, err := store.GetFinding(ctx, verified.ID)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if gotVerified.Assumptions != verified.Assumptions || gotVerified.Counterevidence != verified.Counterevidence {
		t.Fatalf("Finding supplemental fields did not round-trip: got (%q, %q)", gotVerified.Assumptions, gotVerified.Counterevidence)
	}

	ev := addAuthorityEvidence(t, store, task.ID, "Verified SQLi boolean differential")
	linkFindingEvidence(t, store, verified.ID, ev.ID)
	verifyEvidence(t, store, task.ID, ev.ID, "operator", "verified")

	// 2. Unverified candidate finding — MUST NOT appear as a SARIF defect result.
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID:      task.ID,
		Title:       "Unverified Candidate Debug Header",
		Severity:    SeverityHigh,
		Status:      FindingCandidate,
		Category:    "CWE-200",
		Target:      "api.acme.test",
		URL:         "https://api.acme.test/api/v1/debug",
		Description: "Model-only claim without oracle or operator verification.",
	}); err != nil {
		t.Fatalf("CreateFinding candidate: %v", err)
	}

	raw, err := svc.ExportSARIF(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportSARIF: %v", err)
	}

	var parsed struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID         string         `json:"id"`
						Properties map[string]any `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Kind                string            `json:"kind"`
				Level               string            `json:"level"`
				Message             sarifMessage      `json:"message"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Fixes               []sarifFix        `json:"fixes"`
				Properties          map[string]any    `json:"properties"`
			} `json:"results"`
			Properties map[string]any `json:"properties"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("decode SARIF JSON: %v\n%s", err, string(raw))
	}
	if parsed.Version != "2.1.0" || !strings.Contains(parsed.Schema, "sarif-2.1.0") {
		t.Fatalf("unexpected SARIF header: schema=%q version=%q", parsed.Schema, parsed.Version)
	}
	if len(parsed.Runs) != 1 {
		t.Fatalf("runs = %d, want 1", len(parsed.Runs))
	}
	run := parsed.Runs[0]
	if gotCand, _ := run.Properties["unverifiedCandidateCount"].(float64); int(gotCand) != 1 {
		t.Fatalf("run.properties.unverifiedCandidateCount = %v, want 1", run.Properties["unverifiedCandidateCount"])
	}
	if strings.Contains(string(raw), "Unverified Candidate Debug Header") {
		t.Fatalf("SARIF leaked unverified candidate into results:\n%s", string(raw))
	}

	failCount, passCount := 0, 0
	for _, res := range run.Results {
		switch res.Kind {
		case "fail":
			failCount++
			if res.Level != "error" {
				t.Fatalf("verified critical finding level = %q, want error", res.Level)
			}
			if len(res.PartialFingerprints) == 0 || res.PartialFingerprints["pwntermFindingFingerprint"] == "" {
				t.Fatalf("missing partialFingerprints: %+v", res.PartialFingerprints)
			}
			if res.Properties["security-severity"] != "9.8" {
				t.Fatalf("security-severity = %v, want 9.8", res.Properties["security-severity"])
			}
			if res.Properties["cwe"] != "CWE-89" {
				t.Fatalf("cwe = %v, want CWE-89", res.Properties["cwe"])
			}
			tagsRaw, _ := json.Marshal(res.Properties["tags"])
			if !strings.Contains(string(tagsRaw), "external/cwe/cwe-89") || !strings.Contains(string(tagsRaw), "stride/tampering") {
				t.Fatalf("expected CWE -> STRIDE tags, got %s", string(tagsRaw))
			}
			if len(res.Fixes) == 0 || !strings.Contains(res.Fixes[0].Description.Text, "parameterized") {
				t.Fatalf("expected remediation fixes description, got %+v", res.Fixes)
			}
		case "pass":
			passCount++
			if res.Properties["path"] != "/api/v1/profile" {
				t.Fatalf("unexpected pass cell path = %v (dirty endpoint /api/v1/orders/{id} must not emit pass)", res.Properties["path"])
			}
		default:
			t.Fatalf("unexpected SARIF result kind %q", res.Kind)
		}
	}
	if failCount != 1 || passCount != 1 {
		t.Fatalf("SARIF results fail=%d pass=%d, want 1 fail and 1 clean coverage pass", failCount, passCount)
	}
}

func TestReportTemplatesHackerOneAndBugcrowd(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	svc := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:  "Bounty Disclosure Task",
		Goal:  "Verify HackerOne and Bugcrowd disclosure templates",
		Scope: []string{"app.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	fnd, err := store.CreateFinding(ctx, Finding{
		TaskID:          task.ID,
		Title:           "IDOR on Invoice Download",
		Severity:        SeverityHigh,
		Status:          FindingConfirmed,
		Category:        "CWE-639 IDOR",
		Target:          "app.acme.test",
		URL:             "https://app.acme.test/api/invoices/1002?access_token=LIVE_QUERY_TOKEN_999",
		Description:     "Authenticated user A can download user B's PDF invoices.",
		Impact:          "Cross-tenant PII and billing disclosure.",
		Reproduction:    "curl -H 'Authorization: Bearer LIVE_REPRO_TOKEN_999' 'https://app.acme.test/api/invoices/1002?access_token=LIVE_QUERY_TOKEN_999'",
		Remediation:     "Check invoice.owner_id == session.user_id before streaming blob.",
		Assumptions:     "Requires a standard low-privilege customer account.",
		Counterevidence: "Write/DELETE endpoints enforce tenant checks; only GET download is vulnerable.",
		Request:         "GET /api/invoices/1002?access_token=LIVE_QUERY_TOKEN_999 HTTP/1.1\r\nHost: app.acme.test\r\nAuthorization: Bearer LIVE_REQ_TOKEN_999\r\nCookie: sid=LIVE_COOKIE_999",
		Response:        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=LIVE_RESP_COOKIE_999\r\n\r\n{\"invoice_owner\":\"victim@acme.test\"}",
		CVSS:            8.1,
	})
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	ev := addAuthorityEvidence(t, store, task.ID, "IDOR multi-role proof")
	linkFindingEvidence(t, store, fnd.ID, ev.ID)
	verifyEvidence(t, store, task.ID, ev.ID, "operator", "verified")

	// Add an unverified candidate that must be excluded from bounty disclosures.
	if _, err := store.CreateFinding(ctx, Finding{
		TaskID:   task.ID,
		Title:    "Unverified Candidate SSRF",
		Severity: SeverityCritical,
		Status:   FindingCandidate,
	}); err != nil {
		t.Fatalf("CreateFinding candidate: %v", err)
	}

	for _, tpl := range []string{ReportTemplateHackerOne, ReportTemplateBugcrowd} {
		rep, err := svc.GenerateReportWithOptions(ctx, task.ID, "markdown", ReportOptions{Template: tpl})
		if err != nil {
			t.Fatalf("GenerateReportWithOptions(%s): %v", tpl, err)
		}
		if rep.FindingCount != 1 {
			t.Fatalf("%s FindingCount = %d, want 1", tpl, rep.FindingCount)
		}
		for _, want := range []string{
			"CVSS:3.1/",
			"CWE-639",
			"Minimal Reproduction Command",
			"Redacted HTTP Proof",
			"Impact",
			"Remediation",
			"Preconditions & Assumptions",
			"Counterevidence & Scope Boundaries",
			"IDOR on Invoice Download",
		} {
			if !strings.Contains(rep.Content, want) {
				t.Fatalf("%s report missing %q:\n%s", tpl, want, rep.Content)
			}
		}
		if tpl == ReportTemplateBugcrowd && (!strings.Contains(rep.Content, "P2") || !strings.Contains(rep.Content, "VRT Classification")) {
			t.Fatalf("bugcrowd report missing P2 / VRT metadata:\n%s", rep.Content)
		}
		if strings.Contains(rep.Content, "Unverified Candidate SSRF") {
			t.Fatalf("%s report included unverified candidate finding", tpl)
		}
		for _, secret := range []string{
			"LIVE_QUERY_TOKEN_999",
			"LIVE_REPRO_TOKEN_999",
			"LIVE_REQ_TOKEN_999",
			"LIVE_COOKIE_999",
			"LIVE_RESP_COOKIE_999",
		} {
			if strings.Contains(rep.Content, secret) {
				t.Fatalf("%s report leaked live credential %q:\n%s", tpl, secret, rep.Content)
			}
		}
	}
}

func TestBundleChainOfCustodyAndHMACVerification(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	svc := NewService(store)

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Name:  "HMAC Chain Task",
		Goal:  "Verify hash-chained chain-of-custody.jsonl and optional HMAC",
		Scope: []string{"*.acme.test"},
	})
	if err != nil {
		t.Fatalf("CreateTask: %v", err)
	}

	const hmacSecret = "super-secret-audit-hmac-key-2026"
	t.Setenv(AuditHMACKeyEnv, hmacSecret)

	_, bundleBytes, err := svc.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle with HMAC: %v", err)
	}

	files := readBundleZip(t, bundleBytes)
	rawChain, ok := files[ChainOfCustodyFileName]
	if !ok {
		t.Fatalf("bundle missing %s", ChainOfCustodyFileName)
	}
	lines := strings.Split(strings.TrimSpace(string(rawChain)), "\n")
	if len(lines) == 0 {
		t.Fatal("chain-of-custody.jsonl is empty")
	}
	prev := ChainOfCustodyGenesisHash
	for i, line := range lines {
		var entry ChainOfCustodyEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("decode line %d: %v", i+1, err)
		}
		if entry.PrevHash != prev || entry.HMACSHA256 == "" {
			t.Fatalf("line %d invalid chain link or missing HMAC: %+v", i+1, entry)
		}
		prev = entry.ChainHash
	}

	zipPath := filepath.Join(t.TempDir(), "signed.zip")
	if err := os.WriteFile(zipPath, bundleBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyBundle(zipPath)
	if err != nil || !rep.Valid || !rep.ChainVerified || !rep.HMACVerified {
		t.Fatalf("VerifyBundle with matching HMAC key failed: rep=%+v err=%v", rep, err)
	}

	// Wrong HMAC key must fail VerifyBundle.
	t.Setenv(AuditHMACKeyEnv, "wrong-audit-hmac-key")
	badRep, err := VerifyBundle(zipPath)
	if err == nil || badRep.Valid {
		t.Fatalf("VerifyBundle succeeded with wrong HMAC key: %+v", badRep)
	}
	if !strings.Contains(strings.Join(badRep.Errors, " | "), "hmacSha256 mismatch") {
		t.Fatalf("expected hmacSha256 mismatch error, got %v", badRep.Errors)
	}

	// Broken prevHash chain (resealed manifest & sha256sums without valid chain) must fail even without HMAC key.
	t.Setenv(AuditHMACKeyEnv, "")
	var brokenEntry ChainOfCustodyEntry
	if err := json.Unmarshal([]byte(lines[0]), &brokenEntry); err != nil {
		t.Fatal(err)
	}
	brokenEntry.PrevHash = strings.Repeat("f", 64)
	rewrittenFirst, _ := json.Marshal(brokenEntry)
	tamperedLines := append([]string{string(rewrittenFirst)}, lines[1:]...)
	tamperedFiles := cloneBundleFiles(files)
	tamperedFiles[ChainOfCustodyFileName] = []byte(strings.Join(tamperedLines, "\n") + "\n")
	resealBundleForTest(t, tamperedFiles)
	writeZipFileAndVerifyInvalid(t, tamperedFiles, "broken prevHash")
}

func TestContradictionCascadeAppendsDownstreamHypothesisReReviewNote(t *testing.T) {
	ctx := context.Background()
	store := newTestStore(t)
	task := p1Task(t, store, "*.acme.test")

	parent := p1Hyp(t, store, task.ID, "Parent auth bypass")
	child := p1Hyp(t, store, task.ID, "Downstream admin API pivot", parent.ID)
	grandchild, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID:   task.ID,
		ParentID: child.ID,
		Title:    "Transitive grandchild data dump",
	})
	if err != nil {
		t.Fatalf("CreateHypothesis grandchild: %v", err)
	}

	ev := p1BackHypothesis(t, store, task.ID, parent.ID, "Initial parent proof")

	// Untrusted verifier_agent contradiction is advisory only and must NOT
	// demote parent truth or trigger downstream re-review notes.
	p1VerifyEvidence(t, store, task.ID, ev.ID, "verifier_agent", "contradicted")
	gotChild, err := store.GetHypothesis(ctx, child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(gotChild.Conclusion, "Re-review required") {
		t.Fatalf("untrusted contradiction should not cascade re-review note: %q", gotChild.Conclusion)
	}

	// Trusted operator contradiction strips parent's verified truth and must
	// append a re-review note on both direct (DependsOn) and transitive (ParentID) downstream hypotheses.
	p1VerifyEvidence(t, store, task.ID, ev.ID, VerifierOperator, "contradicted")

	gotChild, err = store.GetHypothesis(ctx, child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotChild.Conclusion, "[Re-review required]") || !strings.Contains(gotChild.Conclusion, parent.ID) {
		t.Fatalf("direct dependent missing re-review note: %q", gotChild.Conclusion)
	}
	if gotChild.Checkpoint["needs_rereview"] != true {
		t.Fatalf("direct dependent checkpoint missing needs_rereview: %+v", gotChild.Checkpoint)
	}

	gotGrand, err := store.GetHypothesis(ctx, grandchild.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotGrand.Conclusion, "[Re-review required]") || !strings.Contains(gotGrand.Conclusion, parent.ID) {
		t.Fatalf("transitive dependent missing re-review note: %q", gotGrand.Conclusion)
	}
}
