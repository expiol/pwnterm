package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildCurlReproEscapesQuotesAndOmitsRedactedHeaders(t *testing.T) {
	cmd := BuildCurlRepro(
		"POST",
		"https://api.acme.test/v1/items?name=o'hara",
		"Host: api.acme.test\nAuthorization: Bearer <redacted>\nContent-Type: application/json\nX-Note: a'b",
		`{"owner":"o'hara"}`,
	)
	if !strings.HasPrefix(cmd, "# NOTE: redacted auth/cookie headers omitted") {
		t.Fatalf("expected redacted header warning comment, got:\n%s", cmd)
	}
	if strings.Contains(cmd, "<redacted>") {
		t.Fatalf("curl command leaked literal <redacted>:\n%s", cmd)
	}
	if !strings.Contains(cmd, `'Content-Type: application/json'`) || !strings.Contains(cmd, `'X-Note: a'\''b'`) {
		t.Fatalf("expected POSIX-escaped headers, got:\n%s", cmd)
	}
	if !strings.Contains(cmd, `--data-binary '{"owner":"o'\''hara"}'`) {
		t.Fatalf("expected POSIX-escaped body, got:\n%s", cmd)
	}
}

func TestEvidenceBatchEnrichmentLegacyFallbackAndVerifyBundle(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := Open(filepath.Join(dir, "platform.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, CreateTaskInput{
		Goal:  "Verify auth controls on api.acme.test",
		Scope: []string{"api.acme.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	// 1. Structured traffic proof linked to a falsified hypothesis -> control_verified.
	tr, err := store.AddTraffic(ctx, Traffic{
		TaskID:          task.ID,
		Method:          "POST",
		URL:             "https://api.acme.test/api/auth/sign-up/email",
		Host:            "api.acme.test",
		Path:            "/api/auth/sign-up/email",
		StatusCode:      400,
		RequestHeaders:  "Content-Type: application/json\nAuthorization: Bearer <redacted>",
		RequestBody:     `{"email":"probe@acme.test"}`,
		ResponseHeaders: "Content-Type: application/json",
		ResponseBody:    `{"code":"INVITE_CODE_REQUIRED"}`,
		DurationMS:      42,
	})
	if err != nil {
		t.Fatalf("add traffic: %v", err)
	}
	hyp, err := store.CreateHypothesis(ctx, Hypothesis{
		TaskID:      task.ID,
		Domain:      "web",
		TargetValue: "https://api.acme.test/api/auth/sign-up/email",
		Title:       "Invite gate enforced only on frontend",
		Status:      HypothesisFalsified,
		Conclusion:  "Server enforces INVITE_CODE_REQUIRED with HTTP 400",
	})
	if err != nil {
		t.Fatalf("create hypothesis: %v", err)
	}

	evDraft := BuildTrafficEvidence(tr, EvidenceCategoryControlVerified, "Invite gate server-side check", hyp.Conclusion, "INVITE_CODE_REQUIRED")
	evSaved, err := store.AddEvidence(ctx, evDraft)
	if err != nil {
		t.Fatalf("add structured evidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: evSaved.ID,
		TargetKind: "hypothesis",
		TargetID:   hyp.ID,
		Relation:   "contradicts",
		CreatedBy:  "agent",
	}); err != nil {
		t.Fatalf("link evidence: %v", err)
	}

	// 2. Legacy pre-v12 flat HTTP row with empty request headers and no meta_json.
	legacy, err := store.AddEvidence(ctx, Evidence{
		TaskID:  task.ID,
		Kind:    EvidenceHTTP,
		Title:   "Legacy 404 check",
		Host:    "api.acme.test",
		Content: "HTTP GET https://api.acme.test/admin\nStatus: 404\n--- request headers ---\n\n--- request body ---\n\n--- response headers ---\nContent-Type: application/json\n--- response body ---\n{\"error\":\"not_found\"}",
	})
	if err != nil {
		t.Fatalf("add legacy evidence: %v", err)
	}
	if err := store.LinkEvidence(ctx, EvidenceLink{
		EvidenceID: legacy.ID,
		TargetKind: "hypothesis",
		TargetID:   hyp.ID,
		Relation:   "contradicts",
		CreatedBy:  "agent",
	}); err != nil {
		t.Fatalf("link legacy: %v", err)
	}

	listed, err := store.ListEvidence(ctx, task.ID, "", 20)
	if err != nil || len(listed) != 2 {
		t.Fatalf("ListEvidence len=%d err=%v", len(listed), err)
	}

	byID := map[string]Evidence{}
	for _, item := range listed {
		byID[item.ID] = item
	}

	got1 := byID[evSaved.ID]
	if got1.Category != EvidenceCategoryControlVerified || got1.Meta == nil || got1.Meta.HTTP == nil {
		t.Fatalf("structured evidence missing meta/category: %+v", got1)
	}
	if len(got1.Links) != 1 || got1.Links[0].Title != hyp.Title {
		t.Fatalf("expected enriched hypothesis anchor, got %+v", got1.Links)
	}

	gotLegacy := byID[legacy.ID]
	if gotLegacy.SHA256 != legacy.SHA256 {
		t.Fatalf("legacy SHA256 mutated: got %s want %s", gotLegacy.SHA256, legacy.SHA256)
	}
	if gotLegacy.Category != EvidenceCategoryControlVerified {
		t.Fatalf("legacy category not inferred from falsified hypothesis link: %s", gotLegacy.Category)
	}
	if gotLegacy.Meta == nil || gotLegacy.Meta.HTTP == nil || !strings.Contains(gotLegacy.Meta.HTTP.RequestHeaders, "Host: api.acme.test") {
		t.Fatalf("legacy HTTP meta fallback failed: %+v", gotLegacy.Meta)
	}
	if !strings.Contains(gotLegacy.ReproCmd, "curl -isk --path-as-is 'https://api.acme.test/admin'") {
		t.Fatalf("legacy reproCmd = %q", gotLegacy.ReproCmd)
	}

	dash, err := store.Dashboard(ctx)
	if err != nil || dash.Evidence != 2 {
		t.Fatalf("Dashboard.Evidence = %d (err=%v), want 2", dash.Evidence, err)
	}

	// 3. Offline bundle verification must remain 100% green with additive fields.
	svc := NewService(store)
	_, zipBytes, err := svc.ExportBundle(ctx, task.ID)
	if err != nil {
		t.Fatalf("ExportBundle: %v", err)
	}
	zipPath := filepath.Join(dir, "bundle.zip")
	if err := os.WriteFile(zipPath, zipBytes, 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	report, err := VerifyBundle(zipPath)
	if err != nil || !report.Valid {
		t.Fatalf("VerifyBundle failed: err=%v report=%+v", err, report)
	}
}
