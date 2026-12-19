package plugin

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestDistillHTTPXIngestsInScopeAssetsAndArchivesArtifact(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Recon acme.test",
		Scope: []string{"*.acme.test", "!pay.acme.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	jsonl := strings.Join([]string{
		`{"url":"https://api.acme.test","host":"1.2.3.4","port":443,"status_code":200,"title":"Acme API","tech":["Go","GraphQL"]}`,
		`{"url":"https://admin.acme.test","host":"1.2.3.5","port":443,"status_code":401,"title":"Admin Portal"}`,
		`{"url":"https://pay.acme.test","host":"1.2.3.6","port":443,"status_code":200,"title":"Excluded Billing"}`,
		`{"url":"https://thirdparty.org","host":"9.9.9.9","port":443,"status_code":200,"title":"Out of scope"}`,
	}, "\n")

	res, err := DistillAndIngest(ctx, store, DistillRequest{
		TaskID:      task.ID,
		ToolName:    "Bash",
		CommandHint: "httpx -l subs.txt -jsonl",
		RawOutput:   []byte(jsonl),
	})
	if err != nil {
		t.Fatalf("distill: %v", err)
	}
	if res.AssetsIngested != 2 {
		t.Fatalf("expected 2 in-scope assets ingested, got %d (%s)", res.AssetsIngested, res.DistilledText)
	}
	if res.ArtifactID == "" || !strings.Contains(res.DistilledText, "2 out-of-scope filtered") {
		t.Fatalf("expected cold artifact & out-of-scope count, got artifact=%q text=%q", res.ArtifactID, res.DistilledText)
	}

	assets, err := store.ListAssets(ctx, task.ID, "", 10)
	if err != nil || len(assets) != 2 {
		t.Fatalf("expected 2 assets in store, got %d err=%v", len(assets), err)
	}

	reg := NewRegistry("")
	board, _ := store.BuildSituationBoard(ctx, task.ID)
	packs := reg.SelectActivePacks("", board)
	if len(packs) == 0 {
		t.Fatalf("expected web-api-workbench pack to auto-trigger on URL assets")
	}

	// Empty 0-result subfinder run under 8KiB must NOT pollute cold artifacts.
	emptyRes, err := DistillAndIngest(ctx, store, DistillRequest{
		TaskID:      task.ID,
		ToolName:    "Bash",
		CommandHint: "subfinder -d acme.test -silent",
		RawOutput:   []byte("thirdparty.org\n"),
	})
	if err != nil {
		t.Fatalf("distill empty subfinder: %v", err)
	}
	if emptyRes.AssetsIngested != 0 || emptyRes.ArtifactID != "" {
		t.Fatalf("0-result subfinder should not create cold artifact, got %+v", emptyRes)
	}
}

// TestDistillNucleiCreatesCandidatesOnly: scanner auto-distillation must record
// unverified candidates, never open/confirmed findings, and they must not be
// counted as verified findings in reports.
func TestDistillNucleiCreatesCandidatesOnly(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "nuclei distill", Scope: []string{"*.acme.test"}})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	raw := `{"template-id":"exposed-admin-panel","info":{"name":"Exposed Admin Panel","severity":"high","description":"admin panel reachable"},"host":"https://api.acme.test","matched-at":"https://api.acme.test/admin","request":"GET /admin HTTP/1.1","response":"HTTP/1.1 200 OK"}`
	res, err := DistillAndIngest(ctx, store, DistillRequest{
		TaskID: task.ID, ToolName: "Bash", CommandHint: "nuclei -u https://api.acme.test -jsonl", RawOutput: []byte(raw),
	})
	if err != nil {
		t.Fatalf("distill nuclei: %v", err)
	}
	if res.FindingsCreated != 1 {
		t.Fatalf("FindingsCreated = %d, want 1 (%s)", res.FindingsCreated, res.DistilledText)
	}
	findings, err := store.ListFindings(ctx, platform.FindingFilter{TaskID: task.ID, Limit: 10})
	if err != nil || len(findings) != 1 {
		t.Fatalf("findings = %+v (err %v), want 1", findings, err)
	}
	if findings[0].Status != platform.FindingCandidate {
		t.Fatalf("distilled nuclei finding status = %q, want %q", findings[0].Status, platform.FindingCandidate)
	}
	truth, err := store.EvaluateFindingVerification(ctx, findings[0])
	if err != nil || truth.Verified || truth.Level != platform.VerificationCandidate {
		t.Fatalf("distilled nuclei finding must remain candidate: %+v (err %v)", truth, err)
	}
	report, err := platform.NewService(store).GenerateReport(ctx, task.ID, "markdown")
	if err != nil {
		t.Fatalf("GenerateReport: %v", err)
	}
	if report.FindingCount != 0 {
		t.Fatalf("scanner candidate counted as verified finding: FindingCount=%d", report.FindingCount)
	}
	if !strings.Contains(report.Content, "Exposed Admin Panel") || !strings.Contains(report.Content, "附录：未验证候选") {
		t.Fatalf("nuclei candidate missing from report appendix")
	}
}
