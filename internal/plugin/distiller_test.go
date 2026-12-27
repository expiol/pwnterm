package plugin

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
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

func TestDistillHTTPXAndNaabuDetectAIServiceTagsAndFoldFallback(t *testing.T) {
	ctx := context.Background()
	store, err := platform.Open(filepath.Join(t.TempDir(), "platform.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer store.Close()

	task, err := store.CreateTask(ctx, platform.CreateTaskInput{
		Goal:  "Discover AI infrastructure",
		Scope: []string{"*.ai.test"},
	})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	httpxRaw := strings.Join([]string{
		`{"url":"http://llm.ai.test:11434/api/tags","host":"10.0.0.1","port":11434,"status_code":200,"title":"Ollama","tech":["Go"]}`,
		`{"url":"https://gw.ai.test/v1/chat/completions","host":"10.0.0.2","port":443,"status_code":401,"title":"Gateway"}`,
		`{"url":"https://tools.ai.test/mcp","host":"10.0.0.3","port":443,"status_code":200,"title":"MCP Server"}`,
		`{"url":"http://ui.ai.test:7860","host":"10.0.0.4","port":7860,"status_code":200,"title":"Demo"}`,
		`{"url":"http://flow.ai.test:8188","host":"10.0.0.5","port":8188,"status_code":200,"title":"Workflow"}`,
	}, "\n")
	if _, err := DistillAndIngest(ctx, store, DistillRequest{
		TaskID: task.ID, ToolName: "Bash", CommandHint: "httpx -jsonl", RawOutput: []byte(httpxRaw),
	}); err != nil {
		t.Fatalf("distill httpx AI: %v", err)
	}

	naabuRaw := strings.Join([]string{
		`{"host":"vec.ai.test","ip":"10.0.1.1","port":6333}`,
		`{"host":"vec.ai.test","ip":"10.0.1.1","port":19530}`,
		`{"host":"cluster.ai.test","ip":"10.0.1.2","port":8265}`,
		`{"host":"ml.ai.test","ip":"10.0.1.3","port":5000}`,
	}, "\n")
	if _, err := DistillAndIngest(ctx, store, DistillRequest{
		TaskID: task.ID, ToolName: "Bash", CommandHint: "naabu -json", RawOutput: []byte(naabuRaw),
	}); err != nil {
		t.Fatalf("distill naabu AI: %v", err)
	}

	assets, err := store.ListAssets(ctx, task.ID, "", 50)
	if err != nil {
		t.Fatalf("list assets: %v", err)
	}
	wantByValue := map[string]string{
		"http://llm.ai.test:11434/api/tags":      "ai:ollama",
		"https://gw.ai.test/v1/chat/completions": "ai:openai-compatible",
		"https://tools.ai.test/mcp":              "ai:mcp",
		"http://ui.ai.test:7860":                 "ai:gradio",
		"http://flow.ai.test:8188":               "ai:comfyui",
		"vec.ai.test:6333":                       "ai:qdrant",
		"vec.ai.test:19530":                      "ai:milvus",
		"cluster.ai.test:8265":                   "ai:ray",
		"ml.ai.test:5000":                        "ai:mlflow",
	}
	found := map[string]bool{}
	for _, a := range assets {
		if wantTag, ok := wantByValue[a.Value]; ok {
			found[a.Value] = true
			if !slices.Contains(a.Tech, wantTag) {
				t.Fatalf("asset %s Tech = %v, want %q", a.Value, a.Tech, wantTag)
			}
		}
	}
	if len(found) != len(wantByValue) {
		t.Fatalf("matched %d/%d expected AI assets (found=%v)", len(found), len(wantByValue), found)
	}

	// Verify raw fallback folds repetitive lines (>10 consecutive similar lines).
	var noisy []string
	for i := 1; i <= 20; i++ {
		noisy = append(noisy, fmt.Sprintf("[scan %02d] probing /health/%d -> 404 Not Found", i, i))
	}
	fallbackRes, err := DistillAndIngest(ctx, store, DistillRequest{
		TaskID:    task.ID,
		ToolName:  "Bash",
		RawOutput: []byte(strings.Join(noisy, "\n")),
	})
	if err != nil {
		t.Fatalf("distill raw fallback: %v", err)
	}
	if !strings.Contains(fallbackRes.DistilledText, "[... 10 similar lines omitted ...]") {
		t.Fatalf("expected repetitive lines folded in raw fallback, got:\n%s", fallbackRes.DistilledText)
	}
}
