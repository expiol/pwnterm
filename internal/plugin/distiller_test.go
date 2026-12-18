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
