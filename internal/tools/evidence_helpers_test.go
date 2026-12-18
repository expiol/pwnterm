package tools

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestClassifyMatrix(t *testing.T) {
	t.Run("control_verified", func(t *testing.T) {
		outcomes := []replayOutcome{
			{Role: "unauth", StatusCode: 401},
			{Role: "admin", StatusCode: 200, BodyBytes: 120, JSONKeys: []string{"user", "role"}},
		}
		if got := classifyMatrix(outcomes); got != platform.EvidenceCategoryControlVerified {
			t.Fatalf("classifyMatrix = %q, want control_verified", got)
		}
	})
	t.Run("finding_proof", func(t *testing.T) {
		outcomes := []replayOutcome{
			{Role: "unauth", StatusCode: 403},
			{Role: "user_a", StatusCode: 200, BodyBytes: 120, JSONKeys: []string{"id", "email"}},
			{Role: "user_b", StatusCode: 200, BodyBytes: 120, JSONKeys: []string{"id", "email"}},
		}
		if got := classifyMatrix(outcomes); got != platform.EvidenceCategoryFindingProof {
			t.Fatalf("classifyMatrix = %q, want finding_proof", got)
		}
	})
	t.Run("surface_proof", func(t *testing.T) {
		outcomes := []replayOutcome{
			{Role: "unauth", StatusCode: 200, BodyBytes: 500, JSONKeys: []string{"ok"}},
		}
		if got := classifyMatrix(outcomes); got != platform.EvidenceCategorySurfaceProof {
			t.Fatalf("classifyMatrix = %q, want surface_proof", got)
		}
	})
}

func TestWireRequestHeadersRedactsAndIncludesHost(t *testing.T) {
	header := http.Header{}
	header.Set("User-Agent", "PwnTerm-Go/2")
	header.Set("Authorization", "Bearer topsecret")
	input := map[string]string{"X-Test": "value"}
	got := wireRequestHeaders("api.example.com", header, input)
	if !strings.Contains(got, "Host: api.example.com") {
		t.Fatalf("wireRequestHeaders missing Host: %q", got)
	}
	if !strings.Contains(got, "User-Agent: PwnTerm-Go/2") {
		t.Fatalf("wireRequestHeaders missing User-Agent: %q", got)
	}
	if strings.Contains(got, "topsecret") {
		t.Fatalf("wireRequestHeaders leaked raw secret: %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "redacted") {
		t.Fatalf("wireRequestHeaders missing redaction marker: %q", got)
	}
}

func TestHeaderTextToMap(t *testing.T) {
	got := headerTextToMap("Host: api.example.com\nAuthorization: Bearer x\nX-Test: 1\n")
	if got["Host"] != "api.example.com" || got["Authorization"] != "Bearer x" || got["X-Test"] != "1" {
		t.Fatalf("headerTextToMap = %+v", got)
	}
}

func TestDedupeEvidenceID(t *testing.T) {
	ctx := context.Background()
	svc := newPlatformTestStore(t)
	task, err := svc.Store().CreateTask(ctx, platform.CreateTaskInput{Goal: "dedupe"})
	if err != nil {
		t.Fatal(err)
	}
	first, err := svc.Store().AddEvidence(ctx, platform.Evidence{TaskID: task.ID, Kind: platform.EvidenceNote, Content: "same canonical proof"})
	if err != nil {
		t.Fatal(err)
	}
	id, ok := dedupeEvidenceID(ctx, svc.Store(), task.ID, platform.Evidence{Content: "same canonical proof"})
	if !ok || id != first.ID {
		t.Fatalf("dedupeEvidenceID = (%q, %v), want (%q, true)", id, ok, first.ID)
	}
	_, ok = dedupeEvidenceID(ctx, svc.Store(), task.ID, platform.Evidence{Content: "different"})
	if ok {
		t.Fatal("dedupeEvidenceID matched different content")
	}
}
