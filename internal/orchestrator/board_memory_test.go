package orchestrator

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
	"github.com/expiol/pwnterm/internal/prompt"
)

func TestSituationInputCarriesFindingIdsAndEvidenceBindings(t *testing.T) {
	board := platform.SituationBoard{
		TaskID:   "tsk_memory",
		IssueKey: "PWN-1",
		Goal:     "memory",
		FindingsSummary: []platform.Finding{
			{ID: "fnd_1", Severity: "medium", Status: "candidate", Title: "Open redirect", Target: "https://example.test", EvidenceIDs: []string{"evd_proof"}, ControlEvidenceIDs: []string{"evd_control"}},
		},
		EvidenceCount: 6,
		RecentEvidence: []platform.Evidence{
			{ID: "evd_proof", FindingID: "fnd_1", Category: "finding_proof", Title: "Proof", Claim: "Reflected URL"},
			{ID: "evd_other", Category: "control_verified", Title: "Other task evidence", Claim: "Control"},
		},
	}
	in := situationInputFromBoard(board, "")
	if len(in.RecentFindings) != 1 {
		t.Fatalf("recent findings = %v", in.RecentFindings)
	}
	findingLine := in.RecentFindings[0]
	for _, want := range []string{"id=fnd_1", "status=candidate", "evidence=evd_proof", "control=evd_control"} {
		if !strings.Contains(findingLine, want) {
			t.Fatalf("finding line missing %q: %s", want, findingLine)
		}
	}
	if len(in.RecentEvidence) != 2 {
		t.Fatalf("recent evidence = %v", in.RecentEvidence)
	}
	if !strings.Contains(in.RecentEvidence[0], "finding=fnd_1") || !strings.Contains(in.RecentEvidence[1], "task-wide/unbound") {
		t.Fatalf("evidence binding labels missing: %v", in.RecentEvidence)
	}
	rendered := prompt.RenderSituationBoard(in)
	if !strings.Contains(rendered, "Recorded Evidence (task-wide; per-finding bindings are on the finding lines): 6 total") {
		t.Fatalf("board evidence heading unclear:\n%s", rendered)
	}
}
