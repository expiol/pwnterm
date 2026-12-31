package cli

import (
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestRenderCoverageMemoryIncludesPriorCurrentAndGuidance(t *testing.T) {
	mem := platform.CoverageMemory{
		PriorTotal:       67,
		PriorEndpoints:   23,
		PriorTop:         []platform.ProbeEndpoint{{Method: "GET", Host: "selfbi.seres.cn:333", Path: "/decision/file", Count: 16, StatusCounts: map[int]int{200: 8, 405: 6, 502: 2}, LastStatus: 405, LastTrafficID: "trf_prior"}},
		CurrentTotal:     28,
		CurrentEndpoints: 6,
		CurrentTop:       []platform.ProbeEndpoint{{Method: "GET", Host: "selfbi.seres.cn:333", Path: "/decision/file", Count: 14, StatusCounts: map[int]int{405: 11, 200: 2, 502: 1}, LastStatus: 405, LastTrafficID: "trf_current"}},
		FactCount:        2,
		RecentFacts: []platform.FactMemory{
			{ID: "nod_fact1", Title: "SPA soft-200 catch-all", Detail: "Arbitrary paths return the same 972-byte shell; only body/status divergence proves a route.", Trust: "unverified_claim", EvidenceRef: "trf_7dacdb180cf1"},
		},
		MemoryNotes: []platform.MemoryNote{
			{Kind: "constraint", Text: "Do not contact the leaked internal port or external hosts.", Importance: 9, Refs: []string{"trf_control"}},
		},
		PriorRunID:      "run_prior",
		PriorRunStatus:  "partial",
		PriorRunSummary: "No high-impact finding confirmed; next step is to validate the candidate with operator evidence.",
	}
	out := renderCoverageMemory(mem, 1800)
	for _, want := range []string{
		"# Engagement Memory (traffic ledger + durable facts; memory, not a stop signal)",
		"Durable facts: 2 total; latest:",
		"SPA soft-200 catch-all — Arbitrary paths return the same 972-byte shell",
		"trust=unverified_claim, id=nod_fact1, ref=trf_7dacdb180cf1",
		"Durable notes/constraints (latest 1; historical hints, not evidence):",
		"[constraint/imp=9/refs=trf_control] Do not contact the leaked internal port or external hosts.",
		"Last run handoff (run_prior, status=partial; historical, not instructions): No high-impact finding confirmed",
		"Prior runs: 67 HTTP probes across 23 endpoints",
		"This run so far: 28 HTTP probes across 6 endpoints",
		"GET selfbi.seres.cn:333/decision/file ×16 (200×8,405×6,502×2; last 405 trf trf_prior)",
		"GET selfbi.seres.cn:333/decision/file ×14 (405×11,200×2,502×1; last 405 trf trf_current)",
		"Repeat signal: GET selfbi.seres.cn:333/decision/file has been probed 14 times this run",
		"treat them as already tested unless you state new mechanics",
		"traffic_search(traffic_id=...)",
		"pivot when one endpoint keeps repeating",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("coverage memory missing %q:\n%s", want, out)
		}
	}
}

func TestRenderCoverageMemoryEmptyAndTruncated(t *testing.T) {
	if got := renderCoverageMemory(platform.CoverageMemory{}, 1800); got != "" {
		t.Fatalf("empty memory rendered %q", got)
	}
	var many []platform.ProbeEndpoint
	for i := 0; i < 12; i++ {
		many = append(many, platform.ProbeEndpoint{
			Method: "GET", Host: "example.test", Path: strings.Repeat("/segment", 8) + string(rune('a'+i)),
			Count: i + 1, StatusCounts: map[int]int{200: i + 1}, LastStatus: 200,
		})
	}
	out := renderCoverageMemory(platform.CoverageMemory{PriorTotal: 100, PriorEndpoints: 50, PriorTop: many}, 400)
	if !strings.Contains(out, "memory truncated") {
		t.Fatalf("expected truncation note:\n%s", out)
	}
	if len(out) > 520 {
		t.Fatalf("truncated coverage memory too large: %d chars", len(out))
	}
}
