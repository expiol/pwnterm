package verify

import (
	"encoding/json"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

// A JSON consumer must never have to handle null for the list fields: an
// upholding verdict carries empty arrays, not missing ones.
func TestReviewResultJSONListsAreNeverNull(t *testing.T) {
	upheld := ReviewFinding(ReviewInput{
		Title:        "Clean finding",
		URL:          "https://app.example.com/x",
		Description:  "Observed behaviour.",
		Impact:       "Data exposure.",
		Reproduction: "GET /x",
		Request:      "GET /x HTTP/1.1",
		Response:     "HTTP/1.1 200 OK",
	})
	if upheld.Verdict != ReviewUpheld {
		t.Fatalf("expected upheld, got %s", upheld.Verdict)
	}
	blob, err := json.Marshal(upheld)
	if err != nil {
		t.Fatal(err)
	}
	text := string(blob)
	for _, field := range []string{`"Issues":[]`, `"Reasons":[]`} {
		if !contains(text, field) {
			t.Fatalf("expected %s in %s", field, text)
		}
	}
	if contains(text, "null") {
		t.Fatalf("review JSON must not contain null lists: %s", text)
	}
}

func TestReviewTaskJSONListsAreNeverNull(t *testing.T) {
	summary := ReviewTask(
		"tsk_1",
		[]ReviewInput{{
			Title: "Clean", URL: "https://x/y", Description: "d", Impact: "i",
			Reproduction: "r", Request: "q", Response: "s",
		}},
		[]string{"fnd_1"}, []string{"Clean"}, []string{"low"}, []string{"open"},
	)
	blob, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	if contains(string(blob), `"untrusted":null`) {
		t.Fatalf("untrusted must be [] not null: %s", blob)
	}
	if !contains(string(blob), `"untrusted":[]`) {
		t.Fatalf("expected empty untrusted array: %s", blob)
	}
}

func TestReviewFindingRecordBuildsEvidenceFromFields(t *testing.T) {
	finding := platform.Finding{
		ID: "fnd_1", Title: "T", Severity: "high", URL: "https://x/y",
		Target: "x", Reproduction: "repro",
	}
	evidence := []platform.Evidence{
		{ID: "evd_1", Content: "raw response body", Claim: "claim", ReproCmd: "curl ...", Title: "title"},
		{ID: "evd_2", Title: "only-title"},
		{ID: "evd_3"}, // entirely empty -> skipped
	}
	in := ReviewFindingRecord(finding, evidence, nil)
	if len(in.EvidenceBodies) != 2 {
		t.Fatalf("expected 2 non-empty evidence bodies, got %d: %+v", len(in.EvidenceBodies), in.EvidenceBodies)
	}
	if !contains(in.EvidenceBodies[0], "raw response body") {
		t.Fatalf("content should lead the body summary: %q", in.EvidenceBodies[0])
	}
	if !contains(in.EvidenceBodies[1], "only-title") {
		t.Fatalf("title fallback missing: %q", in.EvidenceBodies[1])
	}
}

func TestReviewFindingRecordMarksVerifiedFindings(t *testing.T) {
	in := ReviewFindingRecord(
		platform.Finding{ID: "fnd_1", Title: "Already decided", URL: "https://x/y"},
		nil,
		[]string{"verified by oracle receipt"},
	)
	result := ReviewFinding(in)
	if !result.Skipped || result.Verdict != ReviewUpheld {
		t.Fatalf("a verified finding must be skipped, got %s skipped=%v", result.Verdict, result.Skipped)
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && (func() bool {
		for i := 0; i+len(needle) <= len(haystack); i++ {
			if haystack[i:i+len(needle)] == needle {
				return true
			}
		}
		return false
	})()
}
