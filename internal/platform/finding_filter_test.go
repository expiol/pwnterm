package platform

import "testing"

func TestFindingStatusesAndSeverities(t *testing.T) {
	for _, status := range FindingStatuses() {
		if !IsValidFindingStatus(status) {
			t.Fatalf("known finding status %q rejected", status)
		}
	}
	for _, status := range []string{"", "candidat", "resolved"} {
		if IsValidFindingStatus(status) {
			t.Fatalf("unknown finding status %q accepted", status)
		}
	}
	for _, severity := range Severities() {
		if !ValidSeverity(severity) {
			t.Fatalf("known severity %q rejected", severity)
		}
	}
	if ValidSeverity("urgent") {
		t.Fatal("unknown severity accepted")
	}
}
