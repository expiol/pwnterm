package cli

import "testing"

func TestScopeReplacementDropsExclusion(t *testing.T) {
	existing := []string{"*/admin*", "!api.example.test/logout"}
	if scopeReplacementDropsExclusion(existing, []string{"*/admin*", "api.example.test/logout"}) {
		t.Fatal("preserved exclusions were reported as dropped")
	}
	if !scopeReplacementDropsExclusion(existing, nil) {
		t.Fatal("empty replacement should drop operator exclusions")
	}
	if !scopeReplacementDropsExclusion(existing, []string{"*/admin*"}) {
		t.Fatal("partial replacement should drop an operator exclusion")
	}
	if scopeReplacementDropsExclusion(nil, []string{"*/admin*"}) {
		t.Fatal("no existing exclusions should not be treated as dropped")
	}
}
