package platform

import (
	"encoding/json"
	"testing"
)

// TestPluginAgentToolRoEClassification proves the v3.5.1 agent plugin tools do
// not get misclassified as target-bearing actions: plugin_search is a
// read-only local catalog lookup (no target traffic), while plugin_install is
// a local operator-approved mutation (never a target action).
func TestPluginAgentToolRoEClassification(t *testing.T) {
	search := ClassifyToolAction("plugin_search", json.RawMessage(`{"query":"c2"}`))
	if search.Technique != TechniqueNonTarget || search.NoiseLevel != "none" {
		t.Fatalf("plugin_search classification = %+v, want non-target/none", search)
	}
	if len(search.Targets) != 0 || len(search.Ports) != 0 || search.ScopeUnverifiable {
		t.Fatalf("plugin_search classification must not carry targets/ports/unverifiable scope: %+v", search)
	}
	install := ClassifyToolAction("plugin_install", json.RawMessage(`{"id":"mcp-cve-kb"}`))
	if install.Technique != TechniqueLocalAdmin || install.NoiseLevel != "none" {
		t.Fatalf("plugin_install classification = %+v, want local_admin/none", install)
	}
	if len(install.Targets) != 0 || len(install.Ports) != 0 || install.ScopeUnverifiable {
		t.Fatalf("plugin_install classification must not carry targets/ports/unverifiable scope: %+v", install)
	}
}
