package platform

import (
	"encoding/json"
	"testing"
)

func TestClassifyBrowserAction(t *testing.T) {
	nav := ClassifyToolAction("browser", json.RawMessage(`{"action":"navigate","url":"https://api.acme.test:8443/admin"}`))
	if nav.Technique != TechniqueRecon {
		t.Fatalf("navigate technique = %q, want recon", nav.Technique)
	}
	if len(nav.Targets) != 1 || nav.Targets[0] != "api.acme.test" {
		t.Fatalf("navigate targets = %v, want api.acme.test", nav.Targets)
	}
	if len(nav.Ports) != 1 || nav.Ports[0] != 8443 {
		t.Fatalf("navigate ports = %v, want 8443", nav.Ports)
	}

	click := ClassifyToolAction("browser", json.RawMessage(`{"action":"click","selector":"#buy"}`))
	if click.Technique != TechniqueControlledPoC {
		t.Fatalf("click technique = %q, want controlled_poc", click.Technique)
	}
	snap := ClassifyToolAction("browser", json.RawMessage(`{"action":"snapshot"}`))
	if snap.Technique != TechniqueNonTarget {
		t.Fatalf("snapshot technique = %q, want non_target", snap.Technique)
	}
}
