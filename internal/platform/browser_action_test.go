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

func TestClassifyBrowserTabsAndCookies(t *testing.T) {
	// Local tab bookkeeping and the CDP cookie listing are non-target.
	nonTarget := []string{
		`{"action":"tabs"}`,
		`{"action":"switch_tab","tab_id":"tab-1"}`,
		`{"action":"close_tab","tab_id":"tab-2"}`,
		`{"action":"cookies"}`,
		`{"action":"annotations"}`,
	}
	for _, raw := range nonTarget {
		got := ClassifyToolAction("browser", json.RawMessage(raw))
		if got.Technique != TechniqueNonTarget || got.NoiseLevel != "none" {
			t.Errorf("%s: technique=%q noise=%q, want non_target/none", raw, got.Technique, got.NoiseLevel)
		}
	}

	// new_tab behaves like open/navigate: recon with the URL's target/port.
	newTab := ClassifyToolAction("browser", json.RawMessage(`{"action":"new_tab","url":"https://api.acme.test:8443/admin"}`))
	if newTab.Technique != TechniqueRecon {
		t.Fatalf("new_tab technique = %q, want recon", newTab.Technique)
	}
	if len(newTab.Targets) != 1 || newTab.Targets[0] != "api.acme.test" {
		t.Fatalf("new_tab targets = %v, want api.acme.test", newTab.Targets)
	}
	if len(newTab.Ports) != 1 || newTab.Ports[0] != 8443 {
		t.Fatalf("new_tab ports = %v, want 8443", newTab.Ports)
	}

	// Cookie writes change target session state: controlled_poc with the URL
	// target extracted, or the cookie domain when only a domain is supplied.
	set := ClassifyToolAction("browser", json.RawMessage(`{"action":"cookie_set","name":"sid","value":"x","url":"https://api.acme.test:8443/"}`))
	if set.Technique != TechniqueControlledPoC || set.NoiseLevel != "medium" {
		t.Fatalf("cookie_set technique=%q noise=%q, want controlled_poc/medium", set.Technique, set.NoiseLevel)
	}
	if len(set.Targets) != 1 || set.Targets[0] != "api.acme.test" {
		t.Fatalf("cookie_set targets = %v, want api.acme.test", set.Targets)
	}
	if len(set.Ports) != 1 || set.Ports[0] != 8443 {
		t.Fatalf("cookie_set ports = %v, want 8443", set.Ports)
	}

	del := ClassifyToolAction("browser", json.RawMessage(`{"action":"cookie_delete","name":"sid","domain":".api.acme.test","path":"/"}`))
	if del.Technique != TechniqueControlledPoC || del.NoiseLevel != "medium" {
		t.Fatalf("cookie_delete technique=%q noise=%q, want controlled_poc/medium", del.Technique, del.NoiseLevel)
	}
	if len(del.Targets) != 1 || del.Targets[0] != "api.acme.test" {
		t.Fatalf("cookie_delete targets = %v, want api.acme.test", del.Targets)
	}
}

func TestClassifyBrowserAnnotationsNonTarget(t *testing.T) {
	// Reading operator annotations is local metadata only: it is non-target even
	// when a caller passes URL/domain fields along with the action.
	for _, raw := range []string{
		`{"action":"annotations"}`,
		`{"action":"annotations","session_id":"br_1"}`,
		`{"action":"annotations","url":"https://api.acme.test:8443/admin","domain":"api.acme.test"}`,
	} {
		got := ClassifyToolAction("browser", json.RawMessage(raw))
		if got.Technique != TechniqueNonTarget || got.NoiseLevel != "none" {
			t.Errorf("%s: technique=%q noise=%q, want non_target/none", raw, got.Technique, got.NoiseLevel)
		}
		if len(got.Targets) != 0 || len(got.Ports) != 0 {
			t.Errorf("%s: targets=%v ports=%v, want none for a read-only annotation listing", raw, got.Targets, got.Ports)
		}
	}
}
