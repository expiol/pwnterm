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
	press := ClassifyToolAction("browser", json.RawMessage(`{"action":"press","key":"Enter"}`))
	if press.Technique != TechniqueControlledPoC {
		t.Fatalf("press technique = %q, want controlled_poc", press.Technique)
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

func TestClassifyBrowserFileObservationAndTransferActions(t *testing.T) {
	// Local file/download/console/HAR observation (and clearing those local
	// buffers) does not create target traffic: non-target/none even with URL
	// hints passed alongside.
	for _, raw := range []string{
		`{"action":"downloads"}`,
		`{"action":"download_wait"}`,
		`{"action":"console"}`,
		`{"action":"console_clear"}`,
		`{"action":"har"}`,
		`{"action":"har_clear"}`,
		`{"action":"downloads","url":"https://api.acme.test:8443/x","domain":"api.acme.test"}`,
	} {
		got := ClassifyToolAction("browser", json.RawMessage(raw))
		if got.Technique != TechniqueNonTarget || got.NoiseLevel != "none" {
			t.Errorf("%s: technique=%q noise=%q, want non_target/none", raw, got.Technique, got.NoiseLevel)
		}
		if len(got.Targets) != 0 || len(got.Ports) != 0 {
			t.Errorf("%s: targets=%v ports=%v, want none", raw, got.Targets, got.Ports)
		}
	}

	// Upload (data into the page), page-triggered download and explicit dialog
	// handling are conservatively controlled PoCs; a URL hint attributes scope.
	for _, raw := range []string{
		`{"action":"upload","selector":"#file","paths":["/tmp/evidence.txt"]}`,
		`{"action":"download","selector":"#dl"}`,
		`{"action":"dialog","accept":true}`,
		`{"action":"dialog","accept":false}`,
	} {
		got := ClassifyToolAction("browser", json.RawMessage(raw))
		if got.Technique != TechniqueControlledPoC || got.NoiseLevel != "medium" {
			t.Errorf("%s: technique=%q noise=%q, want controlled_poc/medium", raw, got.Technique, got.NoiseLevel)
		}
	}
	up := ClassifyToolAction("browser", json.RawMessage(`{"action":"upload","selector":"#file","url":"https://api.acme.test:8443/upload"}`))
	if up.Technique != TechniqueControlledPoC || len(up.Targets) != 1 || up.Targets[0] != "api.acme.test" || len(up.Ports) != 1 || up.Ports[0] != 8443 {
		t.Fatalf("upload with url hint = %+v, want controlled_poc with api.acme.test:8443", up)
	}
}

func TestClassifyBrowserAgentDelegationIsNonTarget(t *testing.T) {
	cls := ClassifyToolAction("browser_agent", json.RawMessage(`{"task":"open the dashboard","start_url":"https://panel.example.test/"}`))
	if cls.Technique != TechniqueNonTarget {
		t.Fatalf("browser_agent technique = %q, want non_target (delegation wrapper; inner browser actions are classified separately)", cls.Technique)
	}
}

func TestClassifyBrowserProfileActions(t *testing.T) {
	// Listing local named profiles is local metadata only: non-target/none,
	// even when URL/domain hints are passed alongside.
	for _, raw := range []string{
		`{"action":"profiles"}`,
		`{"action":"profiles","url":"https://api.acme.test:8443/admin","domain":"api.acme.test"}`,
	} {
		got := ClassifyToolAction("browser", json.RawMessage(raw))
		if got.Technique != TechniqueNonTarget || got.NoiseLevel != "none" {
			t.Errorf("%s: technique=%q noise=%q, want non_target/none", raw, got.Technique, got.NoiseLevel)
		}
		if len(got.Targets) != 0 || len(got.Ports) != 0 {
			t.Errorf("%s: targets=%v ports=%v, want none", raw, got.Targets, got.Ports)
		}
	}

	// Deleting a local profile directory is local administration, not target
	// traffic: local_admin/none with no extracted targets.
	for _, raw := range []string{
		`{"action":"profile_delete","profile":"work"}`,
		`{"action":"profile_delete","profile":"work","url":"https://api.acme.test:8443/admin","domain":"api.acme.test"}`,
	} {
		got := ClassifyToolAction("browser", json.RawMessage(raw))
		if got.Technique != TechniqueLocalAdmin || got.NoiseLevel != "none" {
			t.Errorf("%s: technique=%q noise=%q, want local_admin/none", raw, got.Technique, got.NoiseLevel)
		}
		if len(got.Targets) != 0 || len(got.Ports) != 0 {
			t.Errorf("%s: targets=%v ports=%v, want none", raw, got.Targets, got.Ports)
		}
	}

	// profile/headed are open options; opening with them is still classified by
	// the URL like a plain open (recon with extracted target/port).
	open := ClassifyToolAction("browser", json.RawMessage(`{"action":"open","url":"https://api.acme.test:8443/admin","profile":"work","headed":false}`))
	if open.Technique != TechniqueRecon || open.NoiseLevel != "low" {
		t.Fatalf("open with profile/headed technique=%q noise=%q, want recon/low", open.Technique, open.NoiseLevel)
	}
	if len(open.Targets) != 1 || open.Targets[0] != "api.acme.test" || len(open.Ports) != 1 || open.Ports[0] != 8443 {
		t.Fatalf("open with profile/headed targets=%v ports=%v, want api.acme.test:8443", open.Targets, open.Ports)
	}
}
