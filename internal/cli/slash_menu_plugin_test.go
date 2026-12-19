package cli

import (
	"testing"
)

// TestSlashMenuPluginCompletion guards the /plugin palette entry and its
// argument completion. The /plugin handler ships with the v3.3 plugin core;
// completion must not lag behind the command surface.
func TestSlashMenuPluginCompletion(t *testing.T) {
	app := newSlashTestApp(t)
	for _, prefix := range []string{"/plu", "/plugin"} {
		found := false
		for _, it := range app.slashMenu(prefix) {
			if it.Label != "/plugin" {
				continue
			}
			found = true
			if it.Insert != "/plugin " || it.Submit {
				t.Fatalf("/plugin top-level item = %+v, want trailing-space insert and non-immediate submit", it)
			}
		}
		if !found {
			t.Fatalf("slashMenu(%q) does not offer /plugin", prefix)
		}
	}

	args := app.slashMenu("/plugin ")
	if len(args) == 0 {
		t.Fatal("/plugin argument palette is empty")
	}
	byValue := map[string]slashMenuItem{}
	for _, it := range args {
		byValue[it.Value] = it
	}
	for _, want := range []string{"list", "examples", "demo", "use", "inspect", "doctor", "show", "verify", "install", "enable", "disable", "remove", "task", "render", "help"} {
		if _, ok := byValue[want]; !ok {
			t.Fatalf("/plugin palette missing %q: %+v", want, args)
		}
	}
	if it := byValue["list"]; !it.Submit || it.Insert != "/plugin list" {
		t.Fatalf("/plugin list item = %+v, want immediate submit", it)
	}
	if it := byValue["examples"]; !it.Submit || it.Insert != "/plugin examples" {
		t.Fatalf("/plugin examples item = %+v, want immediate submit", it)
	}
	if it := byValue["demo"]; it.Submit || it.Insert != "/plugin demo " {
		t.Fatalf("/plugin demo item = %+v, want insert with trailing space", it)
	}
	if it := byValue["use"]; it.Submit || it.Insert != "/plugin use " {
		t.Fatalf("/plugin use item = %+v, want insert with trailing space", it)
	}
	if it := byValue["doctor"]; it.Submit || it.Insert != "/plugin doctor " {
		t.Fatalf("/plugin doctor item = %+v, want insert with trailing space", it)
	}
	if it := byValue["install"]; it.Submit || it.Insert != "/plugin install " {
		t.Fatalf("/plugin install item = %+v, want insert with trailing space", it)
	}
	// "ins" now matches both inspect and install; "inst" narrows to install.
	filtered := app.slashMenu("/plugin ins")
	if len(filtered) != 2 || filtered[0].Value != "inspect" || filtered[1].Value != "install" {
		t.Fatalf("/plugin ins prefix = %+v, want inspect + install", filtered)
	}
	onlyInstall := app.slashMenu("/plugin inst")
	if len(onlyInstall) != 1 || onlyInstall[0].Value != "install" {
		t.Fatalf("/plugin inst prefix = %+v, want only install", onlyInstall)
	}
	onlyDemo := app.slashMenu("/plugin dem")
	if len(onlyDemo) != 1 || onlyDemo[0].Value != "demo" {
		t.Fatalf("/plugin dem prefix = %+v, want only demo", onlyDemo)
	}
}
