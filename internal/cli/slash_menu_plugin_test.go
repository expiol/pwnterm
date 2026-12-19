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
	for _, want := range []string{"list", "catalog", "add", "setup", "secret", "use", "inspect", "doctor", "show", "verify", "install", "enable", "disable", "remove", "task", "render", "help"} {
		if _, ok := byValue[want]; !ok {
			t.Fatalf("/plugin palette missing %q: %+v", want, args)
		}
	}
	for _, hidden := range []string{"demo", "examples"} {
		if _, ok := byValue[hidden]; ok {
			t.Fatalf("/plugin palette must not advertise hidden alias %q: %+v", hidden, args)
		}
	}
	if it := byValue["list"]; !it.Submit || it.Insert != "/plugin list" {
		t.Fatalf("/plugin list item = %+v, want immediate submit", it)
	}
	if it := byValue["catalog"]; !it.Submit || it.Insert != "/plugin catalog" {
		t.Fatalf("/plugin catalog item = %+v, want immediate submit", it)
	}
	if it := byValue["add"]; it.Submit || it.Insert != "/plugin add " {
		t.Fatalf("/plugin add item = %+v, want insert with trailing space", it)
	}
	if it := byValue["setup"]; it.Submit || it.Insert != "/plugin setup " {
		t.Fatalf("/plugin setup item = %+v, want insert with trailing space", it)
	}
	if it := byValue["secret"]; it.Submit || it.Insert != "/plugin secret " {
		t.Fatalf("/plugin secret item = %+v, want insert with trailing space", it)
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
	onlyAdd := app.slashMenu("/plugin ad")
	if len(onlyAdd) != 1 || onlyAdd[0].Value != "add" {
		t.Fatalf("/plugin ad prefix = %+v, want only add", onlyAdd)
	}
	onlyCatalog := app.slashMenu("/plugin cat")
	if len(onlyCatalog) != 1 || onlyCatalog[0].Value != "catalog" {
		t.Fatalf("/plugin cat prefix = %+v, want only catalog", onlyCatalog)
	}
	if got := app.slashMenu("/plugin dem"); len(got) != 0 {
		t.Fatalf("/plugin dem prefix = %+v, want none (demo is a hidden alias)", got)
	}
}
