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
	for _, want := range []string{"list", "show", "verify", "install", "enable", "disable", "remove", "task", "render", "help"} {
		if _, ok := byValue[want]; !ok {
			t.Fatalf("/plugin palette missing %q: %+v", want, args)
		}
	}
	if it := byValue["list"]; !it.Submit || it.Insert != "/plugin list" {
		t.Fatalf("/plugin list item = %+v, want immediate submit", it)
	}
	if it := byValue["install"]; it.Submit || it.Insert != "/plugin install " {
		t.Fatalf("/plugin install item = %+v, want insert with trailing space", it)
	}
	filtered := app.slashMenu("/plugin ins")
	if len(filtered) != 1 || filtered[0].Value != "install" {
		t.Fatalf("/plugin ins prefix = %+v, want only install", filtered)
	}
}
