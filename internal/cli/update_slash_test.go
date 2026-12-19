package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSlashUpdateCheckAndAlreadyLatest(t *testing.T) {
	var latest atomic.Value
	latest.Store("9.9.9")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/latest" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v" + latest.Load().(string),
			"html_url": "https://example.test/releases/v" + latest.Load().(string),
		})
	}))
	defer srv.Close()
	t.Setenv("PWNTERM_UPDATE_CHECK_URL", srv.URL+"/latest")

	app := newSlashTestApp(t)
	app.version = "1.0.0"

	out, handled, exit := app.handleSlash("/update check")
	if !handled || exit {
		t.Fatalf("/update check handled=%v exit=%v", handled, exit)
	}
	for _, want := range []string{"Update available", "v1.0.0", "v9.9.9", "/update"} {
		if !strings.Contains(out, want) {
			t.Fatalf("/update check output missing %q: %q", want, out)
		}
	}

	// Same current/latest version: check reports up to date, and bare /update
	// goes through Apply and returns the already-latest non-error path without
	// trying to replace the test binary.
	latest.Store("1.0.0")
	out, handled, exit = app.handleSlash("/update check")
	if !handled || exit || !strings.Contains(out, "latest version") || strings.Contains(out, "Update available") {
		t.Fatalf("/update check up-to-date = %q handled=%v exit=%v", out, handled, exit)
	}
	out, handled, exit = app.handleSlash("/update")
	if !handled || exit || !strings.Contains(out, "already the latest version") {
		t.Fatalf("/update up-to-date = %q handled=%v exit=%v", out, handled, exit)
	}

	// Usage errors stay local and do not call the network.
	out, handled, exit = app.handleSlash("/update bogus")
	if !handled || exit || !strings.Contains(out, "usage: /update") {
		t.Fatalf("/update bogus = %q handled=%v exit=%v", out, handled, exit)
	}
}

func TestSlashUpdateSurface(t *testing.T) {
	app := newSlashTestApp(t)
	help := app.helpText()
	if !strings.Contains(help, "/update") || !strings.Contains(help, "restart") {
		t.Fatalf("help text missing /update guidance:\n%s", help)
	}
	items := app.slashMenu("/upd")
	if len(items) == 0 || items[0].Label != "/update" {
		t.Fatalf("slashMenu(/upd) = %+v, want /update first", items)
	}
	args := app.slashMenu("/update ")
	foundCheck := false
	for _, it := range args {
		if it.Insert == "/update check" {
			foundCheck = true
		}
	}
	if !foundCheck {
		t.Fatalf("/update arg menu = %+v, want check item", args)
	}
}
