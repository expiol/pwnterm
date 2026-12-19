package daemon

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/browser"
)

func registerRemoteWebTestSession(t *testing.T, mgr *browser.Manager, id, taskID, node, via string) {
	t.Helper()
	headed := true
	if _, err := mgr.RemoteRegister(browser.RemoteSessionMeta{
		SessionID: id,
		TaskID:    taskID,
		Node:      node,
		Via:       via,
		RuntimeID: "rt_worker",
		URL:       "https://target.test/login",
		Title:     "Login",
		Profile:   "profile-1",
		Headed:    &headed,
	}); err != nil {
		t.Fatalf("RemoteRegister(%q): %v", id, err)
	}
}

// TestBrowserRemoteSessionWebListControlAnnotationsEvents exercises every remote
// Web endpoint that needs no drone RPC: list shape, operator lease, annotation
// lifecycle, timeline events, method/auth/CSRF/no-store guarantees and the
// explicit 503 when the Fleet transport is unavailable.
func TestBrowserRemoteSessionWebListControlAnnotationsEvents(t *testing.T) {
	mgr := browser.NewManager(browser.Config{})
	registerRemoteWebTestSession(t, mgr, "br_remote_web_1", "task-1", "worker-a", "relay-a")
	registerRemoteWebTestSession(t, mgr, "br_remote_web_2", "task-2", "worker-b", "")
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)
	jsonAuth := browserJSONAuth(tok)
	urlOf := func(id, rest string) string {
		return base + "/api/v1/browser/sessions/" + id + rest
	}

	// ---- list: local shape unchanged, remote additive fields present --------
	resp, body := doJSON(t, client, http.MethodGet, base+"/api/v1/browser/sessions", "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list = %d (%s), want 200", resp.StatusCode, body)
	}
	views := decodeBrowserSessions(t, body)
	if len(views) != 2 {
		t.Fatalf("list sessions = %+v, want 2 remote sessions", views)
	}
	if views[0].ID != "br_remote_web_1" || views[1].ID != "br_remote_web_2" {
		t.Fatalf("list not sorted by id: %+v", views)
	}
	v := views[0]
	if !v.Remote || v.Node != "worker-a" || v.Via != "relay-a" || v.TaskID != "task-1" ||
		v.RuntimeID != "rt_worker" || v.Profile != "profile-1" || v.Headed == nil || !*v.Headed ||
		v.URL != "https://target.test/login" || v.Title != "Login" || v.Control != "" {
		t.Fatalf("remote list view = %+v", v)
	}
	if views[1].Remote != true || views[1].Via != "" || views[1].Node != "worker-b" {
		t.Fatalf("second remote list view = %+v", views[1])
	}
	// Local-shape fields must stay absent for remote-only list? The additive
	// remote fields are the only additions; there are no local sessions here.
	if strings.Contains(body, `"remote":false`) {
		t.Fatalf("local-style remote:false leaked into list: %s", body)
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote sessions appeared as local sessions: %+v", got)
	}

	// ---- auth is enforced before any remote lookup --------------------------
	for _, path := range []string{
		urlOf("br_remote_web_1", "/frame"),
		urlOf("br_remote_web_1", "/annotations"),
		urlOf("br_remote_web_1", "/events"),
	} {
		resp, body := doJSON(t, client, http.MethodGet, path, "", nil)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET %s = %d (%s), want 401", path, resp.StatusCode, body)
		}
	}

	// ---- frame with no online Fleet node is a bounded, generic JSON 502 ------
	resp, body = doJSON(t, client, http.MethodGet, urlOf("br_remote_web_1", "/frame"), "", bearer)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("remote frame without an online node = %d (%s), want 502", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("remote frame 502 content-type = %q, want JSON", ct)
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
		t.Fatalf("remote frame 502 returned image bytes")
	}
	if strings.Contains(body, "target.test") || strings.Contains(body, "worker-a") {
		t.Fatalf("remote frame error leaked session details: %q", body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("remote frame Cache-Control = %q, want no-store", resp.Header.Get("Cache-Control"))
	}

	// ---- operator lease: take, list advertises it, release --------------------
	resp, body = doJSON(t, client, http.MethodPost, urlOf("br_remote_web_1", "/control"), `{"action":"take","ttl_seconds":60}`, jsonAuth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote take control = %d (%s), want 200", resp.StatusCode, body)
	}
	var taken struct {
		SessionID string `json:"session_id"`
		Control   string `json:"control"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(body), &taken); err != nil || taken.SessionID != "br_remote_web_1" ||
		taken.Control != "operator" || taken.ExpiresAt == "" {
		t.Fatalf("remote take control payload = %q err=%v", body, err)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+"/api/v1/browser/sessions", "", bearer)
	views = decodeBrowserSessions(t, body)
	if len(views) != 2 || views[0].Control != "operator" || views[0].ControlUntil == "" {
		t.Fatalf("remote list after take = %+v", views)
	}

	// Remote input requires the lease: the un-leased second session gets 409.
	resp, body = doJSON(t, client, http.MethodPost, urlOf("br_remote_web_2", "/input"), `{"type":"text","text":"x"}`, jsonAuth)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("remote input before takeover = %d (%s), want 409", resp.StatusCode, body)
	}
	// With a lease but no online Fleet node, remote input fails explicitly and
	// generically (no engine details).
	resp, body = doJSON(t, client, http.MethodPost, urlOf("br_remote_web_1", "/input"), `{"type":"text","text":"x"}`, jsonAuth)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("remote input without an online node = %d (%s), want 502", resp.StatusCode, body)
	}
	if strings.Contains(body, "target.test") || strings.Contains(body, "worker-a") {
		t.Fatalf("remote input error leaked session details: %q", body)
	}

	// ---- annotations: POST/GET/DELETE with validation + no-store -------------
	annPath := urlOf("br_remote_web_1", "/annotations")
	resp, body = doJSON(t, client, http.MethodPost, annPath, `{"text":"check the login form","x":0.25,"y":0.5}`, jsonAuth)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("remote annotation POST = %d (%s), want 201", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("remote annotation POST Cache-Control = %q, want no-store", cc)
	}
	var created browserAnnotationEnvelope
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode annotation POST: %v", err)
	}
	ann := created.Annotation
	if created.SessionID != "br_remote_web_1" || ann.ID == "" || ann.Text != "check the login form" ||
		ann.Author != browser.DefaultAnnotationAuthor || ann.X == nil || *ann.X != 0.25 ||
		ann.Y == nil || *ann.Y != 0.5 || ann.URL != "https://target.test/login" || ann.Title != "Login" {
		t.Fatalf("remote annotation = %+v (session %q)", ann, created.SessionID)
	}

	resp, body = doJSON(t, client, http.MethodGet, annPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote annotation GET = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("remote annotation GET Cache-Control = %q, want no-store", cc)
	}
	env := decodeBrowserAnnotations(t, body)
	if env.SessionID != "br_remote_web_1" || env.Count != 1 || len(env.Annotations) != 1 ||
		env.Annotations[0].ID != ann.ID || env.Limit != browser.MaxAnnotationsPerSession {
		t.Fatalf("remote annotations envelope = %+v", env)
	}

	// Validation errors are bounded 400s and never echo the note text.
	for _, tc := range []struct {
		body string
		want int
	}{
		{`{"text":"   "}`, http.StatusBadRequest},
		{`{"text":"x","x":0.5}`, http.StatusBadRequest},
		{`{"text":"x","x":1.5,"y":0.5}`, http.StatusBadRequest},
		{`{"text":"` + strings.Repeat("a", browser.MaxAnnotationTextLen+1) + `"}`, http.StatusBadRequest},
		{`not-json`, http.StatusBadRequest},
	} {
		resp, body = doJSON(t, client, http.MethodPost, annPath, tc.body, jsonAuth)
		if resp.StatusCode != tc.want {
			t.Fatalf("remote annotation POST %q = %d (%s), want %d", tc.body, resp.StatusCode, body, tc.want)
		}
		if strings.Contains(body, strings.Repeat("a", 20)) {
			t.Fatalf("remote annotation error echoed note text: %q", body)
		}
	}
	// Annotation ids are scoped to the session; another session cannot delete it.
	resp, body = doJSON(t, client, http.MethodDelete, urlOf("br_remote_web_2", "/annotations/"+ann.ID), "", map[string]string{"Authorization": "Bearer " + tok})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-session annotation DELETE = %d (%s), want 404", resp.StatusCode, body)
	}

	// ---- events: control + annotation are recorded with operator actor --------
	eventsPath := urlOf("br_remote_web_1", "/events")
	resp, body = doJSON(t, client, http.MethodGet, eventsPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote events GET = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("remote events Cache-Control = %q, want no-store", cc)
	}
	evEnv := decodeBrowserEvents(t, body)
	if evEnv.SessionID != "br_remote_web_1" || evEnv.Limit != browser.MaxEventsPerSession {
		t.Fatalf("remote events envelope = %+v", evEnv)
	}
	sawControl, sawAnnotation := false, false
	for _, ev := range evEnv.Events {
		if ev.Actor != browser.EventActorOperator {
			t.Fatalf("remote operator event actor = %q (%+v)", ev.Actor, ev)
		}
		switch ev.Type {
		case browser.EventControl:
			sawControl = true
		case browser.EventAnnotation:
			sawAnnotation = true
			if ev.AnnotationID != ann.ID || ev.X == nil || *ev.X != 0.25 {
				t.Fatalf("remote annotation event = %+v", ev)
			}
		}
	}
	if !sawControl || !sawAnnotation {
		t.Fatalf("remote events missing control/annotation: %+v", evEnv.Events)
	}

	// Delete the note: 200, then GET shows an empty array and the delete event.
	resp, body = doJSON(t, client, http.MethodDelete, annPath+"/"+ann.ID, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote annotation DELETE = %d (%s), want 200", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodGet, annPath, "", bearer)
	env = decodeBrowserAnnotations(t, body)
	if env.Count != 0 || len(env.Annotations) != 0 {
		t.Fatalf("remote annotations after delete = %+v", env)
	}
	resp, body = doJSON(t, client, http.MethodGet, eventsPath, "", bearer)
	if !strings.Contains(body, browser.EventAnnotationDelete) {
		t.Fatalf("remote events missing annotation_delete: %s", body)
	}

	// Unknown session/event routes are JSON 404s; no screenshot artifact exists.
	resp, body = doJSON(t, client, http.MethodGet, eventsPath+"/evt_missing/screenshot", "", bearer)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("remote event screenshot unknown = %d (%s), want 404", resp.StatusCode, body)
	}

	// ---- method restrictions ---------------------------------------------------
	for _, tc := range []struct {
		method, path, body, allow string
	}{
		{http.MethodGet, urlOf("br_remote_web_1", "/control"), "", "POST"},
		{http.MethodPut, urlOf("br_remote_web_1", "/control"), `{}`, "POST"},
		{http.MethodGet, urlOf("br_remote_web_1", "/input"), "", "POST"},
		{http.MethodPost, urlOf("br_remote_web_1", "/events"), `{}`, "GET"},
		{http.MethodPost, urlOf("br_remote_web_1", "/frame"), `{}`, "GET"},
	} {
		resp, body = doJSON(t, client, tc.method, tc.path, tc.body, jsonAuth)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s = %d (%s), want 405", tc.method, tc.path, resp.StatusCode, body)
		}
		if allow := resp.Header.Get("Allow"); allow != tc.allow {
			t.Fatalf("%s %s Allow = %q, want %q", tc.method, tc.path, allow, tc.allow)
		}
	}

	// ---- cookie-authenticated CSRF guards on remote state-changing routes -----
	loginResp, loginBody := doJSON(t, client, http.MethodPost, base+"/api/v1/auth/login", `{"token":"`+tok+`"}`, map[string]string{"Content-Type": "application/json"})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d (%s), want 200", loginResp.StatusCode, loginBody)
	}
	var login struct {
		CSRF string `json:"csrfToken"`
	}
	if err := json.Unmarshal([]byte(loginBody), &login); err != nil || login.CSRF == "" {
		t.Fatalf("login payload = %q err=%v", loginBody, err)
	}
	resp, body = doJSON(t, client, http.MethodPost, urlOf("br_remote_web_1", "/control"), `{"action":"release"}`, map[string]string{
		"Content-Type": "application/json", "Origin": "https://evil.example",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remote control with evil Origin = %d (%s), want 403", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodPost, annPath, `{"text":"csrf"}`, map[string]string{
		"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("remote annotation cross-site fetch = %d (%s), want 403", resp.StatusCode, body)
	}
	// Valid CSRF token / same-origin Origin pass the edge guards and reach the
	// remote handler.
	resp, body = doJSON(t, client, http.MethodPost, urlOf("br_remote_web_1", "/control"), `{"action":"release"}`, map[string]string{
		"Content-Type": "application/json", "X-PwnTerm-CSRF": login.CSRF,
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"control":"agent"`) {
		t.Fatalf("remote release with CSRF header = %d (%s), want 200 agent", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodPost, urlOf("br_remote_web_1", "/control"), `{"action":"take","ttl_seconds":5}`, map[string]string{
		"Content-Type": "application/json", "Origin": base,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("remote take same-origin = %d (%s), want 200", resp.StatusCode, body)
	}

	// Unknown remote session ids are plain JSON 404s on every endpoint.
	for _, path := range []string{
		urlOf("br_missing", "/frame"),
		urlOf("br_missing", "/control"),
		urlOf("br_missing", "/input"),
		urlOf("br_missing", "/annotations"),
		urlOf("br_missing", "/events"),
	} {
		method := http.MethodGet
		reqBody := ""
		headers := bearer
		if strings.HasSuffix(path, "/control") || strings.HasSuffix(path, "/input") {
			method = http.MethodPost
			reqBody = `{}`
			headers = jsonAuth
		}
		resp, body = doJSON(t, client, method, path, reqBody, headers)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s = %d (%s), want 404", method, path, resp.StatusCode, body)
		}
	}
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("remote Web tests launched local browser sessions: %+v", got)
	}
}
