package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/expiol/pwnterm/internal/browser"
	"github.com/expiol/pwnterm/internal/platform"
)

type browserAnnotationsEnvelope struct {
	SessionID   string               `json:"session_id"`
	Annotations []browser.Annotation `json:"annotations"`
	Count       int                  `json:"count"`
	Limit       int                  `json:"limit"`
}

type browserAnnotationEnvelope struct {
	SessionID  string             `json:"session_id"`
	Annotation browser.Annotation `json:"annotation"`
}

type browserEventsEnvelope struct {
	SessionID string          `json:"session_id"`
	Events    []browser.Event `json:"events"`
	Count     int             `json:"count"`
	Limit     int             `json:"limit"`
}

func decodeBrowserAnnotations(t *testing.T, body string) browserAnnotationsEnvelope {
	t.Helper()
	var out browserAnnotationsEnvelope
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode annotations payload %q: %v", body, err)
	}
	if out.Annotations == nil {
		t.Fatalf("annotations must be a JSON array, got %q", body)
	}
	return out
}

func decodeBrowserEvents(t *testing.T, body string) browserEventsEnvelope {
	t.Helper()
	var out browserEventsEnvelope
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("decode events payload %q: %v", body, err)
	}
	if out.Events == nil {
		t.Fatalf("events must be a JSON array, got %q", body)
	}
	return out
}

func browserJSONAuth(tok string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + tok, "Content-Type": "application/json"}
}

// TestBrowserAnnotationEndpointsAuthAndGuards exercises the new annotation and
// timeline routes without launching Chrome: authentication, the shared CSRF /
// Origin / JSON edge guards, method handling and unknown-session errors.
func TestBrowserAnnotationEndpointsAuthAndGuards(t *testing.T) {
	mgr := browser.NewManager(browser.Config{})
	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)
	jsonAuth := browserJSONAuth(tok)
	annPath := "/api/v1/browser/sessions/br_missing/annotations"
	eventsPath := "/api/v1/browser/sessions/br_missing/events"
	annItemPath := annPath + "/ann_123_1"
	shotPath := eventsPath + "/evt_123_1/screenshot"

	// Authentication is enforced before any browser lookup or manager error.
	unauth := []struct {
		method  string
		path    string
		body    string
		headers map[string]string
	}{
		{http.MethodGet, annPath, "", nil},
		{http.MethodGet, eventsPath, "", nil},
		{http.MethodGet, shotPath, "", nil},
		{http.MethodPost, annPath, `{"text":"x"}`, map[string]string{"Content-Type": "application/json"}},
		{http.MethodDelete, annItemPath, "", nil},
	}
	for _, tc := range unauth {
		resp, body := doJSON(t, client, tc.method, base+tc.path, tc.body, tc.headers)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s = %d (%s), want 401", tc.method, tc.path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("unauthenticated %s %s content-type = %q, want JSON", tc.method, tc.path, ct)
		}
	}

	// With an empty manager, unknown session ids are JSON 404s.
	for _, tc := range []struct {
		method string
		path   string
		body   string
		hdr    map[string]string
	}{
		{http.MethodGet, annPath, "", bearer},
		{http.MethodGet, eventsPath, "", bearer},
		{http.MethodGet, shotPath, "", bearer},
		{http.MethodPost, annPath, `{"text":"x"}`, jsonAuth},
		{http.MethodDelete, annItemPath, "", bearer},
		{http.MethodPost, annPath, `{"text":"x"}`, jsonAuth}, // repeat: still no annotation store
	} {
		resp, body := doJSON(t, client, tc.method, base+tc.path, tc.body, tc.hdr)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s on unknown session = %d (%s), want 404", tc.method, tc.path, resp.StatusCode, body)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("%s %s content-type = %q, want JSON", tc.method, tc.path, ct)
		}
	}

	// Malformed ids / paths never reach the manager: JSON 404, never a redirect
	// and never annotation or event data.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/browser/sessions/br..x/annotations"},
		{http.MethodGet, "/api/v1/browser/sessions/br_missing/annotations/"},
		{http.MethodDelete, "/api/v1/browser/sessions/br_missing/annotations/bad..id"},
		{http.MethodDelete, "/api/v1/browser/sessions/br_missing/annotations/ann%20id"},
		{http.MethodGet, "/api/v1/browser/sessions/br_missing/annotations/ann_1/extra"},
		{http.MethodGet, "/api/v1/browser/sessions/br_missing/annotation"},
		{http.MethodGet, "/api/v1/browser/sessions/br_missing/events/extra"},
		{http.MethodGet, eventsPath + "/bad..id/screenshot"},
		{http.MethodGet, eventsPath + "/evt_1/screenshot/extra"},
		{http.MethodGet, eventsPath + "/evt_1/other"},
	} {
		resp, body := doJSON(t, client, tc.method, base+tc.path, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s %s = %d (%s), want 404", tc.method, tc.path, resp.StatusCode, body)
		}
		if loc := resp.Header.Get("Location"); loc != "" {
			t.Fatalf("%s %s Location = %q, want no redirect", tc.method, tc.path, loc)
		}
	}

	// Per-route method restrictions with correct Allow headers.
	methodCases := []struct {
		method string
		path   string
		body   string
		allow  string
	}{
		{http.MethodPut, annPath, `{"text":"x"}`, "GET, POST"},
		{http.MethodDelete, annPath, "", "GET, POST"},
		{http.MethodPost, annItemPath, `{"text":"x"}`, "DELETE"},
		{http.MethodGet, annItemPath, "", "DELETE"},
		{http.MethodPost, eventsPath, `{}`, "GET"},
		{http.MethodDelete, eventsPath, "", "GET"},
		{http.MethodPost, shotPath, `{}`, "GET"},
	}
	for _, tc := range methodCases {
		resp, body := doJSON(t, client, tc.method, base+tc.path, tc.body, jsonAuth)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s %s = %d (%s), want 405", tc.method, tc.path, resp.StatusCode, body)
		}
		if allow := resp.Header.Get("Allow"); allow != tc.allow {
			t.Fatalf("%s %s Allow = %q, want %q", tc.method, tc.path, allow, tc.allow)
		}
	}

	// State-changing calls still require application/json.
	resp, body := doJSON(t, client, http.MethodPost, base+annPath, `{"text":"x"}`, map[string]string{
		"Authorization": "Bearer " + tok,
		"Content-Type":  "text/plain",
	})
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("POST annotations text/plain = %d (%s), want 415", resp.StatusCode, body)
	}

	// Cookie-authenticated browser CSRF: a cross-site Origin is rejected, the
	// session-bound CSRF header (or same-origin Origin) passes the edge guards.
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
	evilOrigin := map[string]string{"Content-Type": "application/json", "Origin": "https://evil.example"}
	resp, body = doJSON(t, client, http.MethodPost, base+annPath, `{"text":"x"}`, evilOrigin)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie POST annotations with evil Origin = %d (%s), want 403", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodPost, base+annPath, `{"text":"x"}`, map[string]string{"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie POST annotations cross-site fetch = %d (%s), want 403", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodDelete, base+annItemPath, "", map[string]string{"Origin": "https://evil.example"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cookie DELETE annotation with evil Origin = %d (%s), want 403", resp.StatusCode, body)
	}
	// Valid CSRF header passes the guards and reaches session lookup (404).
	resp, body = doJSON(t, client, http.MethodPost, base+annPath, `{"text":"x"}`, map[string]string{
		"Content-Type":   "application/json",
		"X-PwnTerm-CSRF": login.CSRF,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cookie POST annotations with CSRF header = %d (%s), want 404 (guards passed)", resp.StatusCode, body)
	}
	// Same-origin browser requests pass without the CSRF header as well.
	resp, body = doJSON(t, client, http.MethodPost, base+annPath, `{"text":"x"}`, map[string]string{
		"Content-Type": "application/json",
		"Origin":       base,
	})
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("same-origin cookie POST annotations = %d (%s), want 404 (guards passed)", resp.StatusCode, body)
	}

	// None of the guard/validation calls ever launched a browser session.
	if got := mgr.List(); len(got) != 0 {
		t.Fatalf("guard tests launched browser sessions: %+v", got)
	}
}

// TestBrowserAnnotationsAndTimelineEndpoints drives a real Chrome session: the
// annotation POST/GET/DELETE lifecycle with validation, the bounded event
// timeline (annotation, control, operator input, annotation delete), and the
// privacy rule that typed text never appears in an event.
func TestBrowserAnnotationsAndTimelineEndpoints(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser annotation endpoint test")
	}

	const page = `<!doctype html><html><head><title>Annotations OK</title></head><body>
<h1>Annotate me</h1>
<button id="btn" onclick="document.getElementById('out').textContent='clicked'" style="position:absolute;left:20px;top:20px;width:140px;height:40px">Click me</button>
<input id="name" style="position:absolute;left:20px;top:100px;width:220px;height:30px" />
<p id="out">waiting</p>
</body></html>`
	pageSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, page)
	}))
	defer pageSrv.Close()

	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"), Timeout: 60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	pageURL := pageSrv.URL + "/"
	if err := sess.Navigate(pageURL); err != nil {
		t.Fatalf("navigate: %v", err)
	}
	if _, err := sess.Snapshot(); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	srv, _, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	jsonAuth := browserJSONAuth(tok)
	bearer := browserBearer(tok)
	annPath := "/api/v1/browser/sessions/" + sess.ID + "/annotations"
	eventsPath := "/api/v1/browser/sessions/" + sess.ID + "/events"
	inputPath := "/api/v1/browser/sessions/" + sess.ID + "/input"
	controlPath := "/api/v1/browser/sessions/" + sess.ID + "/control"

	// Initially empty, no-store, and JSON arrays (not null).
	resp, body := doJSON(t, client, http.MethodGet, base+annPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET annotations = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("GET annotations Cache-Control = %q, want no-store", cc)
	}
	env := decodeBrowserAnnotations(t, body)
	if env.SessionID != sess.ID || env.Count != 0 || env.Limit != browser.MaxAnnotationsPerSession {
		t.Fatalf("empty annotations envelope = %+v", env)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+eventsPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET events = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("GET events Cache-Control = %q, want no-store", cc)
	}
	evEnv := decodeBrowserEvents(t, body)
	if evEnv.SessionID != sess.ID || evEnv.Count != 0 || evEnv.Limit != browser.MaxEventsPerSession {
		t.Fatalf("empty events envelope = %+v", evEnv)
	}

	// Create an anchored annotation and check the snapshot fields.
	resp, body = doJSON(t, client, http.MethodPost, base+annPath, `{"text":"  Check the login button  ","x":0.25,"y":0.75}`, jsonAuth)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST annotation = %d (%s), want 201", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("POST annotation Cache-Control = %q, want no-store", cc)
	}
	var created browserAnnotationEnvelope
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("decode created annotation %q: %v", body, err)
	}
	ann := created.Annotation
	if created.SessionID != sess.ID || !strings.HasPrefix(ann.ID, "ann_") {
		t.Fatalf("created annotation = %+v", created)
	}
	if ann.Text != "Check the login button" || ann.X == nil || *ann.X != 0.25 || ann.Y == nil || *ann.Y != 0.75 {
		t.Fatalf("created annotation content = %+v", ann)
	}
	if ann.Author != "operator" || ann.CreatedAt.IsZero() {
		t.Fatalf("created annotation author/created_at = %q / %v", ann.Author, ann.CreatedAt)
	}
	if ann.URL != pageURL || ann.Title != "Annotations OK" {
		t.Fatalf("created annotation snapshot = %q / %q, want %q / Annotations OK", ann.URL, ann.Title, pageURL)
	}

	// Create an unanchored annotation; x/y must be absent from its JSON.
	resp, body = doJSON(t, client, http.MethodPost, base+annPath, `{"text":"No position note"}`, jsonAuth)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST unanchored annotation = %d (%s), want 201", resp.StatusCode, body)
	}
	var second browserAnnotationEnvelope
	if err := json.Unmarshal([]byte(body), &second); err != nil {
		t.Fatalf("decode second annotation: %v", err)
	}
	if second.Annotation.X != nil || second.Annotation.Y != nil {
		t.Fatalf("unanchored annotation has coords: %+v", second.Annotation)
	}
	if strings.Contains(body, `"x"`) || strings.Contains(body, `"y"`) {
		t.Fatalf("unanchored annotation JSON unexpectedly contains x/y: %s", body)
	}

	// Validation failures are JSON 400s, leave the store unchanged and never echo
	// the submitted text.
	invalid := []struct {
		body string
		want string
	}{
		{`{"text":"   "}`, "text is required"},
		{`{"text":"` + strings.Repeat("a", browser.MaxAnnotationTextLen+1) + `"}`, "at most 4096 bytes"},
		{`{"text":"n","x":0.5}`, "both be provided"},
		{`{"text":"n","y":0.5}`, "both be provided"},
		{`{"text":"n","x":1.5,"y":0.5}`, "normalized coordinate"},
		{`{"text":"n","x":0.5,"y":-0.1}`, "normalized coordinate"},
		{`{"text":"n","x":"0.5","y":0.5}`, "invalid JSON body"},
		{`not json`, "invalid JSON body"},
	}
	for _, tc := range invalid {
		resp, body := doJSON(t, client, http.MethodPost, base+annPath, tc.body, jsonAuth)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid annotation %s = %d (%s), want 400", tc.body, resp.StatusCode, body)
		}
		if !strings.Contains(body, tc.want) {
			t.Fatalf("invalid annotation error = %q, want %q", body, tc.want)
		}
		if strings.Contains(body, strings.Repeat("a", 64)) {
			t.Fatalf("validation error echoed annotation text: %q", body)
		}
	}

	// Listing returns both notes in creation order.
	resp, body = doJSON(t, client, http.MethodGet, base+annPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET annotations = %d (%s)", resp.StatusCode, body)
	}
	env = decodeBrowserAnnotations(t, body)
	if env.Count != 2 || len(env.Annotations) != 2 {
		t.Fatalf("annotations envelope = %+v", env)
	}
	if env.Annotations[0].ID != ann.ID || env.Annotations[1].ID != second.Annotation.ID {
		t.Fatalf("annotation order = %+v", env.Annotations)
	}

	// Only the two successful creates produced annotation events; invalid posts
	// added none.
	resp, body = doJSON(t, client, http.MethodGet, base+eventsPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET events = %d (%s)", resp.StatusCode, body)
	}
	evEnv = decodeBrowserEvents(t, body)
	if evEnv.Count != 2 || len(evEnv.Events) != 2 {
		t.Fatalf("events after annotations = %+v", evEnv)
	}
	for i, wantID := range []string{ann.ID, second.Annotation.ID} {
		ev := evEnv.Events[i]
		if ev.Type != browser.EventAnnotation || ev.Actor != browser.EventActorOperator || ev.AnnotationID != wantID {
			t.Fatalf("annotation event %d = %+v", i, ev)
		}
		if ev.URL != pageURL || ev.Title != "Annotations OK" {
			t.Fatalf("annotation event %d url/title = %q / %q", i, ev.URL, ev.Title)
		}
	}

	// Operator takeover/control and input are recorded with safe summaries.
	resp, body = doJSON(t, client, http.MethodPost, base+controlPath, `{"action":"take","ttl_seconds":60}`, jsonAuth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("take control = %d (%s)", resp.StatusCode, body)
	}
	const operatorSecret = "operator-secret-value-42"
	inputs := []string{
		`{"type":"click","x":0.5,"y":0.5}`,
		`{"type":"text","text":"` + operatorSecret + `"}`,
		`{"type":"key","key":"Enter"}`,
		`{"type":"scroll","delta_y":100}`,
	}
	for _, raw := range inputs {
		resp, body = doJSON(t, client, http.MethodPost, base+inputPath, raw, jsonAuth)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("operator input %s = %d (%s)", raw, resp.StatusCode, body)
		}
	}
	// Invalid input (out-of-range click) is rejected and adds no event.
	resp, body = doJSON(t, client, http.MethodPost, base+inputPath, `{"type":"click","x":2,"y":0.5}`, jsonAuth)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid operator click = %d (%s), want 400", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodPost, base+controlPath, `{"action":"release"}`, jsonAuth)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("release control = %d (%s)", resp.StatusCode, body)
	}
	// Input after release is refused and adds no event.
	resp, body = doJSON(t, client, http.MethodPost, base+inputPath, `{"type":"text","text":"after-release"}`, jsonAuth)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("input after release = %d (%s), want 409", resp.StatusCode, body)
	}

	resp, body = doJSON(t, client, http.MethodGet, base+eventsPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET events after operator actions = %d (%s)", resp.StatusCode, body)
	}
	evEnv = decodeBrowserEvents(t, body)
	wantTypes := []string{
		browser.EventAnnotation, browser.EventAnnotation,
		browser.EventControl, browser.EventClick, browser.EventTypeText, browser.EventKeyPress, browser.EventScroll,
		browser.EventControl,
	}
	if evEnv.Count != len(wantTypes) || len(evEnv.Events) != len(wantTypes) {
		t.Fatalf("events after operator actions = %d, want %d: %+v", evEnv.Count, len(wantTypes), evEnv.Events)
	}
	for i, want := range wantTypes {
		ev := evEnv.Events[i]
		if ev.Type != want {
			t.Fatalf("event %d type = %q, want %q (%+v)", i, ev.Type, want, ev)
		}
		if ev.Actor != browser.EventActorOperator {
			t.Fatalf("event %d actor = %q, want operator", i, ev.Actor)
		}
		if ev.URL != pageURL || ev.Title != "Annotations OK" {
			t.Fatalf("event %d url/title = %q / %q", i, ev.URL, ev.Title)
		}
	}
	// The take/release control events and the click coordinates are summarized.
	if !strings.Contains(evEnv.Events[2].Summary, "took operator control") || !strings.Contains(evEnv.Events[7].Summary, "released operator control") {
		t.Fatalf("control event summaries = %q / %q", evEnv.Events[2].Summary, evEnv.Events[7].Summary)
	}
	clickEv := evEnv.Events[3]
	if clickEv.X == nil || *clickEv.X != 0.5 || clickEv.Y == nil || *clickEv.Y != 0.5 {
		t.Fatalf("click event coords = %+v", clickEv)
	}

	// Typed secrets and inputs must never appear anywhere in the events payload.
	if strings.Contains(body, operatorSecret) || strings.Contains(body, "after-release") {
		t.Fatalf("events leaked typed text: %s", body)
	}
	typedEv := evEnv.Events[4]
	if !strings.Contains(typedEv.Summary, fmt.Sprintf("%d chars", len([]rune(operatorSecret)))) {
		t.Fatalf("text event summary = %q, want char count", typedEv.Summary)
	}
	if !strings.Contains(evEnv.Events[5].Summary, "pressed Enter") {
		t.Fatalf("key event summary = %q", evEnv.Events[5].Summary)
	}
	if !strings.Contains(evEnv.Events[6].Summary, "scrolled by 100") {
		t.Fatalf("scroll event summary missing: %+v", evEnv.Events)
	}

	// Delete one annotation: it disappears, its delete event is appended, and a
	// second delete (or malformed id) is a 404.
	resp, body = doJSON(t, client, http.MethodDelete, base+annPath+"/"+ann.ID, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE annotation = %d (%s), want 200", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("DELETE annotation Cache-Control = %q, want no-store", cc)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+annPath, "", bearer)
	env = decodeBrowserAnnotations(t, body)
	if env.Count != 1 || env.Annotations[0].ID != second.Annotation.ID {
		t.Fatalf("annotations after delete = %+v", env)
	}
	resp, body = doJSON(t, client, http.MethodDelete, base+annPath+"/"+ann.ID, "", bearer)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second DELETE annotation = %d (%s), want 404", resp.StatusCode, body)
	}
	for _, suffix := range []string{"/bad..id", "/" + second.Annotation.ID + "/extra"} {
		resp, body = doJSON(t, client, http.MethodDelete, base+annPath+suffix, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("DELETE annotation %s = %d (%s), want 404", suffix, resp.StatusCode, body)
		}
	}

	resp, body = doJSON(t, client, http.MethodGet, base+eventsPath, "", bearer)
	evEnv = decodeBrowserEvents(t, body)
	last := evEnv.Events[len(evEnv.Events)-1]
	if last.Type != browser.EventAnnotationDelete || last.AnnotationID != ann.ID || last.Actor != browser.EventActorOperator {
		t.Fatalf("final event = %+v, want annotation_delete for %s", last, ann.ID)
	}

	// Closing the session clears the in-memory stores and makes the routes 404.
	if err := sess.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+eventsPath, "", bearer)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET events after close = %d (%s), want 404", resp.StatusCode, body)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+annPath, "", bearer)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET annotations after close = %d (%s), want 404", resp.StatusCode, body)
	}
}

// TestBrowserEventScreenshotArtifactEndpoint checks the optional thumbnail
// source: only an already-persisted browser_screenshot artifact referenced by
// a screenshot event of the addressed live session is served, as raw PNG.
func TestBrowserEventScreenshotArtifactEndpoint(t *testing.T) {
	chrome := browser.FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not installed; skipping browser screenshot artifact endpoint test")
	}
	ctx := context.Background()
	mgr := browser.NewManager(browser.Config{
		ChromePath: chrome, Headless: true,
		UserDataDir: filepath.Join(t.TempDir(), "chrome-profile"), Timeout: 60 * time.Second,
	})
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(ctx)
	if err != nil {
		t.Fatalf("launch browser: %v", err)
	}
	png, err := sess.Screenshot(false)
	if err != nil {
		t.Fatalf("capture screenshot: %v", err)
	}

	srv, store, client, tok := newHardeningServer(t, func(cfg *Config) { cfg.Browser = mgr })
	base := srv.URL()
	bearer := browserBearer(tok)
	jsonAuth := browserJSONAuth(tok)
	task, err := store.CreateTask(ctx, platform.CreateTaskInput{Goal: "browser screenshot event test"})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	art, err := store.SaveArtifact(ctx, platform.Artifact{
		TaskID: task.ID, ToolName: "browser", Kind: "browser_screenshot",
		DistilledSummary: "browser screenshot test",
	}, png)
	if err != nil {
		t.Fatalf("save screenshot artifact: %v", err)
	}
	if art.ID == "" || art.SHA256 == "" || art.BlobPath == "" {
		t.Fatalf("saved artifact = %+v", art)
	}

	if !sess.RecordEvent(browser.EventInput{
		Type: browser.EventScreenshot, Actor: browser.EventActorAgent,
		Summary: "captured viewport screenshot", ArtifactID: art.ID, SHA256: art.SHA256,
	}) {
		t.Fatal("RecordEvent(screenshot) returned false")
	}
	sess.RecordEvent(browser.EventInput{Type: browser.EventSnapshot, Summary: "captured snapshot"})
	events, err := mgr.Events(sess.ID)
	if err != nil || len(events) != 2 {
		t.Fatalf("events = %+v err=%v", events, err)
	}
	shotEvent, snapEvent := events[0], events[1]
	if shotEvent.Type != browser.EventScreenshot || snapEvent.Type != browser.EventSnapshot {
		t.Fatalf("unexpected events: %+v", events)
	}
	shotPath := "/api/v1/browser/sessions/" + sess.ID + "/events/" + shotEvent.ID + "/screenshot"
	snapPath := "/api/v1/browser/sessions/" + sess.ID + "/events/" + snapEvent.ID + "/screenshot"

	// Unauthenticated access is 401 JSON, not image bytes.
	resp, body := doJSON(t, client, http.MethodGet, base+shotPath, "", nil)
	if resp.StatusCode != http.StatusUnauthorized || strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
		t.Fatalf("unauthenticated screenshot = %d (%s) type=%q, want 401 JSON", resp.StatusCode, body, resp.Header.Get("Content-Type"))
	}

	// The screenshot event's persisted artifact is served byte-for-byte as PNG.
	resp, body = doJSON(t, client, http.MethodGet, base+shotPath, "", bearer)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET screenshot = %d (%s), want 200", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "image/png" {
		t.Fatalf("screenshot content-type = %q, want image/png", ct)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("screenshot Cache-Control = %q, want no-store", cc)
	}
	if got := []byte(body); !bytes.Equal(got, png) {
		t.Fatalf("screenshot bytes differ from the saved artifact (%d vs %d bytes)", len(got), len(png))
	}

	// Non-screenshot events, unknown events/sessions and path-shaped ids are 404.
	for _, path := range []string{
		snapPath,
		"/api/v1/browser/sessions/" + sess.ID + "/events/evt_missing/screenshot",
		"/api/v1/browser/sessions/br_missing/events/" + shotEvent.ID + "/screenshot",
		"/api/v1/browser/sessions/" + sess.ID + "/events/bad..id/screenshot",
		"/api/v1/browser/sessions/" + sess.ID + "/events/" + shotEvent.ID + "/screenshot/extra",
	} {
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d (%s), want 404", path, resp.StatusCode, body)
		}
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "image/") {
			t.Fatalf("GET %s must not return image bytes", path)
		}
	}
	// Wrong method on the known route is 405 with Allow: GET.
	resp, body = doJSON(t, client, http.MethodPost, base+shotPath, `{}`, jsonAuth)
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != http.MethodGet {
		t.Fatalf("POST screenshot = %d (%s) Allow=%q, want 405/GET", resp.StatusCode, body, resp.Header.Get("Allow"))
	}

	// A screenshot event whose artifact is missing, of another kind, or has a
	// mismatched sha256 is not served.
	wrongKind, err := store.SaveArtifact(ctx, platform.Artifact{
		TaskID: task.ID, ToolName: "browser", Kind: "text", DistilledSummary: "not a screenshot",
	}, png)
	if err != nil {
		t.Fatalf("save wrong-kind artifact: %v", err)
	}
	sess.RecordEvent(browser.EventInput{Type: browser.EventScreenshot, Summary: "wrong kind", ArtifactID: wrongKind.ID, SHA256: wrongKind.SHA256})
	sess.RecordEvent(browser.EventInput{Type: browser.EventScreenshot, Summary: "missing artifact", ArtifactID: "art_missing", SHA256: "abc"})
	sess.RecordEvent(browser.EventInput{Type: browser.EventScreenshot, Summary: "tampered sha", ArtifactID: art.ID, SHA256: "deadbeef"})
	events, _ = mgr.Events(sess.ID)
	for _, ev := range events[2:] {
		path := "/api/v1/browser/sessions/" + sess.ID + "/events/" + ev.ID + "/screenshot"
		resp, body := doJSON(t, client, http.MethodGet, base+path, "", bearer)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s (%s) = %d (%s), want 404", ev.Summary, path, resp.StatusCode, body)
		}
	}

	// A closed session no longer exposes its event artifacts.
	if err := sess.Close(); err != nil {
		t.Fatalf("close session: %v", err)
	}
	resp, body = doJSON(t, client, http.MethodGet, base+shotPath, "", bearer)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET screenshot after close = %d (%s), want 404", resp.StatusCode, body)
	}
}
