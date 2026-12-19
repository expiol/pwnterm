package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"
)

const observeTestPage = `<!doctype html>
<html><head><title>Observe Test</title></head>
<body>
<h1>observe</h1>
<button id="log" onclick="doLog()">log</button>
<button id="fetch" onclick="doFetch()">fetch</button>
<button id="boom" onclick="doThrow()">boom</button>
<script>
window.firstLoaded = "";
window.fetched = false;
fetch('/api/first?q=1').then(function (r) { return r.text(); }).then(function (t) { window.firstLoaded = t; });
function doLog() { console.log('hello', 42); console.warn('careful'); console.error('bad thing'); }
function doFetch() {
	fetch('/api/data?token=abc&ok=1', {headers: {'X-Custom': 'yes'}})
		.then(function (r) { return r.json(); })
		.then(function (j) { window.fetched = !!j.ok; console.log('fetched', j.ok); });
}
function doThrow() { setTimeout(function () { throw new Error('kaboom'); }, 0); }
</script>
</body></html>`

func observeTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(observeTestPage))
	})
	mux.HandleFunc("/api/first", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "secret-cookie-value", Path: "/"})
		w.Header().Set("X-Secret-Token", "topsecret-header-value")
		w.Header().Set("X-Normal", "visible-normal")
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("first-ok"))
	})
	mux.HandleFunc("/api/data", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Api-Key", "secret-api-key-value")
		w.Header().Set("X-Custom-Resp", "yes")
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func launchObserveTestSession(t *testing.T) (*Session, *httptest.Server) {
	t.Helper()
	chrome := requireBrowserChrome(t)
	srv := observeTestServer(t)
	mgr := NewManager(browserTestConfig(t, chrome))
	t.Cleanup(func() { _ = mgr.CloseAll() })
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	waitBrowserEval(t, sess, `window.firstLoaded + ':' + document.readyState`, "first-ok:complete", 10*time.Second)
	return sess, srv
}

func waitConsoleEntry(t *testing.T, sess *Session, match func(ConsoleEntry) bool, timeout time.Duration) ConsoleEntry {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		log, err := sess.Console()
		if err != nil {
			t.Fatalf("Console: %v", err)
		}
		for _, e := range log.Entries {
			if match(e) {
				return e
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("console entry not observed after %s; entries=%+v", timeout, log.Entries)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func findHAREntry(har HAR, substr string) *HAREntry {
	for i := range har.Log.Entries {
		if strings.Contains(har.Log.Entries[i].Request.URL, substr) {
			return &har.Log.Entries[i]
		}
	}
	return nil
}

func waitHAREntry(t *testing.T, sess *Session, substr string, timeout time.Duration) HAREntry {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		har, err := sess.HAR()
		if err != nil {
			t.Fatalf("HAR: %v", err)
		}
		if e := findHAREntry(har, substr); e != nil && !e.Pending {
			return *e
		}
		if time.Now().After(deadline) {
			t.Fatalf("HAR entry %q not completed after %s; entries=%+v", substr, timeout, har.Log.Entries)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func headerValue(headers []HARNameValue, name string) (string, bool) {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value, true
		}
	}
	return "", false
}

func TestSessionConsoleCaptureAndClear(t *testing.T) {
	sess, _ := launchObserveTestSession(t)

	if err := sess.ClickSelector("#log"); err != nil {
		t.Fatalf("ClickSelector #log: %v", err)
	}
	logEntry := waitConsoleEntry(t, sess, func(e ConsoleEntry) bool {
		return e.Source == ConsoleSourceAPI && e.Type == "log" && strings.Contains(e.Text, "hello")
	}, 5*time.Second)
	if !strings.Contains(logEntry.Text, "hello") || !strings.Contains(logEntry.Text, "42") {
		t.Fatalf("console.log entry = %+v, want rendered args", logEntry)
	}
	if logEntry.TabID != "tab-1" || logEntry.Seq == 0 || logEntry.Time.IsZero() {
		t.Fatalf("console.log entry metadata = %+v", logEntry)
	}
	if _, ok := waitConsoleEntryOK(t, sess, func(e ConsoleEntry) bool { return e.Type == "warning" && strings.Contains(e.Text, "careful") }, 5*time.Second); !ok {
		t.Fatal("console.warn entry missing")
	}
	if _, ok := waitConsoleEntryOK(t, sess, func(e ConsoleEntry) bool {
		return e.Type == "error" && e.Source == ConsoleSourceAPI && strings.Contains(e.Text, "bad thing")
	}, 5*time.Second); !ok {
		t.Fatal("console.error entry missing")
	}

	// An uncaught exception is captured as an exception-sourced error entry.
	if err := sess.ClickSelector("#boom"); err != nil {
		t.Fatalf("ClickSelector #boom: %v", err)
	}
	exc := waitConsoleEntry(t, sess, func(e ConsoleEntry) bool {
		return e.Source == ConsoleSourceException && strings.Contains(e.Text, "kaboom")
	}, 5*time.Second)
	if exc.Type != "error" || !strings.Contains(exc.Text, "Error") {
		t.Fatalf("exception entry = %+v, want error containing Error/kaboom", exc)
	}

	log, err := sess.Console()
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	if log.Limit != MaxConsoleEntries || log.Count != len(log.Entries) || log.Truncated || log.Dropped != 0 {
		t.Fatalf("console log metadata = count:%d limit:%d dropped:%d truncated:%v", log.Count, log.Limit, log.Dropped, log.Truncated)
	}
	for i := 1; i < len(log.Entries); i++ {
		if log.Entries[i].Seq <= log.Entries[i-1].Seq {
			t.Fatalf("console entries not ordered by seq: %+v", log.Entries)
		}
	}

	// Clear empties the ring and reports what was removed; later entries keep
	// increasing sequence numbers.
	n := sess.ClearConsole()
	if n != len(log.Entries) {
		t.Fatalf("ClearConsole returned %d, want %d", n, len(log.Entries))
	}
	cleared, err := sess.Console()
	if err != nil || cleared.Count != 0 || len(cleared.Entries) != 0 {
		t.Fatalf("Console after clear = %+v err=%v", cleared, err)
	}
	if err := sess.ClickSelector("#log"); err != nil {
		t.Fatalf("ClickSelector #log after clear: %v", err)
	}
	after := waitConsoleEntry(t, sess, func(e ConsoleEntry) bool {
		return e.Source == ConsoleSourceAPI && e.Type == "log" && strings.Contains(e.Text, "hello")
	}, 5*time.Second)
	if after.Seq <= log.Entries[len(log.Entries)-1].Seq {
		t.Fatalf("seq after clear = %d, want > %d", after.Seq, log.Entries[len(log.Entries)-1].Seq)
	}
}

// waitConsoleEntryOK is waitConsoleEntry without failing the test; it returns
// the entry and whether it was observed.
func waitConsoleEntryOK(t *testing.T, sess *Session, match func(ConsoleEntry) bool, timeout time.Duration) (ConsoleEntry, bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		log, err := sess.Console()
		if err != nil {
			t.Fatalf("Console: %v", err)
		}
		for _, e := range log.Entries {
			if match(e) {
				return e, true
			}
		}
		if time.Now().After(deadline) {
			return ConsoleEntry{}, false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestConsoleRingBound(t *testing.T) {
	s := &Session{ID: "br_ring", autoDismissDialogs: true}
	for i := 0; i < MaxConsoleEntries+7; i++ {
		s.appendConsole(ConsoleEntry{Type: "log", Source: ConsoleSourceAPI, Text: "x"})
	}
	log, err := s.Console()
	if err != nil {
		t.Fatalf("Console: %v", err)
	}
	if log.Count != MaxConsoleEntries || log.Limit != MaxConsoleEntries {
		t.Fatalf("ring count=%d limit=%d, want %d", log.Count, log.Limit, MaxConsoleEntries)
	}
	if log.Dropped != 7 || !log.Truncated {
		t.Fatalf("ring dropped=%d truncated=%v, want 7/true", log.Dropped, log.Truncated)
	}
	if log.Entries[0].Seq != 8 || log.Entries[len(log.Entries)-1].Seq != int64(MaxConsoleEntries+7) {
		t.Fatalf("ring seq range = %d..%d, want 8..%d", log.Entries[0].Seq, log.Entries[len(log.Entries)-1].Seq, MaxConsoleEntries+7)
	}
	// Console text is bounded.
	s.appendConsole(ConsoleEntry{Type: "log", Source: ConsoleSourceAPI, Text: clipString(strings.Repeat("y", MaxConsoleTextLen+100), MaxConsoleTextLen)})
	log, _ = s.Console()
	if last := log.Entries[len(log.Entries)-1]; len(last.Text) > MaxConsoleTextLen {
		t.Fatalf("console text length = %d, want <= %d", len(last.Text), MaxConsoleTextLen)
	}
}

func TestSessionHARCaptureRedactionAndBounds(t *testing.T) {
	sess, _ := launchObserveTestSession(t)

	if err := sess.ClickSelector("#fetch"); err != nil {
		t.Fatalf("ClickSelector #fetch: %v", err)
	}
	waitBrowserEval(t, sess, `window.fetched`, true, 10*time.Second)
	// The console entry proves the fetch completed in page JS.
	waitConsoleEntry(t, sess, func(e ConsoleEntry) bool { return e.Source == ConsoleSourceAPI && strings.Contains(e.Text, "fetched") }, 5*time.Second)

	first := waitHAREntry(t, sess, "/api/first", 10*time.Second)
	if first.Request.Method != "GET" || first.Response.Status != 200 {
		t.Fatalf("first HAR entry = method:%q status:%d", first.Request.Method, first.Response.Status)
	}
	if first.Response.Content.MimeType != "text/plain" {
		t.Fatalf("first HAR content mime = %q, want text/plain", first.Response.Content.MimeType)
	}
	// Query strings are parsed into ordered name/value pairs.
	if len(first.Request.QueryString) != 1 || first.Request.QueryString[0].Name != "q" || first.Request.QueryString[0].Value != "1" {
		t.Fatalf("first HAR query = %+v", first.Request.QueryString)
	}
	if v, ok := headerValue(first.Response.Headers, "X-Secret-Token"); !ok || v != "(redacted)" {
		t.Fatalf("X-Secret-Token response header = %q ok=%v, want (redacted)", v, ok)
	}
	if v, ok := headerValue(first.Response.Headers, "X-Normal"); !ok || v != "visible-normal" {
		t.Fatalf("X-Normal response header = %q ok=%v, want visible-normal", v, ok)
	}
	if v, ok := headerValue(first.Response.Headers, "Set-Cookie"); ok && v != "(redacted)" {
		t.Fatalf("Set-Cookie response header leaked: %q", v)
	}

	data := waitHAREntry(t, sess, "/api/data", 10*time.Second)
	if data.Request.Method != "GET" || data.Response.Status != 200 {
		t.Fatalf("data HAR entry = method:%q status:%d", data.Request.Method, data.Response.Status)
	}
	if v, ok := headerValue(data.Request.Headers, "X-Custom"); !ok || v != "yes" {
		t.Fatalf("X-Custom request header = %q ok=%v, want yes", v, ok)
	}
	for _, h := range data.Request.Headers {
		if sensitiveHARHeader(h.Name) && h.Value != "(redacted)" {
			t.Fatalf("sensitive request header %s leaked value %q", h.Name, h.Value)
		}
	}
	for _, h := range data.Response.Headers {
		if sensitiveHARHeader(h.Name) && h.Value != "(redacted)" {
			t.Fatalf("sensitive response header %s leaked value %q", h.Name, h.Value)
		}
	}
	if v, ok := headerValue(data.Response.Headers, "X-Custom-Resp"); !ok || v != "yes" {
		t.Fatalf("X-Custom-Resp response header = %q ok=%v, want yes", v, ok)
	}
	if v, ok := headerValue(data.Response.Headers, "X-Api-Key"); !ok || v != "(redacted)" {
		t.Fatalf("X-Api-Key response header = %q ok=%v, want (redacted)", v, ok)
	}
	if len(data.Request.QueryString) != 2 || data.Request.QueryString[0].Name != "token" {
		t.Fatalf("data HAR query = %+v", data.Request.QueryString)
	}

	har, err := sess.HAR()
	if err != nil {
		t.Fatalf("HAR: %v", err)
	}
	if har.Log.Version != "1.2" || har.Log.Creator.Name != "PwnTerm" || har.Limit != MaxHAREntries {
		t.Fatalf("HAR metadata = version:%q creator:%q limit:%d", har.Log.Version, har.Log.Creator.Name, har.Limit)
	}
	if har.EntryCount != len(har.Log.Entries) || har.Truncated || har.Dropped != 0 {
		t.Fatalf("HAR counts = entry:%d len:%d truncated:%v dropped:%d", har.EntryCount, len(har.Log.Entries), har.Truncated, har.Dropped)
	}
	if har.Bytes <= 0 || har.Bytes > MaxHARBytes {
		t.Fatalf("HAR bytes = %d, want 0 < bytes <= %d", har.Bytes, MaxHARBytes)
	}
	if !strings.Contains(har.Note, "bodies") || !strings.Contains(har.Note, "redacted") {
		t.Fatalf("HAR note missing limitation text: %q", har.Note)
	}
	// Body content and credential values must never appear anywhere in the HAR.
	raw, err := json.Marshal(har)
	if err != nil {
		t.Fatalf("marshal HAR: %v", err)
	}
	text := string(raw)
	for _, secret := range []string{
		"secret-cookie-value", "topsecret-header-value", "secret-api-key-value",
		"first-ok", `{"ok":true}`,
	} {
		if strings.Contains(text, secret) {
			t.Fatalf("HAR leaked %q: %s", secret, text)
		}
	}
	// The document request, first fetch and data fetch are all present (order:
	// request start order).
	if findHAREntry(har, "/api/first") == nil || findHAREntry(har, "/api/data") == nil {
		t.Fatalf("HAR missing expected entries: %+v", har.Log.Entries)
	}
	if n := len(har.Log.Entries); n < 3 {
		t.Fatalf("HAR entries = %d, want at least document + 2 fetches", n)
	}

	// ClearHAR empties the capture and returns how many were removed.
	n := sess.ClearHAR()
	if n != len(har.Log.Entries) {
		t.Fatalf("ClearHAR returned %d, want %d", n, len(har.Log.Entries))
	}
	empty, err := sess.HAR()
	if err != nil {
		t.Fatalf("HAR after clear: %v", err)
	}
	if empty.EntryCount != 0 || len(empty.Log.Entries) != 0 || empty.Dropped != 0 || empty.Truncated {
		t.Fatalf("HAR after clear = %+v", empty)
	}
}

func TestHARHeaderRedactionAndQueryParsing(t *testing.T) {
	for _, name := range []string{
		"Cookie", "cookie", "Set-Cookie", "Authorization", "Proxy-Authorization",
		"X-Api-Key", "X-Auth-Token", "X-CSRF-Token", "X-Secret", "X-Password",
		"My-Api_Key-Header", "X-SessionID",
	} {
		if !sensitiveHARHeader(name) {
			t.Errorf("sensitiveHARHeader(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"Host", "User-Agent", "Accept", "Content-Type", "Referer", "X-Request-Id"} {
		if sensitiveHARHeader(name) {
			t.Errorf("sensitiveHARHeader(%q) = true, want false", name)
		}
	}
	headers := sanitizeHARHeaders(map[string]any{
		"cookie":        "a=b",
		"X-Custom":      "visible",
		"Authorization": "Bearer topsecret",
	})
	got := map[string]string{}
	for _, h := range headers {
		got[h.Name] = h.Value
	}
	if got["cookie"] != "(redacted)" || got["Authorization"] != "(redacted)" || got["X-Custom"] != "visible" {
		t.Fatalf("sanitized headers = %+v", got)
	}
	if headers[0].Name != "Authorization" {
		t.Fatalf("headers not sorted deterministically: %+v", headers)
	}
	q := parseHARQuery("https://t.test/p?a=1&b=hello%20world&empty=&flag")
	if len(q) != 4 || q[0].Name != "a" || q[0].Value != "1" || q[1].Value != "hello world" || q[2].Name != "empty" || q[3].Name != "flag" {
		t.Fatalf("parsed query = %+v", q)
	}
	if q := parseHARQuery("not a url"); len(q) != 0 {
		t.Fatalf("parseHARQuery(invalid) = %+v", q)
	}
}

func TestHARByteBoundTrimsOldestEntries(t *testing.T) {
	s := &Session{ID: "br_har_bound", autoDismissDialogs: true}
	s.harByReq = map[network.RequestID]*harEntry{}
	// 200 entries each with a long URL: the marshalled document exceeds
	// MaxHARBytes, so HAR drops oldest entries until it fits.
	for i := 0; i < MaxHAREntries; i++ {
		e := &harEntry{
			requestID: network.RequestID(fmt.Sprintf("req-%d", i)),
			tabID:     "tab-1",
			started:   time.Now().UTC(),
			done:      true,
			method:    "GET",
			url:       "https://target.test/" + strings.Repeat("p", 5000),
		}
		s.harEntries = append(s.harEntries, e)
		s.harByReq[e.requestID] = e
	}
	har, err := s.HAR()
	if err != nil {
		t.Fatalf("HAR: %v", err)
	}
	raw, err := json.Marshal(har)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(raw) > MaxHARBytes || har.Bytes > MaxHARBytes {
		t.Fatalf("HAR size = %d (bytes field %d), want <= %d", len(raw), har.Bytes, MaxHARBytes)
	}
	if !har.Truncated || har.Dropped == 0 {
		t.Fatalf("HAR truncated=%v dropped=%d, want true/>0 for oversized document", har.Truncated, har.Dropped)
	}
	if har.EntryCount != len(har.Log.Entries) || har.EntryCount >= MaxHAREntries {
		t.Fatalf("HAR entry count = %d (len %d), want trimmed below %d", har.EntryCount, len(har.Log.Entries), MaxHAREntries)
	}
	if har.Bytes != len(raw) {
		t.Fatalf("HAR bytes field = %d, want marshalled length %d", har.Bytes, len(raw))
	}
}
