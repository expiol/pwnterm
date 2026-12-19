package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func cookieTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/set" {
			http.NotFound(w, r)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: "srv_sid", Value: "srv-secret", Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		})
		http.SetCookie(w, &http.Cookie{Name: "srv_visible", Value: "visible-value", Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "srv_persistent", Value: "persist", Path: "/", MaxAge: 3600})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><head><title>Cookie Test</title></head><body><h1>cookies</h1></body></html>`))
	}))
}

func findCookie(summary CookieSummary, name string) (Cookie, bool) {
	for _, c := range summary.Cookies {
		if c.Name == name {
			return c, true
		}
	}
	return Cookie{}, false
}

func TestSessionCookiesIncludeHttpOnlyAndSetDelete(t *testing.T) {
	chrome := requireBrowserChrome(t)
	srv := cookieTestServer(t)
	defer srv.Close()
	mgr := NewManager(browserTestConfig(t, chrome))
	defer func() { _ = mgr.CloseAll() }()
	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/set"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	// Wait for the document (and its response cookies) to be committed.
	deadline := time.Now().Add(5 * time.Second)
	for {
		var title string
		if err := sess.Evaluate(`document.title`, &title); err == nil && title == "Cookie Test" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cookie test page did not load")
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The server cookie is HttpOnly, so page JS must not see it while the CDP
	// export does.
	var visible string
	if err := sess.Evaluate(`document.cookie`, &visible); err != nil {
		t.Fatalf("Evaluate document.cookie: %v", err)
	}
	if !strings.Contains(visible, "srv_visible") {
		t.Fatalf("document.cookie = %q, want page-visible cookie", visible)
	}
	if strings.Contains(visible, "srv_sid") {
		t.Fatalf("document.cookie leaked HttpOnly cookie: %q", visible)
	}

	summary, err := sess.Cookies()
	if err != nil {
		t.Fatalf("Cookies: %v", err)
	}
	if summary.Total != len(summary.Cookies) || summary.Truncated {
		t.Fatalf("cookie summary totals = total:%d len:%d truncated:%v", summary.Total, len(summary.Cookies), summary.Truncated)
	}
	sid, ok := findCookie(summary, "srv_sid")
	if !ok {
		t.Fatalf("HttpOnly cookie srv_sid missing from CDP export: %+v", summary.Cookies)
	}
	if sid.Value != "srv-secret" || sid.Domain != "127.0.0.1" || sid.Path != "/" || !sid.HTTPOnly || sid.Secure {
		t.Fatalf("srv_sid = %+v", sid)
	}
	if sid.SameSite != "Lax" {
		t.Fatalf("srv_sid SameSite = %q, want Lax", sid.SameSite)
	}
	if sid.Expires != nil {
		t.Fatalf("session cookie srv_sid expires = %v, want absent", *sid.Expires)
	}
	if vis, ok := findCookie(summary, "srv_visible"); !ok || vis.HTTPOnly || vis.Value != "visible-value" {
		t.Fatalf("srv_visible = %+v ok=%v", vis, ok)
	}
	persist, ok := findCookie(summary, "srv_persistent")
	if !ok || persist.Expires == nil {
		t.Fatalf("persistent cookie expiry missing: %+v ok=%v", persist, ok)
	}
	if *persist.Expires <= float64(time.Now().Unix()) {
		t.Fatalf("persistent cookie expires in the past: %v", *persist.Expires)
	}

	// Cookies belong to the browser context, not one tab: listing while another
	// (about:blank) tab is active still sees the HttpOnly cookie.
	otherTab, err := sess.NewTab("")
	if err != nil {
		t.Fatalf("NewTab for cookie context: %v", err)
	}
	otherSummary, err := sess.Cookies()
	if err != nil {
		t.Fatalf("Cookies from second tab: %v", err)
	}
	if otherSID, ok := findCookie(otherSummary, "srv_sid"); !ok || !otherSID.HTTPOnly || otherSID.Value != "srv-secret" {
		t.Fatalf("second tab does not see the HttpOnly browser-context cookie: %+v", otherSummary.Cookies)
	}
	if err := sess.CloseTab(otherTab.ID); err != nil {
		t.Fatalf("CloseTab(other): %v", err)
	}
	if got := sess.ActiveTabID(); got != "tab-1" {
		t.Fatalf("ActiveTabID after closing other tab = %q, want tab-1", got)
	}

	// Set: URL-scoped HttpOnly cookie with a lowercase same_site spelling.
	if err := sess.SetCookie(CookieParams{
		Name: "added_cookie", Value: "added-secret", URL: srv.URL + "/", Path: "/",
		HTTPOnly: true, Secure: false, SameSite: "strict",
	}); err != nil {
		t.Fatalf("SetCookie(url): %v", err)
	}
	summary, err = sess.Cookies()
	if err != nil {
		t.Fatalf("Cookies after set: %v", err)
	}
	added, ok := findCookie(summary, "added_cookie")
	if !ok {
		t.Fatalf("set cookie added_cookie missing: %+v", summary.Cookies)
	}
	if added.Value != "added-secret" || added.Domain != "127.0.0.1" || added.Path != "/" || !added.HTTPOnly || added.Secure || added.SameSite != "Strict" {
		t.Fatalf("added_cookie = %+v", added)
	}
	if added.Expires != nil {
		t.Fatalf("added_cookie expires = %v, want absent (session cookie)", *added.Expires)
	}

	// Set with domain + path only (no URL), and a Secure flag.
	if err := sess.SetCookie(CookieParams{
		Name: "domain_cookie", Value: "domain-secret", Domain: "127.0.0.1", Path: "/",
		Secure: true, SameSite: "None",
	}); err != nil {
		t.Fatalf("SetCookie(domain): %v", err)
	}
	summary, err = sess.Cookies()
	if err != nil {
		t.Fatalf("Cookies after domain set: %v", err)
	}
	dom, ok := findCookie(summary, "domain_cookie")
	if !ok || dom.Domain != "127.0.0.1" || dom.Path != "/" || !dom.Secure || dom.SameSite != "None" || dom.Value != "domain-secret" {
		t.Fatalf("domain_cookie = %+v ok=%v", dom, ok)
	}

	// Delete by URL: only the named cookie disappears.
	if err := sess.DeleteCookie(CookieDeleteParams{Name: "added_cookie", URL: srv.URL + "/"}); err != nil {
		t.Fatalf("DeleteCookie(url): %v", err)
	}
	summary, err = sess.Cookies()
	if err != nil {
		t.Fatalf("Cookies after delete: %v", err)
	}
	if _, ok := findCookie(summary, "added_cookie"); ok {
		t.Fatalf("added_cookie still present after delete: %+v", summary.Cookies)
	}
	if _, ok := findCookie(summary, "srv_sid"); !ok {
		t.Fatalf("deleting added_cookie removed unrelated srv_sid: %+v", summary.Cookies)
	}

	// Delete the HttpOnly cookie by domain+path (no URL).
	if err := sess.DeleteCookie(CookieDeleteParams{Name: "srv_sid", Domain: "127.0.0.1", Path: "/"}); err != nil {
		t.Fatalf("DeleteCookie(domain): %v", err)
	}
	summary, err = sess.Cookies()
	if err != nil {
		t.Fatalf("Cookies after HttpOnly delete: %v", err)
	}
	if _, ok := findCookie(summary, "srv_sid"); ok {
		t.Fatalf("srv_sid still present after domain/path delete: %+v", summary.Cookies)
	}
	if _, ok := findCookie(summary, "srv_visible"); !ok {
		t.Fatalf("srv_visible removed by deleting srv_sid: %+v", summary.Cookies)
	}

	// Deleting a cookie that does not exist is not an error and changes nothing.
	before := len(summary.Cookies)
	if err := sess.DeleteCookie(CookieDeleteParams{Name: "no_such_cookie", URL: srv.URL + "/"}); err != nil {
		t.Fatalf("DeleteCookie(missing): %v", err)
	}
	summary, err = sess.Cookies()
	if err != nil || len(summary.Cookies) != before {
		t.Fatalf("Cookies after deleting missing cookie: len=%d want=%d err=%v", len(summary.Cookies), before, err)
	}

	// A closed session reports ErrSessionClosed, not a cookie payload.
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := sess.Cookies(); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("Cookies after Close = %v, want ErrSessionClosed", err)
	}
}

func TestCookieParamsValidate(t *testing.T) {
	const secret = "super-secret-cookie-value"
	valid := []CookieParams{
		{Name: "sid", Value: "abc", URL: "https://app.example.test/login", Path: "/", HTTPOnly: true, Secure: true, SameSite: "Lax"},
		{Name: "sid", Value: "", Domain: "app.example.test", Path: "/"},
		{Name: "sid", Value: "abc", Domain: ".example.test", SameSite: "none", Secure: true},
		{Name: "sid", Value: "abc", URL: "http://127.0.0.1:8080/", SameSite: "STRICT"},
		{Name: "sid", Value: "abc", URL: "https://app.example.test/x", Domain: "app.example.test", Path: "/"},
	}
	for i, p := range valid {
		if err := p.Validate(); err != nil {
			t.Errorf("valid[%d] %+v: %v", i, p, err)
		}
	}

	invalid := []struct {
		name string
		p    CookieParams
	}{
		{"missing name", CookieParams{Value: secret, URL: "https://a.test/"}},
		{"long name", CookieParams{Name: strings.Repeat("a", MaxCookieNameLen+1), Value: secret, URL: "https://a.test/"}},
		{"name space", CookieParams{Name: "bad name", Value: secret, URL: "https://a.test/"}},
		{"name semicolon", CookieParams{Name: "bad;name", Value: secret, URL: "https://a.test/"}},
		{"name newline", CookieParams{Name: "bad\nname", Value: secret, URL: "https://a.test/"}},
		{"name paren", CookieParams{Name: "bad(name)", Value: secret, URL: "https://a.test/"}},
		{"long value", CookieParams{Name: "n", Value: strings.Repeat("v", MaxCookieValueLen+1), URL: "https://a.test/"}},
		{"value newline", CookieParams{Name: "n", Value: "abc\n" + secret, URL: "https://a.test/"}},
		{"value semicolon", CookieParams{Name: "n", Value: "x;" + secret, URL: "https://a.test/"}},
		{"no url or domain", CookieParams{Name: "n", Value: secret, Path: "/"}},
		{"relative url", CookieParams{Name: "n", Value: secret, URL: "/relative"}},
		{"ftp url", CookieParams{Name: "n", Value: secret, URL: "ftp://a.test/"}},
		{"long url", CookieParams{Name: "n", Value: secret, URL: "https://a.test/" + strings.Repeat("a", MaxCookieURLLen)}},
		{"long domain", CookieParams{Name: "n", Value: secret, Domain: strings.Repeat("a", MaxCookieDomainLen+1)}},
		{"domain space", CookieParams{Name: "n", Value: secret, Domain: "bad domain.test"}},
		{"domain slash", CookieParams{Name: "n", Value: secret, Domain: "a.test/path"}},
		{"relative path", CookieParams{Name: "n", Value: secret, URL: "https://a.test/", Path: "cookies"}},
		{"long path", CookieParams{Name: "n", Value: secret, URL: "https://a.test/", Path: "/" + strings.Repeat("p", MaxCookiePathLen)}},
		{"path semicolon", CookieParams{Name: "n", Value: secret, URL: "https://a.test/", Path: "/a;b"}},
		{"bad samesite", CookieParams{Name: "n", Value: secret, URL: "https://a.test/", SameSite: "sometimes"}},
		{"none without secure", CookieParams{Name: "n", Value: secret, URL: "https://a.test/", SameSite: "None"}},
	}
	for _, tc := range invalid {
		err := tc.p.Validate()
		if err == nil {
			t.Errorf("%s: unexpectedly valid", tc.name)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: validation error leaks the cookie value: %v", tc.name, err)
		}
	}
}

func TestCookieDeleteParamsValidate(t *testing.T) {
	valid := []CookieDeleteParams{
		{Name: "sid", URL: "https://app.example.test/"},
		{Name: "sid", Domain: "app.example.test"},
		{Name: "sid", Domain: ".example.test", Path: "/admin"},
		{Name: "sid", URL: "http://127.0.0.1:8080/", Domain: "127.0.0.1", Path: "/"},
	}
	for i, d := range valid {
		if err := d.Validate(); err != nil {
			t.Errorf("valid[%d] %+v: %v", i, d, err)
		}
	}
	invalid := []CookieDeleteParams{
		{Name: "", URL: "https://a.test/"},
		{Name: "sid"},
		{Name: "sid", Path: "/"},
		{Name: "sid", URL: "javascript:alert(1)"},
		{Name: "sid", URL: "not a url"},
		{Name: "sid", Domain: "bad domain.test"},
		{Name: "sid", Domain: "a.test", Path: "relative"},
		{Name: "bad name", URL: "https://a.test/"},
		{Name: "sid", URL: "https://a.test/", Path: "/a;b"},
	}
	for i, d := range invalid {
		if err := d.Validate(); err == nil {
			t.Errorf("invalid[%d] %+v: unexpectedly valid", i, d)
		}
	}
}

func TestDecodeCookieSummaryTolerantAndBounded(t *testing.T) {
	raw := json.RawMessage(`{
		"cookies": [
			{"name":"z","value":"vz","domain":"b.test","path":"/","httpOnly":true,"secure":true,"sameSite":"FutureValue","expires":-1,"priority":"High","sourceScheme":"Secure","partitionKey":{"topLevelSite":"https://b.test"}},
			{"name":"a","value":"va","domain":"a.test","path":"/x","httpOnly":false,"secure":false,"expires":1700000000.5},
			{"name":"b","value":"vb","domain":"a.test","path":"/","httpOnly":true,"secure":false,"sameSite":"None"}
		],
		"unexpectedTopLevelField": {"ignored": true}
	}`)
	summary, err := decodeCookieSummary(raw)
	if err != nil {
		t.Fatalf("decodeCookieSummary: %v", err)
	}
	if summary.Total != 3 || len(summary.Cookies) != 3 || summary.Truncated {
		t.Fatalf("summary = %+v", summary)
	}
	// Sorted by domain, path, name.
	gotNames := []string{summary.Cookies[0].Name, summary.Cookies[1].Name, summary.Cookies[2].Name}
	wantNames := []string{"b", "a", "z"}
	for i := range wantNames {
		if gotNames[i] != wantNames[i] {
			t.Fatalf("cookie order = %v, want %v", gotNames, wantNames)
		}
	}
	if summary.Cookies[2].SameSite != "FutureValue" || !summary.Cookies[2].HTTPOnly || !summary.Cookies[2].Secure {
		t.Fatalf("unknown sameSite / flags not preserved tolerantly: %+v", summary.Cookies[2])
	}
	if summary.Cookies[2].Expires != nil {
		t.Fatalf("expires=-1 should be omitted, got %v", *summary.Cookies[2].Expires)
	}
	if summary.Cookies[0].Expires != nil {
		t.Fatalf("missing expires should be omitted, got %v", *summary.Cookies[0].Expires)
	}
	if summary.Cookies[1].Expires == nil || *summary.Cookies[1].Expires != 1700000000.5 {
		t.Fatalf("expires = %v, want 1700000000.5", summary.Cookies[1].Expires)
	}

	// Missing/null cookie arrays decode to a non-nil empty list, not an error.
	for _, body := range []string{`{}`, `{"cookies":null}`, `{"cookies":[]}`} {
		empty, err := decodeCookieSummary(json.RawMessage(body))
		if err != nil {
			t.Fatalf("decode %s: %v", body, err)
		}
		if empty.Cookies == nil || len(empty.Cookies) != 0 || empty.Total != 0 || empty.Truncated {
			t.Fatalf("decode %s = %+v, want non-nil empty list", body, empty)
		}
	}

	// Entry cap: deterministic order means the first MaxCookiesReturned names
	// (c0000...) are kept and the summary reports the untruncated total.
	const extra = 88
	bulk := make([]map[string]any, 0, MaxCookiesReturned+extra)
	for i := 0; i < MaxCookiesReturned+extra; i++ {
		bulk = append(bulk, map[string]any{
			"name": fmt.Sprintf("c%04d", i), "value": "v", "domain": "bulk.test", "path": "/",
		})
	}
	rawBulk, err := json.Marshal(map[string]any{"cookies": bulk})
	if err != nil {
		t.Fatalf("marshal bulk cookies: %v", err)
	}
	bounded, err := decodeCookieSummary(rawBulk)
	if err != nil {
		t.Fatalf("decode bulk: %v", err)
	}
	if len(bounded.Cookies) != MaxCookiesReturned || bounded.Total != MaxCookiesReturned+extra || !bounded.Truncated {
		t.Fatalf("bounded summary: len=%d total=%d truncated=%v", len(bounded.Cookies), bounded.Total, bounded.Truncated)
	}
	if bounded.Cookies[0].Name != "c0000" || bounded.Cookies[len(bounded.Cookies)-1].Name != fmt.Sprintf("c%04d", MaxCookiesReturned-1) {
		t.Fatalf("bounded cookie order: first=%q last=%q", bounded.Cookies[0].Name, bounded.Cookies[len(bounded.Cookies)-1].Name)
	}

	// Oversized values are clipped and flagged.
	big := strings.Repeat("x", MaxCookieValueLen+100)
	rawBig, err := json.Marshal(map[string]any{"cookies": []map[string]any{{"name": "big", "value": big, "domain": "a.test", "path": "/"}}})
	if err != nil {
		t.Fatalf("marshal big cookie: %v", err)
	}
	clipped, err := decodeCookieSummary(rawBig)
	if err != nil {
		t.Fatalf("decode big cookie: %v", err)
	}
	if got := clipped.Cookies[0]; len(got.Value) != MaxCookieValueLen || !got.ValueTruncated {
		t.Fatalf("clipped value: len=%d truncated=%v", len(got.Value), got.ValueTruncated)
	}

	for _, bad := range []string{`not json`, `{"cookies":"nope"}`, `{"cookies":[{"name":7}]}`} {
		if _, err := decodeCookieSummary(json.RawMessage(bad)); err == nil {
			t.Errorf("decodeCookieSummary(%s) unexpectedly succeeded", bad)
		}
	}
}
