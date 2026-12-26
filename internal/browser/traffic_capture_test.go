package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
)

func TestShouldCaptureExchangeFiltering(t *testing.T) {
	cases := []struct {
		name         string
		url          string
		resourceType string
		mimeType     string
		status       int
		want         bool
	}{
		{
			name:         "https XHR JSON 200",
			url:          "https://api.example.test/v1/users",
			resourceType: "XHR",
			mimeType:     "application/json; charset=utf-8",
			status:       200,
			want:         true,
		},
		{
			name:         "http Fetch GraphQL 200",
			url:          "http://127.0.0.1:8080/graphql",
			resourceType: "Fetch",
			mimeType:     "application/graphql-response+json",
			status:       200,
			want:         true,
		},
		{
			name:         "https Document HTML 200",
			url:          "https://app.example.test/dashboard",
			resourceType: "Document",
			mimeType:     "text/html",
			status:       200,
			want:         true,
		},
		{
			name:         "Other XML 200",
			url:          "https://app.example.test/feed.xml",
			resourceType: "Other",
			mimeType:     "application/xml",
			status:       200,
			want:         true,
		},
		{
			name:         "Image 200 skipped",
			url:          "https://cdn.example.test/logo.png",
			resourceType: "Image",
			mimeType:     "image/png",
			status:       200,
			want:         false,
		},
		{
			name:         "Font 200 skipped",
			url:          "https://cdn.example.test/inter.woff2",
			resourceType: "Font",
			mimeType:     "font/woff2",
			status:       200,
			want:         false,
		},
		{
			name:         "Stylesheet 200 skipped",
			url:          "https://cdn.example.test/app.css",
			resourceType: "Stylesheet",
			mimeType:     "text/css",
			status:       200,
			want:         false,
		},
		{
			name:         "Media video 200 skipped",
			url:          "https://cdn.example.test/intro.mp4",
			resourceType: "Media",
			mimeType:     "video/mp4",
			status:       200,
			want:         false,
		},
		{
			name:         "Fetch returning image/webp 200 skipped by MIME",
			url:          "https://cdn.example.test/avatar",
			resourceType: "Fetch",
			mimeType:     "image/webp",
			status:       200,
			want:         false,
		},
		{
			name:         "Fetch returning audio/mpeg 200 skipped by MIME",
			url:          "https://cdn.example.test/clip",
			resourceType: "Fetch",
			mimeType:     "audio/mpeg",
			status:       200,
			want:         false,
		},
		{
			name:         "Image 403 XML error captured because status >= 400",
			url:          "https://bucket.example.test/private.png",
			resourceType: "Image",
			mimeType:     "application/xml",
			status:       403,
			want:         true,
		},
		{
			name:         "Stylesheet 500 error captured because status >= 400",
			url:          "https://app.example.test/broken.css",
			resourceType: "Stylesheet",
			mimeType:     "text/html",
			status:       500,
			want:         true,
		},
		{
			name:         "data URL skipped",
			url:          "data:application/json;base64,eyJvayI6dHJ1ZX0=",
			resourceType: "Fetch",
			mimeType:     "application/json",
			status:       200,
			want:         false,
		},
		{
			name:         "blob URL skipped",
			url:          "blob:https://app.example.test/550e8400",
			resourceType: "Other",
			mimeType:     "text/plain",
			status:       200,
			want:         false,
		},
		{
			name:         "about:blank skipped",
			url:          "about:blank",
			resourceType: "Document",
			mimeType:     "text/html",
			status:       200,
			want:         false,
		},
		{
			name:         "chrome-extension URL skipped",
			url:          "chrome-extension://abcdef/background.js",
			resourceType: "Script",
			mimeType:     "application/javascript",
			status:       200,
			want:         false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldCaptureExchange(tc.url, tc.resourceType, tc.mimeType, tc.status); got != tc.want {
				t.Fatalf("shouldCaptureExchange(%q, %q, %q, %d) = %v, want %v",
					tc.url, tc.resourceType, tc.mimeType, tc.status, got, tc.want)
			}
		})
	}
}

func TestDetectBinaryPayloadAndBodyBounding(t *testing.T) {
	if detectBinaryPayload("application/json; charset=utf-8", []byte(`{"hello":"世界"}`)) {
		t.Fatal("valid UTF-8 JSON misclassified as binary")
	}
	if !detectBinaryPayload("text/plain", []byte("hello\x00world")) {
		t.Fatal("NUL byte in first 4096 bytes should be detected as binary")
	}
	afterSniff := append([]byte(strings.Repeat("a", binarySniffBytes+16)), '\x00')
	if detectBinaryPayload("text/plain", afterSniff) {
		t.Fatal("NUL byte beyond 4096 bytes on text/plain should not trigger binary sniff")
	}
	if !detectBinaryPayload("application/octet-stream", []byte("plain ascii bytes")) {
		t.Fatal("application/octet-stream should be detected as binary")
	}
	if !detectBinaryPayload("application/pdf", []byte("%PDF-1.7")) {
		t.Fatal("application/pdf should be detected as binary")
	}
	if !detectBinaryPayload("application/x-custom", []byte{0xff, 0xfe, 0xfd, 0x80}) {
		t.Fatal("invalid UTF-8 on non-text MIME should be detected as binary")
	}
	// Multi-byte UTF-8 rune crossing the 4096-byte sniff boundary must not be
	// falsely flagged as invalid UTF-8.
	boundaryUTF8 := []byte(strings.Repeat("a", binarySniffBytes-1) + "世" + "界")
	if detectBinaryPayload("application/x-custom", boundaryUTF8) {
		t.Fatal("multi-byte UTF-8 rune spanning byte 4096 misclassified as binary")
	}

	// Body bounding at 256 KiB preserves UTF-8 validity for text payloads.
	oversizedUTF8 := []byte(strings.Repeat("a", MaxCapturedBodyBytes-1) + "世界" + strings.Repeat("b", 1024))
	cappedText := capBodyBytes(oversizedUTF8, MaxCapturedBodyBytes, false)
	if len(cappedText) > MaxCapturedBodyBytes {
		t.Fatalf("cappedText len = %d, want <= %d", len(cappedText), MaxCapturedBodyBytes)
	}
	if !utf8.ValidString(cappedText) {
		t.Fatal("cappedText split a multi-byte UTF-8 rune")
	}
	if len(cappedText) != MaxCapturedBodyBytes-1 {
		t.Fatalf("cappedText len = %d, want %d (backed off split 3-byte rune)", len(cappedText), MaxCapturedBodyBytes-1)
	}

	// Binary body bounding keeps exact MaxCapturedBodyBytes.
	oversizedBin := make([]byte, MaxCapturedBodyBytes+500)
	for i := range oversizedBin {
		oversizedBin[i] = byte(i % 251)
	}
	cappedBin := capBodyBytes(oversizedBin, MaxCapturedBodyBytes, true)
	if len(cappedBin) != MaxCapturedBodyBytes {
		t.Fatalf("cappedBin len = %d, want %d", len(cappedBin), MaxCapturedBodyBytes)
	}

	// Header merging skips HTTP/2 pseudo-headers, canonicalizes names, and caps
	// count and value length.
	rawHeaders := network.Headers{
		":authority":    "api.example.test",
		":method":       "POST",
		"authorization": "Bearer secret-jwt",
		"content-type":  "application/json",
		"X-Oversized":   strings.Repeat("z", MaxCapturedHeaderValueBytes+200),
	}
	for i := 0; i < MaxCapturedHeaders+20; i++ {
		rawHeaders[fmt.Sprintf("Z-Extra-%03d", i)] = "v"
	}
	merged := mergeCaptureHeaders(nil, rawHeaders)
	if _, ok := merged[":authority"]; ok {
		t.Fatal("HTTP/2 pseudo-header :authority should be stripped")
	}
	if got := merged["Authorization"]; got != "Bearer secret-jwt" {
		t.Fatalf("Authorization = %q, want unredacted Bearer token", got)
	}
	if got := merged["Content-Type"]; got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if len(merged["X-Oversized"]) != MaxCapturedHeaderValueBytes {
		t.Fatalf("X-Oversized len = %d, want %d", len(merged["X-Oversized"]), MaxCapturedHeaderValueBytes)
	}
	if len(merged) != MaxCapturedHeaders {
		t.Fatalf("merged header count = %d, want %d", len(merged), MaxCapturedHeaders)
	}
}

func TestSyntheticCDPEventCaptureExtraInfoAndConcurrency(t *testing.T) {
	mgr := NewManager(Config{Headless: true})
	sess := &Session{
		ID:           "br_synth_1",
		profile:      "pentest-alpha",
		proxyProfile: "corp-vpn",
		captureSem:   make(chan struct{}, maxConcurrentExchangeFetches),
	}
	mgr.mu.Lock()
	mgr.sessions[sess.ID] = sess
	mgr.mu.Unlock()

	var (
		mu       sync.Mutex
		captured []CapturedExchange
	)
	// Register via Manager.SetExchangeSink to verify live-session propagation.
	mgr.SetExchangeSink(func(ex CapturedExchange) {
		mu.Lock()
		captured = append(captured, ex)
		mu.Unlock()
	})
	if mgr.Config().ExchangeSink == nil {
		t.Fatal("Manager.Config().ExchangeSink was not updated")
	}

	tab := &Tab{ID: "tab-1"}
	postPayload := `{"username":"alice","secret":"hunter2"}`
	t0 := time.Date(2026, 12, 26, 14, 0, 0, 0, time.UTC)
	monoStart := cdp.MonotonicTime(t0)
	monoEnd := cdp.MonotonicTime(t0.Add(45 * time.Millisecond))
	wallStart := cdp.TimeSinceEpoch(t0)

	// ExtraInfo arriving BEFORE RequestWillBeSent (documented CDP race) must
	// still preserve wire Cookie/Authorization headers.
	sess.handleTabEvent(tab, &network.EventRequestWillBeSentExtraInfo{
		RequestID: "req-1",
		Headers: network.Headers{
			":method":       "POST",
			"cookie":        "sid=raw-httponly-cookie",
			"authorization": "Bearer raw-jwt",
		},
	})
	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: "req-1",
		Type:      network.ResourceTypeXHR,
		WallTime:  &wallStart,
		Timestamp: &monoStart,
		Request: &network.Request{
			Method:      "POST",
			URL:         "https://api.example.test/v1/login",
			Headers:     network.Headers{"Content-Type": "application/json"},
			HasPostData: true,
			PostDataEntries: []*network.PostDataEntry{
				{Bytes: base64.StdEncoding.EncodeToString([]byte(postPayload))},
			},
		},
	})
	sess.handleTabEvent(tab, &network.EventResponseReceived{
		RequestID: "req-1",
		Type:      network.ResourceTypeXHR,
		Response: &network.Response{
			URL:      "https://api.example.test/v1/login",
			Status:   200,
			MimeType: "application/json",
			Headers:  network.Headers{"Content-Type": "application/json"},
		},
	})
	sess.handleTabEvent(tab, &network.EventResponseReceivedExtraInfo{
		RequestID:  "req-1",
		StatusCode: 200,
		Headers: network.Headers{
			":status":    "200",
			"set-cookie": "sid=new-cookie; HttpOnly; Secure",
		},
	})
	sess.handleTabEvent(tab, &network.EventLoadingFinished{
		RequestID:         "req-1",
		Timestamp:         &monoEnd,
		EncodedDataLength: 64,
	})

	// Non-HTTP schemes and 200 image assets must be ignored by the sink.
	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: "req-data",
		Request:   &network.Request{Method: "GET", URL: "data:text/plain,hello"},
	})
	sess.handleTabEvent(tab, &network.EventLoadingFinished{RequestID: "req-data"})

	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: "req-img",
		Type:      network.ResourceTypeImage,
		Request:   &network.Request{Method: "GET", URL: "https://cdn.example.test/a.png"},
	})
	sess.handleTabEvent(tab, &network.EventResponseReceived{
		RequestID: "req-img",
		Type:      network.ResourceTypeImage,
		Response:  &network.Response{URL: "https://cdn.example.test/a.png", Status: 200, MimeType: "image/png"},
	})
	sess.handleTabEvent(tab, &network.EventLoadingFinished{RequestID: "req-img"})

	// Redirect chain: POST /oauth/callback -> 302 -> GET /welcome must emit
	// the 302 hop with its POST body and Set-Cookie, and the final 200 GET hop
	// without carrying stale POST data.
	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: "req-redir",
		Type:      network.ResourceTypeDocument,
		Request: &network.Request{
			Method:      "POST",
			URL:         "https://app.example.test/oauth/callback",
			HasPostData: true,
			PostDataEntries: []*network.PostDataEntry{
				{Bytes: base64.StdEncoding.EncodeToString([]byte("code=oauth_code_123"))},
			},
		},
	})
	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: "req-redir",
		Type:      network.ResourceTypeDocument,
		RedirectResponse: &network.Response{
			URL:      "https://app.example.test/oauth/callback",
			Status:   302,
			MimeType: "text/html",
			Headers:  network.Headers{"Location": "/welcome", "Set-Cookie": "oauth_sid=ok; HttpOnly"},
		},
		Request: &network.Request{
			Method: "GET",
			URL:    "https://app.example.test/welcome",
		},
	})
	sess.handleTabEvent(tab, &network.EventResponseReceived{
		RequestID: "req-redir",
		Type:      network.ResourceTypeDocument,
		Response:  &network.Response{URL: "https://app.example.test/welcome", Status: 200, MimeType: "text/html"},
	})
	sess.handleTabEvent(tab, &network.EventLoadingFinished{RequestID: "req-redir"})

	// Burst 32 concurrent XHR finishes to exercise the bounded semaphore under -race.
	const burst = 32
	for i := 0; i < burst; i++ {
		id := network.RequestID(fmt.Sprintf("req-burst-%d", i))
		sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
			RequestID: id,
			Type:      network.ResourceTypeFetch,
			Request:   &network.Request{Method: "GET", URL: fmt.Sprintf("https://api.example.test/items/%d", i)},
		})
		sess.handleTabEvent(tab, &network.EventResponseReceived{
			RequestID: id,
			Type:      network.ResourceTypeFetch,
			Response:  &network.Response{URL: fmt.Sprintf("https://api.example.test/items/%d", i), Status: 200, MimeType: "application/json"},
		})
		sess.handleTabEvent(tab, &network.EventLoadingFinished{
			RequestID:         id,
			EncodedDataLength: 3 * 1024 * 1024, // > 2 MiB: still emits metadata
		})
	}

	const wantCount = 1 + 2 + burst
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(captured)
		mu.Unlock()
		if n >= wantCount || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(captured) != wantCount {
		t.Fatalf("captured count = %d, want %d", len(captured), wantCount)
	}

	var login, redirPost, redirGet *CapturedExchange
	for i := range captured {
		switch captured[i].URL {
		case "https://api.example.test/v1/login":
			login = &captured[i]
		case "https://app.example.test/oauth/callback":
			redirPost = &captured[i]
		case "https://app.example.test/welcome":
			redirGet = &captured[i]
		}
		if strings.HasPrefix(captured[i].URL, "data:") || strings.HasSuffix(captured[i].URL, ".png") {
			t.Fatalf("unexpected filtered URL captured: %+v", captured[i])
		}
	}
	if redirPost == nil || redirPost.Method != "POST" || redirPost.StatusCode != 302 || redirPost.RequestBody != "code=oauth_code_123" {
		t.Fatalf("redirect POST hop = %+v", redirPost)
	}
	if redirGet == nil || redirGet.Method != "GET" || redirGet.StatusCode != 200 || redirGet.RequestBody != "" {
		t.Fatalf("redirect GET hop = %+v", redirGet)
	}
	if login == nil {
		t.Fatalf("login exchange missing from captured=%+v", captured)
	}
	if login.SessionID != "br_synth_1" || login.Profile != "pentest-alpha" || login.ProxyProfile != "corp-vpn" {
		t.Fatalf("login attribution = %+v", *login)
	}
	if login.Method != "POST" || login.StatusCode != 200 || login.ResourceType != "XHR" || login.DurationMS != 45 {
		t.Fatalf("login metadata = %+v", *login)
	}
	if login.RequestBody != postPayload {
		t.Fatalf("login RequestBody = %q, want %q", login.RequestBody, postPayload)
	}
	if login.RequestHeaders["Cookie"] != "sid=raw-httponly-cookie" || login.RequestHeaders["Authorization"] != "Bearer raw-jwt" {
		t.Fatalf("login RequestHeaders missing unredacted wire headers: %+v", login.RequestHeaders)
	}
	if login.ResponseHeaders["Set-Cookie"] != "sid=new-cookie; HttpOnly; Secure" {
		t.Fatalf("login ResponseHeaders missing Set-Cookie: %+v", login.ResponseHeaders)
	}

	// Session.HAR must remain 100% redacted and unchanged in contract.
	har, err := sess.HAR()
	if err != nil {
		t.Fatalf("HAR: %v", err)
	}
	if har.Note != HARNote {
		t.Fatalf("HAR.Note modified: %q", har.Note)
	}
	rawHAR, err := json.Marshal(har)
	if err != nil {
		t.Fatalf("marshal HAR: %v", err)
	}
	if strings.Contains(string(rawHAR), "hunter2") {
		t.Fatalf("HAR leaked POST body: %s", string(rawHAR))
	}
}

func TestAuthStorageTokenHeuristicsAndBounds(t *testing.T) {
	validJWT := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1XzEiLCJyb2xlIjoiYWRtaW4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	oversizedVal := strings.Repeat("a", MaxAuthStorageTokenBytes-1) + "世界" + strings.Repeat("b", 200)

	entries := []rawStorageEntry{
		{Key: "theme", Value: "dark"},
		{Key: "sidebar_state", Value: "eyJ.not.a.four.part"},
		{Key: "_opaque_blob", Value: validJWT},
		{Key: "_quoted_jwt", Value: `"` + validJWT + `"`},
		{Key: "_bearer_jwt", Value: "Bearer " + validJWT},
		{Key: "X_ACCESS_KEY", Value: "acc-123"},
		{Key: "my_jwt", Value: "j-123"},
		{Key: "oauth_state", Value: "a-123"},
		{Key: "bearer_val", Value: "b-123"},
		{Key: "user_session", Value: "s-123"},
		{Key: "client_apikey", Value: "k-123"},
		{Key: "service_api_key", Value: "k-456"},
		{Key: "oidc_id_token", Value: oversizedVal},
	}
	for i := 0; i < 40; i++ {
		entries = append(entries, rawStorageEntry{
			Key:   fmt.Sprintf("extra_token_%02d", i),
			Value: fmt.Sprintf("val-%d", i),
		})
	}

	got := collectStorageTokens(entries)
	if len(got) != MaxAuthStorageTokens {
		t.Fatalf("len(StorageTokens) = %d, want capped at %d", len(got), MaxAuthStorageTokens)
	}
	if _, bad := got["theme"]; bad {
		t.Fatal("non-auth key 'theme' should not be captured")
	}
	if _, bad := got["sidebar_state"]; bad {
		t.Fatal("4-part non-JWT 'sidebar_state' should not be captured")
	}
	for _, wantKey := range []string{
		"_opaque_blob", "_quoted_jwt", "_bearer_jwt",
		"X_ACCESS_KEY", "my_jwt", "oauth_state", "bearer_val",
		"user_session", "client_apikey", "service_api_key", "oidc_id_token",
	} {
		if _, ok := got[wantKey]; !ok {
			t.Fatalf("expected storage key %q missing from %+v", wantKey, got)
		}
	}
	capped := got["oidc_id_token"]
	if len(capped) > MaxAuthStorageTokenBytes || !utf8.ValidString(capped) {
		t.Fatalf("oidc_id_token len=%d validUTF8=%v, want <= %d and valid UTF-8",
			len(capped), utf8.ValidString(capped), MaxAuthStorageTokenBytes)
	}
}

func TestHeadlessExchangeSinkAndExtractAuthMaterial(t *testing.T) {
	chrome := FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not available; skipping headless CDP traffic/auth test")
	}

	const (
		spaJWT      = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIiwic2NvcGUiOiJhZG1pbiJ9.signature_xyz987"
		postReqBody = `{"query":"mutation UpdateRole($id:ID!){updateRole(id:$id)}","variables":{"id":"u_42"}}`
		postResBody = `{"data":{"updateRole":{"id":"u_42","role":"admin"}}}`
	)

	// Minimal 1x1 PNG bytes for static image filtering verification.
	png1x1 := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
		0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
		0x89, 0x00, 0x00, 0x00, 0x0a, 0x49, 0x44, 0x41,
		0x54, 0x78, 0x9c, 0x63, 0x00, 0x01, 0x00, 0x00,
		0x05, 0x00, 0x01, 0x0d, 0x0a, 0x2d, 0xb4, 0x00,
		0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae,
		0x42, 0x60, 0x82,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/app", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "sid_httponly",
			Value:    "secret-httponly-cookie-99",
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		http.SetCookie(w, &http.Cookie{
			Name:  "ui_csrf",
			Value: "csrf-public-11",
			Path:  "/",
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprintf(w, `<!doctype html>
<html><head><title>Auth &amp; Traffic</title></head>
<body>
<img src="/static/logo.png" />
<img src="/static/forbidden.png" />
<script>
window.appReady = false;
localStorage.setItem('ui_theme', 'solarized');
localStorage.setItem('_unlabeled_cache_slot', %q);
localStorage.setItem('spa_access_token', 'tok_live_abc123');
sessionStorage.setItem('workspace_api_key', 'key_sess_789');

Promise.all([
	fetch('/api/graphql', {
		method: 'POST',
		headers: {
			'Content-Type': 'application/json',
			'Authorization': 'Bearer ' + %q,
			'X-Api-Key': 'raw-api-key-header'
		},
		body: %q
	}).then(r => r.json()),
	fetch('/api/no-content', {
		method: 'POST',
		headers: {'Content-Type': 'text/plain'},
		body: 'ping-204'
	})
]).then(() => {
	window.appReady = true;
});
</script>
</body></html>`, spaJWT, spaJWT, postReqBody)
	})
	mux.HandleFunc("/static/logo.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png1x1)
	})
	mux.HandleFunc("/static/forbidden.png", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code></Error>`))
	})
	mux.HandleFunc("/api/graphql", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Trace-Id", "tr_991")
		_, _ = w.Write([]byte(postResBody))
	})
	mux.HandleFunc("/api/no-content", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	var (
		mu        sync.Mutex
		exchanges []CapturedExchange
	)
	cfg := browserTestConfig(t, chrome)
	mgr := NewManager(cfg)
	defer func() { _ = mgr.CloseAll() }()

	sess, err := mgr.LaunchWithOptions(context.Background(), BrowserOpenOptions{
		ProxyProfile: "direct-audit",
	})
	if err != nil {
		t.Fatalf("LaunchWithOptions: %v", err)
	}

	// Attach sink dynamically on the live manager to test propagation to open sessions.
	mgr.SetExchangeSink(func(ex CapturedExchange) {
		mu.Lock()
		exchanges = append(exchanges, ex)
		mu.Unlock()
	})

	if err := sess.Navigate(srv.URL + "/app"); err != nil {
		t.Fatalf("Navigate: %v", err)
	}
	waitBrowserEval(t, sess, `window.appReady`, true, 10*time.Second)

	// Wait until /app, /api/graphql, /api/no-content, and /static/forbidden.png arrive.
	findCaptured := func(pathSuffix string) (CapturedExchange, bool) {
		mu.Lock()
		defer mu.Unlock()
		for _, ex := range exchanges {
			if strings.HasSuffix(ex.URL, pathSuffix) {
				return ex, true
			}
		}
		return CapturedExchange{}, false
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, hasDoc := findCaptured("/app")
		_, hasGQL := findCaptured("/api/graphql")
		_, has204 := findCaptured("/api/no-content")
		_, has403 := findCaptured("/static/forbidden.png")
		if hasDoc && hasGQL && has204 && has403 {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			got := append([]CapturedExchange(nil), exchanges...)
			mu.Unlock()
			t.Fatalf("timed out waiting for captured exchanges; got=%+v", got)
		}
		time.Sleep(25 * time.Millisecond)
	}

	if logo, ok := findCaptured("/static/logo.png"); ok {
		t.Fatalf("200 image/png static asset should have been filtered out, got %+v", logo)
	}

	gql, _ := findCaptured("/api/graphql")
	if gql.SessionID != sess.ID || gql.ProxyProfile != "direct-audit" {
		t.Fatalf("graphql attribution = session:%q proxy:%q", gql.SessionID, gql.ProxyProfile)
	}
	if gql.Method != http.MethodPost || gql.StatusCode != http.StatusOK || gql.IsBinary {
		t.Fatalf("graphql status/method/binary = %+v", gql)
	}
	if gql.RequestBody != postReqBody {
		t.Fatalf("graphql RequestBody = %q, want %q", gql.RequestBody, postReqBody)
	}
	if gql.ResponseBody != postResBody {
		t.Fatalf("graphql ResponseBody = %q, want %q", gql.ResponseBody, postResBody)
	}
	if gql.RequestHeaders["Authorization"] != "Bearer "+spaJWT {
		t.Fatalf("graphql Authorization header = %q, want Bearer JWT", gql.RequestHeaders["Authorization"])
	}
	if gql.RequestHeaders["X-Api-Key"] != "raw-api-key-header" {
		t.Fatalf("graphql X-Api-Key = %q", gql.RequestHeaders["X-Api-Key"])
	}
	if !strings.Contains(gql.RequestHeaders["Cookie"], "sid_httponly=secret-httponly-cookie-99") {
		t.Fatalf("graphql wire Cookie header missing HttpOnly cookie: %+v", gql.RequestHeaders)
	}
	if gql.StartedAt.IsZero() {
		t.Fatal("graphql StartedAt is zero")
	}

	empty204, _ := findCaptured("/api/no-content")
	if empty204.StatusCode != http.StatusNoContent || empty204.RequestBody != "ping-204" {
		t.Fatalf("204 exchange = %+v", empty204)
	}

	errImg, _ := findCaptured("/static/forbidden.png")
	if errImg.StatusCode != http.StatusForbidden || !strings.Contains(errImg.ResponseBody, "AccessDenied") {
		t.Fatalf("403 image error exchange = %+v", errImg)
	}

	// Verify Session.HAR remains 100% redacted and carries no bodies.
	har, err := sess.HAR()
	if err != nil {
		t.Fatalf("HAR: %v", err)
	}
	if har.Note != HARNote {
		t.Fatalf("HAR.Note = %q, want HARNote", har.Note)
	}
	harRaw, err := json.Marshal(har)
	if err != nil {
		t.Fatalf("marshal HAR: %v", err)
	}
	for _, secret := range []string{
		"secret-httponly-cookie-99",
		"raw-api-key-header",
		spaJWT,
		"updateRole",
	} {
		if strings.Contains(string(harRaw), secret) {
			t.Fatalf("Session.HAR leaked %q: %s", secret, string(harRaw))
		}
	}

	// Verify ExtractAuthMaterial captures HttpOnly cookie + localStorage JWT + sessionStorage key.
	auth, err := sess.ExtractAuthMaterial(context.Background())
	if err != nil {
		t.Fatalf("ExtractAuthMaterial: %v", err)
	}
	if auth.PageURL != srv.URL+"/app" {
		t.Fatalf("AuthMaterial.PageURL = %q, want %q", auth.PageURL, srv.URL+"/app")
	}
	var foundHTTPOnly, foundCSRF bool
	for _, c := range auth.Cookies {
		switch c.Name {
		case "sid_httponly":
			foundHTTPOnly = true
			if c.Value != "secret-httponly-cookie-99" || !c.HTTPOnly || c.Path != "/" {
				t.Fatalf("sid_httponly snapshot = %+v", c)
			}
		case "ui_csrf":
			foundCSRF = true
			if c.Value != "csrf-public-11" || c.HTTPOnly {
				t.Fatalf("ui_csrf snapshot = %+v", c)
			}
		}
	}
	if !foundHTTPOnly || !foundCSRF {
		t.Fatalf("AuthMaterial.Cookies missing expected cookies: %+v", auth.Cookies)
	}
	if got := auth.StorageTokens["_unlabeled_cache_slot"]; got != spaJWT {
		t.Fatalf("JWT under unlabeled localStorage key = %q, want %q", got, spaJWT)
	}
	if got := auth.StorageTokens["spa_access_token"]; got != "tok_live_abc123" {
		t.Fatalf("spa_access_token = %q", got)
	}
	if got := auth.StorageTokens["workspace_api_key"]; got != "key_sess_789" {
		t.Fatalf("workspace_api_key = %q", got)
	}
	if _, leaked := auth.StorageTokens["ui_theme"]; leaked {
		t.Fatalf("non-auth key ui_theme should not appear in StorageTokens: %+v", auth.StorageTokens)
	}

	// Verify canceled context and closed session errors on ExtractAuthMaterial.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sess.ExtractAuthMaterial(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("ExtractAuthMaterial(canceled) = %v, want context.Canceled", err)
	}
	if err := sess.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := sess.ExtractAuthMaterial(context.Background()); !errors.Is(err, ErrSessionClosed) {
		t.Fatalf("ExtractAuthMaterial(closed) = %v, want ErrSessionClosed", err)
	}
}

func TestRedirectRequestIDReuseNoDropOrCookieContamination(t *testing.T) {
	sess := &Session{
		ID:         "br_redir_race",
		profile:    "redir-profile",
		captureSem: make(chan struct{}, maxConcurrentExchangeFetches),
	}
	var (
		mu       sync.Mutex
		captured []CapturedExchange
	)
	sess.SetExchangeSink(func(ex CapturedExchange) {
		mu.Lock()
		captured = append(captured, ex)
		mu.Unlock()
	})

	tab := &Tab{ID: "tab-redir"}
	const sharedReqID = network.RequestID("req-shared-302")

	// Hop 1: GET /login (no Cookie header -> finishExchangeCapture sleeps 25ms).
	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: sharedReqID,
		Type:      network.ResourceTypeDocument,
		Request: &network.Request{
			Method:  http.MethodGet,
			URL:     "https://app.example.test/login",
			Headers: network.Headers{"Accept": "text/html"},
		},
	})

	// Hop 2: Chromium reuses sharedReqID on 302 redirect to /dashboard.
	sess.handleTabEvent(tab, &network.EventRequestWillBeSent{
		RequestID: sharedReqID,
		Type:      network.ResourceTypeDocument,
		RedirectResponse: &network.Response{
			URL:      "https://app.example.test/login",
			Status:   http.StatusFound,
			MimeType: "text/html",
			Headers: network.Headers{
				"Location":   "/dashboard",
				"Set-Cookie": "sess=post_login_cookie; HttpOnly; Path=/",
			},
		},
		Request: &network.Request{
			Method:  http.MethodGet,
			URL:     "https://app.example.test/dashboard",
			Headers: network.Headers{"Accept": "text/html"},
		},
	})

	// While Hop 1's finishExchangeCapture is inside its 25ms ExtraInfo grace sleep,
	// Hop 2's ExtraInfo arrives on the same RequestID.
	sess.handleTabEvent(tab, &network.EventRequestWillBeSentExtraInfo{
		RequestID: sharedReqID,
		Headers: network.Headers{
			"cookie": "sess=post_login_cookie",
		},
	})
	sess.handleTabEvent(tab, &network.EventResponseReceivedExtraInfo{
		RequestID:  sharedReqID,
		StatusCode: http.StatusOK,
		Headers: network.Headers{
			"x-hop2-only": "dashboard-extra",
		},
	})

	// Wait >25ms so Hop 1's finishExchangeCapture wakes up and runs its defer
	// BEFORE Hop 2 finishes loading (the exact window that previously stole Hop 2's
	// Cookie and deleted Hop 2 from pendingCaptures).
	deadlineHop1 := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(captured)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadlineHop1) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(15 * time.Millisecond)

	// Now Hop 2 receives its 200 response and finishes loading on sharedReqID.
	sess.handleTabEvent(tab, &network.EventResponseReceived{
		RequestID: sharedReqID,
		Type:      network.ResourceTypeDocument,
		Response: &network.Response{
			URL:      "https://app.example.test/dashboard",
			Status:   http.StatusOK,
			MimeType: "text/html",
			Headers:  network.Headers{"Content-Type": "text/html; charset=utf-8"},
		},
	})
	sess.handleTabEvent(tab, &network.EventLoadingFinished{
		RequestID:         sharedReqID,
		EncodedDataLength: 128,
	})

	deadlineAll := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(captured)
		mu.Unlock()
		if n >= 2 || time.Now().After(deadlineAll) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	got := append([]CapturedExchange(nil), captured...)
	mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("captured exchanges = %d, want 2 (got=%+v)", len(got), got)
	}

	var hop1, hop2 *CapturedExchange
	for i := range got {
		switch got[i].URL {
		case "https://app.example.test/login":
			hop1 = &got[i]
		case "https://app.example.test/dashboard":
			hop2 = &got[i]
		}
	}
	if hop1 == nil || hop1.StatusCode != http.StatusFound {
		t.Fatalf("missing or wrong 302 /login exchange: %+v", hop1)
	}
	if hop2 == nil || hop2.StatusCode != http.StatusOK {
		t.Fatalf("missing or wrong 200 /dashboard exchange: %+v", hop2)
	}
	if gotCookie := hop1.RequestHeaders["Cookie"]; gotCookie != "" {
		t.Fatalf("302 /login hop contaminated with Hop 2 Cookie %q; headers=%+v", gotCookie, hop1.RequestHeaders)
	}
	if _, leaked := hop1.ResponseHeaders["X-Hop2-Only"]; leaked {
		t.Fatalf("302 /login hop contaminated with Hop 2 extra response headers: %+v", hop1.ResponseHeaders)
	}
	if !strings.Contains(hop1.ResponseHeaders["Set-Cookie"], "sess=post_login_cookie") {
		t.Fatalf("302 /login hop missing Set-Cookie: %+v", hop1.ResponseHeaders)
	}
	if hop2.RequestHeaders["Cookie"] != "sess=post_login_cookie" {
		t.Fatalf("200 /dashboard hop missing Cookie header: %+v", hop2.RequestHeaders)
	}
	if hop2.ResponseHeaders["X-Hop2-Only"] != "dashboard-extra" {
		t.Fatalf("200 /dashboard hop missing extra response header: %+v", hop2.ResponseHeaders)
	}

	sess.obsMu.Lock()
	rem := len(sess.pendingCaptures)
	sess.obsMu.Unlock()
	if rem != 0 {
		t.Fatalf("pendingCaptures leaked %d entries", rem)
	}
}

func TestHeadlessRedirectRequestIDReuseAndCookieIsolation(t *testing.T) {
	chrome := FindChromeExecutable()
	if chrome == "" {
		t.Skip("Chrome/Chromium not available; skipping headless redirect capture test")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "redir_sid",
			Value:    "headless_redirect_cookie_77",
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/dashboard", http.StatusFound)
	})
	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<!doctype html><html><body><h1>Dashboard Ready</h1></body></html>`))
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	var (
		mu        sync.Mutex
		exchanges []CapturedExchange
	)
	cfg := browserTestConfig(t, chrome)
	cfg.ExchangeSink = func(ex CapturedExchange) {
		mu.Lock()
		exchanges = append(exchanges, ex)
		mu.Unlock()
	}
	mgr := NewManager(cfg)
	defer func() { _ = mgr.CloseAll() }()

	sess, err := mgr.Launch(context.Background())
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	if err := sess.Navigate(srv.URL + "/login"); err != nil {
		t.Fatalf("Navigate(/login): %v", err)
	}

	findExchange := func(pathSuffix string, status int) (CapturedExchange, bool) {
		mu.Lock()
		defer mu.Unlock()
		for _, ex := range exchanges {
			if strings.HasSuffix(ex.URL, pathSuffix) && ex.StatusCode == status {
				return ex, true
			}
		}
		return CapturedExchange{}, false
	}

	var loginEx, dashEx CapturedExchange
	deadline := time.Now().Add(5 * time.Second)
	for {
		var ok1, ok2 bool
		loginEx, ok1 = findExchange("/login", http.StatusFound)
		dashEx, ok2 = findExchange("/dashboard", http.StatusOK)
		if ok1 && ok2 {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			got := append([]CapturedExchange(nil), exchanges...)
			mu.Unlock()
			t.Fatalf("timed out waiting for both 302 /login and 200 /dashboard exchanges; got=%+v", got)
		}
		time.Sleep(25 * time.Millisecond)
	}

	if strings.Contains(loginEx.RequestHeaders["Cookie"], "headless_redirect_cookie_77") {
		t.Fatalf("302 /login request headers contaminated with post-redirect cookie: %+v", loginEx.RequestHeaders)
	}
	if !strings.Contains(loginEx.ResponseHeaders["Set-Cookie"], "redir_sid=headless_redirect_cookie_77") {
		t.Fatalf("302 /login response headers missing Set-Cookie: %+v", loginEx.ResponseHeaders)
	}
	if !strings.Contains(dashEx.RequestHeaders["Cookie"], "redir_sid=headless_redirect_cookie_77") {
		t.Fatalf("200 /dashboard request headers missing wire Cookie: %+v", dashEx.RequestHeaders)
	}
	if !strings.Contains(dashEx.ResponseBody, "Dashboard Ready") {
		t.Fatalf("200 /dashboard response body = %q, want Dashboard Ready", dashEx.ResponseBody)
	}
}
