package platform

import (
	"strings"
	"testing"
)

func TestRedactHeaderValueKeepsStructure(t *testing.T) {
	cases := []struct {
		name, value, want string
	}{
		{"Authorization", "Bearer sk-secret-123", "Bearer <redacted>"},
		{"X-API-Key", "sk-secret-123", "<redacted>"},
		{"Cookie", "session=abc; theme=dark", "session=<redacted>; theme=<redacted>"},
		{"Set-Cookie", "session=abc; Path=/; HttpOnly; Secure", "session=<redacted>; Path=/; HttpOnly; Secure"},
		{"Content-Type", "application/json", "application/json"},
		{"Location", "https://example.com/cb?code=abc&token=xyz", "https://example.com/cb?code=abc&token=REDACTED"},
	}
	for _, tc := range cases {
		if got := RedactHeaderValue(tc.name, tc.value); got != tc.want {
			t.Fatalf("%s redaction = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRedactURLAndTraffic(t *testing.T) {
	raw := "https://example.com/login?access_token=abc123&next=%2Fhome&api_key=xyz"
	got := RedactURL(raw)
	if strings.Contains(got, "abc123") || strings.Contains(got, "xyz") || !strings.Contains(got, "next=%2Fhome") {
		t.Fatalf("RedactURL = %q", got)
	}
	tr := RedactTraffic(Traffic{
		URL:             raw,
		RequestHeaders:  "Authorization: Bearer abc\nAccept: */*",
		ResponseHeaders: "Set-Cookie: sid=xyz; HttpOnly\nX-Test: ok",
	})
	if strings.Contains(tr.URL, "abc123") || strings.Contains(tr.RequestHeaders, "Bearer abc") || strings.Contains(tr.ResponseHeaders, "sid=xyz") {
		t.Fatalf("traffic not redacted: %+v", tr)
	}
	if !strings.Contains(tr.RequestHeaders, "Accept: */*") || !strings.Contains(tr.ResponseHeaders, "X-Test: ok") {
		t.Fatalf("redaction dropped safe headers: %+v", tr)
	}
}
