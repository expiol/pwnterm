package tools

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

func TestRunOracleOpenRedirectHTMLSinkPromotesCandidate(t *testing.T) {
	h := newOracleHarness(t, "open redirect html sink", "127.0.0.1")
	marker := "https://attacker.example/r-e2e-html"
	var hits, outOfScopeHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != strings.TrimPrefix(srv.URL, "http://") {
			outOfScopeHits.Add(1)
		}
		hits.Add(1)
		if r.URL.Path != "/corplink/agw/callback" {
			http.NotFound(w, r)
			return
		}
		refreshURL := "https://itsms.seres.cn:443"
		if state := r.URL.Query().Get("state"); state != "" {
			raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(state, "="))
			if err == nil {
				var obj map[string]string
				if json.Unmarshal(raw, &obj) == nil && obj["access_url"] != "" {
					refreshURL = obj["access_url"]
				}
			}
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, `<!doctype html><html><body><script>window.errorPageData = {"error_info":{"page_title":"访问失败"},"refresh_info":{"url":"`+refreshURL+`","title":"刷新页面"},"download_info":{"url":"https://itsms.seres.cn/x"}};</script></body></html>`)
	}))
	defer srv.Close()

	finding := h.reportCandidate(
		"Open redirect via unsigned state reflected into refresh_info.url",
		"127.0.0.1",
		srv.URL+"/corplink/agw/callback",
		"open redirect",
	)
	attackState := base64.URLEncoding.EncodeToString([]byte(`{"access_url":"` + marker + `"}`))
	attackURL := srv.URL + "/corplink/agw/callback?code=x&state=" + attackState
	controlURL := srv.URL + "/corplink/agw/callback"

	dialsBefore := h.dials.Load()
	out, err := h.callOracle(map[string]any{
		"finding_id":  finding.ID,
		"oracle":      "open-redirect",
		"url":         attackURL,
		"control_url": controlURL,
		"marker":      marker,
		"method":      "GET",
	})
	if err != nil {
		t.Fatalf("run_oracle open-redirect failed: %v", err)
	}
	if got := oracleOutString(out, "oracleId"); got != "open-redirect" {
		t.Fatalf("oracleId = %q, want open-redirect", got)
	}
	if got := oracleOutString(out, "verdict"); got != "vulnerable" {
		t.Fatalf("verdict = %q, want vulnerable; out=%v", got, out)
	}
	for _, id := range []string{"marker_url_like", "attack_contains_marker", "navigation_sink_reflects_marker", "control_does_not_contain_marker", "attack_control_response_differs", "negative_control"} {
		if !assertionPass(t, out, id) {
			t.Fatalf("assertion %s should pass: %+v", id, assertionItem(t, out, id))
		}
	}
	// The attack and control responses are captured as real traffic; the
	// marker host is never dialed and the random negative control adds one
	// in-scope request.
	if got := hits.Load(); got != 3 {
		t.Fatalf("target hits = %d, want 3 (attack/control/negative control)", got)
	}
	if got := outOfScopeHits.Load(); got != 0 {
		t.Fatalf("out-of-scope hits = %d, want 0", got)
	}
	if got := h.dials.Load() - dialsBefore; got != 3 {
		t.Fatalf("gateway dials = %d, want 3", got)
	}
	updated := h.finding(finding.ID)
	if updated.Status != "confirmed" {
		t.Fatalf("finding status = %q, want confirmed (promotion via oracle)", updated.Status)
	}
	evs := h.evidenceForTask()
	var oracleEv *platform.Evidence
	for i := range evs {
		if strings.HasPrefix(evs[i].SourceTool, "run_oracle:open-redirect") {
			oracleEv = &evs[i]
			break
		}
	}
	if oracleEv == nil {
		t.Fatalf("no run_oracle:open-redirect evidence recorded; evidence=%+v", evs)
	}
	var verifiedRow *platform.EvidenceVerification
	for i := range h.verifications() {
		v := h.verifications()[i]
		if v.Method == "oracle:open-redirect:v1" {
			verifiedRow = &v
			break
		}
	}
	if verifiedRow == nil {
		t.Fatalf("no oracle:open-redirect:v1 verification recorded")
	}
	if verifiedRow.Result != "verified" {
		t.Fatalf("verification result = %q, want verified", verifiedRow.Result)
	}
	if !strings.Contains(verifiedRow.Details, `"oracleId":"open-redirect"`) {
		t.Fatalf("verification details missing oracle receipt: %.200s", verifiedRow.Details)
	}
	truth := h.truthFinding(finding.ID)
	if !truth.Verified {
		t.Fatalf("finding truth not verified: %+v", truth)
	}
}

func TestRunOracleOpenRedirectLocationHeaderNeverDialsMarkerHost(t *testing.T) {
	h := newOracleHarness(t, "open redirect location header", "127.0.0.1")
	marker := "https://attacker.example/r-e2e-location"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/redir" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("to") == "attack" {
			w.Header().Set("Location", marker)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Location", "/safe")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()

	finding := h.reportCandidate("Open redirect via next parameter", "127.0.0.1", srv.URL+"/redir", "open redirect")
	dialsBefore := h.dials.Load()
	out, err := h.callOracle(map[string]any{
		"finding_id":  finding.ID,
		"oracle":      "open-redirect",
		"url":         srv.URL + "/redir?to=attack",
		"control_url": srv.URL + "/redir",
		"marker":      marker,
		"method":      "GET",
	})
	if err != nil {
		t.Fatalf("run_oracle open-redirect rejected out-of-scope Location instead of observing it: %v", err)
	}
	if got := oracleOutString(out, "verdict"); got != "vulnerable" {
		t.Fatalf("verdict = %q, want vulnerable", got)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("target hits = %d, want 3", got)
	}
	if got := h.dials.Load() - dialsBefore; got != 3 {
		t.Fatalf("gateway dials = %d, want 3 (marker host must never be dialed)", got)
	}
	updated := h.finding(finding.ID)
	if updated.Status != "confirmed" {
		t.Fatalf("finding status = %q, want confirmed", updated.Status)
	}
}

func TestRunOracleOpenRedirectPlainEchoStaysCandidate(t *testing.T) {
	h := newOracleHarness(t, "open redirect plain echo", "127.0.0.1")
	marker := "https://attacker.example/r-e2e-echo"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/echo" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"error":"disallowed redirect target `+marker+`"}`)
	}))
	defer srv.Close()

	finding := h.reportCandidate("Plain echo is not a redirect", "127.0.0.1", srv.URL+"/echo", "open redirect")
	out, err := h.callOracle(map[string]any{
		"finding_id":  finding.ID,
		"oracle":      "open-redirect",
		"url":         srv.URL + "/echo?url=" + marker,
		"control_url": srv.URL + "/echo",
		"marker":      marker,
		"method":      "GET",
	})
	if err != nil {
		t.Fatalf("run_oracle failed: %v", err)
	}
	if got := oracleOutString(out, "verdict"); got != "insufficient" {
		t.Fatalf("verdict = %q, want insufficient for plain error echo", got)
	}
	if !assertionPass(t, out, "attack_contains_marker") {
		t.Fatal("attack_contains_marker should pass for plain echo")
	}
	if assertionPass(t, out, "navigation_sink_reflects_marker") {
		t.Fatal("navigation_sink_reflects_marker must fail for plain error echo")
	}
	updated := h.finding(finding.ID)
	if updated.Status == "confirmed" {
		t.Fatalf("plain echo must not confirm finding; status=%q", updated.Status)
	}
}
