package verify

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/expiol/pwnterm/internal/platform"
)

const testOpenRedirectMarker = "https://attacker.example/r-open-1"

func openRedirectTestInput() Input {
	return Input{
		TaskID:     "tsk_open_redirect",
		FindingID:  "fnd_open_redirect",
		Oracle:     OracleOpenRedirect,
		URL:        "https://target.example/callback?code=x&state=attack",
		ControlURL: "https://target.example/callback",
		Marker:     testOpenRedirectMarker,
		Method:     "GET",
	}
}

func runOpenRedirect(t *testing.T, in Input, fn func(spec ProbeSpec) (ProbeResult, error)) (Receipt, error) {
	t.Helper()
	prober := &scriptedProber{fn: fn}
	return Run(context.Background(), in, prober, WithNonce(fixedNonce))
}

func TestOpenRedirectLocationHeaderPositiveAndReceiptTrusted(t *testing.T) {
	in := openRedirectTestInput()
	receipt, err := runOpenRedirect(t, in, func(spec ProbeSpec) (ProbeResult, error) {
		switch spec.ID {
		case "attack":
			return ProbeResult{StatusCode: 302, Location: testOpenRedirectMarker}, nil
		case "control":
			return ProbeResult{StatusCode: 200, Body: []byte("ok")}, nil
		case "redirect_nc":
			return ProbeResult{StatusCode: 404, Body: []byte("not found")}, nil
		}
		return ProbeResult{}, nil
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if receipt.OracleID != OracleOpenRedirect || receipt.Verdict != VerdictVulnerable {
		t.Fatalf("receipt = %+v, want open-redirect/vulnerable", receipt)
	}
	if receipt.Params.Marker != testOpenRedirectMarker {
		t.Fatalf("receipt marker = %q, want %q", receipt.Params.Marker, testOpenRedirectMarker)
	}
	if NegativeControlRequestID(OracleOpenRedirect) != "redirect_nc" {
		t.Fatalf("negative control id = %q, want redirect_nc", NegativeControlRequestID(OracleOpenRedirect))
	}
	if !IsPositiveVerdict(OracleOpenRedirect, VerdictVulnerable) {
		t.Fatal("vulnerable must be a positive open-redirect verdict")
	}
	assertPass(t, receipt.Assertions, "attack_contains_marker")
	assertPass(t, receipt.Assertions, "navigation_sink_reflects_marker")
	assertPass(t, receipt.Assertions, "control_does_not_contain_marker")
	assertPass(t, receipt.Assertions, "attack_control_response_differs")
	assertPass(t, receipt.Assertions, "negative_control")
	if len(receipt.Requests) != 3 {
		t.Fatalf("receipt requests = %d, want 3 (attack/control/redirect_nc)", len(receipt.Requests))
	}
	if receipt.Requests[0].ID != "attack" {
		t.Fatalf("first request = %q, want attack", receipt.Requests[0].ID)
	}
	if receipt.NegativeControl == nil || receipt.NegativeControl.RequestID != "redirect_nc" {
		t.Fatalf("negative control = %+v, want redirect_nc", receipt.NegativeControl)
	}

	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	row := platform.EvidenceVerification{
		TaskID:     in.TaskID,
		VerifiedBy: platform.VerifierDeterministicRule,
		Method:     TrustedMethod(OracleOpenRedirect),
		Result:     "verified",
		Details:    string(raw),
	}
	if err := platform.ValidateOracleVerification(row); err != nil {
		t.Fatalf("platform.ValidateOracleVerification() error = %v", err)
	}
	row.Result = "insufficient"
	if err := platform.ValidateOracleVerification(row); err == nil {
		t.Fatal("verified receipt with insufficient result should be rejected")
	}
	// Tampering the marker changes the canonical digest.
	tampered := receipt
	tampered.Params.Marker = "https://attacker.example/other"
	tamperedRaw, _ := json.Marshal(tampered)
	row.Result = "verified"
	row.Details = string(tamperedRaw)
	if err := platform.ValidateOracleVerification(row); err == nil {
		t.Fatal("receipt with stale digest should be rejected")
	}
}

func TestOpenRedirectHTMLRefreshInfoSinkPositive(t *testing.T) {
	in := openRedirectTestInput()
	attackBody := `<!doctype html><html><body><script>window.errorPageData = {"refresh_info":{"url":"` + testOpenRedirectMarker + `","title":"刷新页面"},"download_info":{"url":"https://itsms.seres.cn/x"}};</script></body></html>`
	controlBody := `<!doctype html><html><body><script>window.errorPageData = {"refresh_info":{"url":"https://target.example","title":"刷新页面"},"download_info":{"url":"https://itsms.seres.cn/x"}};</script></body></html>`
	receipt, err := runOpenRedirect(t, in, func(spec ProbeSpec) (ProbeResult, error) {
		switch spec.ID {
		case "attack":
			return ProbeResult{StatusCode: 200, Body: []byte(attackBody)}, nil
		case "control":
			return ProbeResult{StatusCode: 200, Body: []byte(controlBody)}, nil
		case "redirect_nc":
			return ProbeResult{StatusCode: 401, Body: []byte(`{"error":"unauthorized"}`)}, nil
		}
		return ProbeResult{}, nil
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if receipt.Verdict != VerdictVulnerable {
		t.Fatalf("verdict = %q, want vulnerable; assertions=%+v", receipt.Verdict, receipt.Assertions)
	}
	a := assertByID(t, receipt.Assertions, "navigation_sink_reflects_marker")
	if !a.Pass || !strings.Contains(a.Detail, "URL field url") {
		t.Fatalf("sink assertion = %+v, want URL field url", a)
	}
}

func TestOpenRedirectPlainEchoIsInsufficient(t *testing.T) {
	in := openRedirectTestInput()
	receipt, err := runOpenRedirect(t, in, func(spec ProbeSpec) (ProbeResult, error) {
		switch spec.ID {
		case "attack":
			return ProbeResult{StatusCode: 200, Body: []byte("invalid next parameter: " + testOpenRedirectMarker + " is not allowed")}, nil
		case "control":
			return ProbeResult{StatusCode: 200, Body: []byte("ok")}, nil
		case "redirect_nc":
			return ProbeResult{StatusCode: 404, Body: []byte("not found")}, nil
		}
		return ProbeResult{}, nil
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if receipt.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %q, want insufficient for plain error echo; assertions=%+v", receipt.Verdict, receipt.Assertions)
	}
	assertPass(t, receipt.Assertions, "attack_contains_marker")
	assertFail(t, receipt.Assertions, "navigation_sink_reflects_marker")
}

func TestOpenRedirectControlAlsoReflectsMarkerIsInsufficient(t *testing.T) {
	in := openRedirectTestInput()
	body := `{"refresh_info":{"url":"` + testOpenRedirectMarker + `"}}`
	receipt, err := runOpenRedirect(t, in, func(spec ProbeSpec) (ProbeResult, error) {
		switch spec.ID {
		case "attack", "control":
			return ProbeResult{StatusCode: 200, Body: []byte(body)}, nil
		case "redirect_nc":
			return ProbeResult{StatusCode: 404, Body: []byte("not found")}, nil
		}
		return ProbeResult{}, nil
	})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if receipt.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %q, want insufficient when control also contains marker", receipt.Verdict)
	}
	assertFail(t, receipt.Assertions, "control_does_not_contain_marker")
}

func TestOpenRedirectMarkerLooseAndValidation(t *testing.T) {
	for _, marker := range []string{
		"https://attacker.example/r",
		"http://attacker.example:8080/r?x=1",
		"//attacker.example/r",
		"/relative/next",
		"javascript:alert(1)",
		"data:text/html,<script>alert(1)</script>",
		"https://target.example/other",
	} {
		if problem := openRedirectMarkerProblem(marker); problem != "" {
			t.Errorf("marker %q rejected: %s", marker, problem)
		}
	}
	for _, marker := range []string{"", "   ", "https://a.example/\nnext", strings.Repeat("a", maxOpenRedirectMarkerLen+1)} {
		if problem := openRedirectMarkerProblem(marker); problem == "" {
			t.Errorf("marker %q should be rejected", marker)
		}
	}
	in := openRedirectTestInput()
	in.FindingID = ""
	if _, err := in.Normalize(); err == nil {
		t.Fatal("missing finding_id should be rejected")
	}
	in = openRedirectTestInput()
	in.Marker = ""
	if _, err := in.Normalize(); err == nil {
		t.Fatal("missing marker should be rejected")
	}
	in = openRedirectTestInput()
	in.ControlURL = "https://target.example/other"
	if _, err := in.Normalize(); err == nil {
		t.Fatal("control_url on a different path should be rejected")
	}
	in = openRedirectTestInput()
	in.Method = "TRACE"
	if _, err := in.Normalize(); err == nil {
		t.Fatal("TRACE should be rejected for open-redirect")
	}
	// control_url is optional: strip the query/fragment from the attack URL.
	in = openRedirectTestInput()
	in.ControlURL = ""
	norm, err := in.Normalize()
	if err != nil {
		t.Fatalf("Normalize() with derived control error = %v", err)
	}
	if norm.ControlURL != "https://target.example/callback" {
		t.Fatalf("derived control_url = %q", norm.ControlURL)
	}
	// Write methods and bodies are accepted for open-redirect.
	in = openRedirectTestInput()
	in.Method = "POST"
	in.Body = `{"returnUrl":"` + testOpenRedirectMarker + `"}`
	in.ControlURL = "https://target.example/callback"
	if _, err := in.Normalize(); err != nil {
		t.Fatalf("POST open-redirect Normalize() error = %v", err)
	}
}
