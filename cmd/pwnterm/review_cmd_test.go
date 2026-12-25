package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runReviewCmd(t *testing.T, stdin string, args ...string) (string, string, error) {
	t.Helper()
	cmd := reviewCmd
	outBuf := &bytes.Buffer{}
	errBuf := &bytes.Buffer{}
	cmd.SetOut(outBuf)
	cmd.SetErr(errBuf)
	cmd.SetIn(strings.NewReader(stdin))
	// Reset flag state between invocations.
	reviewJSON = false
	reviewExitCode = false
	for _, arg := range args {
		switch arg {
		case "--json":
			reviewJSON = true
		case "--exit-code":
			reviewExitCode = true
		}
	}
	err := runReview(cmd, nil)
	return outBuf.String(), errBuf.String(), err
}

const reviewGoodFinding = `{
  "title": "IDOR on orders",
  "url": "https://app.example.com/api/orders/1002",
  "target": "app.example.com",
  "description": "Attacker token returns the victim's order.",
  "impact": "Cross-tenant read of order data.",
  "reproduction": "GET /api/orders/1002 with the attacker token",
  "request": "GET /api/orders/1002 HTTP/1.1",
  "response": "HTTP/1.1 200 OK"
}`

const reviewBadFinding = `{
  "title": "Alleged domain admin",
  "url": "https://dc.example.com",
  "target": "dc.example.com",
  "description": "We bypassed authentication.",
  "impact": "We obtained domain administrator.",
  "reproduction": "",
  "request": "",
  "response": ""
}`

func TestReviewCommandUpheld(t *testing.T) {
	out, _, err := runReviewCmd(t, "["+reviewGoodFinding+"]")
	if err != nil {
		t.Fatalf("runReview: %v", err)
	}
	if !strings.Contains(out, "OK") {
		t.Fatalf("expected OK marker, got:\n%s", out)
	}
	if !strings.Contains(out, "1 upheld") {
		t.Fatalf("expected summary counts, got:\n%s", out)
	}
}

func TestReviewCommandRefutes(t *testing.T) {
	out, _, err := runReviewCmd(t, "["+reviewBadFinding+"]")
	if err != nil {
		t.Fatalf("runReview: %v", err)
	}
	if !strings.Contains(out, "REFUTED") {
		t.Fatalf("expected REFUTED marker, got:\n%s", out)
	}
	if !strings.Contains(out, "must not be reported as verified") {
		t.Fatalf("expected warning, got:\n%s", out)
	}
}

func TestReviewCommandJSONOutput(t *testing.T) {
	out, _, err := runReviewCmd(t, "["+reviewBadFinding+"]", "--json")
	if err != nil {
		t.Fatalf("runReview: %v", err)
	}
	var payload struct {
		Results []struct {
			Verdict string `json:"Verdict"`
			Issues  []struct {
				Rule string `json:"Rule"`
			} `json:"Issues"`
		} `json:"results"`
		Counts map[string]int `json:"counts"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("output is not valid JSON: %v\n%s", err, out)
	}
	if len(payload.Results) != 1 {
		t.Fatalf("results = %d, want 1", len(payload.Results))
	}
	if payload.Results[0].Verdict != "refuted" {
		t.Fatalf("verdict = %q, want refuted", payload.Results[0].Verdict)
	}
	if payload.Counts["refuted"] != 1 {
		t.Fatalf("counts = %+v", payload.Counts)
	}
}

func TestReviewCommandAcceptsFindingsObject(t *testing.T) {
	out, _, err := runReviewCmd(t, `{"findings": [`+reviewGoodFinding+`]}`)
	if err != nil {
		t.Fatalf("runReview: %v", err)
	}
	if !strings.Contains(out, "1 upheld") {
		t.Fatalf("object wrapper not accepted:\n%s", out)
	}
}

func TestReviewCommandReadsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "findings.json")
	if err := os.WriteFile(path, []byte("["+reviewGoodFinding+"]"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := reviewCmd
	outBuf := &bytes.Buffer{}
	cmd.SetOut(outBuf)
	cmd.SetIn(strings.NewReader(""))
	reviewJSON = false
	reviewExitCode = false
	if err := runReview(cmd, []string{path}); err != nil {
		t.Fatalf("runReview(file): %v", err)
	}
	if !strings.Contains(outBuf.String(), "1 upheld") {
		t.Fatalf("file input not handled:\n%s", outBuf.String())
	}
}

func TestReviewCommandRejectsBadInput(t *testing.T) {
	for name, stdin := range map[string]string{
		"empty":     "",
		"not json":  "{not json",
		"array bad": "[{]",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := runReviewCmd(t, stdin); err == nil {
				t.Fatal("expected an error for invalid input")
			}
		})
	}
}

func TestReviewCommandRejectsEmptyFindingList(t *testing.T) {
	if _, _, err := runReviewCmd(t, "[]"); err == nil {
		t.Fatal("expected an error for an empty finding list")
	}
}

func TestReviewCommandOracleReceiptSkips(t *testing.T) {
	finding := `{
      "title": "BOLA decided by oracle",
      "url": "https://app.example.com/api/orders/1",
      "oracleReceipts": ["{\"oracleId\":\"bola-diff\",\"verdict\":\"vulnerable\"}"],
      "impact": "We obtained a shell on the host.",
      "reproduction": ""
    }`
	out, _, err := runReviewCmd(t, "["+finding+"]")
	if err != nil {
		t.Fatalf("runReview: %v", err)
	}
	if !strings.Contains(out, "oracle already decided") {
		t.Fatalf("oracle-decided finding should be skipped:\n%s", out)
	}
	if strings.Contains(out, "REFUTED") {
		t.Fatalf("reviewer must not second-guess a deterministic oracle:\n%s", out)
	}
}
